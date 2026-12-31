package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
)

const upgradeUsage = "Usage: dnsweaver upgrade producers\n" +
	"       dnsweaver upgrade inspect|status --config FILE --provider NAME\n" +
	"       dnsweaver upgrade preview --config FILE --provider NAME --input FILE\n" +
	"       dnsweaver upgrade import --config FILE --provider NAME --input FILE --selection DIGEST"

const (
	upgradeInspect   = "inspect"
	upgradePreview   = "preview"
	upgradeImport    = "import"
	upgradeStatus    = "status"
	upgradeProducers = "producers"
	upgradeHelp      = "--help"
)

type upgradeInventoryReader interface {
	UpgradeCandidates(context.Context, []provider.Record) ([]upgradeevidence.Candidate, error)
}

type upgradeSelection struct {
	Candidates []upgradeSelectedRow `json:"candidates"`
}

type upgradeSelectedRow struct {
	Section  string              `json:"section"`
	Raw      string              `json:"raw"`
	Hostname string              `json:"hostname"`
	Type     provider.RecordType `json:"type"`
	Target   string              `json:"target"`
	TTL      int                 `json:"ttl"`
}

func runUpgradeCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 && args[0] == upgradeProducers {
		return writeUpgradeProducers(args[1:], stdout, stderr)
	}
	if len(args) == 0 || !slices.Contains([]string{upgradeInspect, upgradeStatus, upgradePreview, upgradeImport}, args[0]) {
		_, _ = fmt.Fprintln(stderr, upgradeUsage)
		if len(args) == 1 && (args[0] == "-h" || args[0] == upgradeHelp) {
			return 0
		}
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet("upgrade "+mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "Explicit YAML configuration file")
	name := flags.String("provider", "", "Configured provider instance")
	input := flags.String("input", "", "Edited candidate JSON from upgrade inspect")
	selection := flags.String("selection", "", "Exact selection digest from upgrade preview")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *configPath == "" || *name == "" || flags.NArg() != 0 ||
		((mode == upgradePreview || mode == upgradeImport) && *input == "") ||
		((mode == upgradeInspect || mode == upgradeStatus) && (*input != "" || *selection != "")) ||
		(mode == upgradePreview && *selection != "") || (mode == upgradeImport && *selection == "") {
		_, _ = fmt.Fprintln(stderr, upgradeUsage)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cfg, err := config.LoadAtPath(*configPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Could not load the upgrade configuration; run dnsweaver config check.")
		return 1
	}
	validateOnly, err := resolveValidateOnly(false)
	if err != nil || (mode == upgradeImport && (validateOnly || cfg.DryRun())) {
		_, _ = fmt.Fprintln(stderr, "Import is unavailable with invalid validation settings, validation-only mode or dry run.")
		return 1
	}
	inst, stateDir, err := upgradeCommandProvider(cfg, *name)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	if mode == upgradeStatus {
		return writeUpgradeStatus(ctx, inst, stateDir, stdout, stderr)
	}
	reader, ok := inst.Provider.(upgradeInventoryReader)
	if !ok {
		_, _ = fmt.Fprintln(stderr, "This provider does not support reviewed upgrade inventory.")
		return 1
	}
	var wanted []upgradeevidence.Candidate
	if mode != upgradeInspect {
		wanted, err = readUpgradeSelection(*input)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
	}
	observed, err := inspectUpgradeSelection(ctx, inst, reader, wanted)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Could not verify every selected raw row against a complete live inventory; inspect the provider and refresh the selection.")
		return 1
	}
	if mode == upgradeInspect {
		_, _ = fmt.Fprintln(stderr, "Read-only inventory, not ownership proof. Keep only rows from your prior dnsweaver installation before previewing an import.")
		return encodeUpgradeResult(stdout, stderr, selectionFromCandidates(observed))
	}
	owner := upgradeevidence.Owner(inst.InstanceID)
	preview, err := upgradeevidence.PreviewReviewedImport(owner, inst.Identity, observed)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Selected rows cannot form valid upgrade evidence.")
		return 1
	}
	if mode == upgradePreview {
		return encodeUpgradeResult(stdout, stderr, struct {
			Selection string                    `json:"selection"`
			Instance  string                    `json:"instance_id"`
			Provider  provider.ProviderIdentity `json:"provider"`
			Rows      upgradeSelection          `json:"rows"`
			Effect    string                    `json:"effect"`
		}{preview.CaptureID, preview.InstanceID, inst.Identity, selectionFromCandidates(observed),
			"Import saves one-use ownership candidates without changing DNS. A complete writable reconciliation rechecks current desired state and provider safeguards before adoption."})
	}
	if *selection != preview.CaptureID {
		_, _ = fmt.Fprintln(stderr, "Selection changed. Review a fresh upgrade preview before importing.")
		return 1
	}
	ledger, err := upgradeevidence.Open(filepath.Join(stateDir, upgradeevidence.Filename), owner, inst.Identity)
	if err == nil {
		err = ledger.ImportReviewed(ctx, observed, *selection)
	}
	if err != nil {
		return reportUpgradeEvidenceError(stderr, err,
			"Import could not be confirmed. Check upgrade status before any further attempt; preserve existing evidence and check STATE_DIR permissions.")
	}
	_, err = fmt.Fprintln(stdout, "Reviewed upgrade candidates saved. No DNS records changed; preserve STATE_DIR through upgrade and restart.")
	if err != nil {
		return 1
	}
	return 0
}

func warningUpgradeProducers() []string {
	if UpgradeEvidenceProducers == "" {
		return []string{}
	}
	return strings.Split(UpgradeEvidenceProducers, ",")
}

func writeUpgradeProducers(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		_, _ = fmt.Fprintln(stderr, "Usage: dnsweaver upgrade producers")
		if len(args) == 1 && (args[0] == "-h" || args[0] == upgradeHelp) {
			return 0
		}
		return 2
	}
	return encodeUpgradeResult(stdout, stderr, struct {
		Version        string   `json:"version"`
		Warning        []string `json:"warning_producers"`
		ReviewedImport string   `json:"reviewed_import_producer"`
	}{Version: Version, Warning: warningUpgradeProducers(), ReviewedImport: upgradeevidence.ReviewedImportProducer})
}

func upgradeCommandProvider(cfg *config.Config, name string) (*provider.ProviderInstance, string, error) {
	selected, exists := cfg.GetProviderInstance(name)
	if !exists || (selected.TypeName != "pihole" && selected.TypeName != "adguard") {
		return nil, "", errors.New("select a configured Pi-hole or AdGuard provider")
	}
	registry := provider.NewRegistry(slog.New(slog.DiscardHandler))
	registry.SetInstanceID(cfg.InstanceID())
	registry.SetDryRun(true)
	registry.RegisterFactory("pihole", pihole.Factory())
	registry.RegisterFactory("adguard", adguard.Factory())
	providerConfig := selected.ToProviderConfig()
	providerConfig.ProviderConfig = maps.Clone(providerConfig.ProviderConfig)
	if providerConfig.ProviderConfig == nil {
		providerConfig.ProviderConfig = make(map[string]string)
	}
	// These APIs omit TTL on address/rewrite rows. Use the configured instance
	// TTL for that fallback; an explicit Pi-hole CNAME TTL remains observable.
	providerConfig.ProviderConfig["ttl"] = fmt.Sprint(providerConfig.TTL)
	if err := registry.CreateInstance(providerConfig); err != nil {
		return nil, "", errors.New("could not initialize the selected provider for read-only inspection")
	}
	inst, ok := registry.Get(name)
	if !ok {
		return nil, "", errors.New("selected provider was not registered")
	}
	state, ok := inst.Provider.(interface{ UpgradeStateDir() string })
	if !ok {
		return nil, "", errors.New("this provider does not expose a persistent upgrade state directory")
	}
	stateDir := state.UpgradeStateDir()
	if !filepath.IsAbs(stateDir) {
		return nil, "", errors.New("the provider needs an absolute STATE_DIR on persistent storage")
	}
	return inst, stateDir, nil
}

func inspectUpgradeSelection(ctx context.Context, inst *provider.ProviderInstance, reader upgradeInventoryReader, wanted []upgradeevidence.Candidate) ([]upgradeevidence.Candidate, error) {
	var desired []provider.Record
	if wanted == nil {
		listed, err := inst.Provider.List(ctx)
		if err != nil {
			return nil, err
		}
		desired = listed
	} else {
		for _, row := range wanted {
			desired = append(desired, row.Member)
		}
	}
	observed, err := reader.UpgradeCandidates(ctx, desired)
	if err != nil || wanted == nil {
		return observed, err
	}
	if len(observed) != len(wanted) {
		return nil, errors.New("selected inventory is incomplete or ambiguous")
	}
	// Preserve the reviewed input order in the immutable selection.
	for _, row := range wanted {
		matches := 0
		for _, live := range observed {
			if live.Section == row.Section && bytes.Equal(live.Raw, row.Raw) &&
				provider.SameRecordMember(live.Member, row.Member) && live.Member.TTL == row.Member.TTL {
				matches++
			}
		}
		if matches != 1 {
			return nil, errors.New("selected raw row changed or is ambiguous")
		}
	}
	return wanted, nil
}

func writeUpgradeStatus(ctx context.Context, inst *provider.ProviderInstance, stateDir string, stdout, stderr io.Writer) int {
	path := filepath.Join(stateDir, upgradeevidence.Filename)
	if _, err := os.Lstat(path); err != nil {
		_, _ = fmt.Fprintln(stderr, "Upgrade evidence is absent or unreadable. An empty directory does not prove an upgrade.")
		return 1
	}
	if ctx.Err() != nil {
		return 1
	}
	snapshot, err := upgradeevidence.ReadSnapshot(path, upgradeevidence.Owner(inst.InstanceID), inst.Identity)
	var savedID string
	if err != nil {
		var mismatch *upgradeevidence.InstanceMismatchError
		if errors.As(err, &mismatch) {
			if finished, ok := mismatch.FinishedSnapshot(); ok {
				snapshot, savedID, err = finished, mismatch.SavedID, nil
			}
		}
		if err != nil {
			return reportUpgradeEvidenceError(stderr, err,
				"Upgrade evidence is invalid or belongs to a different provider; preserve it for inspection.")
		}
	}
	type unfinishedCandidate struct {
		Hostname string `json:"hostname"`
		Type     string `json:"type"`
		Target   string `json:"target"`
	}
	unfinished := []unfinishedCandidate{}
	for _, index := range snapshot.Pending() {
		member := snapshot.Candidates[index].Member
		unfinished = append(unfinished, unfinishedCandidate{member.Hostname, string(member.Type), member.Target})
	}
	// The ledger does not say why a candidate is unfinished. The running
	// service knows the reason and logs it.
	return encodeUpgradeResult(stdout, stderr, struct {
		Producer   string                `json:"producer_version"`
		Capture    string                `json:"capture_id"`
		Total      int                   `json:"candidates"`
		Verified   int                   `json:"verified"`
		Pending    int                   `json:"pending"`
		Skipped    int                   `json:"skipped"`
		Finished   bool                  `json:"finished"`
		Unfinished []unfinishedCandidate `json:"unfinished"`
		InstanceID string                `json:"instance_id,omitempty"`
	}{snapshot.ProducerVersion, snapshot.CaptureID, len(snapshot.Candidates), len(snapshot.Verified),
		len(unfinished), len(snapshot.Skipped), snapshot.Finished, unfinished, savedID})
}

func reportUpgradeEvidenceError(stderr io.Writer, err error, message string) int {
	var mismatch *upgradeevidence.InstanceMismatchError
	if errors.As(err, &mismatch) {
		message = mismatch.Error()
	}
	_, _ = fmt.Fprintln(stderr, message)
	return 1
}

func encodeUpgradeResult(stdout, stderr io.Writer, value any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		_, _ = fmt.Fprintln(stderr, "Could not write the upgrade report.")
		return 1
	}
	return 0
}
