package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/internal/docker"
	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/providers/rfc2136"
)

const (
	ownershipPreviewTimeout = 45 * time.Second
	ownershipCommandUsage   = "Usage: dnsweaver ownership preview --provider NAME --hostname FQDN [--config FILE] [--json]\n" +
		"       dnsweaver ownership bind --config FILE --provider NAME --hostname FQDN --selection DIGEST"
)

func runOwnershipCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "preview" && args[0] != "bind") {
		_, _ = fmt.Fprintln(stderr, ownershipCommandUsage)
		if len(args) != 0 && (args[0] == "-h" || args[0] == "--help") {
			return 0
		}
		return 2
	}
	bind := args[0] == "bind"
	flags := flag.NewFlagSet("ownership "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String(configFlagName, "", "Path to YAML configuration file")
	providerName := flags.String("provider", "", "Configured DNS provider instance")
	hostname := flags.String("hostname", "", "DNS name to inspect")
	var asJSON bool
	var selection string
	if bind {
		flags.StringVar(&selection, "selection", "", "Provisional selection from a fresh ownership preview")
	} else {
		flags.BoolVar(&asJSON, "json", false, "Print the same report as JSON")
	}
	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, ownershipCommandUsage)
		flags.PrintDefaults()
	}

	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	host := source.NormalizeHostname(*hostname)
	if flags.NArg() != 0 || *providerName == "" || source.ValidateHostname(host) != nil ||
		provider.IsOwnershipRecord(host) || provider.IsOwnershipStateRecord(host) {
		flags.Usage()
		return 2
	}
	if bind {
		digest, err := hex.DecodeString(selection)
		if *configPath == "" || err != nil || len(digest) != sha256.Size || strings.ToLower(selection) != selection {
			_, _ = fmt.Fprintln(stderr, "Binding requires an explicit --config path and the complete lowercase digest from a fresh ownership preview.")
			return 2
		}
	}

	validateOnly, err := resolveValidateOnly(false)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Configuration error: %s\n", err)
		return 1
	}
	if validateOnly {
		_, _ = fmt.Fprintln(stderr, "Ownership commands are disabled while DNSWEAVER_VALIDATE_ONLY is enabled. Run dnsweaver --validate to check the configuration.")
		return 1
	}

	path := *configPath
	var explicitConfig bool
	flags.Visit(func(f *flag.Flag) { explicitConfig = explicitConfig || f.Name == configFlagName })
	if explicitConfig && path == "" {
		_, _ = fmt.Fprintln(stderr, "--config requires a nonempty path.")
		return 2
	}
	if path == "" {
		path = config.GetConfigFilePath()
	}
	if path != "" {
		absolute, pathErr := filepath.Abs(path)
		if pathErr != nil {
			_, _ = fmt.Fprintln(stderr, "Could not resolve the configuration file path.")
			return 1
		}
		path = absolute
	}
	cfg, err := config.LoadAtPath(path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Configuration validation failed:\n%s\n", err)
		return 1
	}

	previewCtx, cancel := context.WithTimeout(ctx, ownershipPreviewTimeout)
	plan, client, err := buildOwnershipPreview(previewCtx, cfg, *providerName, host)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	if bind {
		return bindOwnershipSelection(ctx, plan, client, selection, stdout, stderr)
	}
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(plan)
	} else {
		err = writeOwnershipPreview(stdout, plan)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Could not write the ownership preview.")
		return 1
	}
	if plan.DNSStatus == stateUnavailable || plan.DiscoveryStatus == stateUnavailable {
		return 1
	}
	return 0
}

func buildOwnershipPreview(ctx context.Context, cfg *config.Config, name, hostname string) (ownershipPreview, *dnsupdate.Client, error) {
	instance, found := cfg.GetProviderInstance(name)
	if !found {
		return ownershipPreview{}, nil, fmt.Errorf("provider %q is not configured", name)
	}
	plan := newOwnershipPreview(name, instance.TypeName, hostname, cfg.InstanceID())
	plan.ConfigPath = cfg.ConfigFile
	if instance.TypeName != "rfc2136" {
		plan.Holds = append(plan.Holds, "Exact record inspection is unavailable for this provider type.")
		return plan, nil, nil
	}
	logger := slog.New(slog.DiscardHandler)
	rfcCfg, err := rfc2136.LoadConfigFromMap(name, instance.ProviderConfig)
	if err != nil {
		return plan, nil, fmt.Errorf("invalid RFC 2136 configuration for provider %q", name)
	}
	dnsCfg := rfcCfg.ToDNSUpdateConfig()
	plan.Endpoint, plan.Zone = dnsCfg.GetServer(), dnsCfg.Zone
	if !dns.IsSubDomain(strings.ToLower(dnsCfg.Zone), dns.Fqdn(hostname)) {
		return plan, nil, fmt.Errorf("hostname %q is outside provider %q's configured zone", hostname, name)
	}
	client, err := dnsupdate.NewClient(dnsCfg, dnsupdate.WithLogger(logger))
	if err != nil {
		return plan, nil, fmt.Errorf("could not create RFC 2136 reader for provider %q", name)
	}

	plan.inspectDNS(ctx, client)
	plan.inspectDocker(ctx, cfg, instance, logger)
	plan.checkConfig(cfg, instance, client)
	if ctx.Err() != nil {
		plan.DiscoveryStatus = stateUnavailable
		plan.Holds = append(plan.Holds, "Fresh ownership verification timed out or was canceled.")
	}
	plan.evaluate()
	return plan, client, nil
}

func (p *ownershipPreview) checkConfig(cfg *config.Config, instance *config.ProviderInstanceConfig, client *dnsupdate.Client) {
	if cfg.DryRun() {
		p.Holds = append(p.Holds, "Dry run is enabled; ownership binding cannot write.")
	}
	switch {
	case !cfg.OwnershipTracking():
		p.Holds = append(p.Holds, "Ownership tracking is disabled.")
	case cfg.Global.OwnershipStorage != "legacy":
		p.Holds = append(p.Holds, "Compact ownership storage is configured.")
	}
	if !client.SupportsSignedStreamUpdates() {
		p.Holds = append(p.Holds, "Binding requires RFC 2136 configured with TCP or TLS and TSIG.")
	}
	if len(cfg.ProviderInstances) != 1 {
		p.Holds = append(p.Holds, "Other configured providers could address the same physical records.")
	}
	if instance.TargetMode != "" {
		p.Holds = append(p.Holds, "The provider uses a dynamic target that this preview cannot verify.")
	}
}

func (p *ownershipPreview) inspectDocker(ctx context.Context, cfg *config.Config, instance *config.ProviderInstanceConfig, logger *slog.Logger) {
	if !cfg.UseDocker() || parseDockerMode(cfg.DockerMode()) != docker.ModeAuto {
		p.Holds = append(p.Holds, "Docker auto mode is required to verify the daemon and its discovery scope.")
		return
	}
	registry := provider.NewRegistry(logger)
	if cfg.OwnershipTracking() {
		registry.SetOwnershipStorage(cfg.Global.OwnershipStorage)
	}
	registry.SetInstanceID(cfg.InstanceID())
	registry.RegisterFactory("rfc2136", rfc2136.Factory())
	if registry.CreateInstance(instance.ToProviderConfig()) != nil {
		p.DiscoveryStatus = stateUnavailable
		p.Holds = append(p.Holds, "Could not build the provider's routing configuration.")
		return
	}
	selected, _ := registry.Get(instance.Name)
	ready := provider.ProbeReadiness(ctx, selected.Provider) == nil
	legacyAuto := !ready || useLegacyDockerAuto(cfg.ProviderNames, registry, logger)
	switch {
	case !ready:
		p.Holds = append(p.Holds, "The provider is not ready for mixed Docker discovery; verify readiness and restart before binding.")
	case legacyAuto:
		p.Holds = append(p.Holds, "The configured providers require Docker compatibility discovery; binding requires mixed Docker discovery.")
	}

	client, err := docker.NewClient(ctx,
		docker.WithHost(cfg.DockerHost()),
		docker.WithMode(docker.ModeAuto),
		docker.WithLegacyAuto(legacyAuto),
		docker.WithLogger(logger),
		docker.WithCleanupOnStop(cfg.CleanupOnStop()),
		docker.WithConnectTimeout(cfg.DockerConnectTimeout()),
	)
	if err != nil {
		p.DiscoveryStatus = stateUnavailable
		p.Holds = append(p.Holds, "Could not read or verify Docker daemon identity.")
		return
	}
	// Closing the local Docker client is best effort after a read-only scan.
	defer func() { _ = client.Close() }()
	lister := docker.NewWorkloadListerAdapter(client)
	inventory, err := lister.ListWorkloads(ctx)
	if err != nil {
		p.DiscoveryStatus = stateUnavailable
		p.Holds = append(p.Holds, "Docker inventory failed or the daemon scope changed during discovery.")
		return
	}
	scope := lister.Scope()
	p.Docker = &ownershipDockerScope{ID: lister.DockerScopeID(), Daemon: scope.DaemonID, Node: scope.NodeID, Cluster: scope.ClusterID, Role: scope.Role}

	sources := source.NewRegistry(logger)
	if registerSources(sources, cfg, logger) != nil {
		p.DiscoveryStatus = stateUnavailable
		p.Holds = append(p.Holds, "Could not load the configured hostname sources.")
		return
	}

	var complete, requiresSelection bool
	p.Contributors, complete, requiresSelection = reconciler.OwnershipContributors(ctx, registry, sources, selected, p.Hostname, inventory)
	if requiresSelection {
		p.Holds = append(p.Holds, "A declaration at this hostname requires explicit selection of this provider; retaining existing records.")
	}
	if !complete {
		p.DiscoveryStatus = stateUnavailable
		p.Holds = append(p.Holds, "Source discovery, workload labels or provider routing were incomplete.")
		return
	}
	if cfg.UseKubernetes() || cfg.UseProxmox() || cfg.UseIncus() {
		p.DiscoveryStatus = stateIncomplete
		p.Holds = append(p.Holds, "Other configured platforms were not inventoried by this preview.")
		return
	}
	p.DiscoveryStatus = stateComplete
}
