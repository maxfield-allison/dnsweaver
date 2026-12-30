package technitium

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// This file owns the DNS UPDATE path: the TSIG key, the zone's update policy,
// the cluster role check and the startup check that proves the whole path
// before any record is written. Until the check passes, the provider writes
// nothing.

const (
	// probeName is the reserved owner name of the startup check, below the zone.
	// It does not start with the ownership prefix, so no claim reader sees it.
	probeName = "_dnsweaver-startup-check"
	// probeValue is the fixed text of the check's TXT record. A fixed value lets
	// a later start remove a probe an earlier crash left behind.
	probeValue = "dnsweaver startup check"
	// probeTTL is the check record's TTL; it lives for the length of two writes.
	probeTTL = 60
	// updateTimeout bounds each DNS exchange of the startup check and of writes.
	updateTimeout = 5 * time.Second
	// recheckInterval limits how often a failed check is repeated by write
	// attempts, so a path that stays down costs one check per interval and not
	// one per record.
	recheckInterval = 15 * time.Second
	// clusterSecondary is the node type of a cluster member that does not accept
	// changes to zones the Primary owns.
	clusterSecondary = "Secondary"
	// zoneTypePrimary is the zone type that accepts dynamic updates.
	zoneTypePrimary = "Primary"
)

// updateTypes are the record types dnsweaver writes below the zone: addresses
// and aliases, SRV, TXT for ownership claims and the startup check, and HTTPS
// for companions.
var updateTypes = []string{"A", "AAAA", "CNAME", "SRV", "TXT", "HTTPS"}

// apexTypes are the types dnsweaver may write at the zone apex. TXT is left out
// on purpose: a claim lives at a "_dnsweaver" name below the zone, and the
// apex TXT records (SPF, verification tokens) are not dnsweaver's to change.
var apexTypes = []string{"A", "AAAA", "HTTPS"}

// StartupCheckError says which piece of the DNS UPDATE path is missing and how
// to supply it. It never carries a secret.
type StartupCheckError struct {
	Instance string
	// Problem names the missing piece in plain words.
	Problem string
	// Fix names the setting or step that supplies it.
	Fix string
	// Cause is the underlying error, when there is one.
	Cause error
}

func (e *StartupCheckError) Error() string {
	msg := fmt.Sprintf("technitium instance %q cannot write records: %s. To fix: %s", e.Instance, e.Problem, e.Fix)
	if e.Cause != nil {
		msg += " (" + e.Cause.Error() + ")"
	}
	return msg
}

func (e *StartupCheckError) Unwrap() error { return e.Cause }

// Is makes a failed check read as a hold to the reconciler: the write is
// skipped with this message as the reason, and the record is not counted as
// failed.
func (e *StartupCheckError) Is(target error) bool { return target == provider.ErrInsertionUnsupported }

// heldError is a write skipped on purpose, with the reason an operator needs.
type heldError struct{ reason string }

func (e *heldError) Error() string { return e.reason }

// Is makes a hold read as a skipped write to the reconciler.
func (e *heldError) Is(target error) bool { return target == provider.ErrInsertionUnsupported }

// updatePath is the verified signed-update client, or the reason there is none.
// One check at a time runs; a failed check is not repeated by writes before
// recheckInterval has passed.
type updatePath struct {
	client    *dnsupdate.Client
	failure   error
	checkedAt time.Time
}

// writer returns the verified update client. When the path is not verified it
// runs the startup check, unless a check failed a moment ago, and returns the
// failure so the caller writes nothing.
func (p *Provider) writer(ctx context.Context) (*dnsupdate.Client, error) {
	if p.dryRun {
		return nil, &heldError{reason: "dry-run mode disables DNS writes"}
	}
	p.pathMu.Lock()
	defer p.pathMu.Unlock()
	if p.path.client != nil {
		return p.path.client, nil
	}
	if p.path.failure != nil && time.Since(p.path.checkedAt) < recheckInterval {
		return nil, p.path.failure
	}
	return p.checkLocked(ctx)
}

// verifyUpdatePath runs the startup check now. Ping calls it, so the provider
// manager and /ready report a broken path with its specific error.
func (p *Provider) verifyUpdatePath(ctx context.Context) error {
	p.pathMu.Lock()
	defer p.pathMu.Unlock()
	if p.path.client != nil {
		return nil
	}
	_, err := p.checkLocked(ctx)
	return err
}

func (p *Provider) checkLocked(ctx context.Context) (*dnsupdate.Client, error) {
	client, err := p.runStartupCheck(ctx)
	p.path.checkedAt = time.Now()
	if err != nil {
		p.path.failure = err
		p.logger.Error("Technitium DNS UPDATE path is not ready; this instance writes nothing until it is",
			slog.String("provider", p.name),
			slog.String("zone", p.zone),
			slog.String("error", err.Error()),
		)
		return nil, err
	}
	p.path.client, p.path.failure = client, nil
	p.logger.Info("Technitium DNS UPDATE path verified",
		slog.String("provider", p.name),
		slog.String("zone", p.zone),
		slog.String("tsig_key", p.keyName),
		slog.Bool("auto_provision", !p.disableAutoProvision),
	)
	return client, nil
}

// check builds a StartupCheckError for this instance.
func (p *Provider) check(problem, fix string, cause error) *StartupCheckError {
	return &StartupCheckError{Instance: p.name, Problem: problem, Fix: fix, Cause: cause}
}

// runStartupCheck proves the whole path: the server is the cluster's Primary
// when it is clustered, the zone is a Primary zone, a TSIG key exists and may
// update the zone, and a signed write and delete succeed on a reserved name. It
// writes only that reserved name.
func (p *Provider) runStartupCheck(ctx context.Context) (*dnsupdate.Client, error) {
	settings, err := p.client.GetSettings(ctx)
	if err != nil {
		return nil, p.check("the Technitium API did not return the server settings",
			"check the API token: it needs permission to read the server settings", err)
	}
	err = p.checkClusterRole(settings)
	if err != nil {
		return nil, err
	}
	options, err := p.checkZone(ctx)
	if err != nil {
		return nil, err
	}
	key, err := p.prepareKey(ctx, settings, options)
	if err != nil {
		return nil, err
	}
	client, err := dnsupdate.NewClient(&dnsupdate.Config{
		TransportConfig: dnsupdate.TransportConfig{Transport: "tcp"},
		Server:          p.updateServer,
		Zone:            dns.Fqdn(strings.ToLower(p.zone)),
		TSIGKeyName:     dns.Fqdn(key.Name),
		TSIGSecret:      key.SharedSecret,
		TSIGAlgorithm:   key.Algorithm,
		Timeout:         updateTimeout,
	}, dnsupdate.WithLogger(p.logger))
	if err != nil {
		return nil, p.check("the TSIG key cannot be used for signing",
			fmt.Sprintf("check %s, which must be a base64 secret with a supported algorithm", p.settingName("DNSUPDATE_TSIG_SECRET")), err)
	}
	if err := p.probeWrite(ctx, client); err != nil {
		return nil, p.explainProbeFailure(ctx, key, err)
	}
	return client, nil
}

// checkClusterRole refuses a server that is a cluster Secondary. Updates and the
// read-back that verifies them have to reach the Primary, which owns the zone:
// a Secondary would answer the read-back from a copy that may not hold the
// update yet, and a claim that cannot be read back is not ownership.
func (p *Provider) checkClusterRole(settings *serverSettings) error {
	if !settings.ClusterInitialized {
		return nil
	}
	var self, primary *clusterNode
	for i := range settings.ClusterNodes {
		node := &settings.ClusterNodes[i]
		if node.State == "Self" {
			self = node
		}
		if node.Type == zoneTypePrimary {
			primary = node
		}
	}
	if self == nil || self.Type != clusterSecondary {
		return nil
	}
	named := "the cluster's Primary node"
	if primary != nil {
		named = fmt.Sprintf("the cluster's Primary node %s (%s)", primary.Name, strings.Join(primary.IPAddresses, ", "))
	}
	return p.check(
		fmt.Sprintf("the configured Technitium server %s is a cluster Secondary, and DNS updates and their read-back must go to %s", self.Name, named),
		fmt.Sprintf("point URL and %s at the Primary", p.settingName("DNSUPDATE_SERVER")), nil)
}

// checkZone reads the zone's options: it proves the zone exists and accepts
// dynamic updates, and gives the update settings the key setup works from.
func (p *Provider) checkZone(ctx context.Context) (*zoneOptions, error) {
	options, err := p.client.GetZoneOptions(ctx, p.zoneName())
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such zone") {
			return nil, p.check(fmt.Sprintf("zone %q does not exist on the Technitium server", p.zoneName()),
				"create the zone in Technitium before using it with dnsweaver (dnsweaver never creates zones)", err)
		}
		return nil, p.check("the Technitium API did not return the zone's options",
			"check the API token: it needs permission to read the zone", err)
	}
	if options.Type != zoneTypePrimary {
		return nil, p.check(fmt.Sprintf("zone %q is a %s zone, and only a Primary zone takes dynamic updates", p.zoneName(), options.Type),
			"use a Primary zone, or point the instance at the server that holds the zone as Primary", nil)
	}
	if options.Disabled {
		return nil, p.check(fmt.Sprintf("zone %q is disabled", p.zoneName()), "enable the zone in Technitium", nil)
	}
	return options, nil
}

// prepareKey returns the signing key and, when auto-provisioning is on, makes
// sure Technitium holds it and lets it update the zone. The policy decision is
// made first, from what was read, so a conflict is reported before anything is
// written.
func (p *Provider) prepareKey(ctx context.Context, settings *serverSettings, options *zoneOptions) (tsigKey, error) {
	if p.disableAutoProvision {
		return p.manualKey(settings, options)
	}
	plan, err := p.planZonePolicy(options)
	if err != nil {
		return tsigKey{}, err
	}
	key, err := p.provisionKey(ctx, settings)
	if err != nil {
		return tsigKey{}, err
	}
	if err := p.applyZonePolicy(ctx, options, plan, key.Name); err != nil {
		return tsigKey{}, err
	}
	return key, nil
}

// manualKey is the auto-provision-off path: the operator supplies the key and
// the zone's policy. Both are read, never written, to name what is missing.
func (p *Provider) manualKey(settings *serverSettings, options *zoneOptions) (tsigKey, error) {
	if p.tsigSecret == "" {
		return tsigKey{}, p.check(
			fmt.Sprintf("auto-provisioning is off (%s=false) and no TSIG secret is configured", p.settingName("DNSUPDATE_AUTOPROVISION")),
			fmt.Sprintf("set %s and %s to a TSIG key that may update the zone, or remove the opt-out so dnsweaver creates the key", p.settingName("DNSUPDATE_TSIG_KEY_NAME"), p.settingName("DNSUPDATE_TSIG_SECRET")),
			nil)
	}
	key := tsigKey{Name: p.keyName, SharedSecret: p.tsigSecret, Algorithm: p.tsigAlgorithm}
	var missing []string
	if findKey(settings.TSIGKeys, key.Name) == nil {
		missing = append(missing, fmt.Sprintf("Technitium holds no TSIG key named %s", key.Name))
	}
	missing = append(missing, p.policyGaps(options, key.Name)...)
	if options.Update == updateModeDeny {
		missing = append(missing, "the zone's dynamic updates are set to Deny")
	}
	if len(missing) > 0 {
		return tsigKey{}, p.check("the zone's update setup is incomplete: "+strings.Join(missing, "; "), p.manualSteps(key.Name), nil)
	}
	return key, nil
}

// provisionKey reuses the key Technitium already holds under the configured
// name, or adds it. settings/set replaces the whole key list, so every key it
// read goes back with the new one, and the list is read again afterwards to
// prove that none was lost.
func (p *Provider) provisionKey(ctx context.Context, settings *serverSettings) (tsigKey, error) {
	if existing := findKey(settings.TSIGKeys, p.keyName); existing != nil {
		key := *existing
		if p.tsigSecret != "" {
			key.SharedSecret = p.tsigSecret
		}
		if key.SharedSecret == "" {
			return tsigKey{}, p.autoProvisionFailed("reading the TSIG key's secret", errors.New("the server did not return the secret"))
		}
		return key, nil
	}
	secret := p.tsigSecret
	if secret == "" {
		generated, err := newSecret(p.tsigAlgorithm)
		if err != nil {
			return tsigKey{}, p.autoProvisionFailed("generating a TSIG secret", err)
		}
		secret = generated
	}
	added := tsigKey{Name: p.keyName, SharedSecret: secret, Algorithm: p.tsigAlgorithm}
	keys := append(slices.Clone(settings.TSIGKeys), added)
	if err := p.client.SetTSIGKeys(ctx, keys); err != nil {
		return tsigKey{}, p.autoProvisionFailed("adding the TSIG key", err)
	}
	after, err := p.client.GetSettings(ctx)
	if err != nil {
		return tsigKey{}, p.autoProvisionFailed("reading the TSIG keys back", err)
	}
	if lost := lostKeys(settings.TSIGKeys, after.TSIGKeys); len(lost) > 0 {
		// Another writer changed the list between the read and the write, and
		// this write replaced theirs. Put every key back before reporting.
		restored := append(slices.Clone(after.TSIGKeys), lost...)
		if restoreErr := p.client.SetTSIGKeys(ctx, restored); restoreErr != nil {
			return tsigKey{}, p.autoProvisionFailed("restoring TSIG keys that adding ours dropped ("+strings.Join(keyNames(lost), ", ")+")", restoreErr)
		}
		return tsigKey{}, p.autoProvisionFailed("adding the TSIG key without dropping others",
			fmt.Errorf("the key list changed while it was written; the dropped keys %s were restored, and the next start retries", strings.Join(keyNames(lost), ", ")))
	}
	stored := findKey(after.TSIGKeys, p.keyName)
	if stored == nil {
		return tsigKey{}, p.autoProvisionFailed("confirming the TSIG key", errors.New("the server did not list the key after it was set"))
	}
	p.logger.Info("created TSIG key for DNS UPDATE",
		slog.String("provider", p.name),
		slog.String("tsig_key", p.keyName),
		slog.String("algorithm", added.Algorithm),
		slog.Int("existing_keys_kept", len(settings.TSIGKeys)),
	)
	key := *stored
	if key.SharedSecret == "" {
		key.SharedSecret = secret
	}
	return key, nil
}

// policyPlan is what auto-provisioning will do to the zone's update settings.
type policyPlan struct {
	// write adds the rows dnsweaver needs beside the existing ones.
	write bool
	// allow switches the update mode from Deny to Allow with them.
	allow bool
}

// planZonePolicy decides how to let the key update the zone, with the least
// change to the operator's settings, and reports a conflict instead of
// overwriting:
//
//   - Another key's rows are kept as they are, and ours are added beside them.
//   - A zone that allows updates and has no policy rows at all is left alone:
//     adding a row would end unsigned updates for whoever uses them now.
//   - A zone set to Deny is switched to Allow only when no other key has a row,
//     because switching it on would also switch on the other rows.
//   - A row for our key that allows less than dnsweaver needs is reported, not
//     rewritten.
func (p *Provider) planZonePolicy(options *zoneOptions) (policyPlan, error) {
	keyName := p.keyName
	gaps := p.policyGaps(options, keyName)
	hasOurs := slices.ContainsFunc(options.UpdatePolicies, func(row updatePolicy) bool { return strings.EqualFold(row.KeyName, keyName) })
	others := slices.ContainsFunc(options.UpdatePolicies, func(row updatePolicy) bool { return !strings.EqualFold(row.KeyName, keyName) })
	deny := options.Update == updateModeDeny

	switch {
	case deny && others:
		return policyPlan{}, p.check(
			fmt.Sprintf("the zone's dynamic updates are Deny, and the zone has update policy rows for other keys that switching updates on would also activate (%s)", describePolicyOwners(options.UpdatePolicies, keyName)),
			"set the zone's dynamic updates to Allow yourself once you have checked those rows, or set "+p.settingName("DNSUPDATE_AUTOPROVISION")+"=false and follow: "+p.manualSteps(keyName), nil)
	case hasOurs && len(gaps) > 0:
		return policyPlan{}, p.check(
			"the zone has an update policy row for key "+keyName+" that allows less than dnsweaver writes: "+strings.Join(gaps, "; "),
			"widen that row yourself, or delete it and let dnsweaver add its own: "+p.manualSteps(keyName), nil)
	case !deny && len(options.UpdatePolicies) == 0:
		p.logger.Warn("the zone allows dynamic updates and has no update policy, so any client its update mode admits may change it; dnsweaver left it as it is. Add a policy row per key to require signed updates",
			slog.String("provider", p.name), slog.String("zone", p.zone), slog.String("update_mode", options.Update))
		return policyPlan{}, nil
	case len(gaps) == 0 && !deny:
		return policyPlan{}, nil
	}
	return policyPlan{write: true, allow: deny}, nil
}

// applyZonePolicy writes the plan, keeping every row that was there, and reads
// the zone back to prove Technitium kept it.
func (p *Provider) applyZonePolicy(ctx context.Context, options *zoneOptions, plan policyPlan, keyName string) error {
	if !plan.write {
		return nil
	}
	rows := append(slices.Clone(options.UpdatePolicies), p.requiredPolicies(keyName)...)
	mode := ""
	if plan.allow {
		mode = updateModeAllow
	}
	if err := p.client.SetZoneUpdatePolicies(ctx, p.zoneName(), mode, rows); err != nil {
		return p.autoProvisionFailed("setting the zone's update policy", err)
	}
	after, err := p.client.GetZoneOptions(ctx, p.zoneName())
	if err != nil {
		return p.autoProvisionFailed("reading the zone's update policy back", err)
	}
	if remaining := p.policyGaps(after, keyName); len(remaining) > 0 || after.Update == updateModeDeny {
		return p.autoProvisionFailed("confirming the zone's update policy", errors.New("Technitium did not keep the policy: "+strings.Join(remaining, "; ")))
	}
	p.logger.Info("allowed the TSIG key to update the zone",
		slog.String("provider", p.name), slog.String("zone", p.zone), slog.String("tsig_key", keyName),
		slog.Int("other_policy_rows_kept", len(options.UpdatePolicies)))
	return nil
}

func (p *Provider) autoProvisionFailed(step string, cause error) *StartupCheckError {
	return p.check(
		fmt.Sprintf("auto-provisioning failed while %s", step),
		fmt.Sprintf("give the API token permission to change settings and zone options, or set %s=false and create them yourself: %s",
			p.settingName("DNSUPDATE_AUTOPROVISION"), p.manualSteps(p.keyName)),
		cause)
}

// probeWrite adds and removes a TXT record on the reserved name, signed with
// the key. It proves transport, signature, permission and update mode together.
func (p *Provider) probeWrite(ctx context.Context, client *dnsupdate.Client) error {
	record := dnsupdate.NewTXTRecord(dns.Fqdn(probeName+"."+p.zoneName()), probeValue, probeTTL)
	// A probe left by a crash is removed first; removing an absent record succeeds.
	if err := client.Delete(ctx, record); err != nil {
		return fmt.Errorf("probe cleanup: %w", err)
	}
	if err := client.Create(ctx, record); err != nil {
		return fmt.Errorf("probe write: %w", err)
	}
	if err := client.Delete(ctx, record); err != nil {
		return fmt.Errorf("probe delete: %w", err)
	}
	return nil
}

// explainProbeFailure turns a failed probe into the one piece that is missing.
// It reads the settings only to give a better message; the probe result is what
// decided the failure.
func (p *Provider) explainProbeFailure(ctx context.Context, key tsigKey, probeErr error) error {
	switch {
	case dnsupdate.IsSignatureFailure(probeErr) || errors.Is(probeErr, dnsupdate.ErrUpdateNotAuthoritative):
		if settings, err := p.client.GetSettings(ctx); err == nil && findKey(settings.TSIGKeys, key.Name) == nil {
			return p.check(fmt.Sprintf("Technitium holds no TSIG key named %s, so it cannot verify the update", key.Name),
				"let dnsweaver add the key (remove "+p.settingName("DNSUPDATE_AUTOPROVISION")+"=false), or add it in Technitium: "+p.manualSteps(key.Name), probeErr)
		}
		return p.check(fmt.Sprintf("Technitium rejected the signature of the update signed with key %q: the secret does not match the key it holds", key.Name),
			fmt.Sprintf("make %s match that key (Settings, TSIG) or remove it so dnsweaver reads the key from Technitium; check that %s is the Technitium server that holds the zone", p.settingName("DNSUPDATE_TSIG_SECRET"), p.settingName("DNSUPDATE_SERVER")), probeErr)
	case errors.Is(probeErr, dnsupdate.ErrUpdateRefused):
		return p.explainRefusal(ctx, key, probeErr)
	case errors.Is(probeErr, dnsupdate.ErrUpdateNotImplemented):
		return p.check("the DNS update server answered NOTIMP, so it does not process DNS UPDATE",
			fmt.Sprintf("check that %s is a Technitium DNS server", p.settingName("DNSUPDATE_SERVER")), probeErr)
	case dnsupdate.IsNetworkError(probeErr) || errors.Is(probeErr, context.DeadlineExceeded):
		return p.check("the DNS update server did not answer over TCP",
			fmt.Sprintf("check that %s is reachable from dnsweaver on TCP; set %s when the DNS port is not on the API host; Technitium limits TCP queries per minute, so add dnsweaver's address to the server's query rate limit bypass list if it is limited", p.updateServer, p.settingName("DNSUPDATE_SERVER")), probeErr)
	default:
		return p.check("the signed probe write failed", "check the Technitium logs for the update rejection", probeErr)
	}
}

// explainRefusal names why Technitium refused a correctly signed update, from the
// zone's own settings.
func (p *Provider) explainRefusal(ctx context.Context, key tsigKey, probeErr error) error {
	options, err := p.client.GetZoneOptions(ctx, p.zoneName())
	if err != nil {
		return p.check("Technitium refused the signed update", "check the zone's dynamic update settings in Technitium: "+p.manualSteps(key.Name), probeErr)
	}
	var reasons []string
	fix := p.manualSteps(key.Name)
	switch {
	case options.Update == updateModeDeny:
		reasons = append(reasons, "the zone's dynamic updates are set to Deny")
	case options.Update != updateModeAllow:
		reasons = append(reasons, fmt.Sprintf("the zone's update mode is %s, which admits only clients in its network ACL (%s), and dnsweaver's address is not in it", options.Update, strings.Join(options.UpdateNetworkACL, ", ")))
		fix = "add the address dnsweaver sends from to the zone's update network ACL, or set the zone's update mode to Allow: " + fix
	}
	if len(options.UpdatePolicies) > 0 {
		reasons = append(reasons, p.policyGaps(options, key.Name)...)
	}
	if len(reasons) == 0 {
		return p.check(
			fmt.Sprintf("Technitium refused the update although the zone's update mode is %s and its policy lists key %q", options.Update, key.Name),
			"check the Technitium log for the refusal; "+fix, probeErr)
	}
	return p.check("Technitium refused the update: "+strings.Join(reasons, "; "), fix, probeErr)
}

// requiredPolicies are the rows dnsweaver needs for its key: the writable types
// below the zone, and the address types at the apex.
func (p *Provider) requiredPolicies(keyName string) []updatePolicy {
	return []updatePolicy{
		{KeyName: keyName, Domain: "*." + p.zoneName(), AllowedTypes: slices.Clone(updateTypes)},
		{KeyName: keyName, Domain: p.zoneName(), AllowedTypes: slices.Clone(apexTypes)},
	}
}

// policyGaps lists what the zone's rows for the key do not yet allow of
// requiredPolicies. A row for another key counts for nothing; a row with ANY, a
// "*" domain or a wider wildcard counts for what it covers.
func (p *Provider) policyGaps(options *zoneOptions, keyName string) []string {
	var gaps []string
	for _, required := range p.requiredPolicies(keyName) {
		var missing []string
		for _, recordType := range required.AllowedTypes {
			if !policyAllows(options.UpdatePolicies, keyName, required.Domain, recordType) {
				missing = append(missing, recordType)
			}
		}
		if len(missing) > 0 {
			gaps = append(gaps, fmt.Sprintf("key %s may not update %s at %s", keyName, strings.Join(missing, ", "), required.Domain))
		}
	}
	return gaps
}

// policyAllows reports whether any row for the key lets it update the type at
// the name pattern.
func policyAllows(rows []updatePolicy, keyName, domain, recordType string) bool {
	return slices.ContainsFunc(rows, func(row updatePolicy) bool {
		return strings.EqualFold(row.KeyName, keyName) && domainCovers(row.Domain, domain) &&
			slices.ContainsFunc(row.AllowedTypes, func(allowed string) bool {
				return strings.EqualFold(allowed, "ANY") || strings.EqualFold(allowed, recordType)
			})
	})
}

// domainCovers reports whether a policy row's domain covers a required pattern:
// "*" covers everything, "*.x" covers names below x (not x itself), and a plain
// name covers only itself.
func domainCovers(rowDomain, required string) bool {
	row := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rowDomain), "."))
	want := strings.ToLower(strings.TrimSuffix(required, "."))
	switch {
	case row == "*":
		return true
	case strings.HasPrefix(row, "*."):
		below := strings.TrimPrefix(row, "*.")
		if strings.HasPrefix(want, "*.") {
			base := strings.TrimPrefix(want, "*.")
			return base == below || strings.HasSuffix(base, "."+below)
		}
		return strings.HasSuffix(want, "."+below)
	default:
		return row == want
	}
}

// describePolicyOwners names the other keys that have rows, without secrets.
func describePolicyOwners(rows []updatePolicy, ownKey string) string {
	var names []string
	for _, row := range rows {
		if !strings.EqualFold(row.KeyName, ownKey) && !slices.Contains(names, row.KeyName) {
			names = append(names, row.KeyName)
		}
	}
	return strings.Join(names, ", ")
}

// manualSteps is what auto-provisioning does, as steps an operator can take in
// the Technitium console. It names no secret.
func (p *Provider) manualSteps(keyName string) string {
	types := strings.Join(updateTypes, ", ")
	return fmt.Sprintf("in Technitium, add a TSIG key named %s (algorithm %s) under Administration, Settings, TSIG; "+
		"then open the zone %s, Options, Dynamic Updates: set the mode to Allow, and add the security policies "+
		"%s for *.%s with the types %s, and %s for %s with the types %s",
		keyName, p.tsigAlgorithm, p.zoneName(), keyName, p.zoneName(), types, keyName, p.zoneName(), strings.Join(apexTypes, ", "))
}

// settingName is the full environment variable name of one of this instance's settings.
func (p *Provider) settingName(suffix string) string {
	return envPrefix(p.name) + suffix
}

// zoneName is the configured zone as Technitium names it: no trailing dot.
func (p *Provider) zoneName() string {
	return strings.TrimSuffix(p.zone, ".")
}

func findKey(keys []tsigKey, name string) *tsigKey {
	i := slices.IndexFunc(keys, func(key tsigKey) bool {
		return strings.EqualFold(strings.TrimSuffix(key.Name, "."), strings.TrimSuffix(name, "."))
	})
	if i < 0 {
		return nil
	}
	return &keys[i]
}

// lostKeys lists the keys of before that after no longer holds.
func lostKeys(before, after []tsigKey) []tsigKey {
	var lost []tsigKey
	for _, key := range before {
		if findKey(after, key.Name) == nil {
			lost = append(lost, key)
		}
	}
	return lost
}

func keyNames(keys []tsigKey) []string {
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, key.Name)
	}
	return names
}

// secretBytes is the secret length that matches each algorithm's digest size.
func secretBytes(algorithm string) int {
	switch {
	case strings.HasPrefix(algorithm, "hmac-sha512"):
		return 64
	case strings.HasPrefix(algorithm, "hmac-sha384"):
		return 48
	case strings.HasPrefix(algorithm, "hmac-sha1"):
		return 20
	case strings.HasPrefix(algorithm, "hmac-md5"):
		return 16
	default:
		return 32
	}
}

// newSecret returns a random base64 secret sized for the algorithm.
func newSecret(algorithm string) (string, error) {
	raw := make([]byte, secretBytes(algorithm))
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("reading random bytes: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
