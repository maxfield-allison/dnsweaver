package powerdns

import (
	"cmp"
	"context"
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

// This file owns the DNS UPDATE path: the TSIG key, the zone metadata that lets
// the key update, and the startup check that proves the whole path before any
// record is written. Until the check passes, the provider writes nothing.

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
)

// StartupCheckError says which piece of the DNS UPDATE path is missing and how
// to supply it. It never carries a secret.
type StartupCheckError struct {
	Instance string
	// Problem names the missing piece in plain words.
	Problem string
	// Fix names the setting or command that supplies it.
	Fix string
	// Cause is the underlying error, when there is one.
	Cause error
}

func (e *StartupCheckError) Error() string {
	msg := fmt.Sprintf("powerdns instance %q cannot write records: %s. To fix: %s", e.Instance, e.Problem, e.Fix)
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
		p.logger.Error("PowerDNS DNS UPDATE path is not ready; this instance writes nothing until it is",
			slog.String("provider", p.name),
			slog.String("zone", p.zone),
			slog.String("error", err.Error()),
		)
		return nil, err
	}
	p.path.client, p.path.failure = client, nil
	p.logger.Info("PowerDNS DNS UPDATE path verified",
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

// runStartupCheck proves the whole path: the server accepts updates, a TSIG key
// exists and may update the zone, and a signed write and delete succeed on a
// reserved name. It writes only that reserved name.
func (p *Provider) runStartupCheck(ctx context.Context) (*dnsupdate.Client, error) {
	if err := p.checkServerAcceptsUpdates(ctx); err != nil {
		return nil, err
	}
	// The cleanup at startup can remove a disabled TXT sibling just like
	// any other deletion. Check before provisioning or sending the probe.
	probe := provider.Record{Hostname: probeName + "." + strings.TrimSuffix(p.zone, "."), Type: provider.RecordTypeTXT, Target: probeValue}
	if _, err := p.checkWriteInventory(ctx, probe); err != nil {
		return nil, p.check("cannot verify the startup TXT record is safe to change",
			"check API access to the full zone and inspect TXT records at "+probe.Hostname, err)
	}
	key, err := p.prepareKey(ctx)
	if err != nil {
		return nil, err
	}
	client, err := dnsupdate.NewClient(&dnsupdate.Config{
		TransportConfig: dnsupdate.TransportConfig{Transport: "tcp"},
		Server:          p.updateServer,
		Zone:            canonicalize(p.zone),
		TSIGKeyName:     key.Name,
		TSIGSecret:      key.Key,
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

// checkServerAcceptsUpdates reads the server's dnsupdate switch. PowerDNS does
// not let the API change it, so the operator must set it once.
func (p *Provider) checkServerAcceptsUpdates(ctx context.Context) error {
	value, found, err := p.client.ServerSetting(ctx, "dnsupdate")
	if err != nil || !found {
		// The API may hide the server config. The signed probe still catches a
		// disabled switch, as a NOTIMP answer.
		p.logger.Debug("cannot read the dnsupdate setting; the probe write will show it",
			slog.String("provider", p.name))
		return nil //nolint:nilerr // an unreadable setting is not a verdict; the signed probe decides
	}
	if strings.EqualFold(strings.TrimSpace(value), "yes") {
		return nil
	}
	return p.check("PowerDNS has dnsupdate=no, so it ignores DNS UPDATE",
		"set dnsupdate=yes in pdns.conf (the API cannot change it) and restart PowerDNS", nil)
}

// keyMaterial is the TSIG key used for signing.
type keyMaterial struct {
	Name      string // with trailing dot
	Key       string // base64 secret; never logged
	Algorithm string
}

// prepareKey returns the signing key and, when auto-provisioning is on, makes
// sure PowerDNS holds it and lets it update the zone.
func (p *Provider) prepareKey(ctx context.Context) (keyMaterial, error) {
	if p.disableAutoProvision {
		return p.manualKey(ctx)
	}
	key, err := p.provisionKey(ctx)
	if err != nil {
		return keyMaterial{}, err
	}
	if err := p.provisionZoneMetadata(ctx, key.Name); err != nil {
		return keyMaterial{}, err
	}
	return key, nil
}

// manualKey is the auto-provision-off path: the operator supplies the key and
// the zone metadata. Metadata is read, never written, to name what is missing.
func (p *Provider) manualKey(ctx context.Context) (keyMaterial, error) {
	if p.tsigSecret == "" {
		return keyMaterial{}, p.check(
			fmt.Sprintf("auto-provisioning is off (%s=false) and no TSIG secret is configured", p.settingName("DNSUPDATE_AUTOPROVISION")),
			fmt.Sprintf("set %s and %s to a TSIG key that may update the zone, or remove the opt-out so dnsweaver creates the key", p.settingName("DNSUPDATE_TSIG_KEY_NAME"), p.settingName("DNSUPDATE_TSIG_SECRET")),
			nil)
	}
	key := keyMaterial{Name: p.keyName, Key: p.tsigSecret, Algorithm: p.tsigAlgorithm}
	if missing := p.metadataGaps(ctx, key.Name); len(missing) > 0 {
		return keyMaterial{}, p.check(
			"the zone's update metadata is missing: "+strings.Join(missing, "; "),
			p.metadataCommands(key.Name), nil)
	}
	return key, nil
}

// provisionKey reuses the key PowerDNS already holds under the configured name,
// or creates it. PowerDNS keeps the secret, so a restart finds it again with no
// state of dnsweaver's own.
func (p *Provider) provisionKey(ctx context.Context) (keyMaterial, error) {
	existing, err := p.client.GetTSIGKey(ctx, p.keyName)
	if err != nil {
		return keyMaterial{}, p.autoProvisionFailed("reading the TSIG key", err)
	}
	if existing != nil {
		secret := existing.Key
		if p.tsigSecret != "" {
			secret = p.tsigSecret
		}
		if secret == "" {
			return keyMaterial{}, p.autoProvisionFailed("reading the TSIG key's secret", errors.New("PowerDNS did not return the secret"))
		}
		return keyMaterial{Name: p.keyName, Key: secret, Algorithm: existing.Algorithm}, nil
	}
	created, err := p.client.CreateTSIGKey(ctx, p.keyName, p.tsigAlgorithm, p.tsigSecret)
	if err != nil {
		// Another replica of this instance may have created the key between
		// the read and the create. Use theirs when it is there now.
		if raced, readErr := p.client.GetTSIGKey(ctx, p.keyName); readErr == nil && raced != nil && (raced.Key != "" || p.tsigSecret != "") {
			return keyMaterial{Name: p.keyName, Key: cmp.Or(p.tsigSecret, raced.Key), Algorithm: raced.Algorithm}, nil
		}
		return keyMaterial{}, p.autoProvisionFailed("creating the TSIG key", err)
	}
	secret := created.Key
	if p.tsigSecret != "" {
		secret = p.tsigSecret
	}
	p.logger.Info("created TSIG key for DNS UPDATE",
		slog.String("provider", p.name),
		slog.String("tsig_key", p.keyName),
		slog.String("algorithm", created.Algorithm),
	)
	return keyMaterial{Name: p.keyName, Key: secret, Algorithm: created.Algorithm}, nil
}

// provisionZoneMetadata lets the key update the zone. It adds to the zone's
// existing lists and never removes another key or source.
func (p *Provider) provisionZoneMetadata(ctx context.Context, keyName string) error {
	keys, err := p.client.GetZoneMetadata(ctx, p.zone, metaTSIGAllowUpdate)
	if err != nil {
		return p.autoProvisionFailed("reading the zone's "+metaTSIGAllowUpdate, err)
	}
	if !containsName(keys, keyName) {
		if err = p.client.SetZoneMetadata(ctx, p.zone, metaTSIGAllowUpdate, append(slices.Clone(keys), keyName)); err != nil {
			return p.autoProvisionFailed("setting the zone's "+metaTSIGAllowUpdate, err)
		}
		p.logger.Info("allowed the TSIG key to update the zone",
			slog.String("provider", p.name), slog.String("zone", p.zone), slog.String("tsig_key", keyName))
	}
	sources, err := p.client.GetZoneMetadata(ctx, p.zone, metaAllowUpdateFrom)
	if err != nil {
		return p.autoProvisionFailed("reading the zone's "+metaAllowUpdateFrom, err)
	}
	if len(sources) > 0 {
		// An operator's source list stays as it is. If it excludes dnsweaver, the
		// probe is refused and the error says so.
		return nil
	}
	if err := p.client.SetZoneMetadata(ctx, p.zone, metaAllowUpdateFrom, anySource); err != nil {
		return p.autoProvisionFailed("setting the zone's "+metaAllowUpdateFrom, err)
	}
	p.logger.Info("set the zone's update source list to any address; the TSIG key requirement is what limits updates",
		slog.String("provider", p.name), slog.String("zone", p.zone))
	return nil
}

func (p *Provider) autoProvisionFailed(step string, cause error) *StartupCheckError {
	return p.check(
		fmt.Sprintf("auto-provisioning failed while %s", step),
		fmt.Sprintf("give the API key permission to manage TSIG keys and zone metadata, or set %s=false and create them yourself: %s",
			p.settingName("DNSUPDATE_AUTOPROVISION"), p.metadataCommands(p.keyName)),
		cause)
}

// probeWrite adds and removes a TXT record on the reserved name, signed with
// the key. It proves transport, signature, permission and dnsupdate together.
func (p *Provider) probeWrite(ctx context.Context, client *dnsupdate.Client) error {
	record := dnsupdate.NewTXTRecord(dns.Fqdn(probeName+"."+strings.TrimSuffix(p.zone, ".")), probeValue, probeTTL)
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
// It reads the zone metadata only to give a better message; the probe result
// is what decided the failure.
func (p *Provider) explainProbeFailure(ctx context.Context, key keyMaterial, probeErr error) error {
	switch {
	case errors.Is(probeErr, dnsupdate.ErrUpdateNotImplemented):
		return p.check("PowerDNS answered NOTIMP, so DNS UPDATE is switched off",
			"set dnsupdate=yes in pdns.conf (the API cannot change it) and restart PowerDNS", probeErr)
	case errors.Is(probeErr, dnsupdate.ErrUpdateRefused):
		if missing := p.metadataGaps(ctx, key.Name); len(missing) > 0 {
			return p.check("PowerDNS refused the update because the zone's update metadata is missing: "+strings.Join(missing, "; "),
				p.metadataCommands(key.Name), probeErr)
		}
		// A verified REFUSED reply confirms the server declined the update.
		return p.check(fmt.Sprintf("PowerDNS refused the update signed with key %q although the zone lists it: check whether the zone admits this host's address", key.Name),
			fmt.Sprintf("check that the zone's %s admits this host's address and that %s reaches the primary",
				metaAllowUpdateFrom, p.settingName("DNSUPDATE_SERVER")), probeErr)
	case errors.Is(probeErr, dnsupdate.ErrUpdateNotAuthoritative):
		return p.check(fmt.Sprintf("PowerDNS answered NOTAUTH to the update signed with key %q: it does not accept that key or signature, or the DNS update server is not the primary for the zone", key.Name),
			fmt.Sprintf("make %s and %s match a key that PowerDNS holds (pdnsutil list-tsig-keys shows it) or remove them so dnsweaver reads the key from PowerDNS, and check that %s is the primary that serves the zone",
				p.settingName("DNSUPDATE_TSIG_KEY_NAME"), p.settingName("DNSUPDATE_TSIG_SECRET"), p.settingName("DNSUPDATE_SERVER")), probeErr)
	case dnsupdate.IsSignatureFailure(probeErr):
		return p.check(fmt.Sprintf("PowerDNS could not verify the signed exchange with key %q: the secret does not match the key PowerDNS holds, the key is unknown, or the DNS update server is not the primary for the zone", key.Name),
			fmt.Sprintf("make %s and %s match a key that PowerDNS holds (pdnsutil list-tsig-keys) or remove them so dnsweaver reads the key from PowerDNS, and check that %s is the primary that serves the zone",
				p.settingName("DNSUPDATE_TSIG_KEY_NAME"), p.settingName("DNSUPDATE_TSIG_SECRET"), p.settingName("DNSUPDATE_SERVER")), probeErr)
	case dnsupdate.IsNetworkError(probeErr) || errors.Is(probeErr, context.DeadlineExceeded):
		return p.check("the DNS update server did not answer over TCP",
			fmt.Sprintf("check that %s is reachable from dnsweaver on TCP; set %s when the DNS port is not on the API host", p.updateServer, p.settingName("DNSUPDATE_SERVER")), probeErr)
	default:
		return p.check("the signed probe write failed",
			"check the PowerDNS log for the update rejection", probeErr)
	}
}

// metadataGaps lists what the zone's update metadata lacks for this key. It
// returns nothing when the metadata cannot be read, so the caller falls back to
// a general message.
func (p *Provider) metadataGaps(ctx context.Context, keyName string) []string {
	var missing []string
	keys, err := p.client.GetZoneMetadata(ctx, p.zone, metaTSIGAllowUpdate)
	if err != nil {
		return nil
	}
	if !containsName(keys, keyName) {
		missing = append(missing, fmt.Sprintf("%s does not list %s", metaTSIGAllowUpdate, keyName))
	}
	sources, err := p.client.GetZoneMetadata(ctx, p.zone, metaAllowUpdateFrom)
	if err != nil {
		return missing
	}
	if len(sources) == 0 {
		missing = append(missing, metaAllowUpdateFrom+" is not set (the server default allows loopback only)")
	}
	return missing
}

// metadataCommands is the pdnsutil form of what auto-provisioning does.
func (p *Provider) metadataCommands(keyName string) string {
	zone := strings.TrimSuffix(p.zone, ".")
	return fmt.Sprintf("run: pdnsutil generate-tsig-key %s hmac-sha256; pdnsutil set-meta %s %s %s; pdnsutil set-meta %s %s 0.0.0.0/0 ::/0",
		strings.TrimSuffix(keyName, "."), zone, metaTSIGAllowUpdate, strings.TrimSuffix(keyName, "."), zone, metaAllowUpdateFrom)
}

// settingName is the full environment variable name of one of this instance's settings.
func (p *Provider) settingName(suffix string) string {
	return envPrefix(p.name) + suffix
}

func containsName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		return strings.EqualFold(strings.TrimSuffix(n, "."), strings.TrimSuffix(name, "."))
	})
}
