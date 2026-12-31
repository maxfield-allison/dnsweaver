//go:build integration

package technitium

// Live trials against a disposable Technitium DNS Server 15.6. They need:
//
//	TECH_URL    the HTTP API, e.g. http://127.0.0.1:15483
//	TECH_TOKEN  an API token of the admin user
//	TECH_ZONE   the zone the trials use, e.g. trial.test (the trial deletes and recreates it)
//	TECH_DNS    host:port that takes TCP DNS UPDATE, e.g. 127.0.0.1:15413
//
// Each trial resets the server's TSIG key list and the zone first, so run them
// against a server that exists only for this purpose.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Give each disposable test key fresh material, including the deliberate
// mismatch used to check that an incorrectly configured provider stays held.
func liveTestSecret(t *testing.T) string {
	t.Helper()
	secret, err := newSecret("hmac-sha256")
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

type liveEnv struct {
	url, token, zone, dns string
}

func liveSetup(t *testing.T) liveEnv {
	t.Helper()
	e := liveEnv{url: os.Getenv("TECH_URL"), token: os.Getenv("TECH_TOKEN"), zone: os.Getenv("TECH_ZONE"), dns: os.Getenv("TECH_DNS")}
	if e.url == "" || e.token == "" || e.zone == "" || e.dns == "" {
		t.Skip("set TECH_URL, TECH_TOKEN, TECH_ZONE and TECH_DNS to run the live trials")
	}
	if os.Getenv("TECH_NO_RESET") == "" {
		e.reset(t)
	}
	return e
}

func (e liveEnv) api() *Client { return NewClient(e.url, e.token) }

func (e liveEnv) config() *Config {
	return &Config{
		URL: e.url, Token: e.token, Zone: e.zone, TTL: 60, DNSUpdateServer: e.dns,
		AutoHTTPSRecords: true, AutoHTTPSALPN: "h2",
	}
}

func (e liveEnv) provider(t *testing.T, instance string, cfg *Config) *Provider {
	t.Helper()
	p, err := New(instance, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	return p
}

// call sends one HTTP API call that the provider itself no longer makes: the
// trials plant state the way dnsweaver 3.x or an operator did.
func (e liveEnv) call(t *testing.T, endpoint string, params url.Values) {
	t.Helper()
	if params == nil {
		params = url.Values{}
	}
	if _, err := e.api().doForm(t.Context(), endpoint, params); err != nil {
		t.Fatalf("%s: %v", endpoint, err)
	}
}

// reset empties the TSIG key list and recreates the zone with its defaults.
func (e liveEnv) reset(t *testing.T) {
	t.Helper()
	e.call(t, "/api/settings/set", url.Values{"tsigKeys": {""}})
	// The zone may not exist on a first run; deleting it is best effort.
	_, _ = e.api().doForm(t.Context(), "/api/zones/delete", url.Values{"zone": {e.zone}})
	e.call(t, "/api/zones/create", url.Values{"zone": {e.zone}, "type": {"Primary"}})
}

// plant adds a record over the HTTP API, as dnsweaver 3.x or an operator did.
func (e liveEnv) plant(t *testing.T, host, rtype string, params url.Values) {
	t.Helper()
	params.Set("zone", e.zone)
	params.Set("domain", host)
	params.Set("type", rtype)
	if params.Get("ttl") == "" {
		params.Set("ttl", "300")
	}
	e.call(t, "/api/zones/records/add", params)
}

func (e liveEnv) plantA(t *testing.T, host, ip string, disabled bool) {
	t.Helper()
	e.plant(t, host, "A", url.Values{"ipAddress": {ip}})
	if disabled {
		e.call(t, "/api/zones/records/update", url.Values{"zone": {e.zone}, "domain": {host}, "type": {"A"}, "ipAddress": {ip}, "disable": {"true"}})
	}
}

// records reads every record at one name over the HTTP API.
func (e liveEnv) records(t *testing.T, host string) []apiRecord {
	t.Helper()
	records, err := e.api().GetRecords(t.Context(), e.zone, host)
	if err != nil {
		t.Fatal(err)
	}
	return records
}

// values lists the enabled records of one type at a name as presentation text.
func (e liveEnv) values(t *testing.T, host, rtype string) []string {
	t.Helper()
	var out []string
	for _, r := range e.records(t, host) {
		if r.Type != rtype || r.Disabled {
			continue
		}
		switch rtype {
		case "A", "AAAA":
			out = append(out, r.RData.IPAddress)
		case "TXT":
			out = append(out, r.RData.Text)
		case "CNAME":
			out = append(out, r.RData.CName)
		case "HTTPS":
			target := r.RData.SvcTargetName
			if target == "" {
				target = "."
			}
			out = append(out, fmt.Sprintf("%d %s %s", r.RData.SvcPriority, target, r.RData.SvcParams))
		}
	}
	slices.Sort(out)
	return out
}

// snapshot is every record of the zone, for "nothing was written" comparisons.
func (e liveEnv) snapshot(t *testing.T) string {
	t.Helper()
	records, err := e.api().ListZoneRecords(t.Context(), e.zone)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, r := range records {
		lines = append(lines, fmt.Sprintf("%s %s ttl=%d disabled=%t %+v", r.Name, r.Type, r.TTL, r.Disabled, r.RData))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (e liveEnv) keyNames(t *testing.T) []string {
	t.Helper()
	settings, err := e.api().GetSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	names := keyNames(settings.TSIGKeys)
	slices.Sort(names)
	return names
}

func (e liveEnv) options(t *testing.T) *zoneOptions {
	t.Helper()
	options, err := e.api().GetZoneOptions(t.Context(), e.zone)
	if err != nil {
		t.Fatal(err)
	}
	return options
}

func startupFailureOf(t *testing.T, err error) *StartupCheckError {
	t.Helper()
	var sce *StartupCheckError
	if !errors.As(err, &sce) {
		t.Fatalf("error = %v; want a StartupCheckError", err)
	}
	return sce
}

func countOf(values []string, want string) int {
	n := 0
	for _, v := range values {
		if v == want {
			n++
		}
	}
	return n
}

// Trial (b): auto-provisioning is off. Without a key, and with a key the
// operator made but never allowed on the zone, the check names what is missing,
// writes nothing, and passes once the operator has finished.
func TestLive_AutoProvisionOffNamesWhatIsMissing(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	before := e.snapshot(t)

	t.Run("no key configured", func(t *testing.T) {
		cfg := e.config()
		cfg.DisableAutoProvision = true
		p := e.provider(t, "live-manual", cfg)
		err := p.Ping(ctx)
		sce := startupFailureOf(t, err)
		t.Logf("RECEIPT auto off, no key: %v", err)
		if !strings.Contains(sce.Problem, "auto-provisioning is off") {
			t.Errorf("problem = %q", sce.Problem)
		}
		if keys := e.keyNames(t); len(keys) != 0 {
			t.Errorf("auto-provisioning is off but a key appeared: %v", keys)
		}
		if err := p.Create(ctx, aRecord("w."+e.zone, "192.0.2.10")); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("held write = %v", err)
		}
		if after := e.snapshot(t); after != before {
			t.Errorf("the zone changed while writes were held:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("operator key, not on the server", func(t *testing.T) {
		cfg := e.config()
		cfg.DisableAutoProvision = true
		cfg.TSIGKeyName, cfg.TSIGSecret = "operator-key", liveTestSecret(t)
		p := e.provider(t, "live-manual", cfg)
		err := p.Ping(ctx)
		sce := startupFailureOf(t, err)
		t.Logf("RECEIPT auto off, key not on the server: %v", err)
		if !strings.Contains(sce.Problem, "holds no TSIG key named operator-key") {
			t.Errorf("problem = %q", sce.Problem)
		}
		if keys := e.keyNames(t); len(keys) != 0 {
			t.Errorf("a key appeared with auto-provisioning off: %v", keys)
		}
	})

	t.Run("operator key on the server, zone not set up", func(t *testing.T) {
		secret := liveTestSecret(t)
		if err := e.api().SetTSIGKeys(ctx, []tsigKey{{Name: "operator-key", SharedSecret: secret, Algorithm: "hmac-sha256"}}); err != nil {
			t.Fatal(err)
		}
		cfg := e.config()
		cfg.DisableAutoProvision = true
		cfg.TSIGKeyName, cfg.TSIGSecret = "operator-key", secret
		p := e.provider(t, "live-manual", cfg)
		err := p.Ping(ctx)
		sce := startupFailureOf(t, err)
		t.Logf("RECEIPT auto off, key but zone refuses updates: %v", err)
		if !strings.Contains(sce.Problem, "Deny") && !strings.Contains(sce.Problem, "may not update") {
			t.Errorf("the report should name the zone's update setting: %q", sce.Problem)
		}
		if err := p.Create(ctx, aRecord("w."+e.zone, "192.0.2.10")); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("held write = %v", err)
		}
		if after := e.snapshot(t); after != before {
			t.Errorf("the zone changed while writes were held:\nbefore:\n%s\nafter:\n%s", before, after)
		}

		// The operator finishes the setup by hand, as the report told them to.
		rows := p.requiredPolicies("operator-key")
		if err := e.api().SetZoneUpdatePolicies(ctx, e.zone, updateModeAllow, rows); err != nil {
			t.Fatal(err)
		}
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("the check should pass once the operator has set the zone up: %v", err)
		}
		if err := p.Create(ctx, aRecord("w."+e.zone, "192.0.2.10")); err != nil {
			t.Fatalf("write after the manual setup: %v", err)
		}
		if got := e.values(t, "w."+e.zone, "A"); !slices.Equal(got, []string{"192.0.2.10"}) {
			t.Errorf("A after the write = %v", got)
		}
	})
}

// A secret that does not match the key the server holds: the check reports it
// and writes nothing.
func TestLive_WrongSecretIsReported(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	secret := liveTestSecret(t)
	if err := e.api().SetTSIGKeys(ctx, []tsigKey{{Name: "operator-key", SharedSecret: secret, Algorithm: "hmac-sha256"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.api().SetZoneUpdatePolicies(ctx, e.zone, updateModeAllow, []updatePolicy{
		{KeyName: "operator-key", Domain: "*." + e.zone, AllowedTypes: updateTypes},
		{KeyName: "operator-key", Domain: e.zone, AllowedTypes: apexTypes},
	}); err != nil {
		t.Fatal(err)
	}
	before := e.snapshot(t)

	cfg := e.config()
	cfg.DisableAutoProvision = true
	cfg.TSIGKeyName, cfg.TSIGSecret = "operator-key", liveTestSecret(t)
	p := e.provider(t, "live-wrong", cfg)
	err := p.Ping(ctx)
	sce := startupFailureOf(t, err)
	t.Logf("RECEIPT wrong secret: %v", err)
	if !strings.Contains(sce.Problem, "operator-key") {
		t.Errorf("the report should name the key: %q", sce.Problem)
	}
	if after := e.snapshot(t); after != before {
		t.Errorf("a failed check changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if err := p.Create(ctx, aRecord("w."+e.zone, "192.0.2.10")); !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Errorf("held write = %v", err)
	}

	// A key the server does not hold: sign with it directly and let the check
	// explain what the real server answered.
	unknown := tsigKey{Name: "unlisted-key", SharedSecret: cfg.TSIGSecret, Algorithm: "hmac-sha256"}
	client, cerr := dnsupdate.NewClient(&dnsupdate.Config{
		TransportConfig: dnsupdate.TransportConfig{Transport: "tcp"}, Server: e.dns, Zone: dns.Fqdn(e.zone),
		TSIGKeyName: dns.Fqdn(unknown.Name), TSIGSecret: unknown.SharedSecret, TSIGAlgorithm: unknown.Algorithm, Timeout: 5 * time.Second,
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	probeErr := p.probeWrite(ctx, client)
	explained := p.explainProbeFailure(ctx, unknown, probeErr)
	t.Logf("RECEIPT key unknown to the server: probe error %q; explained: %v", probeErr, explained)
	var unlisted *StartupCheckError
	if !errors.As(explained, &unlisted) || !strings.Contains(unlisted.Problem, "holds no TSIG key named unlisted-key") {
		t.Errorf("an unlisted key should be named as missing: %v", explained)
	}
	if after := e.snapshot(t); after != before {
		t.Errorf("a failed probe changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// Trial (c): the server holds two operator keys and an update policy. Auto-
// provisioning adds its own key and rows beside them and changes nothing of
// theirs; the operator keys still do what their rows allow, and no more.
func TestLive_OperatorKeysAndPolicyArePreserved(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	op1Secret := liveTestSecret(t)
	op2Secret := liveTestSecret(t)
	operatorKeys := []tsigKey{
		{Name: "operator-key-1", SharedSecret: op1Secret, Algorithm: "hmac-sha256"},
		{Name: "operator-key-2", SharedSecret: op2Secret, Algorithm: "hmac-sha256"},
	}
	operatorRows := []updatePolicy{
		{KeyName: "operator-key-1", Domain: "*." + e.zone, AllowedTypes: []string{"A", "TXT"}},
		{KeyName: "operator-key-2", Domain: "host." + e.zone, AllowedTypes: []string{"ANY"}},
	}
	if err := e.api().SetTSIGKeys(ctx, operatorKeys); err != nil {
		t.Fatal(err)
	}
	if err := e.api().SetZoneUpdatePolicies(ctx, e.zone, updateModeAllow, operatorRows); err != nil {
		t.Fatal(err)
	}

	p := e.provider(t, "live-preserve", e.config())
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("startup check beside operator keys: %v", err)
	}

	settings, err := e.api().GetSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("RECEIPT keys after provisioning: %v", keyNames(settings.TSIGKeys))
	if len(settings.TSIGKeys) != 3 {
		t.Fatalf("keys = %v, want the operator's two and dnsweaver's", keyNames(settings.TSIGKeys))
	}
	for _, want := range operatorKeys {
		got := findKey(settings.TSIGKeys, want.Name)
		if got == nil || got.SharedSecret != want.SharedSecret || !strings.EqualFold(got.Algorithm, want.Algorithm) {
			t.Errorf("operator key %s changed: %+v", want.Name, got)
		}
	}
	options := e.options(t)
	t.Logf("RECEIPT mode after provisioning: %s, policy rows: %d", options.Update, len(options.UpdatePolicies))
	if options.Update != updateModeAllow || len(options.UpdatePolicies) != len(operatorRows)+2 {
		t.Fatalf("mode=%s rows=%+v, want Allow with the operator's rows and two more", options.Update, options.UpdatePolicies)
	}
	for i, want := range operatorRows {
		got := options.UpdatePolicies[i]
		if !strings.EqualFold(got.KeyName, want.KeyName) || !strings.EqualFold(got.Domain, want.Domain) || !slices.EqualFunc(got.AllowedTypes, want.AllowedTypes, strings.EqualFold) {
			t.Errorf("operator row %d changed: %+v", i, got)
		}
	}

	// The operator's key still does what its row allows and nothing else.
	opClient := func(key, secret string) *dnsupdate.Client {
		client, err := dnsupdate.NewClient(&dnsupdate.Config{
			TransportConfig: dnsupdate.TransportConfig{Transport: "tcp"}, Server: e.dns, Zone: dns.Fqdn(e.zone),
			TSIGKeyName: dns.Fqdn(key), TSIGSecret: secret, TSIGAlgorithm: "hmac-sha256", Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	op1 := opClient("operator-key-1", op1Secret)
	allowed := dnsupdate.NewTXTRecord("op-note."+e.zone+".", "operator wrote this", 60)
	if err := op1.Create(ctx, allowed); err != nil {
		t.Errorf("operator key 1 may write TXT under the zone, got %v", err)
	}
	denied := dnsupdate.NewCNAMERecord("op-alias."+e.zone+".", "elsewhere.example.net.", 60)
	if err := op1.Create(ctx, denied); !errors.Is(err, dnsupdate.ErrUpdateRefused) {
		t.Errorf("operator key 1 may not write a CNAME, got %v", err)
	}
	if err := p.Create(ctx, aRecord("ours."+e.zone, "192.0.2.10")); err != nil {
		t.Errorf("dnsweaver's own write: %v", err)
	}
}

// A zone set to Deny whose rows belong to other keys is not switched on: the
// check says what to do and writes nothing.
func TestLive_PolicyConflictIsReportedNotOverwritten(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	secret := liveTestSecret(t)
	if err := e.api().SetTSIGKeys(ctx, []tsigKey{{Name: "operator-key-1", SharedSecret: secret, Algorithm: "hmac-sha256"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.api().SetZoneUpdatePolicies(ctx, e.zone, "", []updatePolicy{{KeyName: "operator-key-1", Domain: "*." + e.zone, AllowedTypes: []string{"A"}}}); err != nil {
		t.Fatal(err)
	}
	if mode := e.options(t).Update; mode != updateModeDeny {
		t.Fatalf("a new zone should start at Deny, got %s", mode)
	}
	keysBefore, snapshot := e.keyNames(t), e.snapshot(t)

	p := e.provider(t, "live-conflict", e.config())
	err := p.Ping(ctx)
	sce := startupFailureOf(t, err)
	t.Logf("RECEIPT policy conflict: %v", err)
	if !strings.Contains(sce.Problem, "operator-key-1") {
		t.Errorf("the report should name the other key: %q", sce.Problem)
	}
	if got := e.keyNames(t); !slices.Equal(got, keysBefore) {
		t.Errorf("a conflict changed the key list: %v then %v", keysBefore, got)
	}
	if mode := e.options(t).Update; mode != updateModeDeny {
		t.Errorf("a conflict switched the zone to %s", mode)
	}
	if e.snapshot(t) != snapshot {
		t.Error("a conflict changed the zone")
	}
	if err := p.Create(ctx, aRecord("w."+e.zone, "192.0.2.10")); !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Errorf("held write = %v", err)
	}
}

// Trial (f): a restart finds the key it made and makes no second one.
func TestLive_RestartReusesTheKey(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()

	first := e.provider(t, "live-restart", e.config())
	// After the server itself restarted, the key made before it must still be there.
	if os.Getenv("TECH_EXPECT_KEY") != "" && countOf(e.keyNames(t), first.keyName) != 1 {
		t.Fatalf("the key made before the server restarted is gone: %v", e.keyNames(t))
	}
	if err := first.Ping(ctx); err != nil {
		t.Fatalf("first start: %v", err)
	}
	keysAfterFirst := e.keyNames(t)
	secret := func() string {
		settings, err := e.api().GetSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		key := findKey(settings.TSIGKeys, first.keyName)
		if key == nil {
			t.Fatal("the key is not listed")
		}
		return key.SharedSecret
	}
	secretAfterFirst := secret()

	for i := range 3 {
		restarted := e.provider(t, "live-restart", e.config())
		if err := restarted.Ping(ctx); err != nil {
			t.Fatalf("restart %d: %v", i+1, err)
		}
		if err := restarted.Create(ctx, aRecord(fmt.Sprintf("r%d.%s", i, e.zone), "192.0.2.20")); err != nil {
			t.Fatalf("write after restart %d: %v", i+1, err)
		}
	}
	keysAfterRestarts := e.keyNames(t)
	t.Logf("RECEIPT keys after first start: %v; after three restarts: %v", keysAfterFirst, keysAfterRestarts)
	if !slices.Equal(keysAfterFirst, keysAfterRestarts) || countOf(keysAfterRestarts, first.keyName) != 1 {
		t.Errorf("keys changed across restarts: %v then %v", keysAfterFirst, keysAfterRestarts)
	}
	if secret() != secretAfterFirst {
		t.Error("the key's secret changed across restarts")
	}
	rows := e.options(t).UpdatePolicies
	if len(rows) != 2 {
		t.Errorf("policy rows = %d, want dnsweaver's two once: %+v", len(rows), rows)
	}
	if os.Getenv("TECH_EXPECT_KEY") != "" {
		t.Logf("RECEIPT key %s survived a server restart and was reused", first.keyName)
	}
}

// Trial (e): the companion HTTPS record is made with its address in one update,
// repaired when it drifts or goes missing, and removed with the final address.
func TestLive_CompanionLifecycle(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	host := "app." + e.zone
	p := e.provider(t, "live-companion", e.config())
	if err := p.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	company := func() []string { return e.values(t, host, "HTTPS") }

	// Creation.
	if _, err := p.CreateWithOutcome(ctx, aRecord(host, "192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	t.Logf("RECEIPT after create: A=%v HTTPS=%v", e.values(t, host, "A"), company())
	if got := company(); len(got) != 1 || !strings.HasPrefix(got[0], "1 . ") || !strings.Contains(got[0], "h2") {
		t.Fatalf("companion after create = %v", got)
	}
	if _, err := p.CreateWithOutcome(ctx, aRecord(host, "192.0.2.11")); err != nil {
		t.Fatal(err)
	}

	// Repair of a drifted companion: a new ALPN is configured.
	cfg := e.config()
	cfg.AutoHTTPSALPN = "h2,h3"
	repairing := e.provider(t, "live-companion", cfg)
	if err := repairing.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	listed, err := repairing.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	desired := aRecord(host, "192.0.2.10")
	desired.TTL = 60
	var existing provider.Record
	for _, r := range listed {
		if r.Type == provider.RecordTypeA && r.Target == "192.0.2.10" {
			existing = r
		}
	}
	if !repairing.RecordNeedsUpdate(existing, desired) {
		t.Fatalf("a changed ALPN is not reported as drift: %+v", existing.Metadata)
	}
	if err := repairing.Update(ctx, existing, desired); err != nil {
		t.Fatalf("repair: %v", err)
	}
	t.Logf("RECEIPT after ALPN repair: HTTPS=%v", company())
	if got := company(); len(got) != 1 || !strings.Contains(got[0], "h2,h3") {
		t.Fatalf("companion after repair = %v, want h2,h3", got)
	}

	// Repair of a missing companion: the operator removed it by hand.
	e.call(t, "/api/zones/records/delete", url.Values{"zone": {e.zone}, "domain": {host}, "type": {"HTTPS"}, "svcPriority": {"1"}, "svcTargetName": {"."}, "svcParams": {"alpn|h2,h3"}})
	if got := company(); len(got) != 0 {
		t.Fatalf("setup: the companion is still there: %v", got)
	}
	listed, err = repairing.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range listed {
		if r.Type == provider.RecordTypeA && r.Target == "192.0.2.10" {
			existing = r
		}
	}
	if !repairing.RecordNeedsUpdate(existing, desired) {
		t.Fatal("a missing companion is not reported as drift")
	}
	if err := repairing.Update(ctx, existing, desired); err != nil {
		t.Fatalf("repair of a missing companion: %v", err)
	}
	t.Logf("RECEIPT after missing-companion repair: HTTPS=%v", company())
	if got := company(); len(got) != 1 {
		t.Fatalf("companion after repair = %v", got)
	}

	// Removal: the first address leaves and the companion stays; the final one
	// takes it along.
	if err := repairing.Delete(ctx, aRecord(host, "192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	if got := company(); len(got) != 1 {
		t.Fatalf("the companion went with a non-final address: %v", got)
	}
	if err := repairing.Delete(ctx, aRecord(host, "192.0.2.11")); err != nil {
		t.Fatal(err)
	}
	t.Logf("RECEIPT after final address: A=%v HTTPS=%v", e.values(t, host, "A"), company())
	if got := company(); len(got) != 0 {
		t.Fatalf("the companion outlived the final address: %v", got)
	}

	// An operator's own HTTPS record is never touched.
	custom := "custom." + e.zone
	e.plant(t, custom, "HTTPS", url.Values{"svcPriority": {"2"}, "svcTargetName": {"."}, "svcParams": {"alpn|h3"}})
	if _, err := repairing.CreateWithOutcome(ctx, aRecord(custom, "192.0.2.30")); err != nil {
		t.Fatal(err)
	}
	if err := repairing.Delete(ctx, aRecord(custom, "192.0.2.30")); err != nil {
		t.Fatal(err)
	}
	if got := e.values(t, custom, "HTTPS"); len(got) != 1 || !strings.HasPrefix(got[0], "2 ") {
		t.Errorf("the operator's HTTPS record changed: %v", got)
	}
}

// A record the operator disabled in Technitium is never re-enabled or removed
// by a signed update: the write is held with the reason.
func TestLive_DisabledRecordHoldsTheWrite(t *testing.T) {
	e := liveSetup(t)
	ctx := t.Context()
	host := "disabled." + e.zone
	e.plantA(t, host, "192.0.2.10", true)
	p := e.provider(t, "live-disabled", e.config())
	if err := p.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	before := e.snapshot(t)

	for name, run := range map[string]func() error{
		"insert": func() error { _, err := p.CreateWithOutcome(ctx, aRecord(host, "192.0.2.10")); return err },
		"delete": func() error { return p.Delete(ctx, aRecord(host, "192.0.2.10")) },
		"update": func() error { return p.Update(ctx, aRecord(host, "192.0.2.10"), aRecord(host, "192.0.2.11")) },
	} {
		err := run()
		t.Logf("RECEIPT %s: %v", name, err)
		if !errors.Is(err, provider.ErrInsertionUnsupported) || !strings.Contains(err.Error(), "disabled in Technitium") {
			t.Errorf("%s = %v, want a hold that names the disabled record", name, err)
		}
	}
	if after := e.snapshot(t); after != before {
		t.Errorf("a held write changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// With cluster mode on, the server is its cluster's Primary and the check
// accepts it. (A Secondary needs a second node, which a single container
// cannot be; that case is covered by a unit test on the JSON this server
// returns.)
func TestLive_ClusterPrimaryIsAccepted(t *testing.T) {
	if os.Getenv("TECH_CLUSTER") == "" {
		t.Skip("set TECH_CLUSTER=1 on a server that was initialized as a cluster Primary")
	}
	e := liveSetup(t)
	settings, err := e.api().GetSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("RECEIPT cluster initialized=%t nodes=%d", settings.ClusterInitialized, len(settings.ClusterNodes))
	for _, node := range settings.ClusterNodes {
		t.Logf("RECEIPT node type=%s state=%s", node.Type, node.State)
	}
	if !settings.ClusterInitialized || len(settings.ClusterNodes) == 0 {
		t.Fatalf("the server is not a cluster: %+v", settings)
	}
	p := e.provider(t, "live-cluster", e.config())
	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("a cluster Primary should pass the check: %v", err)
	}
}

// --- trial (d): writers racing through a barrier

// updateProxy forwards DNS-over-TCP frames to the server and can hold each
// UPDATE until every writer has one waiting, so the writers' updates reach the
// server together instead of staggered by their reads.
type updateProxy struct {
	upstream string
	listener net.Listener
	hold     func()
	mu       sync.Mutex
}

func newUpdateProxy(t *testing.T, upstream string) *updateProxy {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &updateProxy{upstream: upstream, listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go proxy.serve(conn)
		}
	}()
	return proxy
}

func (p *updateProxy) setHold(hold func()) {
	p.mu.Lock()
	p.hold = hold
	p.mu.Unlock()
}

func (p *updateProxy) currentHold() func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hold
}

func readFrame(conn net.Conn) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	frame := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(conn, frame)
	return frame, err
}

func writeFrame(conn net.Conn, frame []byte) error {
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(frame))), frame...))
	return err
}

func (p *updateProxy) serve(client net.Conn) {
	defer func() { _ = client.Close() }()
	upstream, err := new(net.Dialer).DialContext(context.Background(), "tcp", p.upstream)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	for {
		request, err := readFrame(client)
		if err != nil {
			return
		}
		if len(request) > 2 && (request[2]>>3)&0xf == dns.OpcodeUpdate {
			if hold := p.currentHold(); hold != nil {
				hold()
			}
		}
		if writeFrame(upstream, request) != nil {
			return
		}
		reply, err := readFrame(upstream)
		if err != nil {
			return
		}
		if writeFrame(client, reply) != nil {
			return
		}
	}
}

type barrier struct {
	mu      sync.Mutex
	need    int
	waiting int
	release chan struct{}
}

func newBarrier(n int) *barrier { return &barrier{need: n, release: make(chan struct{})} }

func (b *barrier) arrive() {
	b.mu.Lock()
	b.waiting++
	if b.waiting == b.need {
		close(b.release)
	}
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-time.After(5 * time.Second):
	}
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		t.Fatalf("%s = %q; want a positive number", name, raw)
	}
	return n
}

// raceWriters starts n writers that share one instance name, so one key, each
// behind the barrier proxy.
func (e liveEnv) raceWriters(t *testing.T, n int) (*updateProxy, []*Provider) {
	t.Helper()
	proxy := newUpdateProxy(t, e.dns)
	providers := make([]*Provider, n)
	for i := range providers {
		cfg := e.config()
		cfg.DNSUpdateServer = proxy.listener.Addr().String()
		providers[i] = e.provider(t, "live-race", cfg)
		if err := providers[i].Ping(t.Context()); err != nil {
			t.Fatalf("writer %d startup check: %v", i, err)
		}
	}
	if keys := e.keyNames(t); len(keys) != 1 {
		t.Fatalf("%d writers sharing one instance name should share one key, got %v", n, keys)
	}
	return proxy, providers
}

type raceOutcome struct {
	inserted bool
	err      error
}

// raceOnce runs one round: every writer submits its pair behind the barrier.
// It returns the writers that report ownership and the number that stopped on
// an error other than losing the race.
func raceOnce(t *testing.T, round int, proxy *updateProxy, providers []*Provider,
	member func(i int) provider.Record, claim func(i int) provider.Record) (owned []int, stopped int) {
	t.Helper()
	b := newBarrier(len(providers))
	proxy.setHold(b.arrive)
	results := make([]raceOutcome, len(providers))
	var start, done sync.WaitGroup
	start.Add(1)
	for i := range providers {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			ok, err := providers[i].CreatePairedMember(t.Context(), member(i), claim(i))
			results[i] = raceOutcome{ok, err}
		}()
	}
	start.Done()
	done.Wait()
	proxy.setHold(nil)

	for i, r := range results {
		switch {
		case r.err == nil && r.inserted:
			owned = append(owned, i)
		case r.err == nil:
			// Success without insertion: the member was already there.
		case errors.Is(r.err, provider.ErrConflict), errors.Is(r.err, dnsupdate.ErrOwnershipUnverified):
		default:
			stopped++
			t.Logf("round %d writer %d stopped: %v", round, i, r.err)
		}
	}
	return owned, stopped
}

// Trial (d), same member: the writers add the same address to one name at the
// same moment, each with its own owner token, for forty rounds. A round ends
// with at most one owner, and with no answer, claim or companion left alone.
func TestLive_RaceForOneMember(t *testing.T) {
	e := liveSetup(t)
	writers, rounds := envInt(t, "DNSUPDATE_TEST_WRITERS", 16), envInt(t, "DNSUPDATE_TEST_ROUNDS", 40)
	const cycles = 3
	proxy, providers := e.raceWriters(t, writers)

	var violations, owners0, owners1, owners2, usedCycles int
	for round := range rounds {
		host := fmt.Sprintf("race-%d.%s", round, e.zone)
		member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.60", TTL: 60}
		claimFor := func(i int) provider.Record {
			return provider.MemberOwnershipRecord(host, 60, fmt.Sprintf("writer-%02d", i), member, nil)
		}
		owned, stopped := raceOnce(t, round, proxy, providers, func(int) provider.Record { return member }, claimFor)
		inRace := len(owned)
		cyclesUsed := 0
		for cycle := 1; cycle <= cycles && len(owned) == 0; cycle++ {
			cyclesUsed = cycle
			var wg sync.WaitGroup
			var mu sync.Mutex
			for i, p := range providers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, err := p.CreatePairedMember(t.Context(), member, claimFor(i)); err == nil && ok {
						mu.Lock()
						owned = append(owned, i)
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
		}
		usedCycles += cyclesUsed

		bad := 0
		fail := func(format string, args ...any) {
			bad++
			t.Errorf("round %d: "+format, append([]any{round}, args...)...)
		}
		answers := e.values(t, host, "A")
		claims := e.values(t, provider.OwnershipRecordName(host), "TXT")
		companions := e.values(t, host, "HTTPS")
		if len(owned) > 1 {
			fail("writers %v all report owning one member", owned)
		}
		for _, i := range owned {
			if !slices.Contains(claims, claimFor(i).Target) {
				fail("writer %d reports owning the member but its claim is not stored", i)
			}
			if len(answers) != 1 {
				fail("writer %d reports owning the member but the answer is %v", i, answers)
			}
		}
		if len(owned) == 0 && stopped == 0 {
			fail("no writer owns the member after %d later cycles", cycles)
		}
		if len(owned) == 1 && (len(answers) != 1 || len(claims) != 1 || len(companions) != 1) {
			fail("one owner, but answers=%v claims=%d companions=%v", answers, len(claims), companions)
		}
		if len(owned) == 0 && (len(answers) != 0 || len(claims) != 0 || len(companions) != 0) {
			fail("no owner, but orphans remain: answers=%v claims=%d companions=%v", answers, len(claims), companions)
		}
		violations += bad
		switch min(len(owned), 2) {
		case 0:
			owners0++
		case 1:
			owners1++
		default:
			owners2++
		}
		t.Logf("RACE round=%d owners=%d owners_in_race=%d cycles=%d stopped=%d answers=%d claims=%d companions=%d violations=%d",
			round, len(owned), inRace, cyclesUsed, stopped, len(answers), len(claims), len(companions), bad)
	}
	t.Logf("RACE-SUMMARY kind=same-member writers=%d rounds=%d owners0=%d owners1=%d owners2plus=%d later_cycles_used=%d violations=%d",
		writers, rounds, owners0, owners1, owners2, usedCycles, violations)
}

// Trial (d), distinct members: the writers each add their own address to one
// name at the same moment. After the later cycles every writer owns exactly its
// own member, and there is one companion and no orphan.
func TestLive_RaceForDistinctMembers(t *testing.T) {
	e := liveSetup(t)
	writers, rounds := envInt(t, "DNSUPDATE_TEST_WRITERS", 16), envInt(t, "DNSUPDATE_TEST_ROUNDS", 40)
	// Writers that add different members to one name still serialize: each
	// sees another writer's new claim and backs off. Every cycle lets at least
	// one more writer in, so the writers' count bounds the cycles needed.
	cycles := 2 * writers
	proxy, providers := e.raceWriters(t, writers)

	var violations, firstTry, usedCycles, adopted int
	for round := range rounds {
		host := fmt.Sprintf("distinct-%d.%s", round, e.zone)
		memberFor := func(i int) provider.Record {
			return provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: fmt.Sprintf("192.0.2.%d", 100+i), TTL: 60}
		}
		claimFor := func(i int) provider.Record {
			return provider.MemberOwnershipRecord(host, 60, fmt.Sprintf("writer-%02d", i), memberFor(i), nil)
		}
		owned, _ := raceOnce(t, round, proxy, providers, memberFor, claimFor)
		inRace := len(owned)
		lastErr := map[int]error{}
		ownedSet := map[int]bool{}
		for _, i := range owned {
			ownedSet[i] = true
		}
		cyclesUsed := 0
		for cycle := 1; cycle <= cycles && len(ownedSet) < writers; cycle++ {
			cyclesUsed = cycle
			var wg sync.WaitGroup
			var mu sync.Mutex
			for i, p := range providers {
				if ownedSet[i] {
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					ok, err := p.CreatePairedMember(t.Context(), memberFor(i), claimFor(i))
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil && ok:
						ownedSet[i] = true
					case err != nil:
						lastErr[i] = err
					}
				}()
			}
			wg.Wait()
		}
		usedCycles += cyclesUsed
		if inRace == writers {
			firstTry++
		}

		bad := 0
		fail := func(format string, args ...any) {
			bad++
			t.Errorf("round %d: "+format, append([]any{round}, args...)...)
		}
		answers := e.values(t, host, "A")
		claims := e.values(t, provider.OwnershipRecordName(host), "TXT")
		companions := e.values(t, host, "HTTPS")
		// A writer told its withdrawal succeeded, but the server dropped the
		// delete, so its answer and claim both stand: the next pass of that
		// writer finds its own claim beside its own answer and owns the member.
		for i := range writers {
			if !ownedSet[i] && slices.Contains(claims, claimFor(i).Target) && slices.Contains(answers, memberFor(i).Target) {
				ownedSet[i] = true
				adopted++
			}
		}
		if len(ownedSet) != writers {
			fail("%d of %d writers own their member after %d later cycles", len(ownedSet), writers, cycles)
			for i := range writers {
				if !ownedSet[i] {
					t.Logf("round %d: writer %d (%s) never owned; last error: %v; its claim stored: %v; its answer stored: %v",
						round, i, memberFor(i).Target, lastErr[i], slices.Contains(claims, claimFor(i).Target),
						slices.Contains(answers, memberFor(i).Target))
				}
			}
		}
		for i := range writers {
			if ownedSet[i] && !slices.Contains(claims, claimFor(i).Target) {
				fail("writer %d reports owning its member but its claim is not stored", i)
			}
			if ownedSet[i] && !slices.Contains(answers, memberFor(i).Target) {
				fail("writer %d reports owning its member but the answer is not stored", i)
			}
		}
		if len(answers) != len(ownedSet) || len(claims) != len(ownedSet) {
			fail("owners=%d but answers=%d claims=%d (an orphan)", len(ownedSet), len(answers), len(claims))
		}
		if len(companions) != 1 {
			fail("companions = %v, want exactly one", companions)
		}
		violations += bad
		t.Logf("RACE round=%d owners=%d owners_in_race=%d cycles=%d answers=%d claims=%d companions=%d violations=%d",
			round, len(ownedSet), inRace, cyclesUsed, len(answers), len(claims), len(companions), bad)
	}
	t.Logf("RACE-SUMMARY kind=distinct-members writers=%d rounds=%d all_own_in_first_race=%d later_cycles_used=%d withdrawals_the_server_dropped=%d violations=%d",
		writers, rounds, firstTry, usedCycles, adopted, violations)
}

// serverUpdate sends one signed UPDATE straight to the server over TCP, with
// no prerequisites, adding and deleting the given records.
func (e liveEnv) serverUpdate(key tsigKey, add, del []dns.RR) error {
	msg := new(dns.Msg)
	msg.SetUpdate(dns.Fqdn(e.zone))
	msg.Insert(add)
	msg.Remove(del)
	name := dns.Fqdn(key.Name)
	msg.SetTsig(name, dns.HmacSHA256, 300, time.Now().Unix())
	client := &dns.Client{Net: "tcp", Timeout: 10 * time.Second, TsigSecret: map[string]string{name: key.SharedSecret}}
	resp, _, err := client.Exchange(msg, e.dns)
	if err != nil {
		return err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
	}
	return nil
}

// A diagnostic for trial (d): do concurrent signed updates to one name keep
// every change the server acknowledged? No prerequisites, so no dnsweaver
// logic is involved. Technitium 15.6.0 does not: some deletes are lost. The
// test reports the count and does not fail, because the server owns the cause.
func TestLive_ServerKeepsConcurrentUpdates(t *testing.T) {
	e := liveSetup(t)
	p := e.provider(t, "live-server", e.config())
	if err := p.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	settings, err := e.api().GetSettings(t.Context())
	if err != nil || len(settings.TSIGKeys) == 0 {
		t.Fatalf("reading the provisioned key: %v", err)
	}
	key := settings.TSIGKeys[0]
	const writers = 16
	rounds := envInt(t, "DNSUPDATE_TEST_ROUNDS", 40)
	pair := func(host string, i int) (dns.RR, dns.RR) {
		a, _ := dns.NewRR(fmt.Sprintf("%s. 60 IN A 192.0.2.%d", host, 100+i))
		x, _ := dns.NewRR(fmt.Sprintf("%s. 60 IN TXT \"owner-%02d\"", host, i))
		return a, x
	}
	var lost int
	for round := range rounds {
		host := fmt.Sprintf("srv-%d.%s", round, e.zone)
		run := func(f func(i int) (add, del []dns.RR), from, to int) {
			var wg sync.WaitGroup
			for i := from; i < to; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					add, del := f(i)
					if err := e.serverUpdate(key, add, del); err != nil {
						t.Errorf("round %d writer %d: %v", round, i, err)
					}
				}()
			}
			wg.Wait()
		}
		// Eight adds at once; then eight deletes of those and eight adds of
		// others, all at once.
		run(func(i int) ([]dns.RR, []dns.RR) { a, x := pair(host, i); return []dns.RR{a, x}, nil }, 0, writers/2)
		run(func(i int) ([]dns.RR, []dns.RR) {
			a, x := pair(host, i)
			if i < writers/2 {
				return nil, []dns.RR{a, x}
			}
			return []dns.RR{a, x}, nil
		}, 0, writers)
		for _, rtype := range []string{"A", "TXT"} {
			if got := e.values(t, host, rtype); len(got) != writers/2 {
				lost++
				t.Logf("round %d: %d %s records, want %d: %v", round, len(got), rtype, writers/2, got)
			}
		}
	}
	t.Logf("SERVER-SUMMARY writers=%d rounds=%d lost_or_stale=%d", writers, rounds, lost)
}
