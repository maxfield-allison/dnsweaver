package technitium

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestStartupProbeNameIsReserved(t *testing.T) {
	const name = "_DNSWEAVER-STARTUP-CHECK.Example.COM."
	instance := &provider.ProviderInstance{Provider: &Provider{zone: "example.com."}}
	if err := instance.ValidateWorkloadName(name); err == nil || !strings.Contains(err.Error(), name) {
		t.Errorf("error = %v, want a reservation for %s", err, name)
	}
}

// testKeyName is the key name auto-provisioning derives for instance "test-tech".
const testKeyName = "dnsweaver-test-tech"

func aRecord(host, target string) provider.Record {
	return provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: target, TTL: 300}
}

// startupFailure checks what every failed startup check shares: Ping reports
// the specific error, a write is held with the same error, and nothing was
// written to the records (the reserved probe name included) or by an API record
// call. Settings written before the failure are the caller's to check.
func startupFailure(t *testing.T, f *fakeTechnitium, p *Provider, wantProblem, wantFix string) *StartupCheckError {
	t.Helper()
	ctx := context.Background()
	err := p.Ping(ctx)
	var check *StartupCheckError
	if !errors.As(err, &check) {
		t.Fatalf("Ping = %v, want a StartupCheckError", err)
	}
	if !strings.Contains(check.Problem, wantProblem) {
		t.Errorf("problem = %q, want it to contain %q", check.Problem, wantProblem)
	}
	if !strings.Contains(check.Fix, wantFix) {
		t.Errorf("fix = %q, want it to contain %q", check.Fix, wantFix)
	}
	for _, secret := range []string{fakeToken, p.tsigSecret} {
		if secret != "" && strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks a secret: %v", err)
		}
	}

	created, werr := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1"))
	if created || !errors.Is(werr, provider.ErrInsertionUnsupported) {
		t.Errorf("write after a failed check = %t, %v; want a hold", created, werr)
	}
	if werr == nil || !strings.Contains(werr.Error(), check.Problem) {
		t.Errorf("held write error %v does not carry the check's problem", werr)
	}
	if len(f.rows) != 0 {
		t.Errorf("zone holds %d records after a failed check, want none", len(f.rows))
	}
	if _, updates := f.writes(); updates != 0 {
		t.Errorf("a failed check changed data with %d updates", updates)
	}
	for _, write := range f.httpWrites {
		if strings.Contains(write, "/records/") {
			t.Errorf("fell back to an HTTP record mutation: %s", write)
		}
	}
	return check
}

func TestStartupCheckPassesAndLeavesNoProbe(t *testing.T) {
	f := newFakeTechnitium(t)
	p := f.provider(t, f.config())

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if len(f.rows) != 0 {
		t.Errorf("the probe left %d records behind", len(f.rows))
	}
	if _, updates := f.writes(); updates != 2 {
		t.Errorf("probe sent %d changing updates, want an add and a delete", updates)
	}
}

func TestDryRunTechnitiumReadsWithoutProvisioningOrProbing(t *testing.T) {
	f := newFakeTechnitium(t)
	cfg := f.config()
	p, err := Factory()(provider.FactoryConfig{
		Name: "test-tech", DryRun: true,
		ProviderConfig: map[string]string{
			"URL": cfg.URL, "TOKEN": cfg.Token, "ZONE": cfg.Zone, "DNSUPDATE_SERVER": cfg.DNSUpdateServer,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if pingErr := p.Ping(t.Context()); pingErr != nil {
			t.Fatalf("dry-run Ping: %v", pingErr)
		}
	}
	if _, listErr := p.List(t.Context()); listErr != nil {
		t.Fatalf("dry-run List: %v", listErr)
	}
	if p.(provider.InsertionCapability).CanConfirmInsertionFor(provider.RecordTypeA) {
		t.Error("dry run reported successful insertion qualification")
	}
	if writeErr := p.Create(t.Context(), aRecord("app.example.com", "192.0.2.1")); !errors.Is(writeErr, provider.ErrInsertionUnsupported) {
		t.Errorf("dry-run Create returned %v, want a hold", writeErr)
	}
	if writes, updates := f.writes(); len(writes) != 0 || updates != 0 {
		t.Errorf("dry run sent HTTP writes %v and %d changing DNS updates", writes, updates)
	}
}

func TestStartupCheckReportsEachMissingPiece(t *testing.T) {
	manual := func(f *fakeTechnitium) *Config {
		cfg := f.config()
		cfg.DisableAutoProvision = true
		return cfg
	}
	tests := []struct {
		name        string
		setup       func(f *fakeTechnitium) *Config
		wantProblem string
		wantFix     string
	}{
		{
			name:        "auto-provisioning off and no secret",
			setup:       manual,
			wantProblem: "auto-provisioning is off",
			wantFix:     "DNSWEAVER_TEST_TECH_DNSUPDATE_TSIG_SECRET",
		},
		{
			name: "auto-provisioning off and the key is not on the server",
			setup: func(f *fakeTechnitium) *Config {
				cfg := manual(f)
				cfg.TSIGKeyName, cfg.TSIGSecret = "ours", f.newSecret()
				return cfg
			},
			wantProblem: "Technitium holds no TSIG key named ours",
			wantFix:     "add a TSIG key named ours",
		},
		{
			name: "auto-provisioning off and the zone refuses updates",
			setup: func(f *fakeTechnitium) *Config {
				secret := f.newSecret()
				f.addKey("ours", secret)
				cfg := manual(f)
				cfg.TSIGKeyName, cfg.TSIGSecret = "ours", secret
				return cfg
			},
			wantProblem: "dynamic updates are set to Deny",
			wantFix:     "Dynamic Updates",
		},
		{
			name: "auto-provisioning off and the key's rows miss a type",
			setup: func(f *fakeTechnitium) *Config {
				secret := f.newSecret()
				f.addKey("ours", secret)
				f.mode = updateModeAllow
				f.policies = []updatePolicy{{KeyName: "ours", Domain: "*.example.com", AllowedTypes: []string{"A", "AAAA", "CNAME", "SRV", "TXT"}}}
				cfg := manual(f)
				cfg.TSIGKeyName, cfg.TSIGSecret = "ours", secret
				return cfg
			},
			wantProblem: "may not update HTTPS at *.example.com",
			wantFix:     "security policies",
		},
		{
			name: "the zone does not exist",
			setup: func(f *fakeTechnitium) *Config {
				f.zoneMissing = true
				return f.config()
			},
			wantProblem: `zone "example.com" does not exist`,
			wantFix:     "create the zone",
		},
		{
			name: "the zone is a secondary zone",
			setup: func(f *fakeTechnitium) *Config {
				f.zoneType = "Secondary"
				return f.config()
			},
			wantProblem: "is a Secondary zone",
			wantFix:     "Primary zone",
		},
		{
			name: "the zone is disabled",
			setup: func(f *fakeTechnitium) *Config {
				f.zoneDisabled = true
				return f.config()
			},
			wantProblem: "is disabled",
			wantFix:     "enable the zone",
		},
		{
			name: "the server does not process DNS UPDATE",
			setup: func(f *fakeTechnitium) *Config {
				f.notImplemented = true
				return f.config()
			},
			wantProblem: "answered NOTIMP",
			wantFix:     "is a Technitium DNS server",
		},
		{
			name: "the API token may not change settings",
			setup: func(f *fakeTechnitium) *Config {
				f.apiForbidden = true
				return f.config()
			},
			wantProblem: "auto-provisioning failed while adding the TSIG key",
			wantFix:     "DNSWEAVER_TEST_TECH_DNSUPDATE_AUTOPROVISION=false",
		},
		{
			name: "the configured secret does not match the key the server holds",
			setup: func(f *fakeTechnitium) *Config {
				f.openUpdates("ours", f.newSecret())
				cfg := manual(f)
				cfg.TSIGKeyName, cfg.TSIGSecret = "ours", f.newSecret()
				return cfg
			},
			wantProblem: "rejected the signature",
			wantFix:     "DNSWEAVER_TEST_TECH_DNSUPDATE_TSIG_SECRET",
		},
		{
			name: "a network ACL does not list dnsweaver",
			setup: func(f *fakeTechnitium) *Config {
				f.mode = "UseSpecifiedNetworkACL"
				f.acl = []string{"10.9.9.0/24"}
				return f.config()
			},
			wantProblem: "UseSpecifiedNetworkACL",
			wantFix:     "network ACL",
		},
		{
			name: "the DNS port is closed",
			setup: func(f *fakeTechnitium) *Config {
				listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := listener.Addr().String()
				_ = listener.Close() // nothing listens on this port any more
				cfg := f.config()
				cfg.DNSUpdateServer = addr
				return cfg
			},
			wantProblem: "did not answer over TCP",
			wantFix:     "reachable from dnsweaver on TCP",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTechnitium(t)
			p := f.provider(t, tc.setup(f))
			startupFailure(t, f, p, tc.wantProblem, tc.wantFix)
		})
	}
}

// A clustered Technitium accepts the update on the Primary only.
func TestStartupCheckNamesTheClusterPrimaryWhenPointedAtASecondary(t *testing.T) {
	f := newFakeTechnitium(t)
	f.clusterInit = true
	f.nodes = []clusterNode{
		{Name: "tech-1.lan", Type: "Primary", State: "Connected", IPAddresses: []string{"192.0.2.11"}},
		{Name: "tech-2.lan", Type: "Secondary", State: "Self", IPAddresses: []string{"192.0.2.12"}},
	}
	p := f.provider(t, f.config())

	check := startupFailure(t, f, p, "is a cluster Secondary", "point URL and DNSWEAVER_TEST_TECH_DNSUPDATE_SERVER at the Primary")
	if !strings.Contains(check.Problem, "tech-1.lan (192.0.2.11)") {
		t.Errorf("problem %q does not name the Primary", check.Problem)
	}
	if f.keySets != 0 || f.policySets != 0 {
		t.Errorf("a Secondary check wrote settings: keys=%d policies=%d", f.keySets, f.policySets)
	}
}

func TestStartupCheckAcceptsTheClusterPrimaryAndAnUnclusteredServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fakeTechnitium)
	}{
		{"unclustered", func(f *fakeTechnitium) {}},
		{"cluster not initialized", func(f *fakeTechnitium) { f.clusterInit = false }},
		{"cluster primary", func(f *fakeTechnitium) {
			f.clusterInit = true
			f.nodes = []clusterNode{
				{Name: "tech-1.lan", Type: "Primary", State: "Self"},
				{Name: "tech-2.lan", Type: "Secondary", State: "Connected"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTechnitium(t)
			tc.setup(f)
			if err := f.provider(t, f.config()).Ping(context.Background()); err != nil {
				t.Fatalf("Ping: %v", err)
			}
		})
	}
}

func TestAutoProvisionCreatesTheKeyAndPolicyOnceAndReusesThemAfterARestart(t *testing.T) {
	f := newFakeTechnitium(t)
	ctx := context.Background()
	if err := f.provider(t, f.config()).Ping(ctx); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if f.keySets != 1 || f.policySets != 1 {
		t.Fatalf("first start wrote keys=%d policies=%d, want one of each", f.keySets, f.policySets)
	}
	if f.mode != updateModeAllow || len(f.policies) != 2 {
		t.Errorf("zone mode=%s rows=%d, want Allow and two rows", f.mode, len(f.policies))
	}
	secret := f.keys[0].SharedSecret

	// A restart is a new provider with no memory of the first.
	if err := f.provider(t, f.config()).Ping(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if f.keySets != 1 || f.policySets != 1 || len(f.keys) != 1 || f.keys[0].SharedSecret != secret {
		t.Errorf("restart rewrote the key or policy: keySets=%d policySets=%d keys=%d", f.keySets, f.policySets, len(f.keys))
	}
}

// Production holds two other TSIG keys and an update policy. Auto-provisioning
// adds beside them and changes nothing of theirs.
func TestAutoProvisionKeepsAnOperatorsKeysAndPolicyRows(t *testing.T) {
	f := newFakeTechnitium(t)
	f.addKey("opkey1", "b3BrZXkx")
	f.addKey("opkey2", "b3BrZXky")
	f.mode = updateModeAllow
	f.policies = []updatePolicy{
		{KeyName: "opkey1", Domain: "*.example.com", AllowedTypes: []string{"A", "TXT"}},
		{KeyName: "opkey2", Domain: "host.example.com", AllowedTypes: []string{"ANY"}},
	}
	operatorKeys, operatorRows := slices.Clone(f.keys), slices.Clone(f.policies)

	if err := f.provider(t, f.config()).Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	if len(f.keys) != 3 || !slices.Equal(f.keys[:2], operatorKeys) {
		t.Errorf("TSIG keys = %+v, want the operator's two first and unchanged", f.keys)
	}
	if len(f.policies) != 4 {
		t.Fatalf("policy rows = %d, want the operator's two and dnsweaver's two", len(f.policies))
	}
	for i, row := range operatorRows {
		if f.policies[i].KeyName != row.KeyName || f.policies[i].Domain != row.Domain || !slices.Equal(f.policies[i].AllowedTypes, row.AllowedTypes) {
			t.Errorf("operator policy row %d changed: %+v", i, f.policies[i])
		}
	}
	if f.mode != updateModeAllow {
		t.Errorf("update mode = %s, want Allow kept", f.mode)
	}
}

// A zone that allows unsigned updates and has no policy is an operator choice
// that a new row would end for its other clients. dnsweaver leaves it.
func TestAutoProvisionLeavesAnOpenZoneAlone(t *testing.T) {
	f := newFakeTechnitium(t)
	f.mode = updateModeAllow
	p := f.provider(t, f.config())

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if f.policySets != 0 || len(f.policies) != 0 {
		t.Errorf("an open zone gained policy rows: sets=%d rows=%d", f.policySets, len(f.policies))
	}
	if f.keySets != 1 {
		t.Errorf("keySets = %d, want the key created", f.keySets)
	}
}

func TestAutoProvisionReportsAPolicyConflictAndWritesNothing(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(f *fakeTechnitium)
		wantProblem string
		wantFix     string
	}{
		{
			name: "Deny with another key's rows",
			setup: func(f *fakeTechnitium) {
				f.addKey("opkey1", "b3BrZXkx")
				f.mode = updateModeDeny
				f.policies = []updatePolicy{{KeyName: "opkey1", Domain: "*.example.com", AllowedTypes: []string{"A"}}}
			},
			wantProblem: "switching updates on would also activate (opkey1)",
			wantFix:     "set the zone's dynamic updates to Allow yourself",
		},
		{
			name: "a row for dnsweaver's key that allows less than it writes",
			setup: func(f *fakeTechnitium) {
				f.mode = updateModeAllow
				f.policies = []updatePolicy{{KeyName: testKeyName, Domain: "*.example.com", AllowedTypes: []string{"A", "TXT"}}}
			},
			wantProblem: "allows less than dnsweaver writes",
			wantFix:     "widen that row yourself",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTechnitium(t)
			tc.setup(f)
			before := f.stateSnapshot()
			p := f.provider(t, f.config())

			startupFailure(t, f, p, tc.wantProblem, tc.wantFix)

			if f.keySets != 0 || f.policySets != 0 {
				t.Errorf("a conflict wrote settings: keys=%d policies=%d", f.keySets, f.policySets)
			}
			if after := f.stateSnapshot(); after != before {
				t.Error("a conflict changed the server's keys, policy or records")
			}
		})
	}
}

// settings/set replaces the whole key list. If another writer changed the list
// between the read and the write, adding ours drops theirs; dnsweaver puts them
// back and says so.
func TestAutoProvisionRestoresAKeyThatAConcurrentWriteDropped(t *testing.T) {
	f := newFakeTechnitium(t)
	f.addKey("opkey1", "b3BrZXkx")
	f.breakKeyWrite = true
	p := f.provider(t, f.config())

	startupFailure(t, f, p, "adding the TSIG key without dropping others", "DNSWEAVER_TEST_TECH_DNSUPDATE_AUTOPROVISION=false")

	if !slices.ContainsFunc(f.keys, func(k tsigKey) bool { return k.Name == "opkey1" && k.SharedSecret == "b3BrZXkx" }) {
		t.Errorf("the operator's key was lost: %+v", f.keys)
	}
}

func TestManualKeyNeedsNoSettingsWrites(t *testing.T) {
	f := newFakeTechnitium(t)
	secret := f.newSecret()
	f.openUpdates("ours", secret)
	cfg := f.config()
	cfg.DisableAutoProvision, cfg.TSIGKeyName, cfg.TSIGSecret = true, "ours", secret
	p := f.provider(t, cfg)

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if f.keySets != 0 || f.policySets != 0 {
		t.Errorf("manual mode wrote settings: keys=%d policies=%d", f.keySets, f.policySets)
	}
	for _, write := range f.httpWrites {
		t.Errorf("manual mode made an HTTP write: %s", write)
	}
}

func TestStartupCheckRecoversWhenTheCauseIsFixed(t *testing.T) {
	f := newFakeTechnitium(t)
	f.notImplemented = true
	p := f.provider(t, f.config())
	ctx := context.Background()
	if err := p.Ping(ctx); err == nil {
		t.Fatal("Ping passed against a server that refuses UPDATE")
	}

	f.mu.Lock()
	f.notImplemented = false
	f.mu.Unlock()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping after the fix: %v", err)
	}
	if created, err := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1")); err != nil || !created {
		t.Fatalf("write after the fix = %t, %v", created, err)
	}
}

// A write that finds the check failed reuses the failure for a while, so a path
// that stays down costs one check per interval and not one per record.
func TestFailedCheckIsNotRepeatedByEveryWrite(t *testing.T) {
	f := newFakeTechnitium(t)
	f.apiForbidden = true
	p := f.provider(t, f.config())
	ctx := context.Background()

	for i := range 5 {
		if _, err := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1")); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Fatalf("write %d = %v, want a hold", i, err)
		}
	}
	if f.settingsRead != 1 {
		t.Errorf("settings were read %d times by 5 writes, want 1", f.settingsRead)
	}
}

func TestPolicyCoverage(t *testing.T) {
	rows := func(domain string, types ...string) []updatePolicy {
		return []updatePolicy{{KeyName: "k", Domain: domain, AllowedTypes: types}}
	}
	tests := []struct {
		name   string
		rows   []updatePolicy
		domain string
		rtype  string
		want   bool
	}{
		{"wildcard row covers a wildcard", rows("*.example.com", "TXT"), "*.example.com", "TXT", true},
		{"wildcard row does not cover the apex", rows("*.example.com", "A"), "example.com", "A", false},
		{"apex row does not cover the wildcard", rows("example.com", "A"), "*.example.com", "A", false},
		{"star covers everything", rows("*", "A"), "*.example.com", "A", true},
		{"wider wildcard covers a narrower one", rows("*.example.com", "A"), "*.sub.example.com", "A", true},
		{"narrower wildcard does not cover a wider one", rows("*.sub.example.com", "A"), "*.example.com", "A", false},
		{"ANY covers every type", rows("*.example.com", "ANY"), "*.example.com", "HTTPS", true},
		{"another type does not", rows("*.example.com", "A"), "*.example.com", "HTTPS", false},
		{"another key does not", []updatePolicy{{KeyName: "other", Domain: "*.example.com", AllowedTypes: []string{"A"}}}, "*.example.com", "A", false},
		{"trailing dot and case do not matter", rows("*.Example.COM.", "a"), "*.example.com", "A", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := policyAllows(tc.rows, "K", tc.domain, tc.rtype); got != tc.want {
				t.Errorf("policyAllows = %t, want %t", got, tc.want)
			}
		})
	}
}
