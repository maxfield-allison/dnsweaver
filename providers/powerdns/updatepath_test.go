package powerdns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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

// startupFailure checks what every failed startup check shares: Ping reports the
// specific error, a write is held with the same error, and nothing was written
// to the zone (the reserved probe name included) or to the record data.
func startupFailure(t *testing.T, f *fakePDNS, p *Provider, wantProblem, wantFix string) {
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
	if strings.Contains(err.Error(), "api-key") || strings.Contains(err.Error(), f.keys[testKeyName]) && f.keys[testKeyName] != "" {
		t.Errorf("error leaks a secret: %v", err)
	}

	created, werr := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1"))
	if created || !errors.Is(werr, provider.ErrInsertionUnsupported) {
		t.Errorf("write after a failed check = %t, %v; want a hold", created, werr)
	}
	if werr == nil || !strings.Contains(werr.Error(), check.Problem) {
		t.Errorf("held write error %v does not carry the check's problem", werr)
	}
	if len(f.rows) != 0 {
		t.Errorf("zone holds %d rows after a failed check, want none", len(f.rows))
	}
	for _, write := range f.httpWrites {
		if strings.Contains(write, "PATCH") {
			t.Errorf("fell back to an HTTP mutation: %s", write)
		}
	}
}

func TestStartupCheckPassesAndLeavesNoProbe(t *testing.T) {
	f := newFakePDNS(t)
	p := f.provider(t, f.config())

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if len(f.rows) != 0 {
		t.Errorf("the probe left %d rows behind", len(f.rows))
	}
	if _, updates := f.writes(); updates != 2 {
		t.Errorf("probe sent %d changing updates, want an add and a delete", updates)
	}
}

func TestDryRunPowerDNSReadsWithoutProvisioningOrProbing(t *testing.T) {
	f := newFakePDNS(t)
	cfg := f.config()
	p, err := Factory()(provider.FactoryConfig{
		Name: "test-pdns", DryRun: true,
		ProviderConfig: map[string]string{
			"URL": cfg.URL, "API_KEY": cfg.APIKey, "ZONE": cfg.Zone, "DNSUPDATE_SERVER": cfg.DNSUpdateServer,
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
	tests := []struct {
		name        string
		setup       func(f *fakePDNS) *Config
		wantProblem string
		wantFix     string
	}{
		{
			name: "dnsupdate is off and the API says so",
			setup: func(f *fakePDNS) *Config {
				f.dnsupdateSetting, f.updatesEnabled = "no", false
				return f.config()
			},
			wantProblem: "dnsupdate=no",
			wantFix:     "dnsupdate=yes in pdns.conf",
		},
		{
			name: "dnsupdate is off and the API hides it",
			setup: func(f *fakePDNS) *Config {
				f.dnsupdateSetting, f.updatesEnabled = "", false
				return f.config()
			},
			wantProblem: "NOTIMP",
			wantFix:     "dnsupdate=yes in pdns.conf",
		},
		{
			name: "auto-provisioning is refused by the API",
			setup: func(f *fakePDNS) *Config {
				f.apiForbidden = true
				return f.config()
			},
			wantProblem: "auto-provisioning failed while creating the TSIG key",
			wantFix:     "DNSWEAVER_TEST_PDNS_DNSUPDATE_AUTOPROVISION=false",
		},
		{
			name: "auto-provisioning is off and no key is configured",
			setup: func(f *fakePDNS) *Config {
				cfg := f.config()
				cfg.DisableAutoProvision = true
				return cfg
			},
			wantProblem: "no TSIG secret is configured",
			wantFix:     "DNSWEAVER_TEST_PDNS_DNSUPDATE_TSIG_SECRET",
		},
		{
			name: "auto-provisioning is off and the zone metadata is missing",
			setup: func(f *fakePDNS) *Config {
				cfg := f.config()
				cfg.DisableAutoProvision = true
				cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.newSecret()
				f.keys[testKeyName] = cfg.TSIGSecret
				return cfg
			},
			wantProblem: "TSIG-ALLOW-DNSUPDATE does not list dnsweaver-test-pdns.",
			wantFix:     "pdnsutil set-meta example.com TSIG-ALLOW-DNSUPDATE dnsweaver-test-pdns",
		},
		{
			name: "the TSIG secret does not match the key PowerDNS holds",
			setup: func(f *fakePDNS) *Config {
				f.enableUpdates(testKeyName, f.newSecret())
				cfg := f.config()
				cfg.DisableAutoProvision = true
				cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.newSecret()
				return cfg
			},
			wantProblem: "PowerDNS could not verify the signed exchange",
			wantFix:     "DNSWEAVER_TEST_PDNS_DNSUPDATE_TSIG_SECRET",
		},
		{
			name: "the DNS update server does not serve the zone",
			setup: func(f *fakePDNS) *Config {
				f.enableUpdates(testKeyName, f.newSecret())
				// This fixture sends an unsigned NOTAUTH reply. The client cannot
				// use that response code to diagnose which server was reached.
				f.notAuthoritative = true
				cfg := f.config()
				cfg.DisableAutoProvision = true
				cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.keys[testKeyName]
				return cfg
			},
			wantProblem: "PowerDNS could not verify the signed exchange",
			wantFix:     "check that DNSWEAVER_TEST_PDNS_DNSUPDATE_SERVER is the primary that serves the zone",
		},
		{
			name: "the zone refuses the key although it is listed",
			setup: func(f *fakePDNS) *Config {
				f.enableUpdates(testKeyName, f.newSecret())
				f.meta[metaTSIGAllowUpdate] = []string{"other-key."}
				f.meta[metaAllowUpdateFrom] = []string{"10.0.0.0/8"}
				cfg := f.config()
				cfg.DisableAutoProvision = true
				cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.keys[testKeyName]
				return cfg
			},
			wantProblem: "TSIG-ALLOW-DNSUPDATE does not list dnsweaver-test-pdns.",
			wantFix:     "pdnsutil",
		},
		{
			name: "nothing answers on the DNS update address",
			setup: func(f *fakePDNS) *Config {
				listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := listener.Addr().String()
				if err := listener.Close(); err != nil {
					t.Fatal(err)
				}
				cfg := f.config()
				cfg.DNSUpdateServer = addr
				return cfg
			},
			wantProblem: "did not answer over TCP",
			wantFix:     "DNSWEAVER_TEST_PDNS_DNSUPDATE_SERVER",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			cfg := tc.setup(f)
			p := f.provider(t, cfg)
			startupFailure(t, f, p, tc.wantProblem, tc.wantFix)
		})
	}
}

func TestAutoProvisionCreatesAKeyOnceAndReusesItAfterARestart(t *testing.T) {
	f := newFakePDNS(t)
	ctx := context.Background()

	first := f.provider(t, f.config())
	if err := first.Ping(ctx); err != nil {
		t.Fatalf("first start: %v", err)
	}
	restarted := f.provider(t, f.config())
	if err := restarted.Ping(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}

	if f.keyCreations != 1 || len(f.keys) != 1 {
		t.Errorf("keys created = %d, held = %d; want one key reused across the restart", f.keyCreations, len(f.keys))
	}
	if !slices.Equal(f.meta[metaTSIGAllowUpdate], []string{testKeyName}) {
		t.Errorf("%s = %v, want the one key listed once", metaTSIGAllowUpdate, f.meta[metaTSIGAllowUpdate])
	}
	if !slices.Equal(f.meta[metaAllowUpdateFrom], anySource) {
		t.Errorf("%s = %v, want the any-address list on a zone that had none", metaAllowUpdateFrom, f.meta[metaAllowUpdateFrom])
	}
}

func TestAutoProvisionKeepsAnOperatorsKeysAndSourceList(t *testing.T) {
	f := newFakePDNS(t)
	f.meta[metaTSIGAllowUpdate] = []string{"operator-key."}
	f.meta[metaAllowUpdateFrom] = []string{"192.0.2.0/24"}
	p := f.provider(t, f.config())
	p.Ping(context.Background()) //nolint:errcheck // the refusal for the narrow source list is expected; the metadata is what is asserted

	if want := []string{"operator-key.", testKeyName}; !slices.Equal(f.meta[metaTSIGAllowUpdate], want) {
		t.Errorf("%s = %v, want %v", metaTSIGAllowUpdate, f.meta[metaTSIGAllowUpdate], want)
	}
	if want := []string{"192.0.2.0/24"}; !slices.Equal(f.meta[metaAllowUpdateFrom], want) {
		t.Errorf("%s = %v, want the operator's list unchanged", metaAllowUpdateFrom, f.meta[metaAllowUpdateFrom])
	}
}

func TestManualKeyNeedsNoHTTPWrites(t *testing.T) {
	f := newFakePDNS(t)
	secret := f.newSecret()
	f.enableUpdates(testKeyName, secret)
	cfg := f.config()
	cfg.DisableAutoProvision = true
	cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, secret
	p := f.provider(t, cfg)

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if httpWrites, _ := f.writes(); len(httpWrites) != 0 {
		t.Errorf("auto-provisioning is off but the API was written: %v", httpWrites)
	}
}

// A failed check is retried by Ping, so fixing the cause lets the instance start.
func TestStartupCheckRecoversWhenTheCauseIsFixed(t *testing.T) {
	f := newFakePDNS(t)
	f.dnsupdateSetting, f.updatesEnabled = "no", false
	p := f.provider(t, f.config())
	ctx := context.Background()

	if err := p.Ping(ctx); err == nil {
		t.Fatal("Ping passed with dnsupdate off")
	}
	f.mu.Lock()
	f.dnsupdateSetting, f.updatesEnabled = "yes", true
	f.mu.Unlock()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping after the fix: %v", err)
	}
	if inserted, err := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1")); err != nil || !inserted {
		t.Errorf("write after the fix = %t, %v", inserted, err)
	}
}

// Held writes do not hammer the server: a path that stays down is checked once
// per interval however many records wait.
func TestFailedCheckIsNotRepeatedByEveryWrite(t *testing.T) {
	f := newFakePDNS(t)
	f.apiForbidden = true
	p := f.provider(t, f.config())
	ctx := context.Background()

	for i := range 5 {
		if _, err := p.CreateWithOutcome(ctx, aRecord("app.example.com", "192.0.2.1")); err == nil {
			t.Fatalf("write %d passed", i)
		}
	}
	creates := 0
	for _, write := range f.httpWrites {
		if strings.HasPrefix(write, "POST") {
			creates++
		}
	}
	if creates != 1 {
		t.Errorf("key creation attempted %d times for five held writes, want 1", creates)
	}
}

// Two replicas of one instance can start together. The one that loses the race
// to create the key reads the winner's key instead of failing.
func TestAutoProvisionUsesTheKeyAnotherReplicaCreatedFirst(t *testing.T) {
	var gets int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tsigkeys/dnsweaver-test-pdns."):
			gets++
			if gets == 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"name":"dnsweaver-test-pdns","id":"dnsweaver-test-pdns.","algorithm":"hmac-sha256","key":"d2lubmVy"}`))
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"A TSIG key with this name already exists"}`))
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	p, err := New("test-pdns", &Config{URL: srv.URL, APIKey: "k", Zone: "example.com", DNSUpdateServer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := p.provisionKey(t.Context())
	if err != nil || key.Key != "d2lubmVy" || key.Name != "dnsweaver-test-pdns." {
		t.Fatalf("provisionKey = %+v, %v; want the other replica's key", key, err)
	}
}

func TestStartupCheckPreservesDisabledProbe(t *testing.T) {
	for _, value := range []string{probeValue, "operator note"} {
		t.Run(value, func(t *testing.T) {
			f := newFakePDNS(t)
			name := probeName + ".example.com."
			f.seed(name, "TXT", 300, quoteTXT(value), true)
			p := f.provider(t, f.config())
			err := p.Ping(t.Context())
			var check *StartupCheckError
			if !errors.As(err, &check) || !strings.Contains(check.Fix, probeName) {
				t.Fatalf("Ping = %v, want an actionable hold on the reserved name", err)
			}
			if writes, updates := f.writes(); len(writes) != 0 || updates != 0 || f.disabledRows(name, "TXT") != 1 {
				t.Fatalf("startup changed a protected zone: API writes %v, DNS changes %d", writes, updates)
			}
		})
	}
}
