package technitium

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	dnsweaversource "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
)

// These tests run the whole reconciler over the real provider and the fake
// server. They moved here from the reconciler's tests when every write became
// a signed DNS UPDATE: the fake that speaks that protocol lives in this package.

// reconcilerOver wires the provider into a reconciler whose only workload
// declares each record in labels.
func reconcilerOver(t *testing.T, p *Provider, storage, target string, cfg reconciler.Config) (*reconciler.Reconciler, *testutil.MockWorkloadLister) {
	t.Helper()
	logger := testutil.QuietLogger()
	providers := provider.NewRegistry(logger)
	if storage != "" {
		providers.SetOwnershipStorage(storage)
	}
	providers.RegisterFactory("technitium-fake", func(_ provider.FactoryConfig) (provider.Provider, error) { return p, nil })
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "internal", TypeName: "technitium-fake", RecordType: provider.RecordTypeA,
		Target: target, TTL: 300, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	sources := source.NewRegistry(logger)
	sources.Register(dnsweaversource.New(dnsweaversource.WithLogger(logger)))
	lister := testutil.NewMockWorkloadLister(workload.PlatformDocker)
	return reconciler.New([]workload.Lister{lister}, sources, providers, reconciler.WithConfig(cfg), reconciler.WithLogger(logger)), lister
}

// txtPresentation writes text as the quoted presentation form of one TXT string.
func txtPresentation(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

// txtTexts returns the stored TXT strings of a name, with the DNS library's
// escaping removed.
func txtTexts(f *fakeTechnitium, name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, row := range f.rows {
		if txt, ok := row.rr.(*dns.TXT); ok && strings.EqualFold(txt.Header().Name, name) {
			out = append(out, txtText(txt.Txt))
		}
	}
	return out
}

func TestReconcileLegacyTXTMarkerKeepsItsValue(t *testing.T) {
	// A release before this one declared the data "hello" with its quotes and
	// marked it; a manual record holds plain hello at the same name. Technitium
	// stores TXT verbatim, so the marker owns only the quoted data: upgrading
	// must neither claim the manual record nor retire the owned one while it
	// is still declared.
	const host = "mail.example.com"
	plain := provider.Record{Type: provider.RecordTypeTXT, Target: "hello"}
	tests := []struct {
		declared      string
		afterUpgrade  []string
		afterWithdraw []string
	}{
		{`"hello"`, []string{`"hello"`, "hello"}, []string{"hello"}},
		{"hello", []string{"hello"}, []string{"hello"}},
	}
	for _, storage := range []string{"", "legacy", "compact"} {
		for _, tt := range tests {
			t.Run(storage+"/"+tt.declared, func(t *testing.T) {
				f, p := readyProvider(t, nil)
				quoted := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: `"hello"`}
				marker := provider.MemberOwnershipRecord(host, 300, "", quoted, nil)
				f.seed(host+".", "TXT", 300, txtPresentation(quoted.Target), false)
				f.seed(host+".", "TXT", 300, txtPresentation(plain.Target), false)
				f.seed(marker.Hostname+".", "TXT", 300, txtPresentation(marker.Target), false)
				r, lister := reconcilerOver(t, p, storage, "192.0.2.10", reconciler.DefaultConfig())
				lister.AddWorkload("app", map[string]string{
					"dnsweaver.records.txt.hostname": host,
					"dnsweaver.records.txt.type":     "TXT",
					"dnsweaver.records.txt.target":   tt.declared,
				})

				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("Reconcile: %v", err)
				}
				if got := txtTexts(f, host+"."); !slices.Equal(got, tt.afterUpgrade) {
					t.Fatalf("TXT after upgrade = %q, want %q", got, tt.afterUpgrade)
				}
				for _, text := range txtTexts(f, marker.Hostname+".") {
					if provider.MatchesMemberOwnership(text, "", plain) {
						t.Fatalf("manual hello was claimed by marker %q", text)
					}
				}

				lister.Reset()
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("Reconcile after withdrawal: %v", err)
				}
				if got := txtTexts(f, host+"."); !slices.Equal(got, tt.afterWithdraw) {
					t.Fatalf("TXT after withdrawal = %q, want %q", got, tt.afterWithdraw)
				}
			})
		}
	}
}

// The reconciler repairs a companion HTTPS record only under the same authority
// as the address it belongs to: an owned or explicitly adopted name, not a dry
// run, and not when companions are switched off. The address never changes.
func TestReconcileCompanionDriftRequiresParentAuthority(t *testing.T) {
	const staleCompanion, repairedCompanion = "1 . alpn=h2", "1 . alpn=h2,h3"
	for _, tc := range []struct {
		name                           string
		owned, adopt, dryRun, disabled bool
		wantCompanion                  string
		wantClaim                      bool
	}{
		{name: "owned parent", owned: true, wantCompanion: repairedCompanion, wantClaim: true},
		{name: "unowned parent", wantCompanion: staleCompanion},
		{name: "explicit adoption", adopt: true, wantCompanion: repairedCompanion, wantClaim: true},
		{name: "dry run", owned: true, dryRun: true, wantCompanion: staleCompanion, wantClaim: true},
		{name: "companions disabled", owned: true, disabled: true, wantCompanion: staleCompanion, wantClaim: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := readyProvider(t, func(cfg *Config) {
				cfg.AutoHTTPSRecords, cfg.AutoHTTPSALPN = !tc.disabled, "h2,h3"
			})
			address := provider.Record{Hostname: appHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			f.seed(appName, "A", 300, address.Target, false)
			f.seed(appName, "HTTPS", 300, staleCompanion, false)
			if tc.owned {
				marker := provider.MemberOwnershipRecord(address.Hostname, 300, "", address, nil)
				f.seed(marker.Hostname+".", "TXT", 300, txtPresentation(marker.Target), false)
			}
			cfg := reconciler.DefaultConfig()
			cfg.AdoptExisting, cfg.DryRun = tc.adopt, tc.dryRun
			r, lister := reconcilerOver(t, p, "", address.Target, cfg)
			lister.AddWorkload("app", map[string]string{
				"dnsweaver.records.a.hostname": appHost,
				"dnsweaver.records.a.type":     "A",
				"dnsweaver.records.a.target":   address.Target,
			})

			for cycle := 1; cycle <= 2; cycle++ {
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("cycle %d: %v", cycle, err)
				}
				if got := companionOf(f); !slices.Equal(got, []string{tc.wantCompanion}) {
					t.Fatalf("cycle %d: companion = %v, want %q", cycle, got, tc.wantCompanion)
				}
				if got := f.enabled(appName, "A"); !slices.Equal(got, []string{address.Target}) {
					t.Fatalf("cycle %d: address = %v, want it unchanged", cycle, got)
				}
				claims := len(txtTexts(f, provider.OwnershipRecordName(appHost)+"."))
				if (claims > 0) != tc.wantClaim {
					t.Fatalf("cycle %d: %d ownership records, want claim present = %v", cycle, claims, tc.wantClaim)
				}
			}
			// A second cycle with nothing changed must write nothing more.
			before := f.stateSnapshot()
			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if after := f.stateSnapshot(); after != before {
				t.Fatalf("an unchanged cycle changed the zone:\n%s\n%s", before, after)
			}
		})
	}
}
