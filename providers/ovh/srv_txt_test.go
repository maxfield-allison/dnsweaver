package ovh

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	dnsweaversource "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
)

func TestRefusesAmbiguousWorkloadTXTBeforeWriting(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("writer-a")
	record := provider.Record{Hostname: "text.example.com", Type: provider.RecordTypeTXT, Target: "\"literal quotes\""}
	inserted, err := p.CreateWithOutcome(t.Context(), record)
	if inserted || err == nil || !strings.Contains(err.Error(), "losslessly") || f.zone.count() != 0 {
		t.Fatalf("ambiguous TXT: inserted=%t, err=%v, rows=%d", inserted, err, f.zone.count())
	}
}

func TestReconcileSRVAndWorkloadTXTLifecycle(t *testing.T) {
	const owner = "writer-a"
	for _, initial := range []provider.Record{
		{Hostname: "_sip._tcp.example.com", Type: provider.RecordTypeSRV, Target: "sip.example.com.", TTL: 300,
			SRV: &provider.SRVData{Priority: 10, Weight: 7, Port: 5060}},
		{Hostname: "text.example.com", Type: provider.RecordTypeTXT, Target: `a "quote", a semicolon; and a \ backslash`, TTL: 300},
	} {
		for _, storage := range []string{"legacy", "compact"} {
			t.Run(string(initial.Type)+"/"+storage, func(t *testing.T) {
				f := newZoneFixture(t)
				fresh := func() *Provider { return f.provider(owner) }
				first := fresh()
				manual := f.providerWith("", "")
				foreign, changed := initial, initial
				if initial.SRV == nil {
					foreign.Target = "operator note"
					changed.Target += "changed."
				} else {
					foreign.SRV = &provider.SRVData{Priority: 10, Weight: 7, Port: 5061}
					changed.SRV = &provider.SRVData{Priority: 20, Weight: 9, Port: 5062}
				}
				ctx := t.Context()
				testutil.RequireNoError(t, manual.Create(ctx, foreign))
				inserted, err := first.CreateWithOutcome(ctx, foreign)
				if err != nil || inserted {
					t.Fatalf("pre-existing %s: inserted=%t, err=%v", foreign.Type, inserted, err)
				}

				registryFor := func(p *Provider) *provider.Registry {
					t.Helper()
					registry := provider.NewRegistry(testutil.QuietLogger())
					registry.SetInstanceID(owner)
					registry.SetOwnershipStorage(storage)
					registry.RegisterFactory("fixture", func(provider.FactoryConfig) (provider.Provider, error) { return p, nil })
					testutil.RequireNoError(t, registry.CreateInstance(provider.ProviderInstanceConfig{
						Name: "dns", TypeName: "fixture", RecordType: provider.RecordTypeA,
						Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.com"},
					}))
					return registry
				}
				sources := source.NewRegistry(testutil.QuietLogger())
				testutil.RequireNoError(t, sources.Register(dnsweaversource.New()))
				lister := testutil.NewMockWorkloadLister(workload.PlatformDocker)
				declare := func(record provider.Record) {
					labels := map[string]string{
						"dnsweaver.records.data.hostname": record.Hostname,
						"dnsweaver.records.data.type":     string(record.Type),
						"dnsweaver.records.data.target":   record.Target,
					}
					if record.SRV != nil {
						labels["dnsweaver.records.data.priority"] = fmt.Sprint(record.SRV.Priority)
						labels["dnsweaver.records.data.weight"] = fmt.Sprint(record.SRV.Weight)
						labels["dnsweaver.records.data.port"] = fmt.Sprint(record.SRV.Port)
					}
					lister.Reset()
					lister.AddWorkload("app", labels)
				}
				check := func(p *Provider, want, absent provider.Record) {
					t.Helper()
					instance, _ := registryFor(p).Get("dns")
					records, err := instance.Provider.List(ctx)
					testutil.RequireNoError(t, err)
					has := func(member provider.Record) bool {
						return slices.ContainsFunc(records, func(got provider.Record) bool {
							return got.Hostname == member.Hostname && provider.SameRecordMember(got, member)
						})
					}
					owns := func(member provider.Record) bool {
						return slices.ContainsFunc(records, func(got provider.Record) bool {
							return got.Hostname == provider.OwnershipRecordName(member.Hostname) &&
								provider.MatchesMemberOwnership(got.Target, owner, member)
						})
					}
					if !has(foreign) || owns(foreign) {
						t.Fatal("the foreign member disappeared or acquired a claim")
					}
					if want.Type != "" && (!has(want) || !owns(want)) {
						t.Fatalf("missing %s member or ownership claim: %+v", want.Type, records)
					}
					if idFile := f.idFileText(); strings.Contains(idFile, "\"_dnsweaver") || strings.Contains(idFile, "\"_dw-p.") {
						t.Fatal("ownership TXT entered the ID file")
					}
					owned, err := p.ListOwnedMembers(ctx)
					testutil.RequireNoError(t, err)
					if want.Type == "" {
						if len(owned) != 0 {
							t.Fatalf("ID file still claims records: %+v", owned)
						}
					} else if len(owned) != 1 || !provider.SameRecordMember(owned[0], want) {
						t.Fatalf("ID file does not claim only the workload member: %+v", owned)
					}
					if absent.Type != "" && (has(absent) || owns(absent)) {
						t.Fatalf("obsolete %s member or claim survived: %+v", absent.Type, records)
					}
				}
				run := func(p *Provider) *reconciler.Result {
					t.Helper()
					r := reconciler.New([]workload.Lister{lister}, sources, registryFor(p), reconciler.WithLogger(testutil.QuietLogger()))
					result, err := r.Reconcile(ctx)
					testutil.RequireNoError(t, err)
					return result
				}

				declare(initial)
				run(first)
				restarted := fresh()
				check(restarted, initial, provider.Record{})
				for _, action := range run(restarted).Actions {
					if action.Type != reconciler.ActionSkip {
						t.Fatalf("unchanged declaration triggered reconciliation action: %+v", action)
					}
				}
				declare(changed)
				run(restarted)
				check(restarted, changed, initial)
				lister.Reset()
				restarted = fresh()
				run(restarted)
				check(restarted, provider.Record{}, changed)
			})
		}
	}
}
