package rfc2136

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

func TestReconcileSRVAndWorkloadTXTLifecycle(t *testing.T) {
	const owner = "writer-a"
	for _, initial := range []provider.Record{
		{Hostname: "_sip._tcp.example.com", Type: provider.RecordTypeSRV, Target: "sip.example.com.", TTL: 300,
			SRV: &provider.SRVData{Priority: 10, Weight: 7, Port: 5060}},
		{Hostname: "text.example.com", Type: provider.RecordTypeTXT, Target: `a "quote", and a semicolon;`, TTL: 300},
	} {
		t.Run(string(initial.Type), func(t *testing.T) {
			endpoint := compactDNSServer(t)
			fresh := func() *Provider { return pairedProvider(t, endpoint) }
			first := fresh()
			manual := first
			foreign, changed := initial, initial
			foreign.TTL = 600
			if initial.SRV == nil {
				foreign.Target = "operator note"
				initial.Target += strings.Repeat("é", 130)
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
				registry.SetOwnershipStorage("legacy")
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
				records, err := p.List(ctx)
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
				for _, got := range records {
					if got.Hostname == foreign.Hostname && (provider.SameRecordMember(got, foreign) ||
						(want.Type != "" && provider.SameRecordMember(got, want))) && got.TTL != foreign.TTL {
						t.Fatalf("RRset member TTL = %d, want %d", got.TTL, foreign.TTL)
					}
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
