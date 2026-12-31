//go:build integration

package unifi

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/idledger"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestIntegrationIDs_SRVAndWorkloadTXT uses a disposable Network 10.6 or later
// test console and checks the policy IDs persisted in STATE_DIR.
func TestIntegrationIDs_SRVAndWorkloadTXT(t *testing.T) {
	if os.Getenv("UNIFI_TEST_URL") == "" || os.Getenv("UNIFI_TEST_API_KEY") == "" || os.Getenv("UNIFI_TEST_DISPOSABLE") != "yes" {
		t.Skip("requires UNIFI_TEST_URL, UNIFI_TEST_API_KEY and UNIFI_TEST_DISPOSABLE=yes for a disposable console")
	}
	r := newIDsRun(t)
	srvName, srvTarget := "_sip._tcp."+r.name("srv"), r.name("sip-target")
	txtName := r.name("text")
	for _, scenario := range []struct {
		instance                   string
		initial, sibling, modified provider.Record
	}{
		{
			instance: "trial-srv",
			initial: provider.Record{Hostname: srvName, Type: provider.RecordTypeSRV, Target: srvTarget,
				SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5060}},
			sibling: provider.Record{Hostname: srvName, Type: provider.RecordTypeSRV, Target: srvTarget,
				SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5061}},
			modified: provider.Record{Hostname: srvName, Type: provider.RecordTypeSRV, Target: srvTarget,
				SRV: &provider.SRVData{Priority: 20, Weight: 7, Port: 5062}},
		},
		{
			instance: "trial-txt",
			initial:  provider.Record{Hostname: txtName, Type: provider.RecordTypeTXT, Target: "proof=original,version=1"},
			sibling:  provider.Record{Hostname: txtName, Type: provider.RecordTypeTXT, Target: "independent sibling"},
			modified: provider.Record{Hostname: txtName, Type: provider.RecordTypeTXT, Target: "proof=updated,version=2"},
		},
	} {
		t.Run(string(scenario.initial.Type), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			p := r.restart(scenario.instance, nil)
			for _, record := range []provider.Record{scenario.initial, scenario.sibling} {
				if inserted, err := p.CreateWithOutcome(ctx, record); err != nil || !inserted {
					t.Fatalf("create %s %s = (%t, %v), want a confirmed insertion", record.Type, record.Hostname, inserted, err)
				}
			}

			check := func(p *Provider, want ...provider.Record) []provider.Record {
				t.Helper()
				return r.checkRecordIDs(ctx, t, p, scenario.initial.Hostname, want)
			}
			p = r.restart(scenario.instance, nil)
			before := check(p, scenario.initial, scenario.sibling)
			modified := scenario.modified
			modified.ProviderID = before[0].ProviderID
			if err := p.Update(ctx, before[0], modified); err != nil {
				t.Fatalf("updating policy %s: %v", before[0].ProviderID, err)
			}

			p = r.restart(scenario.instance, nil)
			updated := check(p, modified, before[1])
			if err := p.Update(ctx, before[0], scenario.initial); !errors.Is(err, provider.ErrConflict) {
				t.Fatalf("update using stale policy %s = %v, want ErrConflict", before[0].ProviderID, err)
			}
			if err := p.Delete(ctx, before[0]); !errors.Is(err, provider.ErrConflict) {
				t.Fatalf("delete using stale policy %s = %v, want ErrConflict", before[0].ProviderID, err)
			}
			check(p, updated...)

			if err := p.Delete(ctx, updated[0]); err != nil {
				t.Fatalf("withdrawing selected policy %s: %v", updated[0].ProviderID, err)
			}
			p = r.restart(scenario.instance, nil)
			check(p, updated[1])
			if err := p.Delete(ctx, updated[1]); err != nil {
				t.Fatalf("withdrawing remaining policy %s: %v", updated[1].ProviderID, err)
			}
			check(r.restart(scenario.instance, nil))
		})
	}
}

// checkRecordIDs compares the console inventory, the raw ID file and the
// restarted provider's read-only ownership view without pruning stale IDs.
func (r *idsRun) checkRecordIDs(ctx context.Context, t *testing.T, p *Provider, hostname string, want []provider.Record) []provider.Record {
	t.Helper()
	policies, err := r.admin.client.ListDNSPolicies(ctx, r.siteID)
	if err != nil {
		t.Fatalf("listing console policies: %v", err)
	}
	var live []provider.Record
	for _, policy := range policies {
		record, ok := policyToRecord(policy, DefaultTTL)
		if !ok || !sameHostname(record.Hostname, hostname) {
			continue
		}
		if !isManaged(policy) || record.ProviderID == "" {
			t.Fatalf("policy for %s lacks a managed ID: %+v", hostname, policy)
		}
		live = append(live, record)
	}
	ledger, err := p.openLedger(r.siteID)
	if err != nil {
		t.Fatalf("opening policy ID file: %v", err)
	}
	entries, err := ledger.Load(ctx)
	if err != nil {
		t.Fatalf("reading policy ID file: %v", err)
	}
	owned, err := p.PreviewOwnedMembers(ctx)
	if err != nil || len(live) != len(want) || len(entries) != len(want) || len(owned) != len(want) {
		t.Fatalf("%s: console=%d ID file=%d owned=%d (%v), want all %d", hostname, len(live), len(entries), len(owned), err, len(want))
	}
	matched := make([]provider.Record, 0, len(want))
	for _, expected := range want {
		i := slices.IndexFunc(live, func(record provider.Record) bool {
			return (expected.ProviderID == "" || expected.ProviderID == record.ProviderID) && provider.SameRecordMember(expected, record)
		})
		if i == -1 {
			t.Fatalf("console lacks member %+v", expected)
		}
		record := live[i]
		if slices.ContainsFunc(matched, func(candidate provider.Record) bool { return candidate.ProviderID == record.ProviderID }) {
			t.Fatalf("multiple members of %s use policy ID %s", hostname, record.ProviderID)
		}
		entry, found := idledger.Find(entries, record.ProviderID)
		if !found || !sameHostname(entry.Name, hostname) || !slices.ContainsFunc(owned, func(candidate provider.Record) bool {
			return record.ProviderID == candidate.ProviderID && sameHostname(record.Hostname, candidate.Hostname) && provider.SameRecordMember(record, candidate)
		}) {
			t.Fatalf("member %+v lacks a matching ID file entry or ownership claim", record)
		}
		matched = append(matched, record)
	}
	return matched
}
