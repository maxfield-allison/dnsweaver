package reconciler

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// A provider can have an exact old marker, duplicate old markers and a manual
// address in the same A set. Retrying a partially completed takeover must not
// turn the other addresses into owned answers.
func TestClaimUntaggedResumesWithAmbiguousAndManualSiblings(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			name := "mixed.example.com"
			exact := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			ambiguous := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300}
			manual := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.30", TTL: 600}
			oldExact := provider.MemberOwnershipRecord(name, exact.TTL, "", exact, nil)
			oldAmbiguous := provider.MemberOwnershipRecord(name, ambiguous.TTL, "", ambiguous, nil)
			newExact := provider.MemberOwnershipRecord(name, exact.TTL, claimTestOwner, exact, nil)

			seed := func() (*testMockProvider, *testMockSource) {
				dns := newTestMockProvider("dns")
				for _, record := range []provider.Record{exact, ambiguous, manual, oldExact, oldAmbiguous, oldAmbiguous} {
					dns.AddRecord(record)
				}
				src := newTestMockSource("native", *hintedA(name, exact.Target), *hintedA(name, ambiguous.Target), *hintedA(name, manual.Target))
				return dns, src
			}

			t.Run("without takeover", func(t *testing.T) {
				dns, src := seed()
				r := ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
				runClaimCycle(t, r)
				// Ordinary sharing can add both new markers. Without takeover,
				// the old markers and their answers survive withdrawal.
				newAmbiguous := provider.MemberOwnershipRecord(name, ambiguous.TTL, claimTestOwner, ambiguous, nil)
				assertClaimRecordCounts(t, r, exact, ambiguous, manual, oldExact, oldAmbiguous, oldAmbiguous, newExact, newAmbiguous)
				// Withdraw one member at a time so the bulk-delete breaker
				// doesn't hide what happens when another claim remains.
				src.hostnames = []source.Hostname{*hintedA(name, ambiguous.Target), *hintedA(name, manual.Target)}
				restarted := ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
				runClaimCycle(t, restarted)
				assertClaimRecordCounts(t, restarted, exact, ambiguous, manual, oldExact, oldAmbiguous, oldAmbiguous, newAmbiguous)

				src.hostnames = nil
				runClaimCycle(t, restarted)
				assertClaimRecordCounts(t, restarted, exact, ambiguous, manual, oldExact, oldAmbiguous, oldAmbiguous)
			})

			t.Run("explicit takeover", func(t *testing.T) {
				dns, src := seed()
				// Store the new claim but leave the old exact marker in place.
				dns.deleteFn = func(_ context.Context, record provider.Record) error {
					if record.Hostname == oldExact.Hostname && record.Target == oldExact.Target {
						return errors.New("exact old TXT record could not be removed")
					}
					return nil
				}
				interrupted := takeoverReconciler(t, dns, src, storage)
				runClaimCycle(t, interrupted)
				assertClaimRecordCounts(t, interrupted, exact, ambiguous, manual, oldExact, oldAmbiguous, oldAmbiguous, newExact)

				dns.deleteFn = nil
				resumed := takeoverReconciler(t, dns, src, storage)
				runClaimCycle(t, resumed)
				assertClaimRecordCounts(t, resumed, exact, ambiguous, manual, oldAmbiguous, oldAmbiguous, newExact)
				summary := resumed.claimSummaries["dns"]
				if summary.claimed != 1 || summary.remaining != 1 || len(summary.details) != 1 || summary.details[0].Reason != claimMarkerAmbiguous {
					t.Fatalf("takeover summary = %+v, want one transfer and one ambiguous marker", summary)
				}

				src.hostnames = nil
				restarted := ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
				runClaimCycle(t, restarted)
				assertClaimRecordCounts(t, restarted, ambiguous, manual, oldAmbiguous, oldAmbiguous)
			})
		})
	}
}

func assertClaimRecordCounts(t *testing.T, r *Reconciler, want ...provider.Record) {
	t.Helper()
	type recordKey struct {
		name, target string
		typ          provider.RecordType
		ttl          int
	}
	count := func(records []provider.Record) map[recordKey]int {
		result := make(map[recordKey]int)
		for _, record := range records {
			result[recordKey{record.Hostname, record.Target, record.Type, record.TTL}]++
		}
		return result
	}
	got, expected := count(claimTestRecords(t, r)), count(want)
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("provider records = %v, want %v", got, expected)
	}
}
