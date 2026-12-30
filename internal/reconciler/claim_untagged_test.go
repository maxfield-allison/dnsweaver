package reconciler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

const claimTestHostname = "claim.example.com"
const claimTestOwner = "new-owner"

func TestClaimUntaggedLifecycle(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		for _, scenario := range []struct {
			name      string
			old, next *source.Hostname
		}{
			{"remove workload", hintedA(claimTestHostname, "192.0.2.10"), nil},
			{"change address", hintedA(claimTestHostname, "192.0.2.10"), hintedA(claimTestHostname, "192.0.2.20")},
			{"change CNAME", hintedCNAME(claimTestHostname, "old.example.net"), hintedCNAME(claimTestHostname, "new.example.net")},
		} {
			t.Run(storage+"/"+scenario.name, func(t *testing.T) {
				dns := newStateMockProvider("dns", false)
				src := newTestMockSource("native", *scenario.old)
				runClaimCycle(t, ownershipReconciler(t, dns, "", src, false, storage))
				r := takeoverReconciler(t, dns, src, storage)
				created, deleted := len(dns.GetCreatedDNSRecords()), len(dns.GetDeleted())
				runClaimCycle(t, r)
				assertClaimOwners(t, r, claimTestOwner)
				if len(dns.GetCreatedDNSRecords()) != created || len(dns.updated) != 0 {
					t.Fatal("takeover created or updated a DNS answer")
				}
				for _, record := range dns.GetDeleted()[deleted:] {
					if record.Hostname == claimTestHostname {
						t.Fatal("takeover deleted a DNS answer")
					}
				}

				// Restart with the opt-in off to prove the ordinary durable
				// ownership path handles removal and replacement.
				src.hostnames = nil
				if scenario.next != nil {
					src.hostnames = []source.Hostname{*scenario.next}
				}
				r = ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
				runClaimCycle(t, r)
				records := claimTestRecords(t, r)
				if scenario.next == nil {
					if len(records) != 0 {
						t.Fatalf("workload removal left records: %v", records)
					}
					return
				}
				assertClaimOwners(t, r, claimTestOwner)
				if len(records) != 2 || slices.ContainsFunc(records, func(record provider.Record) bool {
					return record.Hostname == claimTestHostname &&
						(record.Target == "192.0.2.10" || record.Target == "old.example.net")
				}) {
					t.Fatalf("replacement left unexpected records: %v", records)
				}
			})
		}
	}
}

func TestClaimUntaggedCNAMEWithoutCheckedUpdate(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			dns := newTestMockProvider("dns")
			src := newTestMockSource("native", *hintedCNAME(claimTestHostname, "old.example.net"))
			runClaimCycle(t, ownershipReconciler(t, dns, "", src, false, storage))
			r := takeoverReconciler(t, dns, src, storage)
			if r.providers.All()[0].CanConfirmCNAMEUpdate() {
				t.Fatal("fixture unexpectedly supports checked CNAME updates")
			}
			runClaimCycle(t, r)
			assertClaimOwners(t, r, claimTestOwner)
			src.hostnames = nil
			r.config.ClaimUntaggedRecords = false
			runClaimCycle(t, r)
			if records := claimTestRecords(t, r); len(records) != 0 {
				t.Fatalf("workload removal left records: %v", records)
			}
		})
	}
}

func TestClaimUntaggedDockerScope(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		for _, scenario := range []struct {
			name, wroteFrom, runsOn string
			compatibility           bool
			reason                  string
		}{
			{"same host", "host-a", "host-a", false, ""},
			{"another host", "host-b", "host-a", false, claimScopeUnverified},
			{"no recorded host", "", "host-a", false, claimScopeUnverified},
			{"recorded host, explicit mode", "host-b", "", false, claimScopeUnverified},
			{"compatibility mode", "host-a", "host-a", true, claimCompatibilityMode},
		} {
			t.Run(storage+"/"+scenario.name, func(t *testing.T) {
				dns := newTestMockProvider("dns")
				src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
				seed := ownershipReconciler(t, dns, "", src, false, storage)
				seed.dockerScope = scenario.wroteFrom
				runClaimCycle(t, seed)
				before := claimTestRecords(t, seed)

				r := takeoverReconciler(t, dns, src, storage)
				r.dockerScope, r.dockerLegacyAuto = scenario.runsOn, scenario.compatibility
				// A workload without a label map cannot prove its Docker ownership.
				r.listers[0].(*testMockWorkloadLister).workloads[0].Labels = map[string]string{}
				runClaimCycle(t, r)
				if scenario.reason == "" {
					assertClaimOwners(t, r, claimTestOwner)
					return
				}
				after := claimTestRecords(t, r)
				for _, record := range before {
					if !slices.ContainsFunc(after, func(kept provider.Record) bool {
						return kept.Hostname == record.Hostname && kept.Target == record.Target
					}) {
						t.Fatalf("takeover removed %s %s", record.Hostname, record.Target)
					}
				}
				if got := r.claimSummaries["dns"]; len(got.details) != 1 || got.details[0].Reason != scenario.reason {
					t.Fatalf("unexpected takeover summary: %+v", got)
				}
			})
		}
	}
}

func TestClaimUntaggedMarkerStoredInBothLayouts(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			dns := newTestMockProvider("dns")
			src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
			seed := ownershipReconciler(t, dns, "", src, false, "compact")
			runClaimCycle(t, seed)
			for _, record := range claimTestRecords(t, seed) {
				if provider.IsOwnershipRecord(record.Hostname) {
					dns.AddRecord(record)
				}
			}
			r := takeoverReconciler(t, dns, src, storage)
			assertClaimOwners(t, r, "", "")
			runClaimCycle(t, r)
			assertClaimOwners(t, r, claimTestOwner)
			src.hostnames = nil
			r.config.ClaimUntaggedRecords = false
			runClaimCycle(t, r)
			if records := claimTestRecords(t, r); len(records) != 0 {
				t.Fatalf("workload removal left records: %v", records)
			}
		})
	}
}

func TestClaimUntaggedLeavesDuplicateStoredMarkers(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/dry run %t", storage, dryRun), func(t *testing.T) {
				dns := newTestMockProvider("dns")
				src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
				member := provider.Record{Hostname: claimTestHostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
				marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil)
				for _, record := range []provider.Record{member, marker, marker} {
					dns.AddRecord(record)
				}
				r := takeoverReconciler(t, dns, src, storage)
				r.SetDryRun(dryRun)
				runClaimCycle(t, r)
				if deleted := dns.GetDeleted(); len(deleted) != 0 {
					t.Fatalf("takeover removed duplicate markers: %v", deleted)
				}
				if got := r.claimSummaries["dns"]; got.planned != 0 || len(got.details) != 1 || got.details[0].Reason != claimMarkerAmbiguous {
					t.Fatalf("unexpected takeover summary: %+v", got)
				}
			})
		}
	}
}

// partialCatalogDNS keeps its own hostname list and cannot add one of the names.
type partialCatalogDNS struct{ *testMockProvider }

func (partialCatalogDNS) RestoreLegacyDiscovery(_ context.Context, markers []provider.Record) error {
	for _, marker := range markers {
		if marker.Hostname == provider.OwnershipRecordName(claimTestHostname) {
			return errors.New("catalog update refused")
		}
	}
	return nil
}

func TestClaimUntaggedResumesOtherNamesWhenOneCannotBeCataloged(t *testing.T) {
	dns := newTestMockProvider("dns")
	src := newTestMockSource("native")
	for _, name := range []string{claimTestHostname, "other.example.com"} {
		member := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		src.hostnames = append(src.hostnames, *hintedA(member.Hostname, member.Target))
		dns.AddRecord(member)
		dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil))
		dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, member.TTL, claimTestOwner, member, nil))
	}
	r := takeoverReconciler(t, partialCatalogDNS{dns}, src, "legacy")
	runClaimCycle(t, r)
	assertClaimOwners(t, r, "", claimTestOwner, claimTestOwner)
	summary := r.claimSummaries["dns"]
	if summary.claimed != 1 || len(summary.details) != 1 || summary.details[0].Hostname != claimTestHostname ||
		summary.details[0].Reason != "restoring legacy discovery: catalog update refused" {
		t.Fatalf("unexpected takeover summary: %+v", summary)
	}
}

type countingClaimDNS struct {
	*testMockProvider
	listings int
}

func (d *countingClaimDNS) List(ctx context.Context) ([]provider.Record, error) {
	d.listings++
	return d.testMockProvider.List(ctx)
}

func TestClaimUntaggedSeparateListingsDoNotGrow(t *testing.T) {
	for _, storage := range []string{"native", "legacy"} {
		t.Run(storage, func(t *testing.T) {
			one := countClaimListings(t, storage, 1)
			many := countClaimListings(t, storage, 25)
			if many != one {
				t.Fatalf("zone listings grew with marker count: one marker = %d, 25 markers = %d", one, many)
			}
		})
	}
}

func TestClaimUntaggedSeparateContinuesWhenOneMarkerCannotBeConfirmed(t *testing.T) {
	dns := newTestMockProvider("dns")
	src := newTestMockSource("native")
	for _, name := range []string{claimTestHostname, "other.example.com"} {
		member := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		src.hostnames = append(src.hostnames, *hintedA(member.Hostname, member.Target))
		dns.AddRecord(member)
		dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil))
	}
	r := takeoverReconciler(t, selectiveUnconfirmedClaimDNS{dns}, src, "legacy")
	runClaimCycle(t, r)
	assertClaimOwners(t, r, "", claimTestOwner)
	summary := r.claimSummaries["dns"]
	if len(summary.details) != 1 || summary.details[0].Hostname != claimTestHostname ||
		summary.details[0].Reason != "new marker could not be confirmed" || summary.claimed != 1 {
		t.Fatalf("unexpected takeover summary: %+v", summary)
	}
}

type selectiveUnconfirmedClaimDNS struct{ *testMockProvider }

func (d selectiveUnconfirmedClaimDNS) Create(ctx context.Context, record provider.Record) error {
	if record.Hostname == provider.OwnershipRecordName(claimTestHostname) && provider.MatchesOwnership(record.Target, claimTestOwner) {
		return nil
	}
	return d.testMockProvider.Create(ctx, record)
}

func countClaimListings(t *testing.T, storage string, count int) int {
	t.Helper()
	dns := &countingClaimDNS{testMockProvider: newTestMockProvider("dns")}
	src := newTestMockSource("native")
	for i := range count {
		member := provider.Record{Hostname: fmt.Sprintf("claim-%d.example.com", i), Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		src.hostnames = append(src.hostnames, *hintedA(member.Hostname, member.Target))
		dns.AddRecord(member)
		dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil))
	}
	r := takeoverReconciler(t, dns, src, storage)
	runClaimCycle(t, r)
	listings := dns.listings
	want := make([]string, count)
	for i := range want {
		want[i] = claimTestOwner
	}
	assertClaimOwners(t, r, want...)
	return listings
}

func TestClaimUntaggedLeavesIneligibleMarkers(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		for _, name := range []string{"foreign", "malformed", "hostname-wide", "workload gone", "answer missing", "dry run", "incomplete", "conflict", "additive", "unreadable", "setting off"} {
			t.Run(storage+"/"+name, func(t *testing.T) {
				member := provider.Record{Hostname: claimTestHostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
				dns := newTestMockProvider("dns")
				src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
				r := takeoverReconciler(t, dns, src, storage)
				inst := r.providers.All()[0]
				marker := provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil)
				switch name {
				case "foreign":
					marker = provider.MemberOwnershipRecord(member.Hostname, 300, "other-owner", member, nil)
				case "malformed":
					marker.Target += ",instance="
				case "hostname-wide":
					marker = provider.OwnershipRecord(member.Hostname, 300, "", nil)
				case "workload gone":
					src.hostnames = nil
				case "dry run":
					r.SetDryRun(true)
				case "incomplete":
					r.listers[0].(*testMockWorkloadLister).SetListError(workload.ErrIncompleteListing)
				case "conflict":
					src.hostnames = append(src.hostnames, *hintedCNAME(member.Hostname, "other.example.net"))
				case "additive":
					inst.Mode = provider.ModeAdditive
				case "unreadable":
					dns.listErr = errors.New("inventory unavailable")
				case "setting off":
					r = ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
				}
				if name != "answer missing" {
					dns.AddRecord(member)
				}
				dns.AddRecord(marker)
				_, err := r.Reconcile(t.Context())
				if (err != nil) != (name == "unreadable") {
					t.Fatalf("unexpected reconcile error: %v", err)
				}
				dns.listErr = nil
				if !slices.ContainsFunc(claimTestRecords(t, r), func(record provider.Record) bool {
					return record.Hostname == marker.Hostname && record.Target == marker.Target
				}) {
					t.Fatalf("marker was removed: %s", marker.Target)
				}
			})
		}
	}
}

func TestClaimUntaggedDryRunLogsBoundedPreviewOnce(t *testing.T) {
	dns := newTestMockProvider("dns")
	src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
	r := takeoverReconciler(t, dns, src, "legacy")
	member := provider.Record{Hostname: claimTestHostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	dns.AddRecord(member)
	dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil))
	for i := range claimSummaryLimit {
		member.Hostname = fmt.Sprintf("unused-%d.example.com", i)
		dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil))
	}

	var log bytes.Buffer
	r.logger = slog.New(slog.NewJSONHandler(&log, nil))
	r.SetDryRun(true)
	runClaimCycle(t, r)
	runClaimCycle(t, r)
	for _, want := range []string{
		`"msg":"untagged ownership marker takeover preview"`,
		`"hostname":"claim.example.com","type":"A","reason":"would take over"`,
		`"omitted":1`,
		`"remaining":13`,
	} {
		if bytes.Count(log.Bytes(), []byte(want)) != 1 {
			t.Errorf("expected one %s in log: %s", want, &log)
		}
	}
	if len(dns.GetCreated()) != 0 || len(dns.GetDeleted()) != 0 {
		t.Fatal("dry run mutated DNS")
	}
}

func TestClaimUntaggedResumesAfterRetirementFails(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			dns := newTestMockProvider("dns")
			src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
			runClaimCycle(t, ownershipReconciler(t, dns, "", src, false, storage))
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if provider.MatchesOwnership(record.Target, "") {
					return errors.New("older marker deletion failed")
				}
				return nil
			}
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if manifest, err := provider.DecodeOwnershipManifest(record.Target); err == nil && manifest.Owner == "" {
					return errors.New("older marker publication failed")
				}
				return nil
			}
			r := takeoverReconciler(t, dns, src, storage)
			runClaimCycle(t, r)
			assertClaimOwners(t, r, "", claimTestOwner)

			dns.createFn, dns.deleteFn = nil, nil
			r = takeoverReconciler(t, dns, src, storage)
			runClaimCycle(t, r)
			assertClaimOwners(t, r, claimTestOwner)
		})
	}
}

type unconfirmedClaimDNS struct {
	*testMockProvider
}

func (d unconfirmedClaimDNS) Create(ctx context.Context, record provider.Record) error {
	manifest, err := provider.DecodeOwnershipManifest(record.Target)
	if provider.MatchesOwnership(record.Target, claimTestOwner) || err == nil && manifest.Owner == claimTestOwner {
		return nil
	}
	return d.testMockProvider.Create(ctx, record)
}

func TestClaimUntaggedKeepsOldMarkerWhenPublicationIsUnconfirmed(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			dns := newTestMockProvider("dns")
			src := newTestMockSource("native", *hintedA(claimTestHostname, "192.0.2.10"))
			runClaimCycle(t, ownershipReconciler(t, dns, "", src, false, storage))
			r := takeoverReconciler(t, unconfirmedClaimDNS{dns}, src, storage)
			runClaimCycle(t, r)
			assertClaimOwners(t, r, "")
		})
	}
}

func takeoverReconciler(t *testing.T, dns provider.Provider, src *testMockSource, storage string) *Reconciler {
	t.Helper()
	r := ownershipReconciler(t, dns, claimTestOwner, src, false, storage)
	r.config.ClaimUntaggedRecords = true
	return r
}

func runClaimCycle(t *testing.T, r *Reconciler) {
	t.Helper()
	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func claimTestRecords(t *testing.T, r *Reconciler) []provider.Record {
	t.Helper()
	records, err := r.providers.All()[0].Provider.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func assertClaimOwners(t *testing.T, r *Reconciler, want ...string) {
	t.Helper()
	var owners []string
	for _, record := range claimTestRecords(t, r) {
		if owned, owner, member, _ := provider.ParseMemberOwnershipValue(record.Target); owned && member != nil {
			owners = append(owners, owner)
		}
	}
	slices.Sort(owners)
	if !slices.Equal(owners, want) {
		t.Fatalf("marker owners = %q, want %q", owners, want)
	}
}

// Removing the untagged marker after the inventory withdraws the evidence for
// the answer. Another instance taking it over does the same.
func TestClaimUntaggedLeavesAnswerWhenMarkerIsWithdrawn(t *testing.T) {
	for _, storage := range []string{"native", "legacy", "compact"} {
		for _, rowIDs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, row IDs=%t", storage, rowIDs), func(t *testing.T) {
				dns, backend, member, untagged := takeoverZone(rowIDs)
				dns.createFn = func(context.Context, provider.Record) error {
					dns.drop(untagged)
					return nil
				}
				src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
				r := takeoverReconciler(t, backend, src, storage)

				runClaimCycle(t, r)

				if !rowIDs || storage == "compact" {
					// Another process with the same ID can have written an identical
					// marker first. Without an ID, the write does not tell.
					assertDisputed(t, r, src, member)
					return
				}
				assertClaimOwners(t, r)
				summary := r.claimSummaries["dns"]
				if summary.claimed != 0 || len(summary.details) != 1 || summary.details[0].Reason != claimMarkerWithdrawn {
					t.Fatalf("unexpected takeover summary: %+v", summary)
				}
			})
		}
	}
}

// takeoverZone returns a zone that holds the answer and its untagged marker. The
// backend is the zone itself, or the zone without row IDs.
func takeoverZone(rowIDs bool) (dns *rowDNS, backend provider.Provider, member, untagged provider.Record) {
	member = provider.Record{Hostname: claimTestHostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	untagged = provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil)
	dns = newRowDNS(member, untagged)
	if rowIDs {
		return dns, dns, member, untagged
	}
	return dns, contentDNS{dns}, member, untagged
}

// assertDisputed checks that the new marker stays, that the operator is told
// what to do, and that nothing at the name changes meanwhile.
func assertDisputed(t *testing.T, r *Reconciler, src *testMockSource, member provider.Record) {
	t.Helper()
	assertClaimOwners(t, r, claimTestOwner)
	if got := r.claimSummaries["dns"]; got.claimed != 0 || len(got.details) != 1 || got.details[0].Reason != claimMarkerDisputed {
		t.Fatalf("summary = %+v; want %q", got, claimMarkerDisputed)
	}
	src.hostnames = nil
	runClaimCycle(t, r)
	if records := claimTestRecords(t, r); countRecordMembers(records, member) != 1 {
		t.Fatalf("records = %+v; want the answer kept", records)
	}
}

func TestClaimUntaggedRetriesRemovingAMarkerWithoutEvidence(t *testing.T) {
	for _, storage := range []string{"native", "legacy"} {
		for _, rowIDs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, row IDs=%t", storage, rowIDs), func(t *testing.T) {
				dns, backend, member, untagged := takeoverZone(rowIDs)
				dns.createFn = func(context.Context, provider.Record) error {
					dns.drop(untagged)
					return nil
				}
				dns.deleteFn = func(context.Context, provider.Record) error { return errors.New("unavailable") }
				src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
				r := takeoverReconciler(t, backend, src, storage)

				runClaimCycle(t, r)
				assertClaimOwners(t, r, claimTestOwner)
				runClaimCycle(t, r)
				assertClaimOwners(t, r, claimTestOwner)
				dns.createFn, dns.deleteFn = nil, nil
				runClaimCycle(t, r)

				if !rowIDs {
					// This process wrote the marker, but nothing shows that the
					// one listed now is still the same.
					assertDisputed(t, r, src, member)
					return
				}
				assertClaimOwners(t, r)
				if records := claimTestRecords(t, r); countRecordMembers(records, member) != 1 {
					t.Fatalf("records = %+v; want the answer kept", records)
				}
			})
		}
	}
}

// The new marker is written, and then nothing can be read. Whether the untagged
// marker was still there decides later what the new one is worth.
func TestClaimUntaggedChecksAnUnconfirmedMarkerLater(t *testing.T) {
	for _, storage := range []string{"native", "legacy", "compact"} {
		for _, rowIDs := range []bool{false, true} {
			for _, meanwhile := range []string{"nothing", "withdrawn", "withdrawn and replaced"} {
				t.Run(fmt.Sprintf("%s, row IDs=%t, %s", storage, rowIDs, meanwhile), func(t *testing.T) {
					dns, backend, member, untagged := takeoverZone(rowIDs)
					src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
					r := takeoverReconciler(t, backend, src, storage)
					dns.createFn = func(context.Context, provider.Record) error {
						dns.listErr = errors.New("unavailable")
						return nil
					}
					runClaimCycle(t, r)
					dns.createFn, dns.listErr = nil, nil
					if meanwhile != "nothing" {
						dns.drop(untagged)
					}
					if meanwhile == "withdrawn and replaced" {
						// Another process with the same ID claims the answer.
						dns.recreate(provider.MemberOwnershipRecord(member.Hostname, member.TTL, claimTestOwner, member, nil))
					}

					runClaimCycle(t, r)
					if meanwhile == "nothing" || rowIDs && storage != "compact" {
						runClaimCycle(t, r)
					}

					switch {
					case meanwhile == "nothing":
						assertClaimOwners(t, r, claimTestOwner)
					case meanwhile == "withdrawn" && storage == "compact":
						// The page was stored but never published.
						assertClaimOwners(t, r)
					case !rowIDs || storage == "compact":
						assertDisputed(t, r, src, member)
					case meanwhile == "withdrawn":
						assertClaimOwners(t, r)
					default:
						assertClaimOwners(t, r, claimTestOwner)
					}
					if records := claimTestRecords(t, r); countRecordMembers(records, member) != 1 {
						t.Fatalf("records = %+v; want the answer kept", records)
					}
				})
			}
		}
	}
}

// The new marker is stored and the reply is lost, after somebody removed the
// untagged one. The marker alone must not become the right to delete the answer.
func TestClaimUntaggedDoubtsAMarkerWhoseReplyWasLost(t *testing.T) {
	for _, storage := range []string{"native", "legacy"} {
		for _, rowIDs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, row IDs=%t", storage, rowIDs), func(t *testing.T) {
				dns, backend, member, untagged := takeoverZone(rowIDs)
				src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
				r := takeoverReconciler(t, backend, src, storage)
				dns.createFn = func(_ context.Context, record provider.Record) error {
					dns.drop(untagged)
					dns.records = append(dns.records, record)
					return io.ErrUnexpectedEOF
				}
				runClaimCycle(t, r)
				dns.createFn = nil

				runClaimCycle(t, r)

				assertDisputed(t, r, src, member)
			})
		}
	}
}

func TestClaimUntaggedForgetsAMarkerThatIsGone(t *testing.T) {
	dns := newTestMockProvider("dns")
	member := provider.Record{Hostname: claimTestHostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	r := takeoverReconciler(t, dns, newTestMockSource("native", *hintedA(member.Hostname, member.Target)), "native")
	tagged := provider.MemberOwnershipRecord(member.Hostname, member.TTL, claimTestOwner, member, nil)
	untagged := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil)
	dns.AddRecord(member)
	// The removal worked, but its reply was lost.
	r.rememberStrayTag("dns", strayTag{tagged, untagged})
	runClaimCycle(t, r)

	dns.AddRecord(tagged)
	runClaimCycle(t, r)

	assertClaimOwners(t, r, claimTestOwner)
}

// One marker of the name can stand for another value than the server holds. The
// markers beside it then stay as they are too.
func TestClaimUntaggedLeavesANameWithAnUnverifiedText(t *testing.T) {
	text, green := rowText(`a\b`), rowText("green")
	var stored []provider.Record
	for _, member := range []provider.Record{text, green} {
		stored = append(stored, member, provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil))
	}
	dns := newRowDNS(stored...)
	src := newTestMockSource("native", routedTo("dns", green), routedTo("dns", text))
	r := takeoverReconciler(t, unverifiedDNS{contentDNS{dns}}, src, "native")
	runClaimCycle(t, r)
	safetyRecords(t, dns.testMockProvider, stored...)
}

// The set waits for a value that is refused, so its markers wait too.
func TestClaimUntaggedLeavesANameWithARefusedText(t *testing.T) {
	green := rowText("green")
	stored := []provider.Record{green, provider.MemberOwnershipRecord(green.Hostname, green.TTL, "", green, nil)}
	dns := newRowDNS(stored...)
	src := newTestMockSource("native", routedTo("dns", green), routedTo("dns", rowText(`a\b`)))
	r := takeoverReconciler(t, unverifiedDNS{contentDNS{dns}}, src, "native")
	runClaimCycle(t, r)
	safetyRecords(t, dns.testMockProvider, stored...)
}
