package reconciler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func ownershipRepairHarness(t *testing.T) (*Reconciler, *testMockProvider, *provider.Registry) {
	t.Helper()
	s := newTestMockSource("native", source.Hostname{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "CNAME", Target: "target.example.com"}})
	r, backend, registry := liveSetHarness(t, setTestCapabilities(true, false), s, []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}})
	compact, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := registry.Get("dns")
	instance.Provider = compact
	backend.createFn = func(_ context.Context, record provider.Record) error {
		if provider.IsOwnershipStateRecord(record.Hostname) {
			return fmt.Errorf("%w: ownership changed while reading", provider.ErrOwnershipState)
		}
		return nil
	}
	first, err := r.Reconcile(context.Background())
	if err != nil || !first.HasErrors() || len(backend.GetCreatedDNSRecords()) != 1 || len(r.pendingMemberOwnership) != 1 {
		t.Fatalf("confirmed answer and failed publication must retain one repair: result=%+v err=%v", first, err)
	}
	backend.createFn = nil
	return r, backend, registry
}

func TestMemberOwnershipRepairAfterConfirmedCreate(t *testing.T) {
	r, backend, registry := ownershipRepairHarness(t)
	second, err := r.Reconcile(context.Background())
	if err != nil || second.HasErrors() || len(r.pendingMemberOwnership) != 0 {
		t.Fatalf("later reconciliation did not finish ownership: actions=%+v err=%v", second.Actions, err)
	}
	if len(backend.GetCreatedDNSRecords()) != 1 {
		t.Fatal("repair repeated the data write")
	}
	instance, _ := registry.Get("dns")
	owned, err := instance.RecoverOwnedHostnames(context.Background())
	if err != nil || len(owned) != 1 || owned[0].Hostname != "app.example.com" {
		t.Fatalf("repaired ownership was not durable: owned=%+v err=%v", owned, err)
	}
}

func TestMemberOwnershipRepairDoesNotSurviveRestart(t *testing.T) {
	r, backend, registry := ownershipRepairHarness(t)
	restarted := New(r.listers, r.sources, registry, WithConfig(r.config), WithLogger(quietLogger()))
	if _, err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	instance, _ := registry.Get("dns")
	owned, err := instance.RecoverOwnedHostnames(context.Background())
	if err != nil || len(owned) != 0 || len(backend.GetCreatedDNSRecords()) != 1 {
		t.Fatal("a restarted process adopted an unrelated unclaimed answer", err)
	}
}

func TestMemberOwnershipRepairPreservesForeignClaim(t *testing.T) {
	r, backend, registry := ownershipRepairHarness(t)
	foreign := provider.OwnershipRecord("app.example.com", 300, "offline-owner", nil)
	backend.AddRecord(foreign)
	result, err := r.Reconcile(context.Background())
	if err != nil || !result.HasErrors() || len(r.pendingMemberOwnership) != 1 {
		t.Fatalf("foreign ambiguous claim must block repair: actions=%+v err=%v", result.Actions, err)
	}
	instance, _ := registry.Get("dns")
	owned, err := instance.RecoverOwnedHostnames(context.Background())
	if err != nil || len(owned) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatal("repair acquired ownership or deleted a foreign record", err)
	}
}

func TestMemberOwnershipRepairRetainsFailureAndHandlesWithdrawal(t *testing.T) {
	r, backend, registry := ownershipRepairHarness(t)
	backend.createFn = func(_ context.Context, record provider.Record) error {
		if provider.IsOwnershipStateRecord(record.Hostname) {
			return fmt.Errorf("%w: ownership changed while reading", provider.ErrOwnershipState)
		}
		return nil
	}
	failed, err := r.Reconcile(context.Background())
	if err != nil || !failed.HasErrors() || len(r.pendingMemberOwnership) != 1 || len(backend.GetCreatedDNSRecords()) != 1 {
		t.Fatal("unresolved repair reported success or lost its intent", err)
	}
	backend.createFn = nil
	sourceMock, ok := r.sources.Get("native").(*testMockSource)
	if !ok {
		t.Fatal("fixture source missing")
	}
	sourceMock.hostnames = nil
	withdrawn, err := r.Reconcile(context.Background())
	if err != nil || withdrawn.HasErrors() || len(r.pendingMemberOwnership) != 0 {
		t.Fatalf("withdrawal did not finish repair and retire the answer: actions=%+v err=%v", withdrawn.Actions, err)
	}
	instance, _ := registry.Get("dns")
	owned, err := instance.RecoverOwnedHostnames(context.Background())
	if err != nil || len(owned) != 0 || len(withdrawn.Deleted()) != 1 {
		t.Fatal("withdrawal left an unclaimed answer or a live claim", err)
	}
}

func TestMemberOwnershipRepairPreservesDryRunAndChangedData(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			r, backend, registry := ownershipRepairHarness(t)
			before := len(backend.GetCreated())
			if changed {
				backend.records[0].Target = "operator.example.com"
			} else {
				r.SetDryRun(true)
			}
			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(backend.GetCreated()) != before || len(backend.GetDeleted()) != 0 {
				t.Fatal("repair changed dry-run or externally replaced data")
			}
			if changed {
				instance, _ := registry.Get("dns")
				owned, err := instance.RecoverOwnedHostnames(context.Background())
				if err != nil || len(owned) != 0 || len(r.pendingMemberOwnership) != 0 {
					t.Fatal("changed data retained local ownership authority", err)
				}
			} else if len(r.pendingMemberOwnership) != 1 {
				t.Fatal("dry-run discarded pending repair")
			}
		})
	}
}

func TestMemberOwnershipRepairDiscardsProofForDuplicatePhysicalRows(t *testing.T) {
	for _, mode := range []string{"complete", "incomplete discovery", "rejected name", "dry-run"} {
		t.Run(mode, func(t *testing.T) {
			r, backend, registry := ownershipRepairHarness(t)
			duplicate := backend.GetCreatedDNSRecords()[0]
			duplicate.ProviderID = "manual-row"
			backend.AddRecord(duplicate)
			creates := len(backend.GetCreated())
			listers := r.listers
			discovery, ok := r.sources.Get("native").(*testMockSource)
			if !ok {
				t.Fatal("fixture source missing")
			}
			claims := discovery.hostnames

			switch mode {
			case "incomplete discovery":
				incomplete := newTestMockWorkloadLister(workload.PlatformProxmox)
				incomplete.SetListError(workload.ErrIncompleteListing)
				r.listers = append(r.listers, incomplete)
			case "rejected name":
				discovery.hostnames = append(discovery.hostnames, *safetyClaim("A", "192.0.2.1"))
			case "dry-run":
				r.SetDryRun(true)
			}
			result := safetyReconcile(t, r)
			held := slices.ContainsFunc(result.Skipped(), func(action Action) bool {
				return action.Error == errAmbiguousPhysicalMember
			})
			if result.HasErrors() || !held || len(r.pendingMemberOwnership) != 0 ||
				len(backend.GetCreated()) != creates || len(backend.GetDeleted()) != 0 {
				t.Fatalf("ambiguous physical rows must discard repair authority without writing: %+v", result.Actions)
			}

			// The operator keeps the manual row when the next complete cycle
			// resumes. Its identity was not established by the original insert.
			backend.records = []provider.Record{duplicate}
			r.listers = listers
			discovery.hostnames = claims
			r.SetDryRun(false)
			safetyReconcile(t, r)
			instance, _ := registry.Get("dns")
			owned, err := instance.RecoverOwnedHostnames(t.Context())
			if err != nil || len(owned) != 0 || len(backend.GetCreated()) != creates || len(backend.GetDeleted()) != 0 {
				t.Fatalf("an isolated survivor must not gain stale ownership: owned=%+v err=%v", owned, err)
			}
		})
	}
}

func TestDeferredMemberOwnershipRepairDiscardsProofAfterObservedAbsence(t *testing.T) {
	r, backend, registry := ownershipRepairHarness(t)
	manual := backend.GetCreatedDNSRecords()[0]
	manual.ProviderID = "manual-row"
	creates := len(backend.GetCreated())
	backend.records = nil
	r.SetDryRun(true)
	safetyReconcile(t, r)
	if len(r.pendingMemberOwnership) != 0 {
		t.Fatal("healthy dry-run snapshot retained ownership proof for an absent answer")
	}

	backend.AddRecord(manual)
	r.SetDryRun(false)
	safetyReconcile(t, r)
	instance, _ := registry.Get("dns")
	owned, err := instance.RecoverOwnedHostnames(t.Context())
	if err != nil || len(owned) != 0 || len(backend.GetCreated()) != creates || len(backend.GetDeleted()) != 0 {
		t.Fatalf("a replacement answer must not gain stale ownership: owned=%+v err=%v", owned, err)
	}
}

func TestSingleHostnameEventObservesMemberOwnershipRepair(t *testing.T) {
	events := []struct {
		name                  string
		hostname              string
		wantSkipReason        string
		wantUnavailableReason string
		run                   func(*Reconciler, context.Context, string) (*Result, error)
	}{
		{
			name:           "reconcile known hostname",
			hostname:       "APP.Example.com",
			wantSkipReason: "known hostname requires full reconciliation",
			run:            (*Reconciler).ReconcileHostname,
		},
		{
			name:           "remove",
			hostname:       "APP.Example.com",
			wantSkipReason: "removal requires full reconciliation",
			run:            (*Reconciler).RemoveHostname,
		},
		{
			name:                  "reconcile other hostname",
			hostname:              "other.example.com",
			wantSkipReason:        errRecordAlreadyExists,
			wantUnavailableReason: "ownership storage migration held: could not verify ownership storage for this provider",
			run:                   (*Reconciler).ReconcileHostname,
		},
		{
			name:           "remove other hostname",
			hostname:       "other.example.com",
			wantSkipReason: "removal requires full reconciliation",
			run:            (*Reconciler).RemoveHostname,
		},
	}
	snapshots := []struct {
		name        string
		arrange     func(*testMockProvider, provider.Record)
		wantOwned   int
		unavailable bool
	}{
		{name: "duplicate", arrange: (*testMockProvider).AddRecord},
		{name: "absent", arrange: func(backend *testMockProvider, _ provider.Record) {
			backend.records = nil
		}},
		{name: "changed TTL", arrange: func(backend *testMockProvider, _ provider.Record) {
			backend.records[0].TTL++
		}},
		{name: "unchanged", wantOwned: 1},
		{name: "unavailable", wantOwned: 1, unavailable: true, arrange: func(backend *testMockProvider, _ provider.Record) {
			backend.listErr = errors.New("fixture snapshot unavailable")
		}},
	}
	for _, event := range events {
		t.Run(event.name, func(t *testing.T) {
			for _, snapshot := range snapshots {
				t.Run(snapshot.name, func(t *testing.T) {
					r, backend, registry := ownershipRepairHarness(t)
					manual := backend.GetCreatedDNSRecords()[0]
					manual.ProviderID = "manual-row"
					creates := len(backend.GetCreated())
					if snapshot.arrange != nil {
						snapshot.arrange(backend, manual)
					}
					otherHostname := event.hostname == "other.example.com"
					if otherHostname {
						backend.AddRecord(provider.Record{
							Hostname: event.hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
						})
					}

					result, err := event.run(r, t.Context(), event.hostname)
					wantReason := event.wantSkipReason
					if snapshot.unavailable && event.wantUnavailableReason != "" {
						wantReason = event.wantUnavailableReason
					}
					if err != nil || len(result.Actions) != 1 || result.Actions[0].Status != StatusSkipped ||
						result.Actions[0].Error != wantReason ||
						source.NormalizeHostname(result.Actions[0].Hostname) != source.NormalizeHostname(event.hostname) ||
						len(backend.GetCreated()) != creates || len(backend.GetDeleted()) != 0 {
						t.Fatalf("single-host event must only report its route and leave records intact: result=%+v err=%v", result, err)
					}
					if pending := len(r.pendingMemberOwnership); pending != snapshot.wantOwned {
						t.Errorf("pending repairs after event = %d, want %d", pending, snapshot.wantOwned)
					}

					// A healthy full cycle sees only the original answer for the
					// controls, or an indistinguishable manual answer otherwise.
					backend.listErr = nil
					if snapshot.wantOwned == 0 {
						backend.records = slices.DeleteFunc(backend.records, func(record provider.Record) bool {
							return record.Hostname == manual.Hostname
						})
						backend.AddRecord(manual)
					}
					full := safetyReconcile(t, r)
					instance, _ := registry.Get("dns")
					owned, err := instance.RecoverOwnedHostnames(t.Context())
					if err != nil || full.HasErrors() || len(owned) != snapshot.wantOwned || len(r.pendingMemberOwnership) != 0 {
						t.Errorf("full cycle recovered %d owners, want %d: actions=%+v err=%v", len(owned), snapshot.wantOwned, full.Actions, err)
					}
					if len(backend.GetCreatedDNSRecords()) != 1 || len(backend.GetDeleted()) != 0 ||
						snapshot.wantOwned == 0 && len(backend.GetCreated()) != creates {
						t.Error("full cycle wrote DNS data or wrote ownership without valid insertion proof")
					}
					if snapshot.wantOwned == 0 && !slices.ContainsFunc(backend.records, func(record provider.Record) bool {
						return record.Hostname == manual.Hostname && record.ProviderID == manual.ProviderID
					}) {
						t.Error("full cycle lost the manual answer")
					}
				})
			}
		})
	}
}

// After an in-place change with an unknown outcome, the record's ID tells this
// instance's record from one that another writer put in its place.
func TestUnconfirmedUpdateClaimsOnlyTheSameRecord(t *testing.T) {
	desired := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "target.example.com", TTL: 300}
	existing := desired
	existing.Target, existing.ProviderID = "old.example.com", "row-1"
	desired.ProviderID = "row-1"
	for _, tc := range []struct {
		name, target, id string
		ttl              int
		want             []string
	}{
		{"not applied", existing.Target, "row-1", 300, []string{"test-instance"}},
		{"applied", desired.Target, "row-1", 300, []string{"test-instance"}},
		{"applied and listed with a fixed TTL", desired.Target, "row-1", 1, []string{"test-instance"}},
		{"old content created again", existing.Target, "row-2", 300, nil},
		{"new content created by another writer", desired.Target, "row-2", 300, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, backend, registry := ownershipRepairHarness(t)
			instance, _ := registry.Get("dns")
			r.pendingMemberOwnership = nil
			live := existing
			live.Target, live.ProviderID, live.TTL = tc.target, tc.id, tc.ttl
			backend.records = []provider.Record{live}

			r.rememberUnconfirmedUpdate(instance, existing, desired, io.ErrUnexpectedEOF, "")
			if _, err := r.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}

			assertClaimOwners(t, r, tc.want...)
		})
	}
}

// A backend without row IDs is read back when the claim for a new record fails.
func TestRepairReadsBackARecordWithoutARowID(t *testing.T) {
	written := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "target.example.com", TTL: 300}
	for _, tc := range []struct {
		name      string
		listed    bool // at the read back
		id        string
		later     string
		listedTTL int
		laterTTL  int
		want      []string
	}{
		{"the same record", true, "content-1", "content-1", 1, 1, []string{"test-instance"}},
		{"other content since", true, "content-1", "content-2", 1, 1, nil},
		{"another TTL", true, "content-1", "content-1", 1, 600, nil},
		{"the read back failed", false, "", "content-1", 0, 300, []string{"test-instance"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, backend, registry := ownershipRepairHarness(t)
			instance, _ := registry.Get("dns")
			r.pendingMemberOwnership = nil
			live := written
			live.ProviderID, live.TTL = tc.id, tc.listedTTL
			backend.records = []provider.Record{live}
			if !tc.listed {
				backend.listErr = errors.New("unavailable")
			}

			r.rememberWrittenMember(t.Context(), instance, written, "")
			live.ProviderID, live.TTL = tc.later, tc.laterTTL
			backend.records, backend.listErr = []provider.Record{live}, nil
			if _, err := r.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}

			assertClaimOwners(t, r, tc.want...)
		})
	}
}
