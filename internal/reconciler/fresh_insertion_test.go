package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

// A configured backend can offer insertion reporting for only some types.
type insertionTestBackend struct {
	*testMockProvider
	canConfirm bool
	missing    bool
	outcome    error
	attempts   int
}

func (p *insertionTestBackend) CanConfirmInsertionFor(typ provider.RecordType) bool {
	return p.canConfirm && typ == provider.RecordTypeA
}

func (p *insertionTestBackend) List(ctx context.Context) ([]provider.Record, error) {
	if p.missing {
		return nil, nil
	}
	return p.testMockProvider.List(ctx)
}

func (p *insertionTestBackend) CreateWithOutcome(ctx context.Context, member provider.Record) (bool, error) {
	p.attempts++
	if p.outcome != nil {
		return false, p.outcome
	}
	records, err := p.testMockProvider.List(ctx)
	if err != nil || recordMemberPresent(records, member) {
		return false, err
	}
	return p.testMockProvider.CreateWithOutcome(ctx, member)
}

func TestFreshInsertionRequiresConfirmationInEverySourceScope(t *testing.T) {
	for _, scope := range []string{"non-Docker", "Docker standalone"} {
		for _, tc := range []struct {
			name           string
			canConfirm     bool
			existingManual bool
			outcome        error
			wantAttempts   int
			wantNewClaim   bool
		}{
			{name: "backend declined before writing", existingManual: true},
			{name: "already present after discovery miss", canConfirm: true, existingManual: true, wantAttempts: 1},
			{name: "ambiguous acknowledgement", canConfirm: true, existingManual: true, outcome: context.DeadlineExceeded, wantAttempts: 1},
			{name: "confirmed insertion", canConfirm: true, wantAttempts: 1, wantNewClaim: true},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				const hostname, target = "app.example.com", "192.0.2.10"
				src := newTestMockSource("native", *hintedA(hostname, target))
				base, store, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
				inst, _ := reg.Get("dns")
				backend := &insertionTestBackend{testMockProvider: store, canConfirm: tc.canConfirm, missing: true, outcome: tc.outcome}
				inst.Provider = backend
				member := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: target, TTL: 300}
				if tc.existingManual {
					store.AddRecord(member)
				}
				platform := workload.PlatformStatic
				if scope == "Docker standalone" {
					platform = workload.PlatformDocker
				}
				lister := newTestMockWorkloadLister(platform)
				lister.AddWorkload("app", nil)
				listers := []workload.Lister{lister}
				process := New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
				result, err := process.Reconcile(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if backend.attempts != tc.wantAttempts {
					t.Fatalf("insertion attempts = %d, want %d", backend.attempts, tc.wantAttempts)
				}
				if tc.wantNewClaim {
					if len(result.Created()) != 1 || len(store.GetCreatedOwnershipRecords()) != 1 {
						t.Fatalf("expected one confirmed create and one claim: %+v", result.Actions)
					}
					return
				}
				if len(store.GetCreated()) != 0 || len(store.GetDeleted()) != 0 {
					t.Fatalf("unconfirmed reconciliation changed the stored records: %+v", result.Actions)
				}
				backend.missing = false
				src.hostnames = nil
				restarted := New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
				if _, err := restarted.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				records, err := store.List(t.Context())
				if err != nil || len(store.GetDeleted()) != 0 || !recordMemberPresent(records, member) {
					t.Fatalf("withdrawal removed the manual record: %+v, %v", records, err)
				}
			})
		}
	}
}

func TestUnsupportedRecordTypeKeepsConflictingAnswer(t *testing.T) {
	const hostname = "app.example.com"
	want := hintedA(hostname, "192.0.2.10")
	want.RecordHints.Type = string(provider.RecordTypeCNAME)
	want.RecordHints.Target = "new.example.com"
	src := newTestMockSource("native", *want)
	r, store, reg := liveSetHarness(t, setTestCapabilities(true, false), src, []workload.Workload{
		{ID: "app", Name: "app", Platform: workload.PlatformDocker},
	})
	inst, _ := reg.Get("dns")
	backend := &insertionTestBackend{testMockProvider: store, canConfirm: true}
	inst.Provider = backend
	old := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	store.AddRecord(old)
	store.AddRecord(provider.MemberOwnershipRecord(hostname, 300, "test-instance", old, nil))

	result, err := r.Reconcile(t.Context())
	if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != provider.ErrInsertionUnsupported.Error() {
		t.Fatalf("expected unsupported CNAME to hold a replaceable conflict: %+v, %v", result, err)
	}
	if backend.attempts != 0 || len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
		t.Fatal("an unsupported replacement reached a write")
	}
}

func TestConfirmedCreateNeverFallsBackToLegacyCreate(t *testing.T) {
	store := newTestMockProvider("dns")
	backend := &insertionTestBackend{testMockProvider: store}
	inst := &provider.ProviderInstance{Provider: backend}
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	inserted, err := inst.CreateMember(t.Context(), member, true)
	if inserted || !errors.Is(err, provider.ErrInsertionUnsupported) || backend.attempts != 0 || len(store.GetCreated()) != 0 {
		t.Fatalf("confirmation request reached an unqualified backend: %v, %v", inserted, err)
	}
}

func TestGenericWebhookOnlyRepairsTTLOfOwnedExactAddress(t *testing.T) {
	const hostname, owner, foreignOwner = "app.example.com", "test-instance", "another-instance"
	const foreignClaimReason = "ownership state is unavailable or ambiguous: foreign claim covers the DNS member"
	for _, tc := range []struct {
		name          string
		recordType    provider.RecordType
		desired       string
		existing      string
		listedName    string
		owners        []string
		legacyOwner   string
		foreignType   provider.RecordType
		foreignTarget string
		ttl           int
		wantUpdates   int
		wantSkip      string
	}{
		{name: "owned A with explicit zero TTL and a differently spelled hostname", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", listedName: "App.Example.com.", owners: []string{owner}, wantUpdates: 1},
		{name: "owned AAAA", recordType: provider.RecordTypeAAAA, desired: "2001:db8::10", existing: "2001:0db8:0:0:0:0:0:10", ttl: 60, owners: []string{owner}, wantUpdates: 1},
		{name: "empty inventory", recordType: provider.RecordTypeA, desired: "192.0.2.10", wantSkip: provider.ErrInsertionUnsupported.Error()},
		{name: "foreign claim", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", owners: []string{foreignOwner}, wantSkip: errRecordAlreadyExists},
		{name: "competing claims", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", owners: []string{owner, foreignOwner}, wantSkip: foreignClaimReason},
		{name: "competing legacy claim", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", owners: []string{owner}, legacyOwner: foreignOwner, wantSkip: foreignClaimReason},
		{name: "foreign CNAME claim", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", owners: []string{owner}, foreignType: provider.RecordTypeCNAME, foreignTarget: "alias.example.com", wantSkip: foreignClaimReason},
		{name: "foreign claim for a different address", recordType: provider.RecordTypeA, desired: "192.0.2.10", existing: "192.0.2.10", owners: []string{owner}, foreignType: provider.RecordTypeA, foreignTarget: "192.0.2.11", wantUpdates: 1},
		{name: "different address", recordType: provider.RecordTypeA, desired: "192.0.2.11", existing: "192.0.2.10", owners: []string{owner}, wantSkip: provider.ErrInsertionUnsupported.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := hintedA(hostname, tc.desired)
			claim.RecordHints.Type = string(tc.recordType)
			src := newTestMockSource("native", *claim)
			base, _, registry := liveSetHarness(t, setTestCapabilities(true, true), src, nil)
			lister := newTestMockWorkloadLister(workload.PlatformStatic)
			lister.AddWorkload("app", nil)
			reconciler := New([]workload.Lister{lister}, base.sources, registry, WithConfig(base.config), WithLogger(quietLogger()))

			var writes atomic.Int32
			receiver := example.NewHandler("", "")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					writes.Add(1)
				}
				receiver.ServeHTTP(w, req)
			}))
			t.Cleanup(server.Close)
			backend, err := webhook.New("dns", &webhook.Config{URL: server.URL, Timeout: time.Second}, webhook.WithProviderLogger(quietLogger()))
			if err != nil {
				t.Fatal(err)
			}
			inst, _ := registry.Get("dns")
			inst.Provider = backend
			listedName := tc.listedName
			if listedName == "" {
				listedName = hostname
			}
			existing := provider.Record{Hostname: listedName, Type: tc.recordType, Target: tc.existing, TTL: tc.ttl}
			if tc.existing != "" {
				if err := backend.Create(t.Context(), existing); err != nil {
					t.Fatal(err)
				}
				claimedMember := existing
				if tc.wantUpdates > 0 {
					claimedMember.Target = tc.desired
				}
				for _, claimOwner := range tc.owners {
					marker := provider.MemberOwnershipRecord(hostname, 300, claimOwner, claimedMember, nil)
					if err := backend.Create(t.Context(), marker); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.legacyOwner != "" {
				marker := provider.OwnershipRecord(hostname, 300, tc.legacyOwner, nil)
				if err := backend.Create(t.Context(), marker); err != nil {
					t.Fatal(err)
				}
			}
			wantRecordCount := 2
			if tc.foreignType != "" {
				foreign := provider.Record{Hostname: hostname, Type: tc.foreignType, Target: tc.foreignTarget}
				marker := provider.MemberOwnershipRecord(hostname, 300, foreignOwner, foreign, nil)
				if err := backend.Create(t.Context(), marker); err != nil {
					t.Fatal(err)
				}
				wantRecordCount++
			}
			writes.Store(0)

			result, err := reconciler.Reconcile(t.Context())
			if err != nil || result.FailedCount() != 0 || result.UpdatedCount() != tc.wantUpdates {
				t.Fatalf("reconcile = %+v, %v, want %d updates and no failures", result, err, tc.wantUpdates)
			}
			if got := int(writes.Load()); got != tc.wantUpdates {
				t.Fatalf("webhook writes = %d, want %d", got, tc.wantUpdates)
			}
			if tc.wantSkip != "" {
				skipped := result.Skipped()
				if len(skipped) != 1 || skipped[0].Error != tc.wantSkip {
					t.Fatalf("skips = %+v, want one with reason %q", skipped, tc.wantSkip)
				}
				return
			}

			records, err := backend.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(records) != wantRecordCount {
				t.Fatalf("webhook returned %d records, want %d", len(records), wantRecordCount)
			}
			if !slices.ContainsFunc(records, func(record provider.Record) bool {
				return record.Hostname == listedName && record.Type == tc.recordType && record.Target == tc.existing && record.TTL == 300
			}) {
				t.Fatalf("records after update = %+v, want original address with TTL 300", records)
			}
			replayed, err := reconciler.Reconcile(t.Context())
			if err != nil || replayed.FailedCount() != 0 || replayed.UpdatedCount() != 0 || writes.Load() != 1 {
				t.Fatalf("replay = %+v, %v, writes = %d, want no new writes", replayed, err, writes.Load())
			}
		})
	}
}

func TestGenericWebhookDoesNotRepairUnknownTTL(t *testing.T) {
	const hostname, target = "app.example.com", "192.0.2.10"
	address := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: target}
	marker := provider.MemberOwnershipRecord(hostname, 300, "test-instance", address, nil)
	markerJSON, err := json.Marshal(webhook.RecordResponse{
		Hostname: marker.Hostname, Type: string(marker.Type), Value: marker.Target, TTL: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, ttlField string }{
		{name: "omitted"},
		{name: "null", ttlField: `,"ttl":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`[{"hostname":%q,"type":"A","value":%q%s},%s]`, hostname, target, tc.ttlField, markerJSON)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != "/list" {
					t.Errorf("unexpected webhook request: %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				// A disconnected client can no longer receive an error response.
				_, _ = io.WriteString(w, body)
			}))
			t.Cleanup(server.Close)
			backend, err := webhook.New("dns", &webhook.Config{URL: server.URL, Timeout: time.Second}, webhook.WithProviderLogger(quietLogger()))
			if err != nil {
				t.Fatal(err)
			}
			src := newTestMockSource("native", *hintedA(hostname, target))
			base, _, registry := liveSetHarness(t, setTestCapabilities(true, true), src, nil)
			inst, _ := registry.Get("dns")
			inst.Provider = backend
			lister := newTestMockWorkloadLister(workload.PlatformStatic)
			lister.AddWorkload("app", nil)
			reconciler := New([]workload.Lister{lister}, base.sources, registry, WithConfig(base.config), WithLogger(quietLogger()))
			for range 2 {
				result, err := reconciler.Reconcile(t.Context())
				if err != nil || result.FailedCount() != 0 || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errRecordAlreadyExists {
					t.Fatalf("reconcile = %+v, %v, want existing member with no writes", result, err)
				}
			}
		})
	}
}
