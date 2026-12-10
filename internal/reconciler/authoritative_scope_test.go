package reconciler

import (
	"context"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// authoritativeScopeHarness builds a reconciler whose only instance runs in
// authoritative mode, so the tests below pin what that mode does and does not
// reach (docs/configuration/modes.md describes the same boundary).
func authoritativeScopeHarness(t *testing.T, sourceMock *testMockSource, zone ...provider.Record) (*Reconciler, *testMockProvider) {
	t.Helper()
	mock := newTestMockProvider("dns")
	caps := setTestCapabilities(true, false)
	mock.capabilities = &caps
	for _, record := range zone {
		mock.AddRecord(record)
	}
	providers := testProviderRegistry(quietLogger(), mock)
	providers.SetInstanceID("test-instance")
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA,
		Target: "192.0.2.1", TTL: 300, Mode: provider.ModeAuthoritative, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance() error = %v", err)
	}
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	lister.workloads = []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	cfg := DefaultConfig()
	cfg.InstanceID = "test-instance"
	r := New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), sourceMock), providers, WithConfig(cfg), WithLogger(quietLogger()))
	return r, mock
}

func TestAuthoritativeMode_LeavesRecordsAtNamesNoSourceRequests(t *testing.T) {
	stray := provider.Record{Hostname: "stray.example.com", Type: provider.RecordTypeA, Target: "198.51.100.7", TTL: 300}
	strayCNAME := provider.Record{Hostname: "alias.example.com", Type: provider.RecordTypeCNAME, Target: "elsewhere.example.net", TTL: 300}
	sourceMock := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
	r, mock := authoritativeScopeHarness(t, sourceMock, stray, strayCNAME)

	for cycle := 1; cycle <= 2; cycle++ {
		if _, err := r.Reconcile(context.Background()); err != nil {
			t.Fatalf("Reconcile() cycle %d error = %v", cycle, err)
		}
	}
	if deleted := mock.GetDeleted(); len(deleted) != 0 {
		t.Fatalf("deleted = %+v, want no records at names no source requested and no marker claims", deleted)
	}

	// Once the name dnsweaver did manage disappears, only that name goes.
	sourceMock.hostnames = nil
	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile() after removal error = %v", err)
	}
	if got := result.Deleted(); len(got) != 1 || got[0].Hostname != "app.example.com" {
		t.Fatalf("deleted actions = %+v, want only the retired app.example.com record", got)
	}
	for _, deleted := range mock.GetDeleted() {
		if deleted.Hostname == stray.Hostname || deleted.Hostname == strayCNAME.Hostname {
			t.Fatalf("deleted %+v, want unrecognized records to survive", deleted)
		}
	}
}

func TestAuthoritativeMode_RemovesUndeclaredRecordsAtADeclaredName(t *testing.T) {
	extra := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "198.51.100.7", TTL: 300}
	sourceMock := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
	r, mock := authoritativeScopeHarness(t, sourceMock, extra)

	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	deleted := mock.GetDeleted()
	if len(deleted) != 1 || !provider.SameRecordMember(deleted[0], extra) {
		t.Fatalf("deleted = %+v, want the undeclared A record at the declared name", deleted)
	}
}

func TestAuthoritativeMode_RemovesEveryRecordOfTheTypeAtARetiredName(t *testing.T) {
	handMade := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "198.51.100.7", TTL: 300}
	sourceMock := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
	r, mock := authoritativeScopeHarness(t, sourceMock)

	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("first Reconcile() error = %v", err)
	}
	// Someone adds a record by hand at the name dnsweaver wrote, then the workload goes away.
	mock.AddRecord(handMade)
	sourceMock.hostnames = nil
	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("second Reconcile() error = %v", err)
	}

	targets := make(map[string]bool)
	for _, action := range result.Deleted() {
		if action.Hostname == "app.example.com" && action.RecordType == string(provider.RecordTypeA) {
			targets[action.Target] = true
		}
	}
	if len(targets) != 2 || !targets["192.0.2.10"] || !targets["198.51.100.7"] {
		t.Fatalf("deleted targets = %v, want the dnsweaver record and the hand-made record at the retired name", targets)
	}
}
