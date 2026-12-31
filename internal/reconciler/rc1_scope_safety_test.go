package reconciler

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

type migrationReadFailureProvider struct {
	*testMockProvider
	migrationErr   error
	migrationReads int
}

func (p *migrationReadFailureProvider) ListOwnershipMigrationState(ctx context.Context) ([]provider.Record, error) {
	p.migrationReads++
	if p.migrationErr != nil {
		return nil, p.migrationErr
	}
	return p.List(ctx)
}

func TestDockerAutoDiscardsDuplicateRepairProofWhenMigrationReadFails(t *testing.T) {
	r, backend, registry := liveSetHarness(t, setTestCapabilities(true, false),
		newTestMockSource("native", *safetyClaim("CNAME", "target.example.com")), nil)
	lister := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager-a"}
	lister.AddWorkload("one", nil)
	r = New([]workload.Lister{lister}, r.sources, registry, WithConfig(r.config), WithLogger(quietLogger()))
	storage := &migrationReadFailureProvider{testMockProvider: backend}
	compact, err := provider.NewCompactOwnershipProvider(storage, "test-instance", "example.com", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := registry.Get("dns")
	instance.Provider = compact
	backend.createFn = func(_ context.Context, record provider.Record) error {
		if provider.IsOwnershipStateRecord(record.Hostname) {
			return provider.ErrOwnershipState
		}
		return nil
	}
	first := safetyReconcile(t, r)
	created := backend.GetCreatedDNSRecords()
	if !first.HasErrors() || len(created) != 1 || len(r.pendingMemberOwnership) != 1 {
		t.Fatalf("expected a confirmed answer with one pending ownership repair: %+v", first.Actions)
	}
	backend.createFn = nil

	manual := created[0]
	manual.ProviderID = "manual-row"
	backend.AddRecord(manual)
	writes := len(backend.GetCreated())
	reads := storage.migrationReads
	storage.migrationErr = errors.New("migration inventory unavailable")
	held := safetyReconcile(t, r)
	if storage.migrationReads == reads {
		t.Fatal("Docker auto did not check the migration inventory")
	}
	if held.HasErrors() || !slices.ContainsFunc(held.Skipped(), func(action Action) bool {
		return action.Error == errAmbiguousPhysicalMember
	}) || len(r.pendingMemberOwnership) != 0 {
		t.Errorf("the usable duplicate snapshot must invalidate repair proof: actions=%+v pending=%d", held.Actions, len(r.pendingMemberOwnership))
	}
	safetyRecords(t, backend, created[0], manual)

	// Only the operator's row survives when the migration inventory recovers.
	backend.records = []provider.Record{manual}
	storage.migrationErr = nil
	settled := safetyReconcile(t, r)
	if settled.HasErrors() || len(backend.GetCreated()) != writes || len(backend.GetDeleted()) != 0 {
		t.Fatalf("the manual survivor must not gain stale ownership: %+v", settled.Actions)
	}
	safetyRecords(t, backend, manual)
}

func TestReconcileUnknownHostnameRetainsMalformedDockerScopeMarker(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	answer := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	marker := safetyMarker(answer)
	marker.Target += ",docker-scope"
	r, backend, set, _ := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
		[]provider.Record{answer, marker}, claim)
	set.Instance.RecordType = provider.RecordTypeCNAME
	set.Instance.Target = claim.RecordHints.Target

	result, err := r.ReconcileHostname(t.Context(), claim.Name)
	if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errEventDockerScope {
		t.Fatalf("expected a single-host event to retain the malformed Docker scope: %+v, %v", result, err)
	}
	if len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatal("the event attempted to replace the CNAME or its ownership marker")
	}
	safetyRecords(t, backend, answer, marker)
}

func TestReconcileUnknownHostnameRetainsRepeatedOwnerOnDockerMarker(t *testing.T) {
	const host = "app.example.com"
	answer := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(host, 300, "test-instance", answer,
		map[string]string{dockerScopeKey: "another-host", dockerIDsKey: dockerWorkloadKey("fixture")})
	marker.Target += ",instance=test-instance"
	r, backend, _, _ := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
		[]provider.Record{answer, marker}, hintedA(host, "192.0.2.11"))
	r.config.OwnershipTracking = false

	result, err := r.ReconcileHostname(t.Context(), host)
	if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errEventDockerScope {
		t.Fatalf("expected a repeated-owner Docker marker to hold the event: %+v, %v", result, err)
	}
	if len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatal("the event inserted a sibling or rewrote the ownership marker")
	}
	safetyRecords(t, backend, answer, marker)
}

func TestExplicitEmptyInstanceMarkerCannotAuthorizeWithdrawal(t *testing.T) {
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil)
	marker.Target += ",instance="
	r, backend, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
		[]provider.Record{member, marker}, hintedA(member.Hostname, member.Target))
	set.Instance.InstanceID = ""
	r.config.InstanceID = ""
	if r.mayDeleteMember(set.Instance, member, cache, nil, false) {
		t.Fatal("an explicit empty instance marker granted deletion authority to the legacy owner")
	}
	if len(backend.GetDeleted()) != 0 {
		t.Fatal("ownership check attempted a provider deletion")
	}
	safetyRecords(t, backend, member, marker)
}
