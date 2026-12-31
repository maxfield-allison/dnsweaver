package reconciler

import (
	"context"
	"errors"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// noTXTCapabilities returns capabilities for a provider that doesn't support TXT records.
func noTXTCapabilities() *provider.Capabilities {
	return &provider.Capabilities{
		SupportsOwnershipTXT: false,
		SupportsNativeUpdate: true,
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeAAAA,
			provider.RecordTypeCNAME,
		},
	}
}

// ownedBackend is a backend with no TXT records whose own listing names the
// members this instance owns. A container backend (a dedicated file or list)
// owns everything in it; a row backend owns the rows that carry its marker.
type ownedBackend struct {
	*testMockProvider
	ownedErr error
	// owns decides whether a listed record belongs to this instance.
	owns func(provider.Record) bool
	// stamp is applied to every record the instance writes.
	stamp func(provider.Record) provider.Record
	// container holds what the instance wrote, for a container backend.
	container []provider.Record
}

const rowOwnerKey = "row-owner"

// newContainerBackend returns a backend whose owned set is a list of its own.
func newContainerBackend(name string) *ownedBackend {
	base := newTestMockProvider(name)
	base.capabilities = noTXTCapabilities()
	base.provenance = provider.ProvenanceContainer
	b := &ownedBackend{testMockProvider: base}
	b.owns = func(record provider.Record) bool {
		for _, member := range b.container {
			if member.Hostname == record.Hostname && provider.SameRecordMember(member, record) {
				return true
			}
		}
		return false
	}
	b.stamp = func(record provider.Record) provider.Record {
		b.container = append(b.container, record)
		return record
	}
	return b
}

// newRowBackend returns a backend that marks each row it writes.
func newRowBackend(name string) *ownedBackend {
	base := newTestMockProvider(name)
	base.capabilities = noTXTCapabilities()
	base.provenance = provider.ProvenanceRow
	b := &ownedBackend{testMockProvider: base}
	b.owns = func(record provider.Record) bool { return record.Metadata[rowOwnerKey] == "dnsweaver" }
	b.stamp = func(record provider.Record) provider.Record {
		record.Metadata = map[string]string{rowOwnerKey: "dnsweaver"}
		return record
	}
	return b
}

func (b *ownedBackend) Create(ctx context.Context, record provider.Record) error {
	return b.testMockProvider.Create(ctx, b.stamp(record))
}

func (b *ownedBackend) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	err := b.Create(ctx, record)
	return err == nil, err
}

func (b *ownedBackend) Delete(ctx context.Context, record provider.Record) error {
	if err := b.testMockProvider.Delete(ctx, record); err != nil {
		return err
	}
	kept := b.container[:0]
	for _, member := range b.container {
		if member.Hostname != record.Hostname || !provider.SameRecordMember(member, record) {
			kept = append(kept, member)
		}
	}
	b.container = kept
	return nil
}

func (b *ownedBackend) ListOwnedMembers(context.Context) ([]provider.Record, error) {
	if b.ownedErr != nil {
		return nil, b.ownedErr
	}
	var owned []provider.Record
	for _, record := range b.records {
		if b.owns(record) {
			owned = append(owned, record)
		}
	}
	return owned, nil
}

// seedOwned plants records an earlier process wrote.
func (b *ownedBackend) seedOwned(records ...provider.Record) {
	for _, record := range records {
		b.AddRecord(b.stamp(record))
	}
}

func ownedA(hostname, target string) provider.Record {
	return provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: target, TTL: 300}
}

type ownedHarness struct {
	t         *testing.T
	providers *provider.Registry
	lister    *testMockWorkloadLister
	sources   *source.Registry
	src       *testMockSource
}

func newOwnedHarness(t *testing.T, backend provider.Provider, hostnames ...*source.Hostname) *ownedHarness {
	t.Helper()
	providers := provider.NewRegistry(quietLogger())
	providers.SetInstanceID("test-instance")
	providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA,
		Target: "192.0.2.1", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance() error = %v", err)
	}
	h := &ownedHarness{t: t, providers: providers}
	h.src = newTestMockSource("native")
	h.setDesired(hostnames...)
	h.sources = testSourceRegistry(quietLogger(), h.src)
	h.lister = newTestMockWorkloadLister(workload.PlatformDocker)
	h.lister.workloads = []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	return h
}

func (h *ownedHarness) setDesired(hostnames ...*source.Hostname) {
	h.src.hostnames = nil
	for _, hostname := range hostnames {
		h.src.hostnames = append(h.src.hostnames, *hostname)
	}
}

// restart returns a reconciler with no memory of earlier cycles, as after a
// process restart.
func (h *ownedHarness) restart() *Reconciler {
	cfg := DefaultConfig()
	cfg.InstanceID = "test-instance"
	return New([]workload.Lister{h.lister}, h.sources, h.providers, WithConfig(cfg), WithLogger(quietLogger()))
}

func (h *ownedHarness) reconcile(r *Reconciler) *Result {
	h.t.Helper()
	result, err := r.Reconcile(context.Background())
	if err != nil {
		h.t.Fatalf("Reconcile() error = %v", err)
	}
	return result
}

func deletedTargets(result *Result) []string {
	var targets []string
	for _, action := range result.Deleted() {
		targets = append(targets, action.Hostname+" "+action.Target)
	}
	return targets
}

func TestOwnedMembers_RestartThenWithdrawalRemovesExactlyTheOwnedMembers(t *testing.T) {
	backends := map[string]func(string) *ownedBackend{
		"container": newContainerBackend,
		"row":       newRowBackend,
	}
	for name, newBackend := range backends {
		t.Run(name, func(t *testing.T) {
			backend := newBackend("dns")
			h := newOwnedHarness(t, backend,
				hintedA("a.example.com", "192.0.2.10"),
				hintedA("b.example.com", "192.0.2.11"),
			)
			// Records another writer owns, one with the same type and target as
			// a member of ours at another name.
			backend.AddRecord(ownedA("manual.example.com", "192.0.2.50"))
			backend.AddRecord(ownedA("twin.example.com", "192.0.2.10"))

			first := h.reconcile(h.restart())
			if len(first.Created()) != 2 {
				t.Fatalf("first cycle actions = %+v, want two creates", first.Actions)
			}

			// Restart: nothing remembers what the first process wrote.
			h.setDesired(hintedA("b.example.com", "192.0.2.11"))
			second := h.reconcile(h.restart())
			if got := deletedTargets(second); len(got) != 1 || got[0] != "a.example.com 192.0.2.10" {
				t.Fatalf("withdrawing a deleted %v, want only a.example.com 192.0.2.10 (actions %+v)", got, second.Actions)
			}

			h.setDesired()
			third := h.reconcile(h.restart())
			if got := deletedTargets(third); len(got) != 1 || got[0] != "b.example.com 192.0.2.11" {
				t.Fatalf("withdrawing b deleted %v, want only b.example.com 192.0.2.11 (actions %+v)", got, third.Actions)
			}

			for _, foreign := range []provider.Record{ownedA("manual.example.com", "192.0.2.50"), ownedA("twin.example.com", "192.0.2.10")} {
				if !recordMemberPresent(backend.records, foreign) {
					t.Errorf("foreign record %s %s was removed; records now %+v", foreign.Hostname, foreign.Target, backend.records)
				}
			}
			if len(backend.records) != 2 {
				t.Errorf("records left = %+v, want only the two foreign records", backend.records)
			}
		})
	}
}

func TestOwnedMembers_ForeignRecordWithTheSameTypeAndTargetIsNotOurs(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(*ownedBackend)
		desired     []*source.Hostname
		wantDeleted []string
	}{
		{
			name: "nothing is owned",
			setup: func(b *ownedBackend) {
				b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			},
		},
		{
			name: "the owned member is at another name",
			setup: func(b *ownedBackend) {
				b.seedOwned(ownedA("other.example.com", "192.0.2.10"))
				b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			},
			wantDeleted: []string{"other.example.com 192.0.2.10"},
		},
		{
			// A desired name is reconciled with its other members. A record at
			// that name is not ours because an owned member elsewhere matches it.
			name: "a desired name holds a record matching an owned member elsewhere",
			setup: func(b *ownedBackend) {
				b.seedOwned(ownedA("other.example.com", "192.0.2.10"))
				b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			},
			desired: []*source.Hostname{
				hintedA("other.example.com", "192.0.2.10"),
				hintedA("app.example.com", "192.0.2.99"),
			},
		},
		{
			// Two rows match the member, and deleting by value could remove the
			// foreign one, so the member is held.
			name: "an owned twin sits beside the foreign one",
			setup: func(b *ownedBackend) {
				b.seedOwned(ownedA("app.example.com", "192.0.2.10"))
				b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newRowBackend("dns")
			tt.setup(backend)
			h := newOwnedHarness(t, backend, tt.desired...)

			result := h.reconcile(h.restart())
			got := deletedTargets(result)
			if len(got) != len(tt.wantDeleted) || (len(got) == 1 && got[0] != tt.wantDeleted[0]) {
				t.Fatalf("deleted %v, want %v (actions %+v)", got, tt.wantDeleted, result.Actions)
			}
			if !recordMemberPresent(backend.records, ownedA("app.example.com", "192.0.2.10")) {
				t.Fatalf("the record at app.example.com was removed; records now %+v", backend.records)
			}
		})
	}
}

func TestOwnedMembers_MassRemovalGuardCoversTheOwnedSet(t *testing.T) {
	tests := []struct {
		name        string
		stillWanted int
		wantDeleted int
	}{
		{"five of six owned members disappear: the guard holds every removal", 1, 0},
		{"two of six disappear: removals proceed", 4, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newContainerBackend("dns")
			var wanted []*source.Hostname
			for i, host := range []string{"h1", "h2", "h3", "h4", "h5", "h6"} {
				target := "192.0.2." + string(rune('1'+i)) + "0"
				backend.seedOwned(ownedA(host+".example.com", target))
				if i < tt.stillWanted {
					wanted = append(wanted, hintedA(host+".example.com", target))
				}
			}
			h := newOwnedHarness(t, backend, wanted...)

			result := h.reconcile(h.restart())
			if got := len(result.Deleted()); got != tt.wantDeleted {
				t.Fatalf("deleted %d members (%v), want %d", got, deletedTargets(result), tt.wantDeleted)
			}
			if got := len(backend.GetDeleted()); got != tt.wantDeleted {
				t.Fatalf("backend saw %d deletes, want %d", got, tt.wantDeleted)
			}
		})
	}
}

func TestOwnedMembers_WithoutProofTheMemberIsHeld(t *testing.T) {
	tests := []struct {
		name  string
		build func() *ownedBackend
	}{
		{"no-TXT backend that lists no owned members", func() *ownedBackend {
			b := newContainerBackend("dns")
			b.owns = func(provider.Record) bool { return false }
			b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			return b
		}},
		{"owned list on a backend that declares no row or container proof", func() *ownedBackend {
			b := newContainerBackend("dns")
			b.provenance = provider.ProvenanceConditional
			b.seedOwned(ownedA("app.example.com", "192.0.2.10"))
			return b
		}},
		{"owned list on a backend that declares no provenance", func() *ownedBackend {
			b := newContainerBackend("dns")
			b.capabilities = &provider.Capabilities{SupportedRecordTypes: []provider.RecordType{provider.RecordTypeCNAME}}
			b.seedOwned(ownedA("app.example.com", "192.0.2.10"))
			return b
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := tt.build()
			h := newOwnedHarness(t, backend) // the member is no longer desired

			result := h.reconcile(h.restart())
			if got := deletedTargets(result); len(got) != 0 || len(backend.GetDeleted()) != 0 {
				t.Fatalf("deleted %v without proof (actions %+v)", got, result.Actions)
			}
			if !recordMemberPresent(backend.records, ownedA("app.example.com", "192.0.2.10")) {
				t.Fatalf("the record was removed; records now %+v", backend.records)
			}
		})
	}
}

func TestOwnedMembers_NoTXTBackendWithoutAnOwnedListKeepsTheMemoryOnlyRule(t *testing.T) {
	backend := newTestMockProvider("dns")
	backend.capabilities = noTXTCapabilities()
	h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"))

	writer := h.restart()
	if got := len(h.reconcile(writer).Created()); got != 1 {
		t.Fatalf("first cycle created %d members, want 1", got)
	}

	h.setDesired()
	restarted := h.reconcile(h.restart())
	if len(restarted.Deleted()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("a restarted process deleted %+v without proof", restarted.Actions)
	}
	withdrawn := h.reconcile(writer)
	if got := deletedTargets(withdrawn); len(got) != 1 {
		t.Fatalf("the process that wrote the record deleted %v, want its own member", got)
	}
}

// Without an owned list, only the ID tells a record this process wrote from one
// that somebody else created in its place.
func TestOwnedMembers_MemoryDoesNotCoverARecordCreatedAgain(t *testing.T) {
	backend := newTestMockProvider("dns")
	backend.capabilities = noTXTCapabilities()
	h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"))
	writer := h.restart()
	h.reconcile(writer)
	backend.records[0].ProviderID = "row-1"
	h.reconcile(writer) // lists the record under its ID

	backend.records[0].ProviderID = "row-2"
	h.setDesired()
	h.reconcile(writer)

	if len(backend.GetDeleted()) != 0 {
		t.Fatalf("deleted %+v; want the other writer's record kept", backend.GetDeleted())
	}
}

func TestOwnedMembers_DeferredRollbackUsesTheOwnedList(t *testing.T) {
	backend := newRowBackend("dns")
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	backend.seedOwned(old)
	h := newOwnedHarness(t, backend, hintedA(old.Hostname, "192.0.2.10"), hintedA(old.Hostname, "192.0.2.11"))
	// The store holds its lock while it calls createFn.
	backend.createFn = func(_ context.Context, record provider.Record) error {
		if record.Target != "192.0.2.11" {
			return nil
		}
		backend.listErr = errors.New("unavailable")
		return errors.New("refused")
	}
	r := h.restart()
	h.reconcile(r)

	backend.listErr = nil
	h.reconcile(r)
	if len(backend.records) != 1 || !provider.SameRecordMember(backend.records[0], old) {
		t.Fatalf("records = %+v; want the old answer back alone", backend.records)
	}

	backend.createFn = nil
	h.reconcile(r)
	if len(backend.records) != 2 || recordMemberPresent(backend.records, old) {
		t.Fatalf("records = %+v; want both new addresses", backend.records)
	}
}

func TestOwnedMembers_UnreadableOwnedListSuspendsRemovals(t *testing.T) {
	backend := newContainerBackend("dns")
	backend.seedOwned(ownedA("app.example.com", "192.0.2.10"))
	backend.ownedErr = errors.New("container unreadable")
	h := newOwnedHarness(t, backend)

	result := h.reconcile(h.restart())
	if len(result.Deleted()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("deleted %v while the owned list was unreadable (actions %+v)", deletedTargets(result), result.Actions)
	}

	backend.ownedErr = nil
	result = h.reconcile(h.restart())
	if got := deletedTargets(result); len(got) != 1 {
		t.Fatalf("after the list recovered deleted %v, want the withdrawn member", got)
	}
}

func TestOwnedMembers_RestartManagesDesiredOwnedMemberButNotAForeignOne(t *testing.T) {
	backend := newContainerBackend("dns")
	backend.seedOwned(ownedA("ours.example.com", "192.0.2.10"))
	backend.AddRecord(ownedA("theirs.example.com", "192.0.2.11"))
	h := newOwnedHarness(t, backend,
		hintedA("ours.example.com", "192.0.2.10"),
		hintedA("theirs.example.com", "192.0.2.11"),
	)

	r := h.restart()
	h.reconcile(r)
	remembered := r.previousDesiredSnapshot()
	var names []string
	for key := range remembered {
		names = append(names, key.Hostname)
	}
	if len(names) != 1 || names[0] != "ours.example.com" {
		t.Fatalf("the restarted process manages %v, want only ours.example.com", names)
	}
}
