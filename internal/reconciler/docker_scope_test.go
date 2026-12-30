package reconciler

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

type scopedDockerFixture struct {
	*testMockWorkloadLister
	id string
}

func (s scopedDockerFixture) DockerScopeID() string { return s.id }

func TestDockerScopeRestart(t *testing.T) {
	ctx := context.Background()
	for _, compact := range []bool{false, true} {
		mode := "legacy"
		if compact {
			mode = "compact"
		}
		t.Run(mode, func(t *testing.T) {
			src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
			base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
			if compact {
				decorated, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
				if err != nil {
					t.Fatal(err)
				}
				inst, _ := reg.Get("dns")
				inst.Provider = decorated
			}
			run := func(id string, count int) *Result {
				t.Helper()
				l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), id}
				for i := range count {
					l.AddWorkload("same", nil)
					if i == 1 {
						l.workloads[i].Kind = workload.KindContainer
					}
				}
				process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
				if err := process.RecoverOwnership(ctx); err != nil {
					t.Fatal(err)
				}
				result, err := process.Reconcile(ctx)
				if err != nil || result.HasErrors() {
					t.Fatalf("reconcile %q: %+v, %v", id, result, err)
				}
				return result
			}
			if got := run("manager-a", 2); got.CreatedCount() != 1 {
				t.Fatalf("shared member: %+v", got.Actions)
			}
			before, _ := backend.List(ctx)
			created, deleted := len(backend.GetCreated()), len(backend.GetDeleted())
			for _, id := range []string{"worker-a", "manager-b", ""} {
				got := run(id, 0)
				if len(got.Skipped()) == 0 || !strings.Contains(got.Skipped()[0].Error, "scope") {
					t.Fatalf("expected scope retention for %q, got %+v", id, got.Actions)
				}
			}
			src.hostnames = source.Hostnames{{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "CNAME", Target: "replacement.example.com"}}}
			run("worker-a", 1)
			src.hostnames = source.Hostnames{*hintedA("app.example.com", "192.0.2.10")}
			run("manager-a", 1)
			after, _ := backend.List(ctx)
			if len(backend.GetCreated()) != created || len(backend.GetDeleted()) != deleted || !reflect.DeepEqual(before, after) {
				t.Fatalf("unexpected change after restart or one contributor leaving: before=%+v after=%+v", before, after)
			}
			if got := run("manager-a", 0); got.DeletedCount() != 1 {
				t.Fatalf("original scope did not retire final member: %+v", got.Actions)
			}
		})
	}
}

func TestDockerScopePreservesUnscopedAndAmbiguousMarkers(t *testing.T) {
	for _, meta := range []map[string]string{nil, {dockerScopeKey: ""}, {dockerScopeKey: "other,docker-scope=manager"}} {
		src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.11"))
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
		old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		backend.AddRecord(old)
		backend.AddRecord(provider.MemberOwnershipRecord(old.Hostname, 300, "test-instance", old, meta))
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", nil)
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		got, err := process.Reconcile(context.Background())
		if err != nil || len(got.Skipped()) == 0 || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
			t.Fatalf("unverified marker %v: %+v, %v", meta, got, err)
		}
	}
}

// A record setting is written as it is, so its value can contain a comma.
func TestDockerScopeAcceptsAMarkerWithACommaInASetting(t *testing.T) {
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	scoped := map[string]string{dockerScopeKey: "manager", dockerIDsKey: dockerWorkloadKey("app"), "comment": "web, public, and more"}
	r := &Reconciler{dockerScope: "manager"}
	marker := provider.MakeMemberOwnershipValue("test-instance", member, scoped)
	if !ownershipMarkerFieldsValid(marker) || !r.scopeVerified(marker, scoped, nil) {
		t.Errorf("refused %q", marker)
	}
	for _, bad := range []string{marker + "," + dockerScopeKey + "=manager", marker + ",instance=other", "heritage=dnsweaver,stray,instance=test-instance"} {
		if ownershipMarkerFieldsValid(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func (p *testMockProvider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	err := p.Create(ctx, record)
	return err == nil, err
}

func (p *testMockProvider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	return p.Capabilities().SupportsRecordType(recordType)
}

// InsertionProvenanceFor reports a conditional write unless a test sets another kind.
func (p *testMockProvider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if !p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceNone
	}
	if p.provenance != provider.ProvenanceNone {
		return p.provenance
	}
	return provider.ProvenanceConditional
}

func TestDockerScopeWithoutDurableMarkers(t *testing.T) {
	ctx := context.Background()
	for _, tracking := range []bool{false, true} {
		src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
		base, backend, reg := liveSetHarness(t, setTestCapabilities(!tracking, false), src, nil)
		cfg := base.config
		cfg.AdoptExisting = true
		cfg.OwnershipTracking = tracking
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", nil)
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(cfg), WithLogger(quietLogger()))
		backend.AddRecord(provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300})
		first, err := process.Reconcile(ctx)
		if err != nil || len(first.Skipped()) == 0 || first.Skipped()[0].Error != errVolatileDockerScope {
			t.Fatalf("unverified adoption: %+v err=%v", first, err)
		}
		src.hostnames = nil
		if _, err := process.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
			t.Fatal("adopted and removed a pre-existing member")
		}
		src.hostnames = source.Hostnames{*hintedA("new.example.com", "192.0.2.11")}
		if got, err := process.Reconcile(ctx); err != nil || len(got.Created()) != 1 {
			t.Fatalf("new member: %+v err=%v", got, err)
		}
		src.hostnames = nil
		if got, err := process.Reconcile(ctx); err != nil || len(got.Skipped()) == 0 || len(got.Deleted()) != 0 {
			t.Fatalf("ambiguous labels: %+v err=%v", got, err)
		}
		// Explicitly empty labels prove that the workload no longer claims it.
		l.workloads[0].Labels = map[string]string{}
		if got, err := process.Reconcile(ctx); err != nil || len(got.Deleted()) != 1 || got.Deleted()[0].Hostname != "new.example.com" {
			t.Fatalf("confirmed member: %+v err=%v", got, err)
		}
	}
}

func TestDockerScopeHoldsUnmarkedAnswers(t *testing.T) {
	for _, mode := range []provider.OperationalMode{provider.ModeManaged, provider.ModeAuthoritative} {
		for _, typ := range []provider.RecordType{provider.RecordTypeCNAME, provider.RecordTypeA} {
			t.Run(string(mode)+"/"+string(typ), func(t *testing.T) {
				ctx := context.Background()
				name := "app.example.com"
				src := newTestMockSource("native", *hintedA(name, "192.0.2.10"))
				base, backend, reg := liveSetHarness(t, setTestCapabilities(true, true), src, nil)
				inst, _ := reg.Get("dns")
				inst.Mode = mode
				cfg := base.config
				cfg.AdoptExisting = true
				existing := provider.Record{Hostname: name, Type: typ, Target: "alias.example.com", TTL: 60}
				if typ == provider.RecordTypeA {
					existing.Target = "192.0.2.10"
				}
				backend.AddRecord(existing)
				l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager-b"}
				l.AddWorkload("other", nil)
				process := New([]workload.Lister{l}, base.sources, reg, WithConfig(cfg), WithLogger(quietLogger()))
				got, err := process.Reconcile(ctx)
				after, _ := backend.List(ctx)
				if err != nil || len(got.Skipped()) == 0 || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 || !reflect.DeepEqual(after, []provider.Record{existing}) {
					t.Fatalf("unmarked answer changed or adopted: %+v, err=%v, inventory=%+v", got, err, after)
				}
			})
		}
	}
}

// A provider can report success when a concurrent writer created the member.
type idempotentDockerBackend struct{ *testMockProvider }

func (p idempotentDockerBackend) CreateWithOutcome(_ context.Context, record provider.Record) (bool, error) {
	p.AddRecord(record)
	return false, nil
}

func TestDockerScopeConcurrentCreateDoesNotAuthorizeCleanup(t *testing.T) {
	ctx := context.Background()
	src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
	base, backend, reg := liveSetHarness(t, setTestCapabilities(false, false), src, nil)
	inst, _ := reg.Get("dns")
	inst.Provider = idempotentDockerBackend{backend}
	l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
	l.AddWorkload("other", nil)
	process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	if _, err := process.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	src.hostnames = nil
	if _, err := process.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := backend.List(ctx)
	if len(after) != 1 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("lost concurrent writer's record: %+v", after)
	}
}

func TestDockerScopeAmbiguousLabelsAfterRestart(t *testing.T) {
	ctx := context.Background()
	for _, compact := range []bool{false, true} {
		src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
		if compact {
			decorated, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			inst, _ := reg.Get("dns")
			inst.Provider = decorated
		}
		run := func(name string, labels map[string]string) *Result {
			t.Helper()
			l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager-a"}
			l.AddWorkload(name, labels)
			process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
			if err := process.RecoverOwnership(ctx); err != nil {
				t.Fatal(err)
			}
			result, err := process.Reconcile(ctx)
			if err != nil || result.HasErrors() {
				t.Fatalf("reconcile: %+v %v", result, err)
			}
			return result
		}
		if got := run("app", map[string]string{"key": "value"}); got.CreatedCount() != 1 {
			t.Fatal(got.Actions)
		}
		before, _ := backend.List(ctx)
		src.hostnames = nil
		held := run("app", nil)
		after, _ := backend.List(ctx)
		if len(held.Skipped()) == 0 || !reflect.DeepEqual(before, after) {
			t.Fatalf("ambiguous loss compact=%v: %+v", compact, held.Actions)
		}
		if got := run("other", nil); got.DeletedCount() != 1 {
			t.Fatalf("unrelated unlabeled workload prevented removal: %+v", got.Actions)
		}
	}
}

func TestDockerScopeNonDockerClaimRemainsIndependent(t *testing.T) {
	ctx := context.Background()
	src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
	base, _, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
	run := func(id string, docker, kube bool) *Result {
		t.Helper()
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), id}
		k := newTestMockWorkloadLister(workload.PlatformKubernetes)
		if docker {
			l.AddWorkload("app", map[string]string{"key": "value"})
		}
		if kube {
			k.AddWorkload("ingress", nil)
		}
		process := New([]workload.Lister{k, l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		result, err := process.Reconcile(ctx)
		if err != nil || result.HasErrors() {
			t.Fatalf("reconcile: %+v %v", result, err)
		}
		return result
	}
	if got := run("a", true, true); got.CreatedCount() != 1 {
		t.Fatal(got.Actions)
	}
	if got := run("b", false, true); len(got.Skipped()) == 0 || !strings.Contains(got.Skipped()[0].Error, "scope") {
		t.Fatalf("lost shared origin %+v", got.Actions)
	}
	if got := run("a", false, true); got.DeletedCount() != 0 {
		t.Fatal(got.Actions)
	}
	if got := run("b", false, false); got.DeletedCount() != 1 {
		t.Fatalf("Kubernetes-only member tied to old host: %+v", got.Actions)
	}
}

func TestDockerScopeConflictingIntent(t *testing.T) {
	for _, metadata := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			base, _, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
			base.dockerScope = "a"
			a, b := hintedA("app.example.com", "192.0.2.10"), hintedA("app.example.com", "192.0.2.10")
			if metadata {
				a.RecordHints.Metadata = map[string]string{"proxied": "true"}
				b.RecordHints.Metadata = map[string]string{"proxied": "false"}
			} else {
				a.RecordHints.TTL = 15
				b.RecordHints.TTL = 30
			}
			if reverse {
				a, b = b, a
			}
			result := base.compileClaims(extractedClaims{Claims: []*source.Hostname{a, b}, DockerIDs: map[*source.Hostname]string{a: "c", b: "s"}})
			if len(result.RejectedNames) != 1 || len(result.Skipped) != 1 {
				t.Fatalf("order-dependent intent: %+v", result)
			}
		}
	}
}

func TestAutoModeConcurrentInsertDoesNotMintMarkers(t *testing.T) {
	for _, compact := range []bool{false, true} {
		ctx := context.Background()
		src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
		inst, _ := reg.Get("dns")
		inst.Provider = idempotentDockerBackend{backend}
		if compact {
			wrapped, err := provider.NewCompactOwnershipProvider(inst.Provider, "test-instance", "example.com", quietLogger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			inst.Provider = wrapped
		}
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", map[string]string{"key": "value"})
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		got, err := process.Reconcile(ctx)
		if err != nil || !got.HasErrors() || len(got.Actions) != 1 || got.Actions[0].Type != ActionCreate || got.Actions[0].Error != errInsertionUnconfirmed {
			t.Fatalf("compact=%v: %+v, %v", compact, got, err)
		}
		src.hostnames = nil
		if _, err := process.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		after, _ := backend.List(ctx)
		if len(after) != 1 || after[0].Type != provider.RecordTypeA || len(backend.GetDeleted()) != 0 {
			t.Fatalf("concurrent insert adopted: %+v", after)
		}
	}
}

// Another writer creates the new CNAME after the old one is deleted. The answer
// is right, so nothing is restored beside it, and it is not dnsweaver's.
func TestCNAMECreatedByAnotherWriterDuringReplacementIsNotOwned(t *testing.T) {
	ctx := context.Background()
	cname := func(target string) source.Hostname {
		return source.Hostname{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "CNAME", Target: target}}
	}
	src := newTestMockSource("native", cname("old.example.com"))
	base, backend, reg := liveSetHarness(t, setTestCapabilities(false, false), src, nil)
	l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
	l.AddWorkload("app", map[string]string{"key": "value"})
	process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	if got, err := process.Reconcile(ctx); err != nil || got.CreatedCount() != 1 {
		t.Fatalf("initial create: %+v err=%v", got, err)
	}
	src.hostnames = source.Hostnames{cname("new.example.com")}
	inst, _ := reg.Get("dns")
	inst.Provider = idempotentDockerBackend{backend}
	if got, err := process.Reconcile(ctx); err != nil || len(got.Failed()) != 1 || got.Failed()[0].Error != errInsertionUnconfirmed {
		t.Fatalf("expected an unconfirmed insertion: %+v err=%v", got, err)
	}
	src.hostnames = nil
	if _, err := process.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := backend.List(ctx)
	if len(after) != 1 || after[0].Target != "new.example.com" || len(backend.GetDeleted()) != 1 {
		t.Fatalf("records = %+v after deleting %+v; want the other writer's CNAME kept", after, backend.GetDeleted())
	}
}

func TestAutoModeRetainsCorruptContributorProof(t *testing.T) {
	for _, ids := range []string{"7", "xyzxyzxyzxyzxyzx", "abcdeabbcdeffabc.abcdeabbcdeffabc", "3456789012345678.1234567890123456", "1234567890123456."} {
		src := newTestMockSource("native")
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
		old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		backend.AddRecord(old)
		backend.AddRecord(provider.MemberOwnershipRecord(old.Hostname, 300, "test-instance", old, map[string]string{"docker-scope": "manager", "docker-ids": ids}))
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", nil)
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		got, err := process.Reconcile(context.Background())
		if err != nil || len(got.Skipped()) == 0 || len(backend.GetDeleted()) != 0 {
			t.Fatalf("proof %q: %+v, %v", ids, got, err)
		}
	}
}

func TestAutoModePreservesConflictingDeclarationsThroughExtraction(t *testing.T) {
	a, b := hintedA("app.example.com", "192.0.2.10"), hintedA("app.example.com", "192.0.2.10")
	a.RecordHints.TTL = 15
	b.RecordHints.TTL = 30
	for _, decls := range []source.Hostnames{{*a, *b}, {*b, *a}} {
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native", decls...), nil)
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", map[string]string{"key": "value"})
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		got, err := process.Reconcile(context.Background())
		if err != nil || len(got.Skipped()) == 0 || !strings.Contains(got.Skipped()[0].Error, "conflicting TTL") || len(backend.GetCreated()) != 0 {
			t.Fatalf("conflicting intents: %+v, %v", got, err)
		}
	}
}

// Embed only the original provider contract to simulate an older adapter.
type unconfirmedDockerBackend struct{ provider.Provider }

func TestAutoModeUnsupportedAdapterMakesNoUntrackedWrites(t *testing.T) {
	for _, compact := range []bool{false, true} {
		src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.10"))
		base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
		inst, _ := reg.Get("dns")
		inst.Provider = unconfirmedDockerBackend{backend}
		if compact {
			wrapped, err := provider.NewCompactOwnershipProvider(inst.Provider, "test-instance", "example.com", quietLogger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			inst.Provider = wrapped
		}
		l := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "manager"}
		l.AddWorkload("app", map[string]string{"key": "value"})
		process := New([]workload.Lister{l}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		got, err := process.Reconcile(context.Background())
		if err != nil || len(got.Skipped()) != 1 || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
			t.Fatalf("untracked mutation on compact=%v: %+v %v", compact, got, err)
		}
	}
}
