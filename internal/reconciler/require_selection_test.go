package reconciler

import (
	"errors"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/sources/traefik"
)

func requireExternalSelection(t *testing.T, r *Reconciler) *provider.ProviderInstance {
	t.Helper()
	external, ok := r.providers.Get("external")
	if !ok {
		t.Fatal("missing external provider")
	}
	external.RequireSelection = true
	return external
}

func TestRequireSelectionRouting(t *testing.T) {
	for _, tt := range []struct {
		name, selector, annotation, record, entry string
		want                                      []string
	}{
		{name: "automatic internal", want: []string{"internal"}},
		{name: "matching metadata alone", entry: "public", want: []string{"internal"}},
		{name: "external only", selector: "external", want: []string{"external"}},
		{name: "both", selector: "internal,external", want: []string{"external", "internal"}},
		{name: "metadata still filters", selector: "internal,external", entry: "private", want: []string{"internal"}},
		{name: "record override", selector: "internal", record: "external", want: []string{"external"}},
		{name: "invalid even with override", selector: "unknown", record: "external"},
		{name: "malformed", selector: "internal,"},
		{name: "conflict", selector: "internal", annotation: "external"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, lister, _ := instanceSelectionHarness(t)
			external := requireExternalSelection(t, r)
			external.MetadataFilters = map[string][]string{traefik.MetadataKeyEntryPoint: {"public"}}
			w := &lister.workloads[0]
			delete(w.Labels, "dnsweaver.instances")
			if tt.selector != "" {
				w.Labels["dnsweaver.instances"] = tt.selector
			}
			if tt.entry != "" {
				w.Labels["traefik.http.routers.app.entrypoints"] = tt.entry
			}
			if tt.annotation != "" {
				w.Annotations = map[string]string{"dnsweaver.dev/instances": tt.annotation}
			}
			if tt.record != "" {
				w.Labels["dnsweaver.records.app.hostname"] = "app.example.com"
				w.Labels["dnsweaver.records.app.provider"] = tt.record
			}
			result := safetyReconcile(t, r)
			var got []string
			for _, a := range result.Created() {
				got = append(got, a.Provider)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) || result.UpdatedCount()+result.DeletedCount()+result.FailedCount() != 0 {
				t.Fatalf("want creates at %v, got %v", tt.want, result.Actions)
			}
		})
	}
}

func TestRequireSelectionPreservesUntilExplicitMove(t *testing.T) {
	r, lister, backends := instanceSelectionHarness(t)
	labels := lister.workloads[0].Labels
	delete(labels, "dnsweaver.instances")
	managed := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	sibling := managed
	sibling.Target = "192.0.2.55"
	backends[1].AddRecord(sibling)
	if res := safetyReconcile(t, r); res.CreatedCount() != 2 {
		t.Fatal(res.Actions)
	}
	external := requireExternalSelection(t, r)
	for _, step := range []string{"enable", "select", "remove", "rollback", "enable again"} {
		delete(labels, "dnsweaver.instances")
		if step == "select" {
			labels["dnsweaver.instances"] = "internal,external"
		}
		external.RequireSelection = step != "rollback"
		r = New(r.listers, r.sources, r.providers, WithConfig(r.config), WithLogger(quietLogger()))
		res := safetyReconcile(t, r)
		if res.CreatedCount()+res.DeletedCount()+res.UpdatedCount()+res.FailedCount() != 0 {
			t.Fatalf("%s: %v", step, res.Actions)
		}
		safetyRecords(t, backends[1], managed, safetyMarker(managed), sibling)
	}
	labels["dnsweaver.instances"] = "internal"
	if res := safetyReconcile(t, r); res.DeletedCount() != 1 || res.Deleted()[0].Provider != "external" {
		t.Fatal(res.Actions)
	}
	safetyRecords(t, backends[1], sibling)
}

func TestRequireSelectionOverlappingWorkloads(t *testing.T) {
	r, lister, backends := instanceSelectionHarness(t)
	requireExternalSelection(t, r)
	delete(lister.workloads[0].Labels, "dnsweaver.instances")
	lister.workloads = append(lister.workloads, workload.Workload{ID: "second", Name: "second", Platform: workload.PlatformKubernetes, Annotations: map[string]string{
		"dnsweaver.dev/hostname": "app.example.com", "dnsweaver.dev/instances": "external",
	}})
	if got := safetyReconcile(t, r); got.CreatedCount() != 2 {
		t.Fatal(got.Actions)
	}
	lister.workloads = lister.workloads[:1]
	if got := safetyReconcile(t, r); got.DeletedCount() != 0 {
		t.Fatal(got.Actions)
	}
	if len(backends[1].GetCreatedDNSRecords()) != 1 {
		t.Fatal("missing or duplicated external write")
	}
}

func TestRequireSelectionIndividualAndDiscoveryOnly(t *testing.T) {
	r, _, backends := instanceSelectionHarness(t)
	requireExternalSelection(t, r)
	const name = "app.example.com"
	got := r.compileDesiredRecordSets([]*source.Hostname{{Name: name, Source: "file"}})
	if len(got.Sets) != 1 || got.Sets[0].Instance.Name() != "internal" {
		t.Fatalf("discovery-only routes: %+v", got.Sets)
	}
	for i := range 2 {
		res, err := r.ReconcileHostname(t.Context(), name)
		if err != nil || res.CreatedCount() != 1-i {
			t.Fatalf("call %d: %v %v", i, res, err)
		}
	}
	if len(backends[0].GetCreatedDNSRecords()) != 1 || len(backends[1].GetCreated()) != 0 {
		t.Fatal("duplicate or unselected writes")
	}
}

func TestSingleNameDoesNotWidenKnownRouteOrWriteOnReadFailure(t *testing.T) {
	r, lister, backends := instanceSelectionHarness(t)
	lister.workloads[0].Labels["dnsweaver.instances"] = "internal"
	safetyReconcile(t, r)
	if res, err := r.ReconcileHostname(t.Context(), "APP.EXAMPLE.COM."); err != nil || res.CreatedCount() != 0 {
		t.Fatalf("%v %v", res, err)
	}
	requireExternalSelection(t, r)
	backends[0].listErr = errors.New("snapshot unavailable")
	if res, err := r.ReconcileHostname(t.Context(), "other.example.com"); err != nil || res.FailedCount() != 1 {
		t.Fatalf("%v %v", res, err)
	}
	if len(backends[0].GetCreatedDNSRecords()) != 1 || len(backends[1].GetCreated()) != 0 {
		t.Fatal("unexpected write")
	}
}

func TestSingleNameRetriesAfterReadFailure(t *testing.T) {
	r, _, backends := instanceSelectionHarness(t)
	requireExternalSelection(t, r)
	backends[0].listErr = errors.New("temporary")
	if res, err := r.ReconcileHostname(t.Context(), "app.example.com"); err != nil || res.FailedCount() != 1 {
		t.Fatalf("%v %v", res, err)
	}
	backends[0].listErr = nil
	if res, err := r.ReconcileHostname(t.Context(), "app.example.com"); err != nil || res.CreatedCount() != 1 {
		t.Fatalf("%v %v", res, err)
	}
	restarted := New(r.listers, r.sources, r.providers, WithConfig(r.config), WithLogger(quietLogger()))
	if res, err := restarted.ReconcileHostname(t.Context(), "APP.EXAMPLE.COM."); err != nil || res.CreatedCount() != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if len(backends[0].GetCreatedDNSRecords()) != 1 {
		t.Fatal("duplicate A record")
	}
}

func TestSingleNameRemovalCannotDeleteManualInternalAnswer(t *testing.T) {
	r, lister, backends := instanceSelectionHarness(t)
	requireExternalSelection(t, r)
	manual := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	backends[0].AddRecord(manual)
	lister.workloads[0].Labels["dnsweaver.instances"] = "external"
	safetyReconcile(t, r)
	for range 2 {
		if res, err := r.RemoveHostname(t.Context(), manual.Hostname); err != nil || res.DeletedCount() != 0 {
			t.Fatalf("%v %v", res, err)
		}
		safetyRecords(t, backends[0], manual)
		safetyRecords(t, backends[1], manual, safetyMarker(manual))
		r = New(r.listers, r.sources, r.providers, WithConfig(r.config), WithLogger(quietLogger()))
	}
}

func TestSelectionHoldsExistingCNAMEAndOwnershipAcrossRestart(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		r, lister, backends := instanceSelectionHarness(t)
		ext := requireExternalSelection(t, r)
		ext.RecordType = provider.RecordTypeCNAME
		ext.Target = "new.example.net"
		old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
		marker := safetyMarker(old)
		if legacy {
			marker = provider.OwnershipRecord(old.Hostname, 300, "test-instance", nil)
		}
		backends[1].AddRecord(old)
		backends[1].AddRecord(marker)
		lister.workloads = append(lister.workloads, workload.Workload{ID: "other", Name: "other", Platform: workload.PlatformKubernetes, Annotations: map[string]string{"dnsweaver.dev/hostname": old.Hostname}})
		for range 2 {
			got := safetyReconcile(t, r)
			if got.DeletedCount()+got.UpdatedCount()+got.FailedCount() != 0 {
				t.Fatal(got.Actions)
			}
			safetyRecords(t, backends[1], old, marker)
			r = New(r.listers, r.sources, r.providers, WithConfig(r.config), WithLogger(quietLogger()))
		}
	}
}

func TestTraefikDefaultEntrypointPrecedence(t *testing.T) {
	for _, tc := range []struct {
		entries []string
		want    int
	}{
		{[]string{"private", "public"}, 0}, {[]string{"public", "private"}, 1},
	} {
		r, _, backends := instanceSelectionHarness(t)
		external := requireExternalSelection(t, r)
		external.MetadataFilters = map[string][]string{traefik.MetadataKeyEntryPoint: {"public"}}
		r.sources = source.NewRegistry(quietLogger())
		if err := r.sources.Register(traefik.New(traefik.WithDefaultEntryPoints(tc.entries))); err != nil {
			t.Fatal(err)
		}
		got := safetyReconcile(t, r)
		if len(backends[1].GetCreatedDNSRecords()) != tc.want {
			t.Fatalf("defaults %v: %v", tc.entries, got.Actions)
		}
	}
}

func TestSingleNameRemovalCannotUseInvalidSelectionAsOwnership(t *testing.T) {
	for _, dry := range []bool{false, true} {
		for _, tracking := range []bool{false, true} {
			r, lister, _ := instanceSelectionHarness(t)
			lister.workloads[0].Labels["dnsweaver.instances"] = "missing"
			single := newTestMockProvider("internal")
			registry := testProviderRegistry(quietLogger(), single)
			registry.SetInstanceID("test-instance")
			if err := registry.CreateInstance(provider.ProviderInstanceConfig{Name: "internal", TypeName: "mock", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.com"}}); err != nil {
				t.Fatal(err)
			}
			manual := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
			single.AddRecord(manual)
			cfg := r.config
			cfg.OwnershipTracking = tracking
			cfg.DryRun = dry
			r = New(r.listers, r.sources, registry, WithConfig(cfg), WithLogger(quietLogger()))
			batch := safetyReconcile(t, r)
			if len(r.KnownHostnames()) != 1 || batch.DesiredMembers != 0 {
				t.Fatalf("expected discovered name without a valid route: %v", batch.Actions)
			}
			result, err := r.RemoveHostname(t.Context(), manual.Hostname)
			if err != nil || len(result.Skipped()) != 1 || len(single.GetDeleted()) != 0 {
				t.Fatalf("unsafe name-only removal: %v %v", result, err)
			}
			safetyRecords(t, single, manual)
		}
	}
}
