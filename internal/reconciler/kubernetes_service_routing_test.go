package reconciler

import (
	"maps"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/maxfield-allison/dnsweaver/internal/kubernetes/resources"
	"github.com/maxfield-allison/dnsweaver/internal/matcher"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	native "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
	kubesource "github.com/maxfield-allison/dnsweaver/sources/kubernetes"
)

func TestKubernetesServiceRoutingWithNativeAndKubernetesSources(t *testing.T) {
	const hostname = "service.example.com"
	const controlHostname = "control.example.com"
	cases := []struct {
		name                       string
		requireExternal            bool
		restrictInternal           bool
		list                       bool
		annotations                map[string]string
		otherWorkload              bool
		wantInternal, wantExternal []provider.Record
	}{
		{
			name: "matching_backends",
			wantInternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 120},
			},
		},
		{
			name:            "external_selector",
			requireExternal: true,
			wantInternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 120},
			},
			wantExternal: []provider.Record{
				{Hostname: controlHostname, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 300},
			},
		},
		{
			name:             "internal_out_of_scope",
			requireExternal:  true,
			restrictInternal: true,
			wantExternal: []provider.Record{
				{Hostname: controlHostname, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 300},
			},
		},
		{
			name:            "unknown_provider",
			requireExternal: true,
			annotations:     map[string]string{"dnsweaver.dev/provider": "typo"},
			wantExternal: []provider.Record{
				{Hostname: controlHostname, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 300},
			},
		},
		{
			name: "list_with_record_hints",
			list: true,
			annotations: map[string]string{
				"dnsweaver.dev/record-type": "CNAME",
				"dnsweaver.dev/target":      "target.example.net",
				"dnsweaver.dev/proxied":     "true",
			},
			wantInternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeCNAME, Target: "target.example.net", TTL: 120,
					Metadata: map[string]string{"proxied": "true"}},
			},
		},
		{
			name: "explicit_named_record",
			annotations: map[string]string{
				"dnsweaver.dev/records.peer.hostname": hostname,
				"dnsweaver.dev/records.peer.provider": "external",
			},
			wantInternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 120},
			},
			wantExternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 300},
			},
		},
		{
			name:          "same_name_other_workload",
			otherWorkload: true,
			wantInternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 120},
			},
			wantExternal: []provider.Record{
				{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 180},
			},
		},
	}

	for _, order := range []string{"native_first", "kubernetes_first"} {
		t.Run(order, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					annotations := map[string]string{
						"dnsweaver.dev/hostname": hostname,
						"dnsweaver.dev/provider": "internal",
						"dnsweaver.dev/ttl":      "120",
					}
					if tc.list {
						delete(annotations, "dnsweaver.dev/hostname")
						annotations["dnsweaver.dev/hostnames"] = hostname
					}
					maps.Copy(annotations, tc.annotations)
					lister := newTestMockWorkloadLister(workload.PlatformKubernetes)
					if tc.requireExternal {
						annotations["dnsweaver.dev/instances"] = "external"
						lister.workloads = append(lister.workloads, dualSourceService("control", map[string]string{
							"external-dns.alpha.kubernetes.io/hostname": controlHostname,
							"dnsweaver.dev/instances":                   "external",
						}))
					}
					lister.workloads = append(lister.workloads, dualSourceService("service", annotations))
					if tc.otherWorkload {
						lister.workloads = append(lister.workloads, workload.Workload{
							ID: "other", Name: "default/other", Platform: workload.PlatformKubernetes, Kind: workload.KindK8sService,
							Labels: map[string]string{"dnsweaver.hostname": hostname, "dnsweaver.instances": "external", "dnsweaver.ttl": "180"},
						})
					}

					r, _, backends := instanceSelectionHarness(t)
					external, ok := r.providers.Get("external")
					if !ok {
						t.Fatal("missing external provider")
					}
					external.Target = "192.0.2.2"
					external.RequireSelection = tc.requireExternal
					if tc.restrictInternal {
						internal, ok := r.providers.Get("internal")
						if !ok {
							t.Fatal("missing internal provider")
						}
						scope, err := matcher.NewDomainMatcher(matcher.DomainMatcherConfig{Includes: []string{"*.internal.example.com"}})
						if err != nil {
							t.Fatal(err)
						}
						internal.Matcher = scope
					}
					r.listers = []workload.Lister{lister}
					r.sources = source.NewRegistry(quietLogger())
					sources := []source.Source{native.New(), kubesource.New()}
					if order == "kubernetes_first" {
						slices.Reverse(sources)
					}
					for _, extractor := range sources {
						if err := r.sources.Register(extractor); err != nil {
							t.Fatal(err)
						}
					}

					result := safetyReconcile(t, r)

					assertDualSourceWrites(t, backends[1], tc.wantExternal)
					assertDualSourceWrites(t, backends[0], tc.wantInternal)
					if result.FailedCount() != 0 {
						t.Fatalf("reconciliation failed: %v", result.Actions)
					}
				})
			}
		})
	}
}

func TestOwnershipContributorsUsesKubernetesRouteAndKeepsDeclarations(t *testing.T) {
	const hostname = "service.example.com"
	const router = "k8s-service:default/service"
	wantDeclarations := []OwnershipDeclaration{{Source: "dnsweaver"}, {Source: "kubernetes", Router: router}}
	for _, order := range []string{"native_first", "kubernetes_first"} {
		t.Run(order, func(t *testing.T) {
			r, _, _ := instanceSelectionHarness(t)
			internal, ok := r.providers.Get("internal")
			if !ok {
				t.Fatal("missing internal provider")
			}
			external := requireExternalSelection(t, r)
			registry := source.NewRegistry(quietLogger())
			extractors := []source.Source{native.New(), kubesource.New()}
			if order == "kubernetes_first" {
				slices.Reverse(extractors)
			}
			for _, extractor := range extractors {
				if err := registry.Register(extractor); err != nil {
					t.Fatal(err)
				}
			}
			service := dualSourceService("service", map[string]string{
				"dnsweaver.dev/hostname":  hostname,
				"dnsweaver.dev/instances": "external",
				"dnsweaver.dev/provider":  "internal",
				"dnsweaver.dev/ttl":       "120",
			})
			service.Labels = map[string]string{}
			workloads := []workload.Workload{service}
			got, complete, requiresSelection := OwnershipContributors(t.Context(), r.providers, registry, internal, hostname, workloads)
			if !complete || requiresSelection || len(got) != 1 {
				t.Fatalf("internal contributors %v, complete=%v, selection required=%v", got, complete, requiresSelection)
			}
			claim := got[0]
			if claim.Source != "kubernetes" || claim.Router != router || claim.Workload != "default/service" ||
				claim.WorkloadID != "service" || claim.Platform != workload.PlatformKubernetes || claim.Kind != workload.KindK8sService ||
				claim.TTL != 120 || !slices.Equal(claim.Declarations, wantDeclarations) {
				t.Fatalf("lost contributor provenance or TTL: %+v", claim)
			}
			got, complete, requiresSelection = OwnershipContributors(t.Context(), r.providers, registry, external, hostname, workloads)
			if !complete || requiresSelection || len(got) != 0 {
				t.Fatalf("external contributors %v, complete=%v, selection required=%v", got, complete, requiresSelection)
			}
		})
	}
}

func TestOwnershipContributorsDoesNotFallBackFromInvalidKubernetesRoute(t *testing.T) {
	const hostname = "service.example.com"
	r, _, _ := instanceSelectionHarness(t)
	external := requireExternalSelection(t, r)
	registry := source.NewRegistry(quietLogger())
	for _, extractor := range []source.Source{native.New(), kubesource.New()} {
		if err := registry.Register(extractor); err != nil {
			t.Fatal(err)
		}
	}
	service := dualSourceService("service", map[string]string{
		"dnsweaver.dev/hostname":    hostname,
		"dnsweaver.dev/instances":   "external",
		"dnsweaver.dev/provider":    "internal",
		"dnsweaver.dev/record-type": "SRV",
		"dnsweaver.dev/ttl":         "120",
	})
	service.Labels = map[string]string{}
	got, complete, requiresSelection := OwnershipContributors(t.Context(), r.providers, registry, external, hostname,
		[]workload.Workload{service})
	if complete || requiresSelection || len(got) != 0 {
		t.Fatalf("invalid route produced contributors %v, complete=%v, selection required=%v", got, complete, requiresSelection)
	}
}

func dualSourceService(name string, annotations map[string]string) workload.Workload {
	return resources.ConvertService(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "default", UID: types.UID(name), Annotations: annotations,
		},
	})
}

func assertDualSourceWrites(t *testing.T, backend *testMockProvider, want []provider.Record) {
	t.Helper()
	// Include ownership writes so a stray TXT marker cannot hide an outward write.
	var records []provider.Record
	for _, record := range want {
		records = append(records, record, safetyMarker(record))
	}
	if creates, deletes := backend.GetCreated(), backend.GetDeleted(); len(creates) != len(records) || len(deletes) != 0 {
		t.Fatalf("%s writes: got creates %v, deletes %v, want creates %v and no deletes", backend.Name(), creates, deletes, records)
	}
	safetyRecords(t, backend, records...)
}
