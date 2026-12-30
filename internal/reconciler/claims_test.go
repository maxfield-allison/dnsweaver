package reconciler

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestExtractClaims_PreservesDualStackAndCountsUniqueHostnames(t *testing.T) {
	sources := testSourceRegistry(quietLogger(), newTestMockSource("proxmox",
		source.Hostname{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		source.Hostname{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "AAAA", Target: "2001:db8::10"}},
	))
	r := New(nil, sources, testProviderRegistry(quietLogger()), WithLogger(quietLogger()))
	result := NewResult(false)
	extracted := r.extractClaims(context.Background(), []workload.Workload{{Name: "vm", Platform: workload.PlatformProxmox}}, result)
	if !extracted.Complete {
		t.Fatal("snapshot unexpectedly incomplete")
	}
	if len(extracted.Claims) != 2 {
		t.Fatalf("claims = %+v, want A and AAAA", extracted.Claims)
	}
	if len(extracted.Unique) != 1 {
		t.Fatalf("unique hostnames = %d, want 1", len(extracted.Unique))
	}
}

func TestExtractClaims_CountsDuplicateHostnameOncePerWorkload(t *testing.T) {
	sources := testSourceRegistry(quietLogger(), newTestMockSource("proxmox",
		source.Hostname{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		source.Hostname{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "AAAA", Target: "2001:db8::10"}},
	))
	r := New(nil, sources, testProviderRegistry(quietLogger()), WithLogger(quietLogger()))
	result := NewResult(false)
	extracted := r.extractClaims(context.Background(), []workload.Workload{
		{Name: "first", Platform: workload.PlatformProxmox},
		{Name: "second", Platform: workload.PlatformProxmox},
	}, result)
	if len(extracted.Claims) != 4 {
		t.Fatalf("claims = %d, want all four member claims", len(extracted.Claims))
	}
	if result.HostnamesDuplicate != 1 {
		t.Fatalf("HostnamesDuplicate = %d, want one duplicate hostname", result.HostnamesDuplicate)
	}
}

func TestSelectClaimsWithinWorkload_RecordHintSupersedesBareClaim(t *testing.T) {
	hostnames := source.Hostnames{
		{Name: "app.example.com", Source: "traefik", Metadata: map[string]string{"traefik.entrypoint": "web"}},
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
	}
	selected := SelectRoutingClaims(hostnames)
	if len(selected) != 1 || selected[0].RecordHints == nil || selected[0].RecordHints.Target != "192.0.2.10" {
		t.Fatalf("selected = %+v, want hinted claim only", selected)
	}
	if selected[0].Metadata["traefik.entrypoint"] != "web" {
		t.Fatalf("metadata = %v, want entrypoint preserved", selected[0].Metadata)
	}
}

func TestSelectClaimsWithinWorkload_PreservesDistinctTargets(t *testing.T) {
	hostnames := source.Hostnames{
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.11"}},
	}
	if selected := SelectRoutingClaims(hostnames); len(selected) != 2 {
		t.Fatalf("selected = %+v, want two distinct members", selected)
	}
}

func TestSelectClaimsWithinWorkload_BareMetadataReachesEveryDistinctMember(t *testing.T) {
	hostnames := source.Hostnames{
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.11"}},
		{Name: "app.example.com", Source: "traefik", Metadata: map[string]string{"traefik.entrypoint": "web"}},
	}
	selected := SelectRoutingClaims(hostnames)
	if len(selected) != 2 {
		t.Fatalf("selected = %+v, want two distinct members", selected)
	}
	for _, claim := range selected {
		if claim.Metadata["traefik.entrypoint"] != "web" {
			t.Fatalf("metadata = %v, want entrypoint on every member", claim.Metadata)
		}
	}
}

func TestKubernetesRoutingKeepsCompleteExplicitClaimAndIndependentDeclarations(t *testing.T) {
	const name = "app.example.com"
	adopt := true
	explicit := source.Hostname{
		Name: name, Source: "kubernetes", Router: "service:default/app",
		RecordHints: &source.RecordHints{Provider: "internal", Type: "CNAME", Target: "target.example.net", TTL: 120,
			AdoptExisting: &adopt, Metadata: map[string]string{"proxied": "false"}},
	}
	simple := source.Hostname{Name: "APP.EXAMPLE.COM.", Source: "dnsweaver",
		RecordHints: &source.RecordHints{TTL: 60, Metadata: map[string]string{"proxied": "true"}}}
	named := source.Hostname{Name: name, Source: "dnsweaver", Router: "peer",
		RecordHints: &source.RecordHints{Target: "192.0.2.10"}}
	routed := source.Hostname{Name: name, Source: "dnsweaver",
		RecordHints: &source.RecordHints{Provider: "external"}}
	unrelated := source.Hostname{Name: name, Source: "other",
		RecordHints: &source.RecordHints{Target: "192.0.2.11"}}
	otherName := source.Hostname{Name: "other.example.com", Source: "dnsweaver",
		RecordHints: &source.RecordHints{TTL: 60}}

	for _, order := range []string{"native_first", "kubernetes_first"} {
		t.Run(order, func(t *testing.T) {
			input := explicit
			hints := *explicit.RecordHints
			hints.Metadata = maps.Clone(hints.Metadata)
			adoptInput := adopt
			hints.AdoptExisting = &adoptInput
			input.RecordHints = &hints
			claims := source.Hostnames{simple, named, routed, unrelated, otherName, input}
			if order == "kubernetes_first" {
				slices.Reverse(claims)
			}
			want := source.Hostnames{named, routed, unrelated, otherName, explicit}
			if order == "kubernetes_first" {
				slices.Reverse(want)
			}
			got, complete := suppressKubernetesNativeDuplicates(claims)
			if !complete || !reflect.DeepEqual(got, want) {
				t.Fatalf("selected claims %v with complete=%v, want %v", got, complete, want)
			}
		})
	}
}

func TestExtractClaims_LeavesOtherSourceCombinationsAlone(t *testing.T) {
	const name = "app.example.com"
	for _, tc := range []struct {
		name     string
		platform workload.Platform
		native   bool
		kube     bool
		provider string
		want     int
	}{
		{name: "native_only", platform: workload.PlatformKubernetes, native: true, want: 1},
		{name: "kubernetes_only", platform: workload.PlatformKubernetes, kube: true, provider: "internal", want: 1},
		{name: "no_kubernetes_override", platform: workload.PlatformKubernetes, native: true, kube: true, want: 2},
		{name: "docker_workload", platform: workload.PlatformDocker, native: true, kube: true, provider: "internal", want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sources []*testMockSource
			if tc.native {
				sources = append(sources, newTestMockSource("dnsweaver", source.Hostname{Name: name, Source: "dnsweaver",
					RecordHints: &source.RecordHints{TTL: 60}}))
			}
			if tc.kube {
				sources = append(sources, newTestMockSource("kubernetes", source.Hostname{Name: name, Source: "kubernetes",
					RecordHints: &source.RecordHints{Provider: tc.provider, Target: "192.0.2.10"}}))
			}
			r := New(nil, testSourceRegistry(quietLogger(), sources...), testProviderRegistry(quietLogger()), WithLogger(quietLogger()))
			got := r.extractClaims(t.Context(), []workload.Workload{{Name: "app", Platform: tc.platform}}, NewResult(false))
			if !got.Complete || len(got.Claims) != tc.want {
				t.Fatalf("selected claims %v with complete=%v, want %d claims", got.Claims, got.Complete, tc.want)
			}
		})
	}
}

func TestExtractClaims_InvalidExplicitKubernetesNameDoesNotFallBack(t *testing.T) {
	const name = "app.example.com"
	sources := testSourceRegistry(quietLogger(),
		newTestMockSource("dnsweaver", source.Hostname{Name: name, Source: "dnsweaver", RecordHints: &source.RecordHints{TTL: 120}}),
		newTestMockSource("kubernetes", source.Hostname{Name: name, Source: "kubernetes",
			RecordHints: &source.RecordHints{Provider: "internal", Type: "SRV"}}),
	)
	r := New(nil, sources, testProviderRegistry(quietLogger()), WithLogger(quietLogger()))
	result := NewResult(false)
	got := r.extractClaims(t.Context(), []workload.Workload{{Name: "app", Platform: workload.PlatformKubernetes}}, result)
	if got.Complete || len(got.Claims) != 0 || result.HostnamesInvalid != 1 {
		t.Fatalf("invalid SRV name: claims %v, complete=%v, invalid=%d", got.Claims, got.Complete, result.HostnamesInvalid)
	}
}
