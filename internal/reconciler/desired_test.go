package reconciler

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

func TestCompileDesiredRecordSets_PreservesDistinctMembersAndClaimCounts(t *testing.T) {
	mock := newTestMockProvider("dns")
	providers := testProviderRegistry(quietLogger(), mock)
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA,
		Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance() error = %v", err)
	}
	r := New(nil, source.NewRegistry(quietLogger()), providers, WithLogger(quietLogger()))

	claims := []*source.Hostname{
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.11"}},
		{Name: "app.example.com", Source: "traefik", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
	}
	compiled := r.compileDesiredRecordSets(claims)
	if len(compiled.Sets) != 1 {
		t.Fatalf("sets = %d, want 1", len(compiled.Sets))
	}
	set := compiled.Sets[0]
	if len(set.Members) != 2 {
		t.Fatalf("members = %+v, want two distinct targets", set.Members)
	}
	if set.Members[0].Record.Target != "192.0.2.10" || set.Members[0].ClaimCount != 2 {
		t.Fatalf("first member = %+v, want target .10 with two claims", set.Members[0])
	}
	if set.Members[1].Record.Target != "192.0.2.11" || set.Members[1].ClaimCount != 1 {
		t.Fatalf("second member = %+v, want target .11 with one claim", set.Members[1])
	}
}

func TestCompileDesiredRecordSets_PreservesDualStackClaims(t *testing.T) {
	mock := newTestMockProvider("dns")
	providers := testProviderRegistry(quietLogger(), mock)
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA,
		Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance() error = %v", err)
	}
	r := New(nil, source.NewRegistry(quietLogger()), providers, WithLogger(quietLogger()))
	claims := []*source.Hostname{
		{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.10"}},
		{Name: "vm.example.com", Source: "proxmox", RecordHints: &source.RecordHints{Type: "AAAA", Target: "2001:db8::10"}},
	}

	compiled := r.compileDesiredRecordSets(claims)
	if len(compiled.Sets) != 2 {
		t.Fatalf("sets = %+v, want separate A and AAAA sets", compiled.Sets)
	}
	if compiled.Sets[0].Key.RecordType != provider.RecordTypeA || compiled.Sets[1].Key.RecordType != provider.RecordTypeAAAA {
		t.Fatalf("record types = %s, %s", compiled.Sets[0].Key.RecordType, compiled.Sets[1].Key.RecordType)
	}
}

func TestCompileDesiredRecordSets_DeduplicatesBackendIdentity(t *testing.T) {
	first := newTestMockProvider("first")
	second := newTestMockProvider("second")
	identity := provider.ProviderIdentity{Type: "mock", Endpoint: "same", Zone: "example.com"}
	first.identity = &identity
	second.identity = &identity
	providers := testProviderRegistry(quietLogger(), first, second)
	for _, name := range []string{"first", "second"} {
		if err := providers.CreateInstance(provider.ProviderInstanceConfig{
			Name: name, TypeName: "mock", RecordType: provider.RecordTypeA,
			Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.com"},
		}); err != nil {
			t.Fatalf("CreateInstance(%s) error = %v", name, err)
		}
	}
	r := New(nil, source.NewRegistry(quietLogger()), providers, WithLogger(quietLogger()))
	compiled := r.compileDesiredRecordSets([]*source.Hostname{{Name: "app.example.com", Source: "traefik"}})
	if len(compiled.Sets) != 1 || compiled.Sets[0].Instance.Name() != "first" {
		t.Fatalf("sets = %+v, want first instance only", compiled.Sets)
	}
	if got := compiled.HostnameProviders["app.example.com"]; len(got) != 1 || got[0] != "first" {
		t.Fatalf("provider mapping = %v, want first", got)
	}
}

func TestCompileDesiredRecordSets_ProviderHintCannotWidenScope(t *testing.T) {
	mock := newTestMockProvider("restricted")
	providers := testProviderRegistry(quietLogger(), mock)
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "restricted",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "192.0.2.1",
		TTL:        300,
		Domains:    []string{"*.allowed.example"},
		MetadataFilters: map[string][]string{
			"traefik.entrypoint": {"internal"},
		},
	}); err != nil {
		t.Fatalf("CreateInstance() error = %v", err)
	}
	r := New(nil, source.NewRegistry(quietLogger()), providers, WithLogger(quietLogger()))

	tests := []struct {
		name     string
		claim    *source.Hostname
		wantSets int
	}{
		{
			name: "domain outside provider scope is denied",
			claim: &source.Hostname{
				Name: "outside.denied.example", Metadata: map[string]string{"traefik.entrypoint": "internal"},
				RecordHints: &source.RecordHints{Provider: "restricted", Target: "192.0.2.55"},
			},
		},
		{
			name: "metadata outside provider scope is denied",
			claim: &source.Hostname{
				Name: "app.allowed.example", Metadata: map[string]string{"traefik.entrypoint": "external"},
				RecordHints: &source.RecordHints{Provider: "restricted", Target: "192.0.2.55"},
			},
		},
		{
			name: "in-scope explicit route remains supported",
			claim: &source.Hostname{
				Name: "app.allowed.example", Metadata: map[string]string{"traefik.entrypoint": "internal"},
				RecordHints: &source.RecordHints{Provider: "restricted", Target: "192.0.2.55"},
			},
			wantSets: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled := r.compileDesiredRecordSets([]*source.Hostname{tt.claim})
			if len(compiled.Sets) != tt.wantSets {
				t.Fatalf("sets = %d, want %d", len(compiled.Sets), tt.wantSets)
			}
			if tt.wantSets == 0 {
				if len(compiled.Skipped) != 1 || compiled.Skipped[0].Status != StatusSkipped {
					t.Fatalf("skipped = %+v, want one denied action", compiled.Skipped)
				}
				return
			}
			if len(compiled.Skipped) != 0 || compiled.Sets[0].Instance.Name() != "restricted" {
				t.Fatalf("compiled = %+v, want restricted provider only", compiled)
			}
		})
	}
}

func TestAppendUnique(t *testing.T) {
	tests := []struct {
		name  string
		slice []string
		value string
		want  int // expected length
	}{
		{
			name:  "append to nil",
			slice: nil,
			value: "a",
			want:  1,
		},
		{
			name:  "append new value",
			slice: []string{"a"},
			value: "b",
			want:  2,
		},
		{
			name:  "skip duplicate",
			slice: []string{"a", "b"},
			value: "a",
			want:  2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := appendUnique(tt.slice, tt.value)
			if len(got) != tt.want {
				t.Errorf("appendUnique() len = %d, want %d", len(got), tt.want)
			}
		})
	}
}
