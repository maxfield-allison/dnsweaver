package pihole

import (
	"reflect"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestDNSInventoryRejectsNullMembers(t *testing.T) {
	for _, tt := range []struct {
		name, hosts, cnames, diagnostic string
	}{
		{"hosts", `["192.0.2.10 app.example.com",null]`, `["alias.example.com,app.example.com"]`, "hosts inventory"},
		{"CNAMEs", `["192.0.2.10 app.example.com"]`, `["alias.example.com,app.example.com",null]`, "CNAME inventory"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := legacyInventory(tt.hosts, tt.cnames)
			t.Run("list", func(t *testing.T) {
				p := legacyFixture(t, fixture)
				records, err := p.List(t.Context())
				if err == nil || !strings.Contains(err.Error(), tt.diagnostic) || records != nil {
					t.Errorf("List() = %+v, %v, want %s error and no partial inventory", records, err, tt.diagnostic)
				}
			})
			t.Run("read before delete", func(t *testing.T) {
				p := legacyFixture(t, fixture)
				record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
				if err := p.Delete(t.Context(), record); err == nil || !strings.Contains(err.Error(), tt.diagnostic) {
					t.Errorf("Delete() = %v, want %s error", err, tt.diagnostic)
				}
			})
		})
	}
}

func TestDNSInventoryPreservesEmptyArraysAndAliases(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		p := legacyFixture(t, legacyInventory(`[]`, `[]`))
		if records, err := p.List(t.Context()); err != nil || len(records) != 0 {
			t.Errorf("List() = %+v, %v, want an empty inventory", records, err)
		}
	})
	t.Run("populated", func(t *testing.T) {
		const host = "192.0.2.10 app.example.com other.example.com # comment"
		const cname = "alias.example.com,app.example.com,0 # comment"
		p := legacyFixture(t, legacyInventory(`["`+host+`"]`, `["`+cname+`"]`))
		want := []provider.Record{
			{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: DefaultTTL, ProviderID: host},
			{Hostname: "other.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: DefaultTTL, ProviderID: host},
			{Hostname: "alias.example.com", Type: provider.RecordTypeCNAME, Target: "app.example.com", ProviderID: cname},
		}
		if records, err := p.List(t.Context()); err != nil || !reflect.DeepEqual(records, want) {
			t.Errorf("List() = %+v, %v, want %+v", records, err, want)
		}
	})
}
