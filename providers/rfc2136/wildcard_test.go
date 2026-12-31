package rfc2136

import (
	"fmt"
	"slices"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// A wildcard answers for a name that holds nothing. Its answer must not be
// listed as that name's record, keep a workload's own record from being created
// or pass for it, or keep the name in the catalog once the record is gone.
func TestAWildcardDoesNotStandInForTheRecord(t *testing.T) {
	for _, wildcard := range []string{"A 192.0.2.200", "A 192.0.2.10", "CNAME elsewhere.example.net.", `TXT "wildcard text"`} {
		for _, member := range []provider.Record{
			{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300},
			{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "elsewhere.example.net", TTL: 300},
			{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "wildcard text", TTL: 300},
		} {
			t.Run(fmt.Sprintf("%s, %s wanted", wildcard, member.Type), func(t *testing.T) {
				addr := compactDNSServer(t)
				row, err := dns.NewRR("*.example.com. 60 IN " + wildcard)
				if err != nil {
					t.Fatal(err)
				}
				seedOwnershipFixtureRRs(t, addr, "example.com.", row)
				p := pairedProvider(t, addr)
				claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
				held := func() []provider.RecordType {
					t.Helper()
					records, err := p.List(provider.AlsoList(t.Context(), member.Hostname))
					if err != nil {
						t.Fatal(err)
					}
					var types []provider.RecordType
					for _, record := range records {
						if record.Hostname == member.Hostname {
							types = append(types, record.Type)
						}
					}
					return types
				}

				if types := held(); len(types) != 0 {
					t.Fatalf("listed %v for a name without records", types)
				}
				inserted, err := p.CreateWithOutcome(t.Context(), member)
				if err != nil || !inserted || !slices.Equal(held(), []provider.RecordType{member.Type}) {
					t.Fatalf("insert = %t, %v; listed %v", inserted, err, held())
				}
				if err := p.Delete(t.Context(), member); err != nil {
					t.Fatal(err)
				}
				inserted, err = p.CreatePairedMember(t.Context(), member, claim)
				if err != nil || !inserted || !slices.Equal(held(), []provider.RecordType{member.Type}) {
					t.Fatalf("paired insert = %t, %v; listed %v", inserted, err, held())
				}
				if err := p.DeletePairedMember(t.Context(), member, claim); err != nil {
					t.Fatal(err)
				}
				if names, err := p.legacyOwnershipNames(t.Context()); err != nil || len(names) != 0 || len(held()) != 0 {
					t.Errorf("catalog = %v, %v; listed %v; want nothing left", names, err, held())
				}
			})
		}
	}
}

// A wildcard TXT, such as a zone-wide SPF policy, also answers for the names
// that hold ownership state. It is neither damaged state nor a pending migration.
func TestAWildcardTXTIsNotOwnershipState(t *testing.T) {
	for _, mode := range []string{"legacy", "compact"} {
		t.Run(mode, func(t *testing.T) {
			addr := compactDNSServer(t)
			row, err := dns.NewRR(`*.example.com. 60 IN TXT "v=spf1 -all"`)
			if err != nil {
				t.Fatal(err)
			}
			seedOwnershipFixtureRRs(t, addr, "example.com.", row)
			storage := ownershipFixtureStorage(t, addr, "example.com.", "writer-a", mode)

			if pending, err := storage.OwnershipMigrationPending(t.Context()); err != nil || pending {
				t.Fatalf("migration pending = %t, %v; want an empty, readable state", pending, err)
			}
			if err := storage.MigrateOwnership(t.Context()); err != nil {
				t.Fatal(err)
			}

			member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
			for _, record := range []provider.Record{member, claim} {
				if err := storage.Create(t.Context(), record); err != nil {
					t.Fatal(err)
				}
			}
			if pending, err := storage.OwnershipMigrationPending(t.Context()); err != nil || pending {
				t.Fatalf("with a claim, migration pending = %t, %v; want a settled, readable state", pending, err)
			}
			records, err := storage.List(t.Context())
			if err != nil || !slices.ContainsFunc(records, func(r provider.Record) bool { return r.Target == claim.Target }) {
				t.Fatalf("records = %v, %v; want the claim listed", records, err)
			}
		})
	}
}
