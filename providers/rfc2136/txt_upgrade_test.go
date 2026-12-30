package rfc2136

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestLegacyTXTClaimHoldsTheName(t *testing.T) {
	for _, mode := range []string{"create", "delete"} {
		t.Run(mode, func(t *testing.T) {
			member := provider.Record{Hostname: "upgrade.example.com", Type: provider.RecordTypeTXT, Target: "blue\\\\green", TTL: 300}
			claim := provider.OwnershipRecord(member.Hostname, 300, "writer-a", nil)
			claim.Target = provider.MakeMemberOwnershipValue("writer-a", member, nil)
			endpoint := compactDNSServer(t)
			p := pairedProvider(t, endpoint)
			actual := member
			actual.Target = "blue\\green"
			if err := p.Create(t.Context(), actual); err != nil {
				t.Fatal(err)
			}
			if mode == "delete" {
				if err := p.Create(t.Context(), member); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.Create(t.Context(), claim); err != nil {
				t.Fatal(err)
			}
			var err error
			if mode == "create" {
				_, err = p.CreatePairedMember(t.Context(), member, claim)
			} else {
				err = p.DeletePairedMember(t.Context(), member, claim)
			}
			if err == nil || !strings.Contains(err.Error(), member.Hostname) || !strings.Contains(err.Error(), "TXT values with a backslash") {
				t.Errorf("error = %v; want the upgrade guide section for %s", err, member.Hostname)
			}
		})
	}
}

func TestCompactLegacyTXTClaimHoldsTheName(t *testing.T) {
	p := pairedProvider(t, compactDNSServer(t))
	backend, err := provider.NewCompactOwnershipProvider(p, "writer-a", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	member := provider.Record{Hostname: "upgrade.example.com", Type: provider.RecordTypeTXT, Target: "blue\\\\green", TTL: 300}
	claim := provider.OwnershipRecord(member.Hostname, 300, "writer-a", nil)
	claim.Target = provider.MakeMemberOwnershipValue("writer-a", member, nil)
	if err := backend.Create(t.Context(), claim); err != nil {
		t.Fatal(err)
	}

	inserted, err := backend.CreateWithOutcome(t.Context(), member)

	if inserted || err == nil || !strings.Contains(err.Error(), "TXT values with a backslash") {
		t.Errorf("inserted = %v, error = %v; want a hold for the compact claim", inserted, err)
	}
}

func TestOnlyABackslashMakesATXTClaimUnverified(t *testing.T) {
	for target, unverified := range map[string]bool{
		"plain": false, `a"b`: false, "\u00e9": false, `a\b`: true, `a\\b`: true, `a\098`: true,
	} {
		member := provider.Record{Hostname: "upgrade.example.com", Type: provider.RecordTypeTXT, Target: target, TTL: 300}
		if got := provider.HasUnverifiedTXTClaim(provider.MakeMemberOwnershipValue("writer-a", member, nil)); got != unverified {
			t.Errorf("%q: unverified = %v, want %v", target, got, unverified)
		}
	}
}

// The record behind the claim is gone, and neither the catalog nor the inventory
// shows the claim. A CNAME would hide it.
func TestAnUnlistedTXTClaimStopsACNAME(t *testing.T) {
	p := pairedProvider(t, compactDNSServer(t))
	old := provider.Record{Hostname: "upgrade.example.com", Type: provider.RecordTypeTXT, Target: `a\b`, TTL: 300}
	if err := p.Create(t.Context(), provider.MemberOwnershipRecord(old.Hostname, 300, "writer-a", old, nil)); err != nil {
		t.Fatal(err)
	}
	inserted, err := p.CreateWithOutcome(t.Context(), provider.Record{Hostname: old.Hostname, Type: provider.RecordTypeCNAME, Target: "app.example.com", TTL: 300})
	if inserted || !errors.Is(err, provider.ErrOwnershipState) {
		t.Errorf("inserted = %v, error = %v; want a hold", inserted, err)
	}
}

func TestAnUnverifiedTXTClaimStaysSeparateInCompactStorage(t *testing.T) {
	p := pairedProvider(t, compactDNSServer(t))
	backend, err := provider.NewCompactOwnershipProvider(p, "writer-a", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	testutil.UnverifiedTXTClaimStaysSeparate(t, p, backend)
}

func TestCatalogNamesRejectWorkloadWrites(t *testing.T) {
	for _, record := range []provider.Record{
		{Hostname: "_dnsweaver-catalog-0.example.com", Type: provider.RecordTypeTXT, Target: "v=spf1 -all"},
		{Hostname: "_DNSWEAVER-CATALOG-17.Example.COM", Type: provider.RecordTypeA, Target: "192.0.2.10"},
		{Hostname: "_DNSWEAVER-CATALOG-1023", Type: provider.RecordTypeCNAME, Target: "app.example.com"},
	} {
		t.Run(record.Hostname, func(t *testing.T) {
			var updates atomic.Int32
			endpoint := compactDNSServer(t, func(*dns.Msg) bool {
				updates.Add(1)
				return false
			})
			p := pairedProvider(t, endpoint)
			claim := provider.MemberOwnershipRecord(record.Hostname, 300, "writer-a", record, nil)
			_, err := p.CreatePairedMember(t.Context(), record, claim)
			if err == nil || !strings.Contains(err.Error(), record.Hostname) || !strings.Contains(err.Error(), "catalog") || updates.Load() != 0 {
				t.Errorf("error = %v, updates = %d; want a reserved catalog name error and no updates", err, updates.Load())
			}
		})
	}
}

func TestOnlyCatalogChunksAreReserved(t *testing.T) {
	p := pairedProvider(t, compactDNSServer(t))
	for _, name := range []string{"_dnsweaver-catalog-ops._tcp.example.com", "_dnsweaver-catalog-.example.com", "_dnsweaver-catalog-1a.example.com"} {
		text := provider.Record{Hostname: name, Type: provider.RecordTypeTXT, Target: "v=spf1 -all", TTL: 300}
		if err := p.Create(t.Context(), text); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
