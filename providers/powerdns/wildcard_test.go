package powerdns

import (
	"fmt"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// A wildcard answers for a name that holds nothing. Its answer must neither keep
// a workload's own record from being created nor pass for that record.
func TestAWildcardDoesNotStandInForTheRecord(t *testing.T) {
	for _, wildcard := range []struct{ rtype, content string }{
		{"A", "192.0.2.200"}, {"A", "192.0.2.10"}, {"CNAME", "elsewhere.example.net."}, {"TXT", `"wildcard text"`},
	} {
		for _, member := range []provider.Record{
			{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300},
			{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "elsewhere.example.net", TTL: 300},
			{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "wildcard text", TTL: 300},
		} {
			t.Run(fmt.Sprintf("%s %s, %s wanted", wildcard.rtype, wildcard.content, member.Type), func(t *testing.T) {
				f := newFakePDNS(t)
				p := f.provider(t, f.config())
				f.seed("*.example.com.", wildcard.rtype, 60, wildcard.content, false)
				claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)

				inserted, err := p.CreateWithOutcome(t.Context(), member)
				if err != nil || !inserted || len(f.enabled("app.example.com.", string(member.Type))) != 1 {
					t.Fatalf("insert = %t, %v; rows = %v", inserted, err, f.rows)
				}
				if err := p.Delete(t.Context(), member); err != nil {
					t.Fatal(err)
				}

				p.EnableLegacyOwnership()
				inserted, err = p.CreatePairedMember(t.Context(), member, claim)
				if err != nil || !inserted || len(f.enabled("app.example.com.", string(member.Type))) != 1 {
					t.Fatalf("paired insert = %t, %v; rows = %v", inserted, err, f.rows)
				}
				if err := p.DeletePairedMember(t.Context(), member, claim); err != nil {
					t.Fatal(err)
				}
				if len(f.rows) != 1 || f.rows[0].rr.Header().Name != "*.example.com." {
					t.Errorf("rows = %v, want only the wildcard", f.rows)
				}
			})
		}
	}
}
