package rfc2136

import (
	"errors"
	"slices"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Neither the catalog nor a claim mentions the name, as after its claim was
// withdrawn. The caller has to be able to ask for it.
func TestListCoversTheNamesTheCallerAsksFor(t *testing.T) {
	for _, compact := range []bool{false, true} {
		p, err := New("test", signedConfig(compactDNSServer(t)))
		if err != nil {
			t.Fatal(err)
		}
		if compact {
			p.EnableCompactOwnership()
		}
		member, _ := pairedFixture()
		stored, err := p.toRFC2136Record(member)
		if err != nil {
			t.Fatal(err)
		}
		if createErr := p.client.Create(t.Context(), stored); createErr != nil {
			t.Fatal(createErr)
		}

		for _, tc := range []struct {
			asked []string
			want  int
		}{
			{nil, 0},
			{[]string{"PAIRED.example.com.", member.Hostname, "app.example.net", ""}, 1},
		} {
			records, err := p.List(provider.AlsoList(t.Context(), tc.asked...))
			if err != nil || len(records) != tc.want {
				t.Errorf("compact=%t: List() asked for %q = %+v, %v; want %d records", compact, tc.asked, records, err, tc.want)
			}
		}
	}
}

func TestUpdateReportsAConflictWhenTheOldTargetIsGone(t *testing.T) {
	p, err := New("test", &Config{Server: compactDNSServer(t), Zone: "example.com.", Timeout: 2, UseTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	next := old
	next.Target = "new.example.net"
	if err = p.Create(t.Context(), next); err != nil { // another writer was first
		t.Fatal(err)
	}

	err = p.Update(t.Context(), old, next)

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Update() = %v, want a conflict", err)
	}
	stored, err := p.client.Query(t.Context(), old.Hostname, dns.TypeCNAME)
	if err != nil || len(stored) != 1 || !slices.Contains([]string{"new.example.net", "new.example.net."}, stored[0].RData) {
		t.Fatalf("stored = %+v, %v; want the other writer's target", stored, err)
	}
}
