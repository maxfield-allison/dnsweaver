package powerdns

import (
	"errors"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The HTTP API of PowerDNS 5.1 stored `a\b` as `ab` for 3.x, whose claim still
// says `a\b`. Neither the claim nor a record with that value may be removed.
func TestAnUnverifiedTXTClaimIsKept(t *testing.T) {
	f := newFakePDNS(t)
	p := f.provider(t, f.config())
	p.EnableLegacyOwnership()
	member := provider.Record{Hostname: "path.example.com", Type: provider.RecordTypeTXT, Target: `a\b`, TTL: 300}
	stored := member
	stored.Target = "ab"
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
	for _, record := range []provider.Record{member, stored, claim} {
		testutil.RequireNoError(t, p.Create(t.Context(), record))
	}
	before, err := p.List(t.Context())
	testutil.RequireNoError(t, err)

	for name, remove := range map[string]func() error{
		"pair":  func() error { return p.DeletePairedMember(t.Context(), member, claim) },
		"claim": func() error { return p.Delete(t.Context(), claim) },
	} {
		if err := remove(); !errors.Is(err, provider.ErrOwnershipState) {
			t.Errorf("%s: error = %v, want a hold", name, err)
		}
	}
	after, err := p.List(t.Context())
	testutil.RequireNoError(t, err)
	if len(before) != 3 || len(after) != len(before) {
		t.Errorf("records before = %d, after = %d; want all 3 kept", len(before), len(after))
	}
}

func TestAnUnverifiedTXTClaimStaysSeparateInCompactStorage(t *testing.T) {
	f := newFakePDNS(t)
	p := f.provider(t, f.config())
	backend, err := provider.NewCompactOwnershipProvider(p, "writer-a", "example.com", nil, nil)
	testutil.RequireNoError(t, err)
	testutil.UnverifiedTXTClaimStaysSeparate(t, p, backend)
}
