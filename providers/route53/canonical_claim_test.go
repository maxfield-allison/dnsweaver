package route53

import (
	"errors"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

var claimSpellingCases = []struct {
	name     string
	rrType   provider.RecordType
	original string
	next     string
	nextWire string
}{
	{"CNAME", provider.RecordTypeCNAME, "Target.Example.Test.", "Next.Example.Test.", "next.example.test."},
	{"IPv6", provider.RecordTypeAAAA, "2001:0DB8:0:0:0:0:0:1", "2001:0DB8:0:0:0:0:0:2", "2001:db8::2"},
}

func TestConvenienceWithdrawalAcceptsOriginalTargetSpelling(t *testing.T) {
	for _, tc := range claimSpellingCases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
			member := provider.Record{Hostname: dataName, Type: tc.rrType, Target: tc.original, TTL: 30}
			instance := &provider.ProviderInstance{Provider: testProvider(t, "writer", api), TTL: 120, InstanceID: "writer"}
			metadata := map[string]string{"label": "preserved"}
			if inserted, err := instance.CreateOwnedMember(t.Context(), member, metadata); !inserted || err != nil {
				t.Fatalf("creation inserted=%v error=%v", inserted, err)
			}
			restarted := &provider.ProviderInstance{Provider: testProvider(t, "writer", api), TTL: 120, InstanceID: "writer"}
			if err := restarted.DeleteOwnedMember(t.Context(), member, metadata); err != nil {
				t.Fatalf("withdrawal from original input: %v", err)
			}
			if len(api.sets) != 0 || len(api.batches) != 2 {
				t.Fatalf("withdrawal left %d RRsets after %d batches", len(api.sets), len(api.batches))
			}
		})
	}
}

// Advertise capability in the fake test only so ProviderInstance exercises the
// replacement seam. The production adapter's capabilities stay dormant.
type capableTestProvider struct{ *Provider }

func (capableTestProvider) Capabilities() provider.Capabilities {
	return provider.Capabilities{SupportsOwnershipTXT: true}
}

func TestReplacementUsesCanonicalBuiltOrExactListedClaim(t *testing.T) {
	for _, tc := range claimSpellingCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, useInventory := range []bool{false, true} {
				api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
				old := provider.Record{Hostname: dataName, Type: tc.rrType, Target: tc.original, TTL: 30}
				next := old
				next.Target = tc.next
				p := testProvider(t, "writer", api)
				instance := &provider.ProviderInstance{Provider: capableTestProvider{p}, TTL: 120, InstanceID: "writer"}
				oldClaim, err := instance.OwnedMemberClaim(old, nil)
				if err != nil {
					t.Fatal(err)
				}
				nextClaim, err := instance.OwnedMemberClaim(next, nil)
				if err != nil {
					t.Fatal(err)
				}
				mustInsert(t, p, old, oldClaim)
				if useInventory {
					records, err := instance.Provider.List(t.Context())
					if err != nil || len(records) != 2 {
						t.Fatalf("listed %d records error=%v", len(records), err)
					}
					old, oldClaim = records[0], records[1]
				}
				if err := instance.ReplaceOwnedMember(t.Context(), old, oldClaim, next, nextClaim); err != nil {
					t.Fatalf("replacement from inventory=%v error=%v", useInventory, err)
				}
				assertPhysical(t, api, dataName, types.RRType(tc.rrType), 30, tc.nextWire)
				assertPhysical(t, api, claimName, types.RRTypeTxt, 120, `"`+nextClaim.Target+`"`)
				if len(api.batches) != 2 {
					t.Fatalf("replacement submitted %d total batches", len(api.batches))
				}
			}
		})
	}
}

func TestDirectProspectiveOperationsRejectNoncanonicalClaim(t *testing.T) {
	for _, tc := range claimSpellingCases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{list: func(*sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
				t.Fatal("noncanonical claim must be rejected before inventory reads")
				return nil, nil
			}}
			p := testProvider(t, "writer", api)
			member := provider.Record{Hostname: dataName, Type: tc.rrType, Target: tc.original, TTL: 30}
			noncanonical := provider.MemberOwnershipRecord(dataName, 120, "writer", member, nil)
			if made, err := p.CreateOwnedMember(t.Context(), member, noncanonical); made || !errors.Is(err, provider.ErrOwnershipState) {
				t.Fatalf("noncanonical creation made=%v error=%v", made, err)
			}
			old, oldClaim := testPair(ownedIP, "writer")
			if err := p.ReplaceOwnedMember(t.Context(), old, oldClaim, member, noncanonical); !errors.Is(err, provider.ErrOwnershipState) {
				t.Fatalf("noncanonical prospective replacement error=%v", err)
			}
			if len(api.batches) != 0 {
				t.Fatalf("noncanonical input caused %d writes", len(api.batches))
			}
		})
	}
}

func TestExactWithdrawalDoesNotSubstituteClaimSpellingOrOwner(t *testing.T) {
	for _, alternate := range []string{"stale spelling", "duplicate spelling", "foreign owner"} {
		t.Run(alternate, func(t *testing.T) {
			api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
			member := provider.Record{Hostname: dataName, Type: provider.RecordTypeCNAME, Target: "Target.Example.Test.", TTL: 30}
			p := testProvider(t, "writer", api)
			instance := &provider.ProviderInstance{Provider: p, TTL: 120, InstanceID: "writer"}
			canonicalClaim, err := instance.OwnedMemberClaim(member, nil)
			if err != nil {
				t.Fatal(err)
			}
			mustInsert(t, p, member, canonicalClaim)
			olderClaim := provider.MemberOwnershipRecord(dataName, 120, "writer", member, nil)
			input := olderClaim
			if alternate != "stale spelling" {
				other := olderClaim
				if alternate == "foreign owner" {
					other = provider.MemberOwnershipRecord(dataName, 120, "foreign", member, nil)
				}
				api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 120, `"`+canonicalClaim.Target+`"`, `"`+other.Target+`"`)
				input = canonicalClaim
			}
			if err := instance.DeleteOwnedMemberWithClaim(t.Context(), member, input); !errors.Is(err, provider.ErrOwnershipState) || len(api.batches) != 1 {
				t.Fatalf("exact withdrawal error=%v writes=%d", err, len(api.batches))
			}
			assertPhysical(t, api, dataName, types.RRTypeCname, 30, "target.example.test.")
		})
	}
}
