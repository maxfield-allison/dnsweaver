package route53

import (
	"errors"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const testScope = "v1-0123456789abcdef0123456789abcdef"

func scopeClaim(member provider.Record, scope, ids string) provider.Record {
	metadata := map[string]string{"docker-scope": scope}
	if ids != "" {
		metadata["docker-ids"] = ids
	}
	return provider.MemberOwnershipRecord(member.Hostname, 15, "writer", member, metadata)
}

func mustInsert(t *testing.T, p *Provider, data, claim provider.Record) {
	t.Helper()
	if made, err := p.CreateOwnedMember(t.Context(), data, claim); !made || err != nil {
		t.Fatalf("initial insertion made=%v error=%v", made, err)
	}
}

func TestAtomicReplacementKeepsExistingSiblingsAndSourceMetadata(t *testing.T) {
	api := fakeZone()
	p := testProvider(t, "writer", api)
	old, oldClaim := testPair(ownedIP, "writer")
	next, nextClaim := testPair(otherIP, "writer")
	next.Metadata = map[string]string{"traefik.entrypoint": "web"}
	mustInsert(t, p, old, oldClaim)
	if err := p.ReplaceOwnedMember(t.Context(), old, oldClaim, next, nextClaim); err != nil {
		t.Fatal(err)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, otherIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+nextClaim.Target+`"`)
	if len(api.batches) != 2 || len(api.batches[1]) != 4 {
		t.Fatal("target replacement must use one guarded data and claim transaction")
	}
}

func TestAtomicCNAMETypeReplacement(t *testing.T) {
	api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
	p := testProvider(t, "writer", api)
	old, oldClaim := testPair(ownedIP, "writer")
	cname := provider.Record{Hostname: dataName, Type: provider.RecordTypeCNAME, Target: "target.example.test", TTL: 62}
	cnameClaim := provider.MemberOwnershipRecord(cname.Hostname, 15, "writer", cname, nil)
	mustInsert(t, p, old, oldClaim)
	if err := p.ReplaceOwnedMember(t.Context(), old, oldClaim, cname, cnameClaim); err != nil {
		t.Fatal(err)
	}
	if _, exists := api.sets[testKey(dataName, types.RRTypeA)]; exists {
		t.Fatal("replaced A RRset still exists")
	}
	assertPhysical(t, api, dataName, types.RRTypeCname, 62, "target.example.test.")
	assertPhysical(t, api, claimName, types.RRTypeTxt, 15, `"`+cnameClaim.Target+`"`)
	if err := p.ReplaceOwnedMember(t.Context(), cname, cnameClaim, old, oldClaim); err != nil {
		t.Fatal(err)
	}
	if _, exists := api.sets[testKey(dataName, types.RRTypeCname)]; exists {
		t.Fatal("replaced CNAME RRset still exists")
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 15, ownedIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 15, `"`+oldClaim.Target+`"`)
}

func TestContributorOnlyReplacementGuardsDataAcrossLostAcknowledgement(t *testing.T) {
	api := fakeZone()
	p := testProvider(t, "writer", api)
	member, _ := testPair(ownedIP, "writer")
	oldClaim := scopeClaim(member, testScope, "0000000000000012.0000000000000034")
	nextClaim := scopeClaim(member, testScope, "0000000000000012")
	mustInsert(t, p, member, oldClaim)
	api.loseReply = true
	if err := p.ReplaceOwnedMember(t.Context(), member, oldClaim, member, nextClaim); !errors.Is(err, ErrMutationUncertain) {
		t.Fatalf("lost acknowledgement error=%v", err)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+nextClaim.Target+`"`)
	if len(api.batches) != 2 || len(api.batches[1]) != 4 {
		t.Fatal("contributor update must guard both RRsets once")
	}
	if err := p.ReplaceOwnedMember(t.Context(), member, oldClaim, member, nextClaim); !errors.Is(err, provider.ErrOwnershipState) || len(api.batches) != 2 {
		t.Fatalf("old preimage after lost acknowledgement error=%v, writes=%d", err, len(api.batches))
	}
}

func TestContributorReplacementCannotChangeScopeOrLeaveCNAMEConflicts(t *testing.T) {
	api := fakeZone()
	p := testProvider(t, "writer", api)
	member, _ := testPair(ownedIP, "writer")
	oldClaim := scopeClaim(member, testScope, "0000000000000012")
	mustInsert(t, p, member, oldClaim)
	wrongScope := scopeClaim(member, "v1-abcdef0123456789abcdef0123456789", "0000000000000012")
	if err := p.ReplaceOwnedMember(t.Context(), member, oldClaim, member, wrongScope); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("cross-scope replacement error=%v", err)
	}
	cname := provider.Record{Hostname: dataName, Type: provider.RecordTypeCNAME, Target: "target.example.test", TTL: 62}
	cnameClaim := scopeClaim(cname, testScope, "0000000000000012")
	if err := p.ReplaceOwnedMember(t.Context(), member, oldClaim, cname, cnameClaim); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("CNAME transition with manual A sibling error=%v", err)
	}
	if len(api.batches) != 1 {
		t.Fatalf("invalid replacement caused %d total writes", len(api.batches))
	}
}

func TestInvalidDockerMarkerAndStaleCNAMEClaimHoldCreation(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(db *fakeAPI, member provider.Record)
	}{
		{"none with IDs", func(api *fakeAPI, member provider.Record) {
			claim := scopeClaim(member, "none", "garbage")
			api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 15, `"`+claim.Target+`"`)
		}},
		{"empty metadata key", func(api *fakeAPI, member provider.Record) {
			metadata := map[string]string{"docker-scope": testScope, "docker-ids": "0000000000000012", "": "x"}
			claim := provider.MemberOwnershipRecord(member.Hostname, 15, "writer", member, metadata)
			api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 15, `"`+claim.Target+`"`)
		}},
		{"stale CNAME", func(api *fakeAPI, member provider.Record) {
			member.Type, member.Target = provider.RecordTypeCNAME, "stale.example.test"
			claim := provider.MemberOwnershipRecord(member.Hostname, 15, "other", member, nil)
			api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 15, `"`+claim.Target+`"`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
			p := testProvider(t, "writer", api)
			member, marker := testPair(ownedIP, "writer")
			tc.seed(api, member)
			if made, err := p.CreateOwnedMember(t.Context(), member, marker); made || !errors.Is(err, provider.ErrOwnershipState) || len(api.batches) != 0 {
				t.Fatalf("malformed or conflicting marker made=%v error=%v writes=%d", made, err, len(api.batches))
			}
		})
	}
}

func TestEmptyListRequiresBothResponseFields(t *testing.T) {
	member, marker := testPair(ownedIP, "writer")
	for _, complete := range []bool{true, false} {
		api := &fakeAPI{list: func(input *sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
			if complete {
				return &sdk.ListResourceRecordSetsOutput{MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{}}, nil
			}
			return &sdk.ListResourceRecordSetsOutput{}, nil
		}}
		p := testProvider(t, "writer", api)
		err := p.DeleteOwnedMember(t.Context(), member, marker)
		if (complete && err != nil) || (!complete && !errors.Is(err, ErrInventory)) {
			t.Fatalf("response complete=%v deletion error=%v", complete, err)
		}
	}
}

func TestListPaginatesPastUnmanagedTXTWildcardAndPolicy(t *testing.T) {
	_, marker := testPair(ownedIP, "writer")
	calls := 0
	api := &fakeAPI{list: func(input *sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
		calls++
		if calls == 1 {
			if input.StartRecordName != nil || input.StartRecordType != "" {
				t.Fatal("first page did not start at the beginning")
			}
			alias := types.ResourceRecordSet{Name: aws.String("alias.example.test."), Type: types.RRTypeA, AliasTarget: &types.AliasTarget{}}
			weighted := testSet("api.example.test.", types.RRTypeAaaa, 300, "2001:db8::1")
			weighted.SetIdentifier = aws.String("weighted")
			weighted.Weight = aws.Int64(1)
			return &sdk.ListResourceRecordSetsOutput{
				MaxItems: input.MaxItems, IsTruncated: true, NextRecordName: aws.String(dataName), NextRecordType: types.RRTypeA,
				ResourceRecordSets: []types.ResourceRecordSet{
					testSet(`\052.example.test.`, types.RRTypeA, 60, manualIP),
					testSet("0.example.test.", types.RRTypeTxt, 60, `"unrelated"`),
					testSet("_domainkey.example.test.", types.RRTypeTxt, 60, `"k=rsa;" "p=chunked"`),
					alias,
					weighted,
				},
			}, nil
		}
		if calls != 2 || aws.ToString(input.StartRecordName) != dataName || input.StartRecordType != types.RRTypeA {
			t.Fatal("second page did not use the supplied continuation")
		}
		return &sdk.ListResourceRecordSetsOutput{
			MaxItems: input.MaxItems,
			ResourceRecordSets: []types.ResourceRecordSet{
				testSet(dataName, types.RRTypeA, 735, ownedIP),
				testSet(claimName, types.RRTypeTxt, 888, `"`+marker.Target+`"`),
			},
		}, nil
	}}
	p := testProvider(t, "writer", api)
	records, err := p.List(t.Context())
	targets := []string{}
	for _, record := range records {
		targets = append(targets, record.Target)
	}
	if err != nil || calls != 2 || !slices.Equal(targets, []string{ownedIP, marker.Target}) {
		t.Fatalf("list targets=%q calls=%d error=%v", targets, calls, err)
	}
}

func TestListRejectsAmbiguousOwnershipTXT(t *testing.T) {
	api := fakeZone()
	api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 15, `"heritage=dnsweaver" "unexpected"`)
	p := testProvider(t, "writer", api)
	if records, err := p.List(t.Context()); records != nil || !errors.Is(err, ErrInventory) {
		t.Fatalf("ambiguous zone list count=%d error=%v", len(records), err)
	}
}

func TestExplicitLegacyStorageAndDNSZoneAreRequired(t *testing.T) {
	api := fakeZone()
	for _, mode := range []string{"", "compact"} {
		if _, err := New("test", zoneID, zoneName, "writer", mode, api); !errors.Is(err, provider.ErrOwnershipState) {
			t.Fatalf("mode %q error=%v", mode, err)
		}
	}
	if _, err := New("test", zoneID, "", "writer", "legacy", api); err == nil {
		t.Fatal("construction without a DNS zone succeeded")
	}
}

func TestConfiguredChildOfSamePhysicalZoneCannotReadOrWrite(t *testing.T) {
	api := &fakeAPI{list: func(*sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
		t.Fatal("unverified hosted zone must not reach RRset inventory")
		return nil, nil
	}}
	apex := testProvider(t, "writer", api)
	child, err := New("child", zoneID, "sub.example.test", "writer", "legacy", api)
	if err != nil {
		t.Fatal(err)
	}
	if apex.Identity() != child.Identity() {
		t.Fatalf("same hosted zone ID split into different identities: %v vs %v", apex.Identity(), child.Identity())
	}
	member := provider.Record{Hostname: "app.sub.example.test", Type: provider.RecordTypeA, Target: ownedIP, TTL: 15}
	claim := provider.MemberOwnershipRecord(member.Hostname, 15, "writer", member, nil)
	if made, err := child.CreateOwnedMember(t.Context(), member, claim); made || !errors.Is(err, ErrInventory) {
		t.Fatalf("child without matching apex made=%v error=%v", made, err)
	}
	if err := child.DeleteOwnedMember(t.Context(), member, claim); !errors.Is(err, ErrInventory) {
		t.Fatalf("child deletion error=%v", err)
	}
	if err := child.ReplaceOwnedMember(t.Context(), member, claim, member, claim); !errors.Is(err, ErrInventory) {
		t.Fatalf("child replacement error=%v", err)
	}
	if records, err := child.List(t.Context()); records != nil || !errors.Is(err, ErrInventory) {
		t.Fatalf("child list count=%d error=%v", len(records), err)
	}
	if err := child.Ping(t.Context()); !errors.Is(err, ErrInventory) {
		t.Fatalf("child ping error=%v", err)
	}
	if len(api.batches) != 0 {
		t.Fatalf("unverified child caused %d writes", len(api.batches))
	}
}

func TestForeignCompactStatePreventsAllOwnedWrites(t *testing.T) {
	api := fakeZone()
	p := testProvider(t, "writer", api)
	member, claim := testPair(ownedIP, "writer")
	next, nextClaim := testPair(otherIP, "writer")
	mustInsert(t, p, member, claim)

	// A compact writer can publish at an owner-specific name far from the
	// answer and per-host marker. Native Route 53 trials require a dedicated
	// zone whose write boundary prevents concurrent compact publication.
	foreign := provider.OwnershipOwnerManifestName(zoneName, "foreign") + "."
	api.sets[testKey(foreign, types.RRTypeTxt)] = testSet(foreign, types.RRTypeTxt, 120, `"dnsweaver-state=v1:" "foreign-page"`)
	if made, err := p.CreateOwnedMember(t.Context(), next, nextClaim); made || !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("mixed zone insertion made=%v error=%v", made, err)
	}
	if err := p.DeleteOwnedMember(t.Context(), member, claim); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("mixed zone deletion error=%v", err)
	}
	if err := p.ReplaceOwnedMember(t.Context(), member, claim, next, nextClaim); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("mixed zone replacement error=%v", err)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+claim.Target+`"`)
	if len(api.batches) != 1 {
		t.Fatalf("mixed zone submitted %d additional writes", len(api.batches)-1)
	}
}

func TestPreexistingNoncanonicalClaimRequiresExactObservedMarker(t *testing.T) {
	member := provider.Record{Hostname: dataName, Type: provider.RecordTypeCNAME, Target: "Target.Example.Test.", TTL: 30}
	claim := provider.MemberOwnershipRecord(member.Hostname, 120, "writer", member, nil)
	api := &fakeAPI{sets: map[cursor]types.ResourceRecordSet{
		testKey(dataName, types.RRTypeCname): testSet(dataName, types.RRTypeCname, 30, "target.example.test."),
		testKey(claimName, types.RRTypeTxt):  testSet(claimName, types.RRTypeTxt, 120, `"`+claim.Target+`"`),
	}}
	instance := &provider.ProviderInstance{Provider: testProvider(t, "writer", api), TTL: 120, InstanceID: "writer"}
	records, err := instance.Provider.List(t.Context())
	if err != nil || len(records) != 2 || records[0].Target != "target.example.test" || records[1].Target != claim.Target {
		t.Fatalf("restart inventory %+v error=%v", records, err)
	}
	if err := instance.DeleteOwnedMember(t.Context(), records[0], nil); !errors.Is(err, provider.ErrOwnershipState) || len(api.batches) != 0 {
		t.Fatalf("reconstructed marker deletion error=%v writes=%d", err, len(api.batches))
	}
	if err := instance.DeleteOwnedMemberWithClaim(t.Context(), records[0], records[1]); err != nil || len(api.sets) != 0 {
		t.Fatalf("exact observed marker deletion error=%v sets=%d", err, len(api.sets))
	}
}

func TestListRejectsOutOfZoneRowsAndContinuation(t *testing.T) {
	for _, outsideRow := range []bool{true, false} {
		api := &fakeAPI{list: func(input *sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
			if outsideRow {
				return &sdk.ListResourceRecordSetsOutput{
					MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{testSet("app.other.test.", types.RRTypeA, 60, manualIP)},
				}, nil
			}
			return &sdk.ListResourceRecordSetsOutput{
				MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{testSet(dataName, types.RRTypeA, 60, manualIP)},
				IsTruncated: true, NextRecordName: aws.String("app.other.test."), NextRecordType: types.RRTypeA,
			}, nil
		}}
		p := testProvider(t, "writer", api)
		if records, err := p.List(t.Context()); records != nil || !errors.Is(err, ErrInventory) {
			t.Fatalf("outside row=%v list=%+v error=%v", outsideRow, records, err)
		}
	}
}
