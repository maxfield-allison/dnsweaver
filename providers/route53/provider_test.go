package route53

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/smithy-go"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	zoneID    = "Z12345EXAMPLE"
	zoneName  = "example.test"
	dataName  = "app.example.test."
	claimName = "_dnsweaver.app.example.test."
	manualIP  = "192.0.2.10"
	ownedIP   = "192.0.2.20"
	otherIP   = "192.0.2.30"
	manualTXT = `"operator\040notes"`
)

type fakeAPI struct {
	mu           sync.Mutex
	sets         map[cursor]types.ResourceRecordSet
	batches      [][]types.Change
	getCalls     int
	beforeChange func(context.Context) error
	list         func(*sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error)
	loseReply    bool
	changeError  error
	getResult    *types.ChangeInfo
}

func (f *fakeAPI) GetHostedZone(_ context.Context, input *sdk.GetHostedZoneInput, _ ...func(*sdk.Options)) (*sdk.GetHostedZoneOutput, error) {
	if aws.ToString(input.Id) != zoneID {
		return nil, errors.New("unexpected hosted zone")
	}
	return &sdk.GetHostedZoneOutput{HostedZone: &types.HostedZone{Id: aws.String("/hostedzone/" + zoneID), Name: aws.String(zoneName + ".")}}, nil
}

func (f *fakeAPI) ListResourceRecordSets(_ context.Context, input *sdk.ListResourceRecordSetsInput, _ ...func(*sdk.Options)) (*sdk.ListResourceRecordSetsOutput, error) {
	if aws.ToString(input.HostedZoneId) != zoneID {
		return nil, errors.New("unexpected hosted zone")
	}
	if f.list != nil {
		return f.list(input)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sets := make([]types.ResourceRecordSet, 0)
	for _, set := range f.sets {
		if input.StartRecordName == nil || compareNames(aws.ToString(set.Name), *input.StartRecordName) >= 0 {
			sets = append(sets, set)
		}
	}
	slices.SortFunc(sets, func(a, b types.ResourceRecordSet) int {
		if order := compareNames(aws.ToString(a.Name), aws.ToString(b.Name)); order != 0 {
			return order
		}
		return strings.Compare(string(a.Type), string(b.Type))
	})
	return &sdk.ListResourceRecordSetsOutput{MaxItems: input.MaxItems, ResourceRecordSets: sets}, nil
}

func (f *fakeAPI) ChangeResourceRecordSets(ctx context.Context, input *sdk.ChangeResourceRecordSetsInput, options ...func(*sdk.Options)) (*sdk.ChangeResourceRecordSetsOutput, error) {
	var cfg sdk.Options
	for _, configure := range options {
		configure(&cfg)
	}
	if aws.ToString(input.HostedZoneId) != zoneID || cfg.Retryer == nil || cfg.Retryer.MaxAttempts() != 1 {
		return nil, errors.New("expected explicit hosted zone and one write attempt")
	}
	if f.beforeChange != nil {
		if err := f.beforeChange(ctx); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, input.ChangeBatch.Changes)
	if f.changeError != nil {
		return nil, f.changeError
	}
	updated := maps.Clone(f.sets)
	for _, change := range input.ChangeBatch.Changes {
		set := *change.ResourceRecordSet
		key := testKey(aws.ToString(set.Name), set.Type)
		current, exists := updated[key]
		switch change.Action {
		case types.ChangeActionCreate:
			if exists {
				return nil, &types.InvalidChangeBatch{}
			}
			updated[key] = set
		case types.ChangeActionDelete:
			if !exists || !reflect.DeepEqual(current, set) {
				return nil, &types.InvalidChangeBatch{}
			}
			delete(updated, key)
		default:
			return nil, errors.New("unexpected mutation mode")
		}
	}
	f.sets = updated
	if f.loseReply {
		return nil, context.DeadlineExceeded
	}
	return &sdk.ChangeResourceRecordSetsOutput{ChangeInfo: pendingChange()}, nil
}

func (f *fakeAPI) GetChange(_ context.Context, input *sdk.GetChangeInput, _ ...func(*sdk.Options)) (*sdk.GetChangeOutput, error) {
	if aws.ToString(input.Id) != "C12345" {
		return nil, errors.New("unexpected change ID")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	result := f.getResult
	if result == nil {
		result = pendingChange()
	}
	return &sdk.GetChangeOutput{ChangeInfo: result}, nil
}

func pendingChange() *types.ChangeInfo {
	return &types.ChangeInfo{Id: aws.String("/change/C12345"), Status: types.ChangeStatusPending}
}

func testKey(name string, rrType types.RRType) cursor { return cursor{name: name, rrType: rrType} }

func testSet(name string, rrType types.RRType, ttl int64, values ...string) types.ResourceRecordSet {
	set := types.ResourceRecordSet{Name: aws.String(name), Type: rrType, TTL: aws.Int64(ttl)}
	for _, value := range values {
		set.ResourceRecords = append(set.ResourceRecords, types.ResourceRecord{Value: aws.String(value)})
	}
	return set
}

func fakeZone() *fakeAPI {
	return &fakeAPI{sets: map[cursor]types.ResourceRecordSet{
		testKey(dataName, types.RRTypeA):    testSet(dataName, types.RRTypeA, 735, manualIP),
		testKey(claimName, types.RRTypeTxt): testSet(claimName, types.RRTypeTxt, 888, manualTXT),
	}}
}

func testProvider(t *testing.T, owner string, api API) *Provider {
	t.Helper()
	p, err := New("test", "/hostedzone/"+zoneID, "Example.Test.", owner, "legacy", api)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testPair(target, owner string) (provider.Record, provider.Record) {
	record := provider.Record{Hostname: dataName, Type: provider.RecordTypeA, Target: target, TTL: 15}
	return record, provider.MemberOwnershipRecord(dataName, 15, owner, record, nil)
}

func assertPhysical(t *testing.T, api *fakeAPI, name string, rrType types.RRType, ttl int64, values ...string) {
	t.Helper()
	got := api.sets[testKey(name, rrType)]
	if !reflect.DeepEqual(got, testSet(name, rrType, ttl, values...)) {
		var raw []string
		for _, value := range got.ResourceRecords {
			raw = append(raw, aws.ToString(value.Value))
		}
		t.Fatalf("RRset %s/%s TTL=%d and values=%q, want TTL=%d and values=%q", name, rrType, aws.ToInt64(got.TTL), raw, ttl, values)
	}
}

func TestTwoWritersRaceAndOnlyWinnerCanWithdraw(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	api := fakeZone()
	first, second := testProvider(t, "first", api), testProvider(t, "second", api)
	data, claimFirst := testPair(ownedIP, "first")
	_, claimSecond := testPair(ownedIP, "second")
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	api.beforeChange = func(ctx context.Context) error {
		arrived <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	type result struct {
		client *Provider
		claim  provider.Record
		made   bool
		err    error
	}
	out := make(chan result, 2)
	for _, attempt := range []result{{client: first, claim: claimFirst}, {client: second, claim: claimSecond}} {
		go func() {
			attempt.made, attempt.err = attempt.client.CreateOwnedMember(ctx, data, attempt.claim)
			out <- attempt
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("both writers did not read the original preimage", ctx.Err())
		}
	}
	close(release)
	winner, loser := <-out, <-out
	if !winner.made {
		winner, loser = loser, winner
	}
	if !winner.made || winner.err != nil || loser.made || !errors.Is(loser.err, ErrChangeRejected) {
		t.Fatalf("winner made=%v error=%v, loser made=%v error=%v", winner.made, winner.err, loser.made, loser.err)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+winner.claim.Target+`"`)
	if api.getCalls != 1 || len(api.batches) != 2 {
		t.Fatalf("changes=%d confirmations=%d, want two guarded attempts and one confirmation", len(api.batches), api.getCalls)
	}
	api.beforeChange = nil
	other, claimOther := testPair(otherIP, loser.client.instanceID)
	if made, err := loser.client.CreateOwnedMember(ctx, other, claimOther); !made || err != nil {
		t.Fatalf("independent sibling insertion made=%v error=%v", made, err)
	}
	if err := loser.client.DeleteOwnedMember(ctx, data, loser.claim); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("loser withdrawal got %v, want ownership error", err)
	}
	if err := winner.client.DeleteOwnedMember(ctx, data, winner.claim); err != nil {
		t.Fatal(err)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, otherIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+claimOther.Target+`"`)
}

func TestStaleClaimAndDataPreimagesRejectWholeBatch(t *testing.T) {
	for _, phase := range []string{"insertion data", "withdrawal claim"} {
		t.Run(phase, func(t *testing.T) {
			api := fakeZone()
			p := testProvider(t, "writer", api)
			data, claim := testPair(ownedIP, "writer")
			if phase == "insertion data" {
				api.beforeChange = func(context.Context) error {
					api.sets[testKey(dataName, types.RRTypeA)] = testSet(dataName, types.RRTypeA, 735, manualIP, otherIP)
					return nil
				}
				made, err := p.CreateOwnedMember(t.Context(), data, claim)
				if made || !errors.Is(err, ErrChangeRejected) {
					t.Fatalf("stale insertion made=%v error=%v", made, err)
				}
				assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, otherIP)
				assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT)
				return
			}
			if made, err := p.CreateOwnedMember(t.Context(), data, claim); !made || err != nil {
				t.Fatalf("insertion made=%v error=%v", made, err)
			}
			api.beforeChange = func(context.Context) error {
				api.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 888, manualTXT, `"changed"`)
				return nil
			}
			if err := p.DeleteOwnedMember(t.Context(), data, claim); !errors.Is(err, ErrChangeRejected) {
				t.Fatalf("stale withdrawal got %v, want batch rejection", err)
			}
			assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
			assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"changed"`)
		})
	}
}

func TestLostWriteReplyRequiresFreshEvidence(t *testing.T) {
	api := fakeZone()
	api.loseReply = true
	p := testProvider(t, "writer", api)
	data, claim := testPair(ownedIP, "writer")
	if made, err := p.CreateOwnedMember(t.Context(), data, claim); made || !errors.Is(err, ErrMutationUncertain) {
		t.Fatalf("lost reply made=%v error=%v", made, err)
	}
	if len(api.batches) != 1 || api.getCalls != 0 {
		t.Fatalf("lost reply caused %d writes and %d GetChange calls", len(api.batches), api.getCalls)
	}
	assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
	assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+claim.Target+`"`)
	p = testProvider(t, "writer", api)
	if made, err := p.CreateOwnedMember(t.Context(), data, claim); made || err != nil || len(api.batches) != 1 {
		t.Fatalf("existing matching pair made=%v error=%v writes=%d", made, err, len(api.batches))
	}
}

func TestPartialPreimageDoesNotAuthorizeDeletion(t *testing.T) {
	for _, fault := range []string{"missing cursor type", "later page failed", "wrong continuation row", "empty continuation"} {
		t.Run(fault, func(t *testing.T) {
			api := fakeZone()
			p := testProvider(t, "writer", api)
			data, claim := testPair(ownedIP, "writer")
			if made, err := p.CreateOwnedMember(t.Context(), data, claim); !made || err != nil {
				t.Fatalf("initial insert made=%v err=%v", made, err)
			}
			listCalls := 0
			api.list = func(input *sdk.ListResourceRecordSetsInput) (*sdk.ListResourceRecordSetsOutput, error) {
				if input.StartRecordName == nil {
					return &sdk.ListResourceRecordSetsOutput{MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{
						api.sets[testKey(dataName, types.RRTypeA)], api.sets[testKey(claimName, types.RRTypeTxt)],
					}}, nil
				}
				listCalls++
				if !sameWireName(aws.ToString(input.StartRecordName), dataName) {
					t.Fatal("claim must not be read on an incomplete data RRset")
				}
				if listCalls == 1 {
					page := &sdk.ListResourceRecordSetsOutput{
						MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{api.sets[testKey(dataName, types.RRTypeA)]},
						IsTruncated: true, NextRecordName: aws.String(dataName), NextRecordType: types.RRTypeTxt,
					}
					if fault == "missing cursor type" {
						page.NextRecordType = ""
					}
					return page, nil
				}
				if input.StartRecordType != types.RRTypeTxt {
					t.Fatalf("continuation sent type %s, want TXT", input.StartRecordType)
				}
				switch fault {
				case "later page failed":
					return nil, context.DeadlineExceeded
				case "wrong continuation row":
					return &sdk.ListResourceRecordSetsOutput{MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{
						testSet(dataName, types.RRTypeAaaa, 60, "2001:db8::1"),
					}}, nil
				default:
					return &sdk.ListResourceRecordSetsOutput{MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{}}, nil
				}
			}
			if err := p.DeleteOwnedMember(t.Context(), data, claim); !errors.Is(err, ErrInventory) {
				t.Fatalf("partial preimage error=%v", err)
			}
			if len(api.batches) != 1 {
				t.Fatalf("partial preimage submitted a change: %d total writes", len(api.batches))
			}
			assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP, ownedIP)
			assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT, `"`+claim.Target+`"`)
		})
	}
}

func TestOwnershipAndRRsetAmbiguityRefusesWrites(t *testing.T) {
	_, otherOwner := testPair(ownedIP, "competing-writer")
	for _, tc := range []struct {
		name   string
		change func(*fakeAPI)
		want   error
	}{
		{"existing manual member", func(f *fakeAPI) {
			f.sets[testKey(dataName, types.RRTypeA)] = testSet(dataName, types.RRTypeA, 735, ownedIP)
		}, provider.ErrOwnershipState},
		{"foreign exact claim", func(f *fakeAPI) {
			f.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 888, `"`+otherOwner.Target+`"`)
		}, provider.ErrOwnershipState},
		{"ambiguous legacy claim", func(f *fakeAPI) {
			f.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 888, `"heritage=dnsweaver"`)
		}, provider.ErrOwnershipState},
		{"chunked string", func(f *fakeAPI) {
			f.sets[testKey(claimName, types.RRTypeTxt)] = testSet(claimName, types.RRTypeTxt, 888, `"heritage=" "dnsweaver"`)
		}, ErrInventory},
		{"alias", func(f *fakeAPI) {
			f.sets[testKey(dataName, types.RRTypeA)] = types.ResourceRecordSet{
				Name: aws.String(dataName), Type: types.RRTypeA, AliasTarget: &types.AliasTarget{},
			}
		}, ErrInventory},
		{"weighted", func(f *fakeAPI) {
			set := testSet(dataName, types.RRTypeA, 735, manualIP)
			set.Weight = aws.Int64(0)
			set.SetIdentifier = aws.String("weighted")
			f.sets[testKey(dataName, types.RRTypeA)] = set
		}, ErrInventory},
		{"CNAME collision", func(f *fakeAPI) {
			f.sets[testKey(dataName, types.RRTypeCname)] = testSet(dataName, types.RRTypeCname, 60, "other.example.test.")
		}, ErrInventory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := fakeZone()
			tc.change(api)
			p := testProvider(t, "writer", api)
			data, claim := testPair(ownedIP, "writer")
			if made, err := p.CreateOwnedMember(t.Context(), data, claim); made || !errors.Is(err, tc.want) || errors.Is(err, provider.ErrConflict) {
				t.Fatalf("unsafe case made=%v err=%v, want %v", made, err, tc.want)
			}
			if len(api.batches) != 0 {
				t.Fatal("unsafe input wrote a batch")
			}
		})
	}
}

func TestNewSetUsesConfiguredTTLAndLastWithdrawalDeletesBothSets(t *testing.T) {
	for _, tc := range []struct {
		rrType    provider.RecordType
		target    string
		wire      string
		canonical string
	}{
		{provider.RecordTypeA, ownedIP, ownedIP, ownedIP},
		{provider.RecordTypeAAAA, "2001:0DB8:0:0:0:0:0:1", "2001:db8::1", "2001:db8::1"},
		{provider.RecordTypeCNAME, "Target.Example.Test.", "target.example.test.", "target.example.test"},
	} {
		t.Run(string(tc.rrType), func(t *testing.T) {
			api := &fakeAPI{sets: make(map[cursor]types.ResourceRecordSet)}
			instance := &provider.ProviderInstance{Provider: testProvider(t, "writer", api), TTL: 120, InstanceID: "writer"}
			data := provider.Record{Hostname: "App.Example.Test", Type: tc.rrType, Target: tc.target, TTL: 38}
			if made, err := instance.CreateOwnedMember(t.Context(), data, nil); !made || err != nil {
				t.Fatalf("insertion made=%v error=%v", made, err)
			}
			assertPhysical(t, api, dataName, types.RRType(tc.rrType), 38, tc.wire)
			canonicalData := provider.Record{Type: tc.rrType, Target: tc.canonical}
			claim := provider.MemberOwnershipRecord(dataName, 120, "writer", canonicalData, nil)
			assertPhysical(t, api, claimName, types.RRTypeTxt, 120, `"`+claim.Target+`"`)

			restarted := &provider.ProviderInstance{Provider: testProvider(t, "writer", api), TTL: 120, InstanceID: "writer"}
			inventory, err := restarted.Provider.List(t.Context())
			if err != nil || len(inventory) != 2 || inventory[0].Target != tc.canonical {
				t.Fatalf("unexpected restart inventory %+v error=%v", inventory, err)
			}
			if made, err := restarted.CreateOwnedMember(t.Context(), data, nil); made || err != nil {
				t.Fatalf("repeat creation made=%v error=%v", made, err)
			}
			if err := restarted.DeleteOwnedMember(t.Context(), inventory[0], nil); err != nil {
				t.Fatal(err)
			}
			if len(api.sets) != 0 || len(api.batches) != 2 || len(api.batches[1]) != 2 {
				t.Fatalf("last member withdrawal left %d RRsets after %d changes", len(api.sets), len(api.batches))
			}
		})
	}
}

func TestAcknowledgementDoesNotProveInsertionWithoutMatchingChangeID(t *testing.T) {
	api := fakeZone()
	api.getResult = &types.ChangeInfo{Id: aws.String("C99999"), Status: types.ChangeStatusInsync}
	p := testProvider(t, "writer", api)
	data, claim := testPair(ownedIP, "writer")
	if made, err := p.CreateOwnedMember(t.Context(), data, claim); made || !errors.Is(err, ErrMutationUncertain) {
		t.Fatalf("mismatched acknowledgement made=%v error=%v", made, err)
	}
	if len(api.batches) != 1 || api.getCalls != 1 {
		t.Fatalf("mismatched acknowledgement caused %d writes and %d GetChange calls", len(api.batches), api.getCalls)
	}
}

func TestStandaloneMutationsFailClosed(t *testing.T) {
	api := fakeZone()
	p := testProvider(t, "writer", api)
	data, claim := testPair(ownedIP, "writer")
	for _, err := range []error{p.Create(t.Context(), data), p.Create(t.Context(), claim), p.Delete(t.Context(), data), p.Update(t.Context(), data, data)} {
		if !errors.Is(err, ErrAtomicOwnershipRequired) {
			t.Fatalf("generic mutation returned %v", err)
		}
	}
	if len(api.batches) != 0 || p.Identity().Endpoint != zoneID || p.Identity().Zone != "" {
		t.Fatal("adapter must fail closed and identify the physical hosted zone")
	}
}

func TestPairedInsertionRequiresConfiguredOwnerAndDataType(t *testing.T) {
	p := testProvider(t, "writer", fakeZone())
	caps := p.Capabilities()
	want := provider.Capabilities{
		SupportsOwnershipTXT: true,
		SupportedRecordTypes: []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME},
	}
	if !reflect.DeepEqual(caps, want) {
		t.Fatalf("capabilities = %+v, want %+v", caps, want)
	}
	for _, recordType := range want.SupportedRecordTypes {
		if !p.CanConfirmOwnedInsertionFor("writer", recordType) {
			t.Errorf("configured owner cannot confirm paired insertion for %s", recordType)
		}
	}
	if p.CanConfirmOwnedInsertionFor("", provider.RecordTypeA) ||
		p.CanConfirmOwnedInsertionFor("other", provider.RecordTypeA) ||
		p.CanConfirmOwnedInsertionFor("writer", provider.RecordTypeTXT) {
		t.Fatal("paired insertion qualified with an absent owner, different owner, or TXT data")
	}
	if _, ok := any(p).(provider.InsertionReporter); ok {
		t.Fatal("Route 53 must qualify through paired insertion only")
	}
}

func TestDefiniteRejectionIsNeverReplayed(t *testing.T) {
	for _, rejection := range []error{&types.PriorRequestNotComplete{}, &smithy.GenericAPIError{Code: "Throttling"}} {
		t.Run(rejection.Error(), func(t *testing.T) {
			api := fakeZone()
			api.changeError = rejection
			p := testProvider(t, "writer", api)
			data, claim := testPair(ownedIP, "writer")
			if made, err := p.CreateOwnedMember(t.Context(), data, claim); made || !errors.Is(err, ErrChangeRejected) {
				t.Fatalf("rejected insertion made=%v error=%v", made, err)
			}
			if len(api.batches) != 1 || api.getCalls != 0 {
				t.Fatalf("rejected submission caused %d writes and %d GetChange calls", len(api.batches), api.getCalls)
			}
			assertPhysical(t, api, dataName, types.RRTypeA, 735, manualIP)
			assertPhysical(t, api, claimName, types.RRTypeTxt, 888, manualTXT)
		})
	}
}
