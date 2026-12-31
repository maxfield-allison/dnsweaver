package cloudflare

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	ownedByWriter   = "dnsweaver-owner=v1 instance=writer"
	createdByWriter = "dnsweaver-created=v1 instance=writer"
	ownedByOther    = "dnsweaver-owner=v1 instance=other"
)

// inCommentMode turns a served provider into one that keeps ownership in comments.
func inCommentMode(p *Provider) *Provider {
	p.ownsByComment, p.legacyWrites = true, false
	p.comment = commentMark(ownerMark, p.instanceID)
	return p
}

func TestCommentOwner(t *testing.T) {
	for _, tt := range []struct {
		comment, owner string
		ok             bool
	}{
		{"", "", false},
		{"entered by hand", "", false},
		{createdByWriter, "", false},
		{ownedByWriter, "writer", true},
		{"main site " + ownedByWriter + " ask Sam first", "writer", true},
		{"see dnsweaver-owner=v2 instance=writer", "", false},
		{"not-" + ownedByWriter, "", false},
		{ownedByWriter + " " + ownedByOther, "writer and other", false},
	} {
		if owner, ok := commentOwner(tt.comment); owner != tt.owner || ok != tt.ok {
			t.Errorf("commentOwner(%q) = %q, %v; want %q, %v", tt.comment, owner, ok, tt.owner, tt.ok)
		}
	}
}

func TestCommentModeNeedsAnInstanceID(t *testing.T) {
	cfg := &Config{ZoneID: insertZone, Token: "fixture-token", OwnershipMarker: OwnershipMarkerComment}
	if _, err := New("cf", cfg); err == nil || !strings.Contains(err.Error(), "DNSWEAVER_INSTANCE_ID") {
		t.Fatalf("New without an instance ID = %v, want an error naming the setting", err)
	}
	cfg.OwnershipMarker = "tags"
	if _, err := New("cf", cfg); err == nil || !strings.Contains(err.Error(), "OWNERSHIP_MARKER") {
		t.Fatalf("New with an unknown marker = %v, want an error naming the setting", err)
	}
}

func TestMoveOwnershipToComments(t *testing.T) {
	member := addressRecord()
	for _, tt := range []struct {
		name, comment string
		claims        []provider.Record
		gone          bool // the record itself is not in the zone
		wantComment   string
		wantClaims    int
		wantPending   int
	}{
		{name: "claimed record", claims: []provider.Record{claimBy("writer", member)}, wantComment: ownedByWriter},
		{name: "created by 4.0", comment: createdByWriter, claims: []provider.Record{claimBy("writer", member)}, wantComment: ownedByWriter},
		{name: "a person's note stays", comment: "main site", claims: []provider.Record{claimBy("writer", member)}, wantComment: "main site " + ownedByWriter},
		{name: "claim without a record", claims: []provider.Record{claimBy("writer", member)}, gone: true},
		{name: "unclaimed record", comment: createdByWriter, wantComment: createdByWriter},
		{name: "another instance's claim", claims: []provider.Record{claimBy("other", member)}, wantClaims: 1},
		{name: "claimed by two instances", claims: []provider.Record{claimBy("writer", member), claimBy("other", member)}, wantClaims: 2},
		{name: "comment names another owner", comment: ownedByOther, claims: []provider.Record{claimBy("writer", member)}, wantComment: ownedByOther, wantClaims: 1},
		{name: "note leaves no room", comment: strings.Repeat("n", 90), claims: []provider.Record{claimBy("writer", member)},
			wantComment: strings.Repeat("n", 90), wantClaims: 1, wantPending: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &batchAPI{}
			if !tt.gone {
				api.add(member, tt.comment)
			}
			for _, claim := range tt.claims {
				api.add(claim, "")
			}
			move, err := inCommentMode(api.serve(t)).MoveOwnershipProof(t.Context(), nil, true)
			if err != nil || move.Blocked || move.Pending != tt.wantPending {
				t.Fatalf("move = %+v, %v; want %d pending", move, err, tt.wantPending)
			}
			claims := 0
			for _, row := range api.rows {
				if row.Type == "TXT" {
					claims++
				} else if row.Comment != tt.wantComment {
					t.Errorf("comment = %q, want %q", row.Comment, tt.wantComment)
				}
			}
			if claims != tt.wantClaims {
				t.Errorf("%d claims left, want %d", claims, tt.wantClaims)
			}
			if api.holds(member) == tt.gone {
				t.Errorf("record present = %v after the move", api.holds(member))
			}
		})
	}
}

func TestMoveOwnershipSkipsOnlyTheRecordCloudflareRefuses(t *testing.T) {
	api := &batchAPI{}
	const records = 120
	for i := range records {
		member := addressRecord()
		member.Hostname = "app" + strconv.Itoa(i) + ".example.com"
		comment := ""
		if i == 60 {
			comment = strings.Repeat("n", 90)
		}
		api.add(member, comment)
		api.add(claimBy("writer", member), "")
	}
	p := inCommentMode(api.serve(t))
	move, err := p.MoveOwnershipProof(t.Context(), nil, true)
	if err != nil || move.Pending != 1 {
		t.Fatalf("move = %+v, %v; want one record pending", move, err)
	}
	if got := len(api.rows); got != records+1 {
		t.Fatalf("zone holds %d records, want %d and the one claim that could not move", got, records)
	}
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != records-1 {
		t.Fatalf("%d owned records, %v; want %d", len(owned), err, records-1)
	}
}

func TestMoveOwnershipWaitsForPermission(t *testing.T) {
	member := addressRecord()
	for _, tt := range []struct {
		name        string
		hold        func(string) bool
		apply       bool
		wantBlocked bool
	}{
		{name: "preview"},
		{name: "held claim", hold: provider.IsDnsweaverOwned, apply: true, wantBlocked: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &batchAPI{}
			api.add(member, "")
			api.add(claimBy("writer", member), "")
			before := slices.Clone(api.rows)
			move, err := inCommentMode(api.serve(t)).MoveOwnershipProof(t.Context(), tt.hold, tt.apply)
			if err != nil || move.Pending != 1 || move.Blocked != tt.wantBlocked {
				t.Fatalf("move = %+v, %v", move, err)
			}
			if !slices.Equal(api.rows, before) {
				t.Fatalf("zone changed: %+v", api.rows)
			}
		})
	}
}

func TestMoveOwnershipBackToTXT(t *testing.T) {
	member := addressRecord()
	api := &batchAPI{}
	api.add(member, "main site "+ownedByWriter)
	foreign := member
	foreign.Hostname = "foreign.example.com"
	api.add(foreign, ownedByOther)

	p := api.serve(t)
	p.legacyWrites = false
	if _, err := p.MoveOwnershipProof(t.Context(), nil, true); err == nil || !strings.Contains(err.Error(), "DNSWEAVER_OWNERSHIP_STORAGE=legacy") {
		t.Fatalf("move with compact storage = %v, want an error naming the setting", err)
	}
	p.legacyWrites = true
	if move, err := p.MoveOwnershipProof(t.Context(), nil, true); err != nil || move.Pending != 0 {
		t.Fatalf("move = %+v, %v", move, err)
	}
	if !api.holds(claimBy("writer", member)) || len(api.rows) != 3 {
		t.Fatalf("zone = %+v, want both records and one claim", api.rows)
	}
	if got := []string{api.rows[0].Comment, api.rows[1].Comment}; !slices.Equal(got, []string{"main site " + createdByWriter, ownedByOther}) {
		t.Fatalf("comments = %q", got)
	}
	if owned, err := p.ListOwnedMembers(t.Context()); err != nil || owned != nil {
		t.Fatalf("owned by comment under txt = %+v, %v; want none", owned, err)
	}
}

func TestCommentModeRefusesCompactClaims(t *testing.T) {
	api := &batchAPI{}
	writer := api.serve(t)
	compact, err := provider.NewCompactOwnershipProvider(txtOnly{writer, api}, "other", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := compact.Create(t.Context(), claimBy("other", addressRecord())); err != nil {
		t.Fatal(err)
	}
	if len(api.rows) == 0 {
		t.Fatal("the compact claim was not stored")
	}
	if _, err := inCommentMode(writer).MoveOwnershipProof(t.Context(), nil, true); err == nil || !strings.Contains(err.Error(), "compact ownership pages") {
		t.Fatalf("move beside compact claims = %v, want a refusal", err)
	}
}

// txtOnly stores a compact writer's TXT records straight into the zone.
type txtOnly struct {
	*Provider
	api *batchAPI
}

func (p txtOnly) Create(_ context.Context, record provider.Record) error {
	p.api.add(record, "")
	return nil
}

func TestCommentDecidesWhatMayBeDeleted(t *testing.T) {
	member := addressRecord()
	for _, tt := range []struct {
		name, comment string
		wantDeleted   bool
	}{
		{"owner mark", ownedByWriter, true},
		{"owner mark with a note", "main site " + ownedByWriter, true},
		{"cleared", "", false},
		{"created under txt", createdByWriter, false},
		{"another owner", ownedByOther, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &batchAPI{}
			api.add(member, tt.comment)
			listed := member
			listed.ProviderID = api.rows[0].ID
			err := inCommentMode(api.serve(t)).Delete(t.Context(), listed)
			if tt.wantDeleted != (err == nil) || (err != nil && !errors.Is(err, provider.ErrConflict)) {
				t.Fatalf("delete = %v", err)
			}
			if api.holds(member) == tt.wantDeleted {
				t.Fatalf("record present = %v", api.holds(member))
			}
		})
	}
}

func TestAdoptOwnedMemberWritesTheOwnerMark(t *testing.T) {
	member := addressRecord()
	for _, tt := range []struct {
		name, comment, want string
		wantErr             bool
	}{
		{"no comment", "", ownedByWriter, false},
		{"a person's note", "main site", "main site " + ownedByWriter, false},
		{"already ours", ownedByWriter, ownedByWriter, false},
		{"another owner", ownedByOther, ownedByOther, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &batchAPI{}
			api.add(member, tt.comment)
			err := inCommentMode(api.serve(t)).AdoptOwnedMember(t.Context(), member)
			if (err != nil) != tt.wantErr || (err != nil && !errors.Is(err, provider.ErrConflict)) {
				t.Fatalf("adopt = %v", err)
			}
			if api.rows[0].Comment != tt.want {
				t.Fatalf("comment = %q, want %q", api.rows[0].Comment, tt.want)
			}
		})
	}
}

func TestPairedDeleteKeepsARecordAnotherInstanceOwnsByComment(t *testing.T) {
	member := addressRecord()
	api := &batchAPI{}
	api.add(member, ownedByOther)
	api.add(claimBy("writer", member), "")
	if err := api.serve(t).DeletePairedMember(t.Context(), member, claimBy("writer", member)); err != nil {
		t.Fatal(err)
	}
	if !api.holds(member) || len(api.rows) != 1 {
		t.Fatalf("zone = %+v, want the other instance's record alone", api.rows)
	}
}

// publishCompactClaim stores another writer's claim in compact pages.
func publishCompactClaim(t *testing.T, writer *Provider, api *batchAPI) {
	t.Helper()
	compact, err := provider.NewCompactOwnershipProvider(txtOnly{writer, api}, "other", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := addressRecord()
	other.Hostname = "other.example.com"
	if err := compact.Create(t.Context(), claimBy("other", other)); err != nil {
		t.Fatal(err)
	}
}

func TestCommentModeHoldsForCompactClaimsPublishedLater(t *testing.T) {
	api := &batchAPI{}
	p := inCommentMode(api.serve(t))
	if _, err := p.MoveOwnershipProof(t.Context(), nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListOwnedMembers(t.Context()); err != nil {
		t.Fatal(err)
	}
	publishCompactClaim(t, api.serve(t), api)
	for range 2 {
		if _, err := p.ListOwnedMembers(t.Context()); err == nil || !strings.Contains(err.Error(), "compact ownership pages") {
			t.Fatalf("listing beside compact claims = %v, want a refusal", err)
		}
	}
}

func TestMoveOwnershipBackToTXTHoldsForCompactClaims(t *testing.T) {
	api := &batchAPI{}
	api.add(addressRecord(), ownedByWriter)
	p := api.serve(t)
	publishCompactClaim(t, api.serve(t), api)
	before := slices.Clone(api.rows)
	for range 2 {
		if _, err := p.MoveOwnershipProof(t.Context(), nil, true); err == nil || !strings.Contains(err.Error(), "compact ownership pages") {
			t.Fatalf("move beside compact claims = %v, want a refusal", err)
		}
	}
	if !slices.Equal(api.rows, before) {
		t.Fatalf("the zone holds %+v, want it untouched", api.rows)
	}
}

func TestClearedCommentStaysReleasedUntilItsMarkReturns(t *testing.T) {
	member := addressRecord()
	api := &batchAPI{}
	api.add(member, ownedByWriter)
	p := inCommentMode(api.serve(t))
	var logs strings.Builder
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	list := func() {
		t.Helper()
		if _, err := p.ListOwnedMembers(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	list()
	api.rows[0].Comment = ""
	list()
	list()
	if err := p.AdoptOwnedMember(t.Context(), member); !errors.Is(err, provider.ErrConflict) || api.rows[0].Comment != "" {
		t.Fatalf("adopt = %v with comment %q; want ErrConflict and no comment", err, api.rows[0].Comment)
	}
	if got := strings.Count(logs.String(), "record released"); got != 1 {
		t.Fatalf("%d release log lines, want 1:\n%s", got, logs.String())
	}

	api.rows[0].Comment = ownedByWriter
	list()
	api.rows = nil
	list()
	// A record dnsweaver has not seen marked since it went away may be adopted.
	api.add(member, "")
	list()
	if err := p.AdoptOwnedMember(t.Context(), member); err != nil {
		t.Fatalf("adopt of a new record = %v", err)
	}
}

// Removal first makes sure that the record carries the mark. That must not undo
// a release that happened after the listing.
func TestAdoptOwnedMemberNoticesAReleaseAfterTheListing(t *testing.T) {
	member := addressRecord()
	api := &batchAPI{}
	api.add(member, ownedByWriter)
	p := inCommentMode(api.serve(t))
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 {
		t.Fatalf("owned = %+v, %v", owned, err)
	}

	api.rows[0].Comment = "mine now"
	err = p.AdoptOwnedMember(t.Context(), owned[0])

	if !errors.Is(err, provider.ErrConflict) || api.rows[0].Comment != "mine now" || !p.ReleasedMember(owned[0]) {
		t.Fatalf("adopt = %v with comment %q, released %t; want a released record", err, api.rows[0].Comment, p.ReleasedMember(owned[0]))
	}
}

// A record created again, as a rollback does, starts without the history of
// the one it replaces.
func TestRecreatedRecordIsNotReleased(t *testing.T) {
	member := addressRecord()
	api := &batchAPI{}
	api.add(member, ownedByWriter)
	p := inCommentMode(api.serve(t))
	if _, err := p.ListOwnedMembers(t.Context()); err != nil {
		t.Fatal(err)
	}

	api.rows = nil
	api.add(member, "")
	if _, err := p.ListOwnedMembers(t.Context()); err != nil {
		t.Fatal(err)
	}

	member.ProviderID = api.rows[0].ID
	if p.ReleasedMember(member) {
		t.Fatal("a new record counts as released")
	}
}

func TestUpdateNoticesAReleaseAfterTheListing(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	api := &batchAPI{}
	api.add(old, ownedByWriter)
	p := inCommentMode(api.serve(t))
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 {
		t.Fatalf("owned = %+v, %v", owned, err)
	}

	api.rows[0].Comment = "mine now"
	err = p.Update(t.Context(), owned[0], next)

	if !errors.Is(err, provider.ErrConflict) || !api.holds(old) || !p.ReleasedMember(owned[0]) {
		t.Fatalf("update = %v, released %t; want the record released and kept", err, p.ReleasedMember(owned[0]))
	}
}
