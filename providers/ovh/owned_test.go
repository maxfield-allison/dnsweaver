package ovh

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func aRecord(name, ip string) provider.Record {
	return provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: ip, TTL: 3600}
}

func names(records []provider.Record) []string {
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Hostname)
	}
	slices.Sort(out)
	return out
}

func mustCreate(t *testing.T, p *Provider, r provider.Record) {
	t.Helper()
	inserted, err := p.CreateWithOutcome(t.Context(), r)
	if err != nil || !inserted {
		t.Fatalf("CreateWithOutcome(%s) = %v, %v, want an insertion", r.Hostname, inserted, err)
	}
}

func (f *zoneFixture) idFileText() string {
	files, _ := filepath.Glob(filepath.Join(f.dir, "dnsweaver-ovh-*.ids.json"))
	var text strings.Builder
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			f.t.Fatal(err)
		}
		text.Write(data)
	}
	return text.String()
}

func ownedByHostname(t *testing.T, p *Provider, hostname string) provider.Record {
	t.Helper()
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range owned {
		if r.Hostname == hostname {
			return r
		}
	}
	t.Fatalf("no owned record named %s in %v", hostname, names(owned))
	return provider.Record{}
}

func TestProvenanceNeedsTheStateDirectory(t *testing.T) {
	f := newZoneFixture(t)
	with := f.provider("")
	without := f.providerWith("", "")

	for _, tc := range []struct {
		recordType provider.RecordType
		with       provider.InsertionProvenance
	}{
		{provider.RecordTypeA, provider.ProvenanceRow},
		{provider.RecordTypeAAAA, provider.ProvenanceRow},
		{provider.RecordTypeCNAME, provider.ProvenanceRow},
		{provider.RecordTypeTXT, provider.ProvenanceRow},
		{provider.RecordTypeSRV, provider.ProvenanceRow},
	} {
		if got := with.InsertionProvenanceFor(tc.recordType); got != tc.with {
			t.Errorf("%s with a state directory = %s, want %s", tc.recordType, got, tc.with)
		}
		if got := without.InsertionProvenanceFor(tc.recordType); got != provider.ProvenanceNone {
			t.Errorf("%s without a state directory = %s, want none", tc.recordType, got)
		}
		if without.CanConfirmInsertionFor(tc.recordType) {
			t.Errorf("%s without a state directory must not confirm insertion", tc.recordType)
		}
	}
	mustCreate(t, with, aRecord("app.example.com", "10.0.0.1"))
	if owned, err := without.ListOwnedMembers(t.Context()); err != nil || len(owned) != 0 {
		t.Errorf("ListOwnedMembers without a state directory = %v, %v, want nothing", owned, err)
	}
}

func TestOwnershipFollowsTheReturnedIDAcrossARestart(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "hand-made", "A", "10.0.0.9")
	first := f.provider("prod-01")
	mustCreate(t, first, aRecord("app.example.com", "10.0.0.1"))
	mustCreate(t, first, provider.Record{Hostname: "www.example.com", Type: provider.RecordTypeCNAME, Target: "app.example.com", TTL: 3600})

	restarted := f.provider("prod-01")
	owned, err := restarted.ListOwnedMembers(t.Context())

	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(owned), []string{"app.example.com", "www.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("owned = %v, want %v and not the hand-made record", got, want)
	}
	for _, r := range owned {
		id, _ := strconv.ParseInt(r.ProviderID, 10, 64)
		if _, ok := f.zone.get(id); !ok || id == 7 {
			t.Errorf("%s carries ID %q that is not a record dnsweaver created", r.Hostname, r.ProviderID)
		}
	}
	if other, err := f.provider("prod-02").ListOwnedMembers(t.Context()); err != nil || len(other) != 0 {
		t.Errorf("another instance owns %v (%v), want nothing", other, err)
	}
}

func TestAForeignIdenticalTwinIsNeverListedAndNeverDeleted(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	f.zone.seed(50, "app", "A", "10.0.0.1") // lower ID than ours, so a content match finds it first

	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 || owned[0].ProviderID != "100" {
		t.Fatalf("owned = %v, %v, want only the record dnsweaver created", owned, err)
	}

	// The twin's own record, as a listing of the zone reports it.
	twin := aRecord("app.example.com", "10.0.0.1")
	twin.ProviderID = "50"
	if err := p.Delete(t.Context(), twin); !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete(twin) = %v, want a conflict because the record is still there", err)
	}
	if _, held := f.zone.get(50); !held || len(f.zone.deletedIDs()) != 0 {
		t.Fatal("a record the ID file does not name was deleted")
	}

	// A member without an ID is matched against the ID file, not the zone.
	if err := p.Delete(t.Context(), aRecord("app.example.com", "10.0.0.1")); err != nil {
		t.Fatalf("Delete(member) = %v", err)
	}
	if _, held := f.zone.get(50); !held {
		t.Error("the twin was deleted by a content match")
	}
	if _, held := f.zone.get(100); held {
		t.Error("the record dnsweaver created was not deleted")
	}
}

func TestDeleteNeverFallsBackToContentForARecordTheFileDoesNotName(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "app", "A", "10.0.0.1")
	p := f.provider("")

	if err := p.Delete(t.Context(), aRecord("app.example.com", "10.0.0.1")); !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete() = %v, want a conflict because the record is still there", err)
	}

	if _, held := f.zone.get(7); !held || f.zone.refreshes != 0 {
		t.Errorf("the record was deleted or the zone refreshed (refreshes = %d) for a record nobody recorded", f.zone.refreshes)
	}
}

func TestDeleteOfAnUnrecordedMemberThatIsGoneSucceeds(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	byID := aRecord("app.example.com", "10.0.0.1")
	byID.ProviderID = "7"

	for _, member := range []provider.Record{aRecord("app.example.com", "10.0.0.1"), byID} {
		if err := p.Delete(t.Context(), member); err != nil {
			t.Errorf("Delete(ID %q) = %v, want nil for a record OVH does not hold", member.ProviderID, err)
		}
	}
}

// A 3.x record has no entry in the ID file. Adopting it is what lets Delete
// remove it, and a restarted process still proves it.
func TestAnAdoptedMemberIsOwnedAcrossARestartAndDeletedByID(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "app", "A", "10.0.0.1")
	member := aRecord("app.example.com", "10.0.0.1")
	member.ProviderID = "7"

	for range 2 { // a second adoption changes nothing
		if err := f.provider("").AdoptOwnedMember(t.Context(), member); err != nil {
			t.Fatal(err)
		}
	}

	restarted := f.provider("")
	if owned := ownedByHostname(t, restarted, "app.example.com"); owned.ProviderID != "7" {
		t.Fatalf("owned record ID = %q, want 7", owned.ProviderID)
	}
	if err := restarted.Delete(t.Context(), member); err != nil {
		t.Fatal(err)
	}
	if _, held := f.zone.get(7); held {
		t.Error("the adopted record was not deleted")
	}
}

func TestAdoptionRefusesARecordItCannotIdentify(t *testing.T) {
	for _, tc := range []struct {
		name  string
		id    string
		setup func(*fakeZone)
	}{
		{name: "changed since it was read", id: "7", setup: func(z *fakeZone) { z.repoint(7, "10.0.0.99") }},
		{name: "two identical records and no ID", setup: func(z *fakeZone) { z.seed(8, "app", "A", "10.0.0.1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newZoneFixture(t)
			f.zone.seed(7, "app", "A", "10.0.0.1")
			tc.setup(f.zone)
			member := aRecord("app.example.com", "10.0.0.1")
			member.ProviderID = tc.id

			err := f.provider("").AdoptOwnedMember(t.Context(), member)

			if !errors.Is(err, provider.ErrConflict) || f.idFileText() != "" {
				t.Fatalf("AdoptOwnedMember() = %v, ID file %q, want a conflict and no entry", err, f.idFileText())
			}
		})
	}
}

func TestAdoptionOfAMemberThatIsGoneOrUntrackedRecordsNothing(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "app", "A", "10.0.0.1")
	gone := aRecord("gone.example.com", "10.0.0.2")
	gone.ProviderID = "70"

	if err := f.provider("").AdoptOwnedMember(t.Context(), gone); err != nil {
		t.Errorf("adopting a missing record = %v, want nil", err)
	}
	if err := f.providerWith("", "").AdoptOwnedMember(t.Context(), aRecord("app.example.com", "10.0.0.1")); err != nil {
		t.Errorf("adopting without a state directory = %v, want nil", err)
	}
	if text := f.idFileText(); text != "" {
		t.Errorf("ID file = %q, want none", text)
	}
}

func TestPreviewLeavesMissingStateDirectoryAbsent(t *testing.T) {
	f := newZoneFixture(t)
	dir := filepath.Join(f.dir, "missing")
	p := f.providerWith("", dir)

	owned, err := p.PreviewOwnedMembers(t.Context())

	if err != nil || len(owned) != 0 {
		t.Fatalf("preview = %v, %v, want empty inventory", owned, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory stat error = %v, want ErrNotExist", err)
	}
}

func TestPreviewExcludesStaleRecordWithoutPruningID(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "192.0.2.1"))
	before := f.idFileText()
	f.zone.repoint(100, "192.0.2.99")

	owned, err := p.PreviewOwnedMembers(t.Context())
	if err != nil || len(owned) != 0 || before == "" || f.idFileText() != before {
		t.Fatalf("preview = %v, %v, want no matches and an unchanged ID file", owned, err)
	}
	if _, err := p.ListOwnedMembers(t.Context()); err != nil || f.idFileText() == before {
		t.Fatalf("normal listing did not prune stale ID: %v", err)
	}
}

func TestDeleteRefusesARecordThatChangedSinceItWasListed(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	owned := ownedByHostname(t, p, "app.example.com")

	f.zone.repoint(100, "10.0.0.99")
	err := p.Delete(t.Context(), owned)

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete(changed record) = %v, want ErrConflict", err)
	}
	if _, held := f.zone.get(100); !held || len(f.zone.deletedIDs()) != 0 {
		t.Error("a record that changed since it was listed was deleted")
	}
	// The changed record is no longer the one dnsweaver wrote.
	if again, _ := f.provider("").ListOwnedMembers(t.Context()); len(again) != 0 {
		t.Errorf("owned = %v after the record was changed, want none", names(again))
	}
}

func TestDeleteOfARecordThatIsAlreadyGoneDropsItsID(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	owned := ownedByHostname(t, p, "app.example.com")
	f.zone.remove(100)
	refreshes := f.zone.refreshes

	if err := p.Delete(t.Context(), owned); err != nil {
		t.Fatalf("Delete(gone record) = %v, want none", err)
	}

	if strings.Contains(f.idFileText(), `"100"`) {
		t.Errorf("the ID file still names the vanished record:\n%s", f.idFileText())
	}
	if f.zone.refreshes != refreshes {
		t.Error("the zone was refreshed for a delete that changed nothing")
	}
}

func TestDeleteRemovesTheRecordAndItsID(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	mustCreate(t, p, aRecord("other.example.com", "10.0.0.2"))
	app := ownedByHostname(t, p, "app.example.com")
	refreshes := f.zone.refreshes

	if err := p.Delete(t.Context(), app); err != nil {
		t.Fatalf("Delete() = %v", err)
	}

	if _, held := f.zone.get(100); held || f.zone.count() != 1 {
		t.Errorf("zone holds %d records, want only the other one", f.zone.count())
	}
	if f.zone.refreshes != refreshes+1 {
		t.Errorf("refreshes = %d, want one after the delete", f.zone.refreshes-refreshes)
	}
	if strings.Contains(f.idFileText(), `"100"`) || !strings.Contains(f.idFileText(), `"101"`) {
		t.Errorf("the ID file should keep only the other record:\n%s", f.idFileText())
	}
}

func TestAnIdenticalRecordWeDidNotCreateStaysUnowned(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "app", "A", "10.0.0.1")
	p := f.provider("")

	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "10.0.0.1"))

	if err != nil || inserted {
		t.Fatalf("CreateWithOutcome = %v, %v, want no insertion and no error", inserted, err)
	}
	if f.zone.count() != 1 {
		t.Errorf("zone holds %d records, want the one that was already there", f.zone.count())
	}
	if owned, _ := p.ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the existing record left unowned", names(owned))
	}
	if !strings.Contains(f.logs.String(), "leaving it unowned") {
		t.Errorf("no log line says the record stays unowned:\n%s", f.logs.String())
	}
	if err := p.Create(t.Context(), aRecord("app.example.com", "10.0.0.1")); !errors.Is(err, provider.ErrConflict) {
		t.Errorf("Create(existing) = %v, want ErrConflict", err)
	}
}

// dropReplyTransport sends a create and then fails the call, as a client
// timeout after OVH stored the record does.
type dropReplyTransport struct {
	dropped atomic.Int32
}

func (d *dropReplyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/record") && d.dropped.CompareAndSwap(0, 1) {
		_ = resp.Body.Close()
		return nil, errors.New("simulated timeout after the request was sent")
	}
	return resp, err
}

func TestALostReplyLeavesTheRecordUnownedAndTheRetryHarmless(t *testing.T) {
	f := newZoneFixture(t)
	f.transport = &dropReplyTransport{}
	p := f.provider("")

	if _, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "10.0.0.1")); err == nil {
		t.Fatal("the dropped reply must surface as an error")
	}
	if f.zone.count() != 1 {
		t.Fatalf("zone holds %d records, want the one the lost reply created", f.zone.count())
	}
	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "10.0.0.1"))

	if err != nil || inserted {
		t.Fatalf("retry = %v, %v, want a quiet no-op", inserted, err)
	}
	if f.zone.count() != 1 {
		t.Errorf("zone holds %d records after the retry, want no duplicate", f.zone.count())
	}
	if owned, _ := f.provider("").ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the lost-reply record left unowned", names(owned))
	}
	if !strings.Contains(f.logs.String(), "leaving it unowned") {
		t.Errorf("no log line reports the unowned record:\n%s", f.logs.String())
	}
	if err := f.provider("").Delete(t.Context(), aRecord("app.example.com", "10.0.0.1")); !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete() = %v, want a conflict because the record is still there", err)
	}
	if f.zone.count() != 1 {
		t.Error("the unowned record was deleted")
	}
}

func TestARefreshFailureAfterACreateStillReportsTheInsertion(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.failRefresh = true
	p := f.provider("")

	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "10.0.0.1"))

	if !inserted || err == nil || !strings.Contains(err.Error(), "refreshing zone after create") {
		t.Fatalf("CreateWithOutcome = %v, %v, want an insertion with the refresh error", inserted, err)
	}
	if sent, known := provider.WriteSent(err); !sent || !known {
		t.Errorf("%v: sent = %t, known = %t; want an unknown outcome, since the zone holds the record", err, sent, known)
	}
	if owned, _ := p.ListOwnedMembers(t.Context()); len(owned) != 1 {
		t.Errorf("owned = %v, want the created record recorded before the refresh", names(owned))
	}
}

func TestUpdateKeepsTheRecordOwnedAndTouchesNoTwin(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	f.zone.seed(50, "app", "A", "10.0.0.1")
	owned := ownedByHostname(t, p, "app.example.com")

	if err := p.Update(t.Context(), owned, aRecord("app.example.com", "10.0.0.2")); err != nil {
		t.Fatal(err)
	}

	if rec, _ := f.zone.get(50); rec.Target != "10.0.0.1" {
		t.Errorf("the twin now points at %s, want it untouched", rec.Target)
	}
	got, err := f.provider("").ListOwnedMembers(t.Context())
	if err != nil || len(got) != 1 || got[0].Target != "10.0.0.2" {
		t.Fatalf("owned = %v, %v, want the record at its new address", got, err)
	}
}

func TestUpdateRefusesARecordThatChangedSinceItWasListed(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	owned := ownedByHostname(t, p, "app.example.com")
	f.zone.repoint(100, "10.0.0.99")

	err := p.Update(t.Context(), owned, aRecord("app.example.com", "10.0.0.2"))

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Update(changed record) = %v, want ErrConflict", err)
	}
	if rec, _ := f.zone.get(100); rec.Target != "10.0.0.99" {
		t.Errorf("the changed record now points at %s, want it untouched", rec.Target)
	}
}

func TestUpdateDoesNotClaimARecordTheFileDoesNotName(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "hand-made", "A", "10.0.0.9")
	p := f.provider("")
	existing := aRecord("hand-made.example.com", "10.0.0.9")
	existing.ProviderID = "7"

	if err := p.Update(t.Context(), existing, aRecord("hand-made.example.com", "10.0.0.10")); err != nil {
		t.Fatal(err)
	}

	if owned, _ := p.ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the rewritten hand-made record still unowned", names(owned))
	}
}

func TestAnUnreadableIDFileStopsCreatesAndListings(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "10.0.0.1"))
	files, _ := filepath.Glob(filepath.Join(f.dir, "dnsweaver-ovh-*.ids.json"))
	if len(files) != 1 {
		t.Fatalf("ID files = %v, want one", files)
	}
	if err := os.WriteFile(files[0], []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.zone.count()

	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("two.example.com", "10.0.0.2"))

	if err == nil || inserted || f.zone.count() != before {
		t.Fatalf("CreateWithOutcome = %v, %v with %d records, want a refusal before any write", inserted, err, f.zone.count())
	}
	if _, err := p.ListOwnedMembers(t.Context()); err == nil {
		t.Error("ListOwnedMembers must report that ownership is unknown")
	}
	if err := p.Delete(t.Context(), aRecord("app.example.com", "10.0.0.1")); err == nil || len(f.zone.deletedIDs()) != 0 {
		t.Errorf("Delete = %v with deletes %v, want a refusal before any write", err, f.zone.deletedIDs())
	}
}

func TestWithoutAStateDirectoryDeleteKeepsTodaysContentMatch(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(7, "app", "A", "10.0.0.1")
	p := f.providerWith("", "")

	if err := p.Delete(t.Context(), aRecord("app.example.com", "10.0.0.1")); err != nil {
		t.Fatal(err)
	}

	if _, held := f.zone.get(7); held {
		t.Error("without STATE_DIR the matching record should still be deleted, as in 3.x")
	}
	if owned, err := p.ListOwnedMembers(t.Context()); err != nil || len(owned) != 0 {
		t.Errorf("ListOwnedMembers = %v, %v, want nothing", owned, err)
	}
}

func TestStateDirComesFromTheProviderConfig(t *testing.T) {
	cfg, err := LoadConfigFromMap("ovh", map[string]string{
		"APPLICATION_KEY": "ak", "APPLICATION_SECRET": "as", "CONSUMER_KEY": "ck", "ZONE": "example.com",
		"STATE_DIR": " /var/lib/dnsweaver ",
	})
	if err != nil || cfg.StateDir != "/var/lib/dnsweaver" {
		t.Fatalf("LoadConfigFromMap() = %+v, %v, want the trimmed STATE_DIR", cfg, err)
	}
}

func cnameRecord(target string) provider.Record {
	return provider.Record{Hostname: "www.example.com", Type: provider.RecordTypeCNAME, Target: target, TTL: 3600}
}

func TestCNAMETargetsOfTheSameNameCompareEqual(t *testing.T) {
	p := newZoneFixture(t).provider("")
	written := p.memberEntry("", cnameRecord("app.example.com"))

	for _, tc := range []struct {
		form   string
		target string
		same   bool
	}{
		{"as written", "app.example.com", true},
		{"trailing dot", "app.example.com.", true},
		{"upper case", "APP.Example.COM", true},
		{"upper case with trailing dot", "App.Example.Com.", true},
		{"relative to the zone", "app", true},
		{"relative to the zone, upper case", "APP", true},
		{"another label in the zone", "app2.example.com", false},
		{"another name in the zone, relative", "other", false},
		{"the same label in another domain", "app.other.net", false},
		{"the same label in another domain, with a dot", "app.other.net.", false},
		{"a single label that is a full name", "app.", false},
		{"the zone appended twice", "app.example.com.example.com.", false},
		{"a longer name that ends the same way", "myapp.example.com", false},
	} {
		got := p.memberEntry("", cnameRecord(tc.target)).Same(written)
		if got != tc.same {
			t.Errorf("target %q (%s): same as app.example.com = %v, want %v", tc.target, tc.form, got, tc.same)
		}
	}
}

func TestACNAMEOVHEchoesInAnotherFormStaysOwnedAndDeletable(t *testing.T) {
	for _, form := range []string{"app.example.com.", "APP.EXAMPLE.COM", "app", "App"} {
		t.Run(form, func(t *testing.T) {
			f := newZoneFixture(t)
			p := f.provider("")
			mustCreate(t, p, cnameRecord("app.example.com"))
			f.zone.repoint(100, form)

			owned, err := f.provider("").ListOwnedMembers(t.Context())
			if err != nil || len(owned) != 1 {
				t.Fatalf("owned = %v, %v, want the record to stay owned", names(owned), err)
			}
			if err := p.Delete(t.Context(), owned[0]); err != nil {
				t.Fatalf("Delete() = %v", err)
			}
			if _, held := f.zone.get(100); held {
				t.Error("the record was not deleted")
			}
			if strings.Contains(f.idFileText(), `"100"`) {
				t.Errorf("the ID file still names the deleted record:\n%s", f.idFileText())
			}
		})
	}
}

func TestACNAMERepointedToAnotherNameIsNoLongerOwnedOrDeleted(t *testing.T) {
	f := newZoneFixture(t)
	p := f.provider("")
	mustCreate(t, p, cnameRecord("app.example.com"))
	owned := ownedByHostname(t, p, "www.example.com")
	f.zone.repoint(100, "other")

	err := p.Delete(t.Context(), owned)

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete(repointed CNAME) = %v, want ErrConflict", err)
	}
	if _, held := f.zone.get(100); !held {
		t.Error("a CNAME that points elsewhere was deleted")
	}
	if again, _ := f.provider("").ListOwnedMembers(t.Context()); len(again) != 0 {
		t.Errorf("owned = %v, want none after the target changed", names(again))
	}
}
