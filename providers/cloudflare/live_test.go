//go:build integration

package cloudflare

// Live trials against a disposable Cloudflare zone. They need:
//
//	CF_TOKEN_FILE  file with an API token limited to Zone > DNS > Edit on the zone
//	CF_ZONE        the zone name, e.g. example.com
//	DNSWEAVER_TEST_16_WRITERS=true adds a 16-writer case to the create race
//
// Each trial writes only below its own fresh random label and removes those
// records when it ends.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type liveZone struct {
	token, name, id, base string
}

func openLiveZone(t *testing.T) liveZone {
	t.Helper()
	path, name := os.Getenv("CF_TOKEN_FILE"), os.Getenv("CF_ZONE")
	if path == "" || name == "" {
		t.Skip("set CF_TOKEN_FILE and CF_ZONE to run the live trials")
	}
	token, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	z := liveZone{token: strings.TrimSpace(string(token)), name: name}
	z.base = "dnsweaver-trial-" + strings.ToLower(rand.Text()[:12]) + "." + name
	client := NewClient(z.token)
	if z.id, err = client.GetZoneID(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for _, row := range z.rows(ctx, t) {
			if err := client.DeleteRecord(ctx, z.id, row.ID); err != nil {
				t.Errorf("trial record %s %s was left in the zone: %v", row.Type, row.Name, err)
			}
		}
	})
	return z
}

// rows lists every record below this trial's label.
func (z liveZone) rows(ctx context.Context, t *testing.T) []dnsRecord {
	t.Helper()
	var own []dnsRecord
	for _, recordType := range []string{"A", "AAAA", "CNAME", "TXT", "NS", "MX", "SRV"} {
		all, err := NewClient(z.token).ListRecords(ctx, z.id, recordType)
		if err != nil {
			t.Fatalf("listing %s records: %v", recordType, err)
		}
		for _, row := range all {
			if strings.HasSuffix(row.Name, "."+z.base) {
				own = append(own, row)
			}
		}
	}
	return own
}

func (z liveZone) provider(t *testing.T, instance string, opts ...ProviderOption) *Provider {
	t.Helper()
	p, err := New("live", &Config{Token: z.token, ZoneID: z.id, TTL: 300, InstanceID: instance}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (z liveZone) address(label string) provider.Record {
	return provider.Record{Hostname: label + "." + z.base, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
}

func TestLiveCreateConfirmsEveryType(t *testing.T) {
	z := openLiveZone(t)
	p := z.provider(t, "trial")
	name := func(label string) string { return label + "." + z.base }
	for _, record := range []provider.Record{
		z.address("a"),
		{Hostname: name("aaaa"), Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: 300},
		{Hostname: name("cname"), Type: provider.RecordTypeCNAME, Target: "www.example.net", TTL: 300},
		{Hostname: name("txt"), Type: provider.RecordTypeTXT, Target: "plain value", TTL: 300},
		{Hostname: name("ns"), Type: provider.RecordTypeNS, Target: "ns1.example.net", TTL: 300},
		{Hostname: name("mx"), Type: provider.RecordTypeMX, Target: "mail.example.net", TTL: 300, MX: &provider.MXData{Preference: 10}},
		{Hostname: name("_game._tcp"), Type: provider.RecordTypeSRV, Target: "game.example.net", TTL: 300,
			SRV: &provider.SRVData{Priority: 1, Weight: 2, Port: 25565}},
	} {
		t.Run(string(record.Type), func(t *testing.T) {
			if inserted, err := p.CreateWithOutcome(t.Context(), record); err != nil || !inserted {
				t.Fatalf("first create = %v, %v", inserted, err)
			}
			for _, instance := range []string{"trial", "other"} {
				inserted, err := z.provider(t, instance).CreateWithOutcome(t.Context(), record)
				if inserted || !errors.Is(err, provider.ErrConflict) {
					t.Fatalf("repeat by %q = %v, %v; want ErrConflict", instance, inserted, err)
				}
			}
			rows, err := p.client.FindRecords(t.Context(), z.id, string(record.Type), record.Hostname)
			if err != nil || len(rows) != 1 || rows[0].Comment != commentMark(createdMark, "trial") {
				t.Fatalf("stored rows = %+v, %v; want one with the first writer's comment", rows, err)
			}
		})
	}
}

func TestLiveUpdateKeepsTheComment(t *testing.T) {
	z := openLiveZone(t)
	p := z.provider(t, "trial")
	before, after := z.address("update"), z.address("update")
	after.Target = "192.0.2.11"
	if inserted, err := p.CreateWithOutcome(t.Context(), before); err != nil || !inserted {
		t.Fatalf("create = %v, %v", inserted, err)
	}
	if err := p.Update(t.Context(), before, after); err != nil {
		t.Fatal(err)
	}
	rows := z.rows(t.Context(), t)
	if len(rows) != 1 || rows[0].Content != after.Target || rows[0].Comment != commentMark(createdMark, "trial") {
		t.Fatalf("after the update the zone holds %+v", rows)
	}
}

func TestLiveOneWriterWinsTheSameCreate(t *testing.T) {
	z := openLiveZone(t)
	writerCounts := []int{8}
	if os.Getenv("DNSWEAVER_TEST_16_WRITERS") == "true" {
		writerCounts = append(writerCounts, 16)
	}
	for _, writers := range writerCounts {
		t.Run(fmt.Sprintf("%d writers", writers), func(t *testing.T) {
			testLiveSameCreate(t, z, writers)
		})
	}
}

func testLiveSameCreate(t *testing.T, z liveZone, writers int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	const rounds = 5
	for round := range rounds {
		record := z.address(fmt.Sprintf("race-%d-%d", writers, round))
		winners := make(chan string, writers)
		start := make(chan struct{})
		done := make(chan struct{}, writers)
		for i := range writers {
			instance := fmt.Sprintf("writer-%d", i)
			p := z.provider(t, instance)
			go func() {
				defer func() { done <- struct{}{} }()
				<-start
				inserted, err := p.CreateWithOutcome(ctx, record)
				if inserted {
					winners <- instance
				} else if !errors.Is(err, provider.ErrConflict) {
					t.Errorf("round %d: losing writer got %v; want ErrConflict", round, err)
				}
			}()
		}
		close(start)
		for range writers {
			<-done
		}
		close(winners)
		var won []string
		for instance := range winners {
			won = append(won, instance)
		}
		rows, err := NewClient(z.token).FindRecords(ctx, z.id, "A", record.Hostname)
		if err != nil || len(won) != 1 || len(rows) != 1 || rows[0].ID == "" || rows[0].Name != record.Hostname || rows[0].Type != string(record.Type) || rows[0].Content != record.Target || rows[0].Comment != commentMark(createdMark, won[0]) {
			t.Fatalf("round %d: winners %v, rows %+v, %v", round, won, rows, err)
		}
	}
}

// loseFirstCreate lets Cloudflare handle the first create, then drops its reply.
type loseFirstCreate struct {
	next http.RoundTripper
	lost atomic.Bool
}

func (l *loseFirstCreate) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(req)
	if err != nil || req.Method != http.MethodPost || !l.lost.CompareAndSwap(false, true) {
		return resp, err
	}
	_ = resp.Body.Close()
	return nil, errors.New("reply dropped by the trial")
}

func TestLiveLostReplyIsRecovered(t *testing.T) {
	z := openLiveZone(t)
	client := httputil.DefaultClient()
	next := client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	drop := &loseFirstCreate{next: next}
	client.Transport = drop
	p := z.provider(t, "trial", WithProviderHTTPClient(client))
	inserted, err := p.CreateWithOutcome(t.Context(), z.address("lost"))
	if err != nil || !inserted || !drop.lost.Load() {
		t.Fatalf("create = %v, %v (reply dropped: %v)", inserted, err, drop.lost.Load())
	}
	if rows := z.rows(t.Context(), t); len(rows) != 1 {
		t.Fatalf("the zone holds %+v, want one record", rows)
	}
}

func TestLivePairedWrite(t *testing.T) {
	z := openLiveZone(t)
	p := z.provider(t, "trial")
	p.EnableLegacyOwnership()
	pair := func(label string) (member, claim provider.Record) {
		member = z.address(label)
		return member, provider.MemberOwnershipRecord(member.Hostname, 300, "trial", member, nil)
	}
	count := func(label string) int {
		n := 0
		for _, row := range z.rows(t.Context(), t) {
			if strings.HasSuffix(row.Name, label+"."+z.base) {
				n++
			}
		}
		return n
	}

	t.Run("create and delete", func(t *testing.T) {
		member, claim := pair("pair")
		if created, err := p.CreatePairedMember(t.Context(), member, claim); err != nil || !created || count("pair") != 2 {
			t.Fatalf("create = %v, %v with %d rows", created, err, count("pair"))
		}
		if err := p.DeletePairedMember(t.Context(), member, claim); err != nil || count("pair") != 0 {
			t.Fatalf("delete = %v with %d rows left", err, count("pair"))
		}
	})
	t.Run("a manual record blocks the claim too", func(t *testing.T) {
		member, claim := pair("manual")
		if err := p.Create(t.Context(), member); err != nil {
			t.Fatal(err)
		}
		if created, err := p.CreatePairedMember(t.Context(), member, claim); created || !errors.Is(err, provider.ErrConflict) || count("manual") != 1 {
			t.Fatalf("create = %v, %v with %d rows; want ErrConflict and no claim", created, err, count("manual"))
		}
	})
	t.Run("a claim without its record is repaired", func(t *testing.T) {
		member, claim := pair("repair")
		if err := p.Create(t.Context(), claim); err != nil {
			t.Fatal(err)
		}
		if created, err := p.CreatePairedMember(t.Context(), member, claim); err != nil || !created || count("repair") != 2 {
			t.Fatalf("create = %v, %v with %d rows", created, err, count("repair"))
		}
	})
	t.Run("a CNAME target moves with its claim", func(t *testing.T) {
		old := z.address("alias")
		old.Type, old.Target = provider.RecordTypeCNAME, "old.example.com"
		next := old
		next.Target, next.TTL = "new.example.com", 600
		claimFor := func(r provider.Record) provider.Record {
			return provider.MemberOwnershipRecord(r.Hostname, 300, "trial", r, nil)
		}
		if created, err := p.CreatePairedMember(t.Context(), old, claimFor(old)); err != nil || !created {
			t.Fatalf("create = %v, %v", created, err)
		}
		if err := p.RetargetPairedMember(t.Context(), old, claimFor(old), next, claimFor(next)); err != nil || count("alias") != 2 {
			t.Fatalf("retarget = %v with %d rows", err, count("alias"))
		}
		// Deleting the pair succeeds only when both now carry the new target.
		if err := p.DeletePairedMember(t.Context(), next, claimFor(next)); err != nil || count("alias") != 0 {
			t.Fatalf("delete = %v with %d rows left", err, count("alias"))
		}
	})
	t.Run("lost reply", func(t *testing.T) {
		member, claim := pair("lostpair")
		client := httputil.DefaultClient()
		next := client.Transport
		if next == nil {
			next = http.DefaultTransport
		}
		client.Transport = &loseFirstCreate{next: next}
		losing := z.provider(t, "trial", WithProviderHTTPClient(client))
		losing.EnableLegacyOwnership()
		if created, err := losing.CreatePairedMember(t.Context(), member, claim); err != nil || !created || count("lostpair") != 2 {
			t.Fatalf("create = %v, %v with %d rows", created, err, count("lostpair"))
		}
	})
}

func TestLiveCommentOwnership(t *testing.T) {
	// The zone may hold claims of the same instance outside this trial, so the
	// instance ID is as fresh as the label.
	z := openLiveZone(t)
	instance := "trial-" + strings.ToLower(rand.Text()[:12])
	start := func(marker string) *Provider {
		p, err := New("live", &Config{Token: z.token, ZoneID: z.id, TTL: 300, InstanceID: instance, OwnershipMarker: marker})
		if err != nil {
			t.Fatal(err)
		}
		if marker == OwnershipMarkerTXT {
			p.EnableLegacyOwnership()
		}
		return p
	}
	// check moves the proof and compares each data record's comment.
	check := func(p *Provider, wantClaims int, wantComments map[string]string) {
		t.Helper()
		if move, err := p.MoveOwnershipProof(t.Context(), nil, true); err != nil || move.Pending != 0 {
			t.Fatalf("move = %+v, %v", move, err)
		}
		claims := 0
		for _, row := range z.rows(t.Context(), t) {
			if row.Type == "TXT" {
				claims++
			} else if label := strings.TrimSuffix(row.Name, "."+z.base); row.Comment != wantComments[label] {
				t.Errorf("comment on %s = %q, want %q", label, row.Comment, wantComments[label])
			}
		}
		if claims != wantClaims {
			t.Fatalf("%d claims, want %d", claims, wantClaims)
		}
	}
	created, owned := commentMark(createdMark, instance), commentMark(ownerMark, instance)

	txt := start(OwnershipMarkerTXT)
	for _, label := range []string{"one", "two"} {
		member := z.address(label)
		if ok, err := txt.CreatePairedMember(t.Context(), member, provider.MemberOwnershipRecord(member.Hostname, 300, instance, member, nil)); err != nil || !ok {
			t.Fatalf("create %s = %v, %v", label, ok, err)
		}
	}
	for _, row := range z.rows(t.Context(), t) {
		if row.Type == "A" && strings.HasPrefix(row.Name, "two.") {
			patch := batchRequest{Patches: []batchPatch{{ID: row.ID, Comment: "a note " + created}}}
			if _, err := txt.client.batch(t.Context(), z.id, patch); err != nil {
				t.Fatal(err)
			}
		}
	}

	comment := start(OwnershipMarkerComment)
	check(comment, 0, map[string]string{"one": owned, "two": "a note " + owned})
	if members, err := comment.ListOwnedMembers(t.Context()); err != nil || len(members) != 2 {
		t.Fatalf("owned = %+v, %v; want both records", members, err)
	}
	check(start(OwnershipMarkerTXT), 2, map[string]string{"one": created, "two": "a note " + created})
	if err := start(OwnershipMarkerComment).Delete(t.Context(), z.address("one")); !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("delete without the owner mark = %v, want ErrConflict", err)
	}
	comment = start(OwnershipMarkerComment)
	check(comment, 0, map[string]string{"one": owned, "two": "a note " + owned})
	if err := comment.Delete(t.Context(), z.address("one")); err != nil {
		t.Fatal(err)
	}
	if rows := z.rows(t.Context(), t); len(rows) != 1 {
		t.Fatalf("zone holds %+v, want the second record alone", rows)
	}
}
