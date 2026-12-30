package technitium

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	appName = "app.example.com."
	appHost = "app.example.com"
)

// readyProvider returns a provider whose startup check has passed against a
// fixture that auto-provisioning has set up, and the fixture's counters reset.
func readyProvider(t *testing.T, mutate func(*Config)) (*fakeTechnitium, *Provider) {
	t.Helper()
	f := newFakeTechnitium(t)
	cfg := f.config()
	if mutate != nil {
		mutate(cfg)
	}
	p := f.provider(t, cfg)
	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	f.mu.Lock()
	f.httpWrites, f.updateWrites, f.updates = nil, 0, nil
	f.mu.Unlock()
	return f, p
}

func aaaaRecord(host, target string) provider.Record {
	return provider.Record{Hostname: host, Type: provider.RecordTypeAAAA, Target: target, TTL: 300}
}

// Every record write, claims and companions included, goes out as a signed DNS
// UPDATE. The HTTP API is left with the settings calls of auto-provisioning.
func TestWritesAreSignedDNSUpdatesNotHTTPCalls(t *testing.T) {
	f, p := readyProvider(t, nil)
	p.EnableLegacyOwnership()
	ctx := context.Background()
	member := aRecord(appHost, "192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)

	steps := []struct {
		name string
		run  func() error
		want func() bool
	}{
		{"insert with outcome", func() error {
			_, err := p.CreateWithOutcome(ctx, aRecord("outcome.example.com", "192.0.2.1"))
			return err
		}, func() bool { return slices.Equal(f.enabled("outcome.example.com.", "A"), []string{"192.0.2.1"}) }},
		{"plain create of a TXT", func() error {
			return p.Create(ctx, provider.Record{Hostname: "note.example.com", Type: provider.RecordTypeTXT, Target: "hello", TTL: 300})
		}, func() bool { return slices.Equal(f.enabled("note.example.com.", "TXT"), []string{`"hello"`}) }},
		{"plain create of an SRV", func() error {
			return p.Create(ctx, provider.Record{Hostname: "_sip._tcp.example.com", Type: provider.RecordTypeSRV, Target: "app.example.com", TTL: 300,
				SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5060}})
		}, func() bool { return len(f.enabled("_sip._tcp.example.com.", "SRV")) == 1 }},
		{"paired create", func() error { _, err := p.CreatePairedMember(ctx, member, claim); return err },
			func() bool {
				return slices.Equal(f.enabled(appName, "A"), []string{"192.0.2.10"}) &&
					len(f.enabled("_dnsweaver."+appName, "TXT")) == 1
			}},
		{"in-place update", func() error {
			return p.Update(ctx, aRecord("outcome.example.com", "192.0.2.1"), aRecord("outcome.example.com", "192.0.2.2"))
		}, func() bool { return slices.Equal(f.enabled("outcome.example.com.", "A"), []string{"192.0.2.2"}) }},
		{"plain delete", func() error { return p.Delete(ctx, aRecord("outcome.example.com", "192.0.2.2")) },
			func() bool { return len(f.enabled("outcome.example.com.", "A")) == 0 }},
		{"paired delete", func() error { return p.DeletePairedMember(ctx, member, claim) },
			func() bool {
				return len(f.enabled(appName, "A")) == 0 && len(f.enabled("_dnsweaver."+appName, "TXT")) == 0
			}},
	}
	for _, step := range steps {
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !step.want() {
			t.Errorf("%s did not change the zone as expected", step.name)
		}
	}

	httpWrites, updates := f.writes()
	if updates < len(steps) {
		t.Errorf("DNS UPDATE messages that changed data = %d, want at least %d", updates, len(steps))
	}
	if len(httpWrites) != 0 {
		t.Errorf("record writes used the HTTP API: %v", httpWrites)
	}
	for _, update := range f.updates {
		if update.key != testKeyName {
			t.Errorf("an update was signed with %q, want %q", update.key, testKeyName)
		}
	}
}

func TestInsertionCapabilityNamesConditionalProvenance(t *testing.T) {
	_, p := readyProvider(t, nil)
	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT} {
		if !p.CanConfirmInsertionFor(rt) || p.InsertionProvenanceFor(rt) != provider.ProvenanceConditional {
			t.Errorf("%s: confirm=%t provenance=%v, want a conditional write", rt, p.CanConfirmInsertionFor(rt), p.InsertionProvenanceFor(rt))
		}
	}
	if p.CanConfirmInsertionFor(provider.RecordTypeHTTPS) || p.InsertionProvenanceFor(provider.RecordTypeHTTPS) != provider.ProvenanceNone {
		t.Error("HTTPS: want no confirmed insertion")
	}
	if !p.CanConfirmCNAMEUpdate() || !p.CanUpdateInPlace(provider.RecordTypeCNAME) {
		t.Error("a CNAME replacement must be an exact-old-record update")
	}
}

// The reconciler sees a held write as a skip with a reason, not as a failure.
func TestHeldWriteReadsAsAnInsertionHold(t *testing.T) {
	f := newFakeTechnitium(t)
	f.notImplemented = true
	p := f.provider(t, f.config())

	created, err := p.CreateWithOutcome(context.Background(), aRecord(appHost, "192.0.2.1"))
	if created || !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Fatalf("held write = %t, %v; want a skip", created, err)
	}
}

// A signed UPDATE cannot see a disabled record: an add beside one enables it
// and a delete removes it. dnsweaver writes nothing to such an RRset.
func TestDisabledTwinHoldsTheWrite(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		run  func(p *Provider) error
	}{
		{"insert", func(p *Provider) error {
			_, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.10"))
			return err
		}},
		{"plain create", func(p *Provider) error { return p.Create(ctx, aRecord(appHost, "192.0.2.10")) }},
		{"delete", func(p *Provider) error { return p.Delete(ctx, aRecord(appHost, "192.0.2.10")) }},
		{"update", func(p *Provider) error {
			return p.Update(ctx, aRecord(appHost, "192.0.2.10"), aRecord(appHost, "192.0.2.11"))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, p := readyProvider(t, nil)
			f.seed(appName, "A", 300, "192.0.2.10", true)
			before := f.stateSnapshot()

			err := tc.run(p)

			if !errors.Is(err, provider.ErrInsertionUnsupported) || !strings.Contains(err.Error(), "disabled in Technitium") {
				t.Fatalf("write = %v, want a hold that names the disabled record", err)
			}
			if f.stateSnapshot() != before || f.disabledRows(appName, "A") != 1 {
				t.Error("the held write changed the zone")
			}
			if _, updates := f.writes(); updates != 0 {
				t.Errorf("a held write sent %d changing updates", updates)
			}
		})
	}
}

func TestDisabledRecordElsewhereDoesNotHold(t *testing.T) {
	f, p := readyProvider(t, nil)
	f.seed("other.example.com.", "A", 300, "192.0.2.50", true)

	if created, err := p.CreateWithOutcome(context.Background(), aRecord(appHost, "192.0.2.10")); err != nil || !created {
		t.Fatalf("write = %t, %v; a disabled record at another name must not hold it", created, err)
	}
}

// Technitium keeps one TTL for an RRset, so a sibling inserted with another TTL
// joins at the TTL the RRset already has.
func TestInsertKeepsTheTTLOfExistingSiblings(t *testing.T) {
	f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSRecords = false })
	f.seed(appName, "A", 600, "192.0.2.10", false)

	if _, err := p.CreateWithOutcome(context.Background(), aRecord(appHost, "192.0.2.11")); err != nil {
		t.Fatal(err)
	}
	if got := f.ttlOf(appName, "A"); got != 600 {
		t.Errorf("RRset TTL = %d, want the sibling's 600 kept", got)
	}
}

func TestInsertingAnExistingMemberWritesNothing(t *testing.T) {
	f, p := readyProvider(t, nil)
	f.seed(appName, "A", 300, "192.0.2.10", false)

	created, err := p.CreateWithOutcome(context.Background(), aRecord(appHost, "192.0.2.10"))
	if err != nil || created {
		t.Fatalf("CreateWithOutcome = %t, %v; want a no-op", created, err)
	}
	if _, updates := f.writes(); updates != 0 {
		t.Errorf("an existing member sent %d changing updates", updates)
	}
}

func TestCNAMEUpdateRequiresTheExactOldRecord(t *testing.T) {
	f, p := readyProvider(t, nil)
	f.seed("alias.example.com.", "CNAME", 300, "old.example.com.", false)
	cname := func(target string) provider.Record {
		return provider.Record{Hostname: "alias.example.com", Type: provider.RecordTypeCNAME, Target: target, TTL: 300}
	}

	// Another writer changed the target after this one read it.
	err := p.Update(context.Background(), cname("stale.example.com"), cname("new.example.com"))
	if err == nil {
		t.Fatal("an update of a CNAME that is no longer there succeeded")
	}
	if got := f.enabled("alias.example.com.", "CNAME"); !slices.Equal(got, []string{"old.example.com."}) {
		t.Errorf("CNAME = %v, want the other writer's value kept", got)
	}

	if err := p.Update(context.Background(), cname("old.example.com"), cname("new.example.com")); err != nil {
		t.Fatalf("update of the current CNAME: %v", err)
	}
	if got := f.enabled("alias.example.com.", "CNAME"); !slices.Equal(got, []string{"new.example.com."}) {
		t.Errorf("CNAME = %v, want the new target", got)
	}
}

// Claims written by a 3.x release over the HTTP API are read as before, and a
// 4.0 writer adopts and withdraws them through signed updates.
func TestLegacyClaimsAreRecognizedAndWithdrawn(t *testing.T) {
	f, p := readyProvider(t, nil)
	p.EnableLegacyOwnership()
	f.seed(appName, "A", 300, "192.0.2.10", false)
	member := aRecord(appHost, "192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
	f.seed("_dnsweaver."+appName, "TXT", 300, `"`+strings.ReplaceAll(claim.Target, `"`, `\"`)+`"`, false)

	listed, err := p.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, record := range listed {
		found = found || (record.Type == provider.RecordTypeTXT && record.Target == claim.Target)
	}
	if !found {
		t.Fatalf("the 3.x claim is not listed: %+v", listed)
	}
	if err := p.DeletePairedMember(context.Background(), member, claim); err != nil {
		t.Fatalf("DeletePairedMember: %v", err)
	}
	if len(f.enabled(appName, "A")) != 0 || len(f.enabled("_dnsweaver."+appName, "TXT")) != 0 {
		t.Error("the withdrawal left the answer or its claim")
	}
}

func TestDeletePairedMemberHoldsOnlyAnAnswerAnotherOwnerClaims(t *testing.T) {
	member := aRecord("app.example.com", "192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
	for _, tc := range []struct {
		name   string
		target string
		held   bool
	}{
		{"the same answer", "192.0.2.10", true},
		{"a different answer", "192.0.2.11", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := readyProvider(t, nil)
			p.EnableLegacyOwnership()
			if _, err := p.CreatePairedMember(t.Context(), member, claim); err != nil {
				t.Fatal(err)
			}
			other := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-b", aRecord(member.Hostname, tc.target), nil)
			f.seed("_dnsweaver.app.example.com.", "TXT", 300, strconv.Quote(other.Target), false)

			err := p.DeletePairedMember(t.Context(), member, claim)

			if errors.Is(err, provider.ErrConflict) != tc.held || (!tc.held && err != nil) {
				t.Fatalf("deletion error = %v; want held %t", err, tc.held)
			}
			if got := len(f.enabled("app.example.com.", "A")) == 1; got != tc.held {
				t.Errorf("answer present = %t, want %t", got, tc.held)
			}
		})
	}
}

// The server refuses the update because another writer changed the target since.
func TestUpdateReportsAConflictWhenTheOldTargetIsGone(t *testing.T) {
	f, p := readyProvider(t, nil)
	old := provider.Record{Hostname: appHost, Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	next := old
	next.Target = "new.example.net"
	f.seed(appName, "CNAME", 300, "new.example.net", false)

	err := p.Update(context.Background(), old, next)

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Update() = %v, want a conflict", err)
	}
}
