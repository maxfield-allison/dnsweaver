package powerdns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const testKeyName = "dnsweaver-test-pdns."

func aRecord(host, target string) provider.Record {
	return provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: target, TTL: 300}
}

// Every record write, claims included, goes out as a signed DNS UPDATE. The HTTP
// API is left with the key and metadata calls of auto-provisioning.
func TestWritesAreSignedDNSUpdatesNotHTTPPatches(t *testing.T) {
	f := newFakePDNS(t)
	p := f.provider(t, f.config())
	p.EnableLegacyOwnership()
	ctx := context.Background()
	member := aRecord("app.example.com", "192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)

	steps := []struct {
		name string
		run  func() error
		want func() bool
	}{
		{"insert with outcome", func() error {
			_, err := p.CreateWithOutcome(ctx, aRecord("outcome.example.com", "192.0.2.1"))
			return err
		},
			func() bool { return slices.Equal(f.enabled("outcome.example.com.", "A"), []string{"192.0.2.1"}) }},
		{"plain create of a TXT", func() error {
			return p.Create(ctx, provider.Record{Hostname: "note.example.com", Type: provider.RecordTypeTXT, Target: "hello", TTL: 300})
		}, func() bool { return slices.Equal(f.enabled("note.example.com.", "TXT"), []string{`"hello"`}) }},
		{"paired create", func() error { _, err := p.CreatePairedMember(ctx, member, claim); return err },
			func() bool {
				return slices.Equal(f.enabled("app.example.com.", "A"), []string{"192.0.2.10"}) &&
					len(f.enabled("_dnsweaver.app.example.com.", "TXT")) == 1
			}},
		{"in-place update", func() error {
			return p.Update(ctx, aRecord("outcome.example.com", "192.0.2.1"), aRecord("outcome.example.com", "192.0.2.2"))
		}, func() bool { return slices.Equal(f.enabled("outcome.example.com.", "A"), []string{"192.0.2.2"}) }},
		{"plain delete", func() error { return p.Delete(ctx, aRecord("outcome.example.com", "192.0.2.2")) },
			func() bool { return len(f.enabled("outcome.example.com.", "A")) == 0 }},
		{"paired delete", func() error { return p.DeletePairedMember(ctx, member, claim) },
			func() bool {
				return len(f.enabled("app.example.com.", "A")) == 0 && len(f.enabled("_dnsweaver.app.example.com.", "TXT")) == 0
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
	for _, write := range httpWrites {
		if strings.Contains(write, "/zones/example.com.") && !strings.Contains(write, "/metadata/") {
			t.Errorf("record data was written over HTTP: %s", write)
		}
	}
}

// The reconciler sees a held write as a skip with a reason, not as a failure.
func TestHeldWriteReadsAsAnInsertionHold(t *testing.T) {
	f := newFakePDNS(t)
	f.updatesEnabled = false
	f.dnsupdateSetting = ""
	p := f.provider(t, f.config())

	_, err := p.CreateWithOutcome(context.Background(), aRecord("app.example.com", "192.0.2.10"))
	if !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Fatalf("held write = %v, want it to read as provider.ErrInsertionUnsupported", err)
	}
	var check *StartupCheckError
	if !errors.As(err, &check) {
		t.Errorf("held write = %T, want a StartupCheckError that names the missing piece", err)
	}
}

// An operator's disabled record is neither re-enabled nor claimed.
func TestDisabledTwinHoldsTheWrite(t *testing.T) {
	const host = "app.example.com."
	for _, tc := range []struct {
		name string
		seed func(f *fakePDNS)
		act  func(p *Provider) error
	}{
		{"create of the disabled twin", func(f *fakePDNS) { f.seed(host, "A", 300, "192.0.2.1", true) },
			func(p *Provider) error {
				_, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1"))
				return err
			}},
		{"plain create beside a disabled sibling", func(f *fakePDNS) { f.seed(host, "A", 300, "192.0.2.9", true) },
			func(p *Provider) error { return p.Create(t.Context(), aRecord("app.example.com", "192.0.2.1")) }},
		{"delete of an enabled sibling", func(f *fakePDNS) {
			f.seed(host, "A", 300, "192.0.2.1", false)
			f.seed(host, "A", 300, "192.0.2.9", true)
		}, func(p *Provider) error { return p.Delete(t.Context(), aRecord("app.example.com", "192.0.2.1")) }},
		{"update beside a disabled sibling", func(f *fakePDNS) {
			f.seed(host, "A", 300, "192.0.2.1", false)
			f.seed(host, "A", 300, "192.0.2.9", true)
		}, func(p *Provider) error {
			return p.Update(t.Context(), aRecord("app.example.com", "192.0.2.1"), aRecord("app.example.com", "192.0.2.2"))
		}},
		{"move away from a disabled sibling", func(f *fakePDNS) {
			f.seed(host, "A", 300, "192.0.2.1", false)
			f.seed(host, "A", 300, "192.0.2.9", true)
		}, func(p *Provider) error {
			return p.Update(t.Context(), aRecord("app.example.com", "192.0.2.1"), aRecord("next.example.com", "192.0.2.2"))
		}},
		{"paired create of the disabled twin", func(f *fakePDNS) { f.seed(host, "A", 300, "192.0.2.1", true) },
			func(p *Provider) error {
				p.EnableLegacyOwnership()
				member := aRecord("app.example.com", "192.0.2.1")
				_, err := p.CreatePairedMember(t.Context(), member, provider.MemberOwnershipRecord(member.Hostname, 300, "w", member, nil))
				return err
			}},
		{"claim RRset holding a disabled row", func(f *fakePDNS) { f.seed("_dnsweaver."+host, "TXT", 300, `"operator note"`, true) },
			func(p *Provider) error {
				p.EnableLegacyOwnership()
				member := aRecord("app.example.com", "192.0.2.1")
				_, err := p.CreatePairedMember(t.Context(), member, provider.MemberOwnershipRecord(member.Hostname, 300, "w", member, nil))
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			tc.seed(f)
			p := f.provider(t, f.config())
			before := len(f.enabled(host, "A"))
			disabledBefore := f.disabledRows(host, "A") + f.disabledRows("_dnsweaver."+host, "TXT")

			err := tc.act(p)

			var held *heldError
			if !errors.As(err, &held) || !errors.Is(err, provider.ErrInsertionUnsupported) {
				t.Fatalf("write = %v, want a hold that names the disabled record", err)
			}
			if !strings.Contains(err.Error(), "disabled in PowerDNS") {
				t.Errorf("hold reason %q does not say a record is disabled", err)
			}
			if got := len(f.enabled(host, "A")); got != before {
				t.Errorf("enabled records at the name changed from %d to %d", before, got)
			}
			if got := f.disabledRows(host, "A") + f.disabledRows("_dnsweaver."+host, "TXT"); got != disabledBefore {
				t.Errorf("disabled rows changed from %d to %d", disabledBefore, got)
			}
			if len(f.enabled("_dnsweaver."+host, "TXT")) != 0 {
				t.Error("a claim was written beside the disabled record")
			}
		})
	}
}

// A disabled record at another name or type does not block unrelated writes.
func TestDisabledRecordElsewhereDoesNotHold(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("other.example.com.", "A", 300, "192.0.2.1", true)
	f.seed("app.example.com.", "AAAA", 300, "2001:db8::1", true)
	p := f.provider(t, f.config())

	inserted, err := p.CreateWithOutcome(context.Background(), aRecord("app.example.com", "192.0.2.5"))
	if err != nil || !inserted {
		t.Fatalf("insert = %t, %v; want an insert", inserted, err)
	}
	if f.disabledRows("other.example.com.", "A") != 1 || f.disabledRows("app.example.com.", "AAAA") != 1 {
		t.Error("an unrelated disabled record changed")
	}
}

// An insert adds beside existing records and keeps the RRset's TTL.
func TestInsertKeepsTheTTLOfExistingSiblings(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("app.example.com.", "A", 777, "192.0.2.1", false)
	p := f.provider(t, f.config())

	inserted, err := p.CreateWithOutcome(context.Background(), provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 60})
	if err != nil || !inserted {
		t.Fatalf("insert = %t, %v", inserted, err)
	}
	for _, row := range f.rows {
		if got := row.rr.Header().Ttl; got != 777 {
			t.Errorf("TTL of %s is %d, want the existing 777", rdata(row.rr), got)
		}
	}
}

func TestInsertingAnExistingMemberWritesNothing(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("app.example.com.", "A", 300, "192.0.2.1", false)
	p := f.provider(t, f.config())
	if err := p.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, before := f.writes()

	inserted, err := p.CreateWithOutcome(context.Background(), aRecord("app.example.com", "192.0.2.1"))
	if err != nil || inserted {
		t.Fatalf("insert = %t, %v; want a no-op", inserted, err)
	}
	if _, after := f.writes(); after != before {
		t.Errorf("a no-op insert sent %d UPDATE writes", after-before)
	}
}

// Start with a working DNS writer, then override the HTTP inventory independently.
func withWriteInventory(t *testing.T, f *fakePDNS, handler http.HandlerFunc) *Provider {
	t.Helper()
	cfg := f.config()
	p := f.provider(t, cfg)
	if err := p.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	p.client = NewClient(srv.URL, cfg.APIKey, cfg.ServerID)
	return p
}

func TestProvider_PartialZoneCannotAuthorizeWrite(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		rangeHeader string
		want        string
		body        string
	}{
		{"partial status", http.StatusPartialContent, "", "complete PowerDNS response", `{"name":"example.com.","rrsets":[]}`},
		{"partial header", http.StatusOK, "bytes 0-34/72", "complete PowerDNS response", `{"name":"example.com.","rrsets":[]}`},
		{"missing TTL", http.StatusOK, "", "missing its TTL", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A","records":[{"content":"192.0.2.1","disabled":false}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			p := withWriteInventory(t, f, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Range", tc.rangeHeader)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, before := f.writes()
			err := p.Create(t.Context(), aRecord("app.example.com", "192.0.2.2"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("create = %v, want %q", err, tc.want)
			}
			if _, after := f.writes(); after != before {
				t.Errorf("incomplete inventory allowed %d DNS writes", after-before)
			}
		})
	}
}

func TestProvider_MalformedTXTPreventsMutation(t *testing.T) {
	testTXTInventoryRefusesWrites(t, `"bluegreen"`, `"bad" trailing`, "malformed PowerDNS TXT presentation")
}

func TestProvider_EquivalentTXTMembersPreventMutation(t *testing.T) {
	testTXTInventoryRefusesWrites(t, `"bluegreen"`, `"blue" "green"`, "several stored records carry the same text")
}

func testTXTInventoryRefusesWrites(t *testing.T, first, second, diagnostic string) {
	t.Helper()
	for _, host := range []string{"app.example.com.", "_dnsweaver.app.example.com."} {
		for _, action := range []string{"create", "create with outcome", "delete", "replace existing", "replace desired", "paired create", "paired delete"} {
			if host == "_dnsweaver.app.example.com." &&
				(action == "create with outcome" || action == "paired create" || action == "paired delete") {
				continue // These APIs require a workload record as their first argument.
			}
			t.Run(host+"/"+action, func(t *testing.T) {
				f := newFakePDNS(t)
				record := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: "bluegreen", TTL: 300}
				other := record
				other.Target = "other"
				claim := provider.MemberOwnershipRecord(host, 300, "writer-a", record, nil)
				switch action {
				case "delete", "replace existing", "paired delete":
					f.seed(host, "TXT", 300, `"bluegreen"`, false)
				case "replace desired":
					f.seed(host, "TXT", 300, `"other"`, false)
				}
				if action == "paired delete" {
					f.seed("_dnsweaver.app.example.com.", "TXT", 300, quoteTXT(claim.Target), false)
				}
				p := withWriteInventory(t, f, func(w http.ResponseWriter, _ *http.Request) {
					_, _ = fmt.Fprintf(w, `{"name":"example.com.","rrsets":[{"name":%q,"type":"txt","ttl":300,
						"records":[{"content":%q,"disabled":false},{"content":%q,"disabled":false}]}]}`, host, first, second)
				})
				p.EnableLegacyOwnership()
				_, before := f.writes()
				var err error
				switch action {
				case "create":
					err = p.Create(t.Context(), record)
				case "create with outcome":
					_, err = p.CreateWithOutcome(t.Context(), record)
				case "delete":
					err = p.Delete(t.Context(), record)
				case "replace existing":
					err = p.Update(t.Context(), record, other)
				case "replace desired":
					err = p.Update(t.Context(), other, record)
				case "paired create":
					_, err = p.CreatePairedMember(t.Context(), record, claim)
				case "paired delete":
					err = p.DeletePairedMember(t.Context(), record, claim)
				}
				if err == nil || !strings.Contains(err.Error(), diagnostic) || !strings.Contains(err.Error(), host) ||
					errors.Is(err, provider.ErrInsertionUnsupported) {
					t.Errorf("write = %v, want failure naming %s and %q", err, host, diagnostic)
				}
				if _, after := f.writes(); after != before {
					t.Errorf("unsafe inventory allowed %d DNS writes", after-before)
				}
			})
		}
	}
}

func TestProvider_Create_SplitTXTAlreadyExists(t *testing.T) {
	for _, tc := range []struct {
		host, target, stored string
		disabled             bool
	}{
		{"app.example.com.", "bluegreen", `"blue" "green"`, false},
		{"_dnsweaver.app.example.com.", "heritage=dnsweaver", `"heritage=" "dnsweaver"`, false},
		{"_dnsweaver.app.example.com.", "heritage=dnsweaver", `"heritage=" "dnsweaver"`, true},
		{"_dnsweaver-state.example.com.", "dnsweaver-state=v1:abc", `"dnsweaver-state=" "v1:abc"`, false},
	} {
		t.Run(fmt.Sprintf("%s/disabled=%t", tc.host, tc.disabled), func(t *testing.T) {
			f := newFakePDNS(t)
			f.seed(tc.host, "TXT", 300, tc.stored, tc.disabled)
			var reads atomic.Int32
			p := withWriteInventory(t, f, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				f.serveHTTP(w, r)
			})
			_, before := f.writes()
			err := p.Create(t.Context(), provider.Record{Hostname: tc.host, Type: provider.RecordTypeTXT, Target: tc.target, TTL: 300})
			var held *heldError
			if (tc.disabled && !errors.As(err, &held)) || (!tc.disabled && err != nil) {
				t.Errorf("create = %v, want disabled hold %t", err, tc.disabled)
			}
			if _, after := f.writes(); after != before {
				t.Errorf("existing split TXT caused %d DNS writes", after-before)
			}
			if got := reads.Load(); got != 1 {
				t.Errorf("zone reads = %d, want 1", got)
			}
		})
	}
}

// Another writer can remove a claim between the check and the write, so a claim
// that looks present is sent again instead of being taken for granted.
func TestProvider_Create_RestoresClaimRemovedAfterTheCheck(t *testing.T) {
	f := newFakePDNS(t)
	const host = "_dnsweaver.app.example.com."
	p := withWriteInventory(t, f, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"example.com.","rrsets":[{"name":"_dnsweaver.app.example.com.","type":"TXT","ttl":300,` +
			`"records":[{"content":"\"heritage=dnsweaver\"","disabled":false}]}]}`))
	})
	record := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: "heritage=dnsweaver", TTL: 300}
	if err := p.Create(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if got := f.enabled(host, "TXT"); !slices.Equal(got, []string{`"heritage=dnsweaver"`}) {
		t.Errorf("claim after create = %v, want it restored", got)
	}
}

func TestProvider_UnrelatedEquivalentTXTDoesNotBlockCreate(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("app.example.com.", "TXT", 300, `"bluegreen"`, false)
	f.seed("app.example.com.", "TXT", 300, `"blue" "green"`, false)
	p := f.provider(t, f.config())
	if err := p.Create(t.Context(), provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "other", TTL: 300}); err != nil {
		t.Fatal(err)
	}
	if got := f.enabled("app.example.com.", "TXT"); !slices.Equal(got, []string{`"bluegreen"`, `"blue" "green"`, `"other"`}) {
		t.Errorf("TXT after create = %v, want both existing rows and the new value", got)
	}
}

func TestProvider_DeletePreservesZeroTTLOnSurvivor(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("app.example.com.", "A", 0, "192.0.2.1", false)
	f.seed("app.example.com.", "A", 0, "192.0.2.2", false)
	p := f.provider(t, f.config())
	if err := p.Delete(t.Context(), aRecord("app.example.com", "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rows) != 1 || rdata(f.rows[0].rr) != "192.0.2.2" || f.rows[0].rr.Header().Ttl != 0 {
		t.Errorf("records after delete = %v, want only 192.0.2.2 with TTL 0", f.rows)
	}
}

func TestInsertionCapabilityNamesConditionalProvenance(t *testing.T) {
	p := newTestProvider(t, "http://ns1:8081")
	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT} {
		if !p.CanConfirmInsertionFor(rt) || p.InsertionProvenanceFor(rt) != provider.ProvenanceConditional {
			t.Errorf("%s: confirm=%t provenance=%s, want a conditional write", rt, p.CanConfirmInsertionFor(rt), p.InsertionProvenanceFor(rt))
		}
	}
	if p.CanConfirmInsertionFor(provider.RecordTypeHTTPS) || p.InsertionProvenanceFor(provider.RecordTypeHTTPS) != provider.ProvenanceNone {
		t.Error("HTTPS must not claim insertion proof")
	}
	if p.CanWritePairedMember(provider.RecordTypeA) {
		t.Error("paired writes need legacy per-host claims")
	}
	p.EnableLegacyOwnership()
	if !p.CanWritePairedMember(provider.RecordTypeA) || !p.CanWritePairedMember(provider.RecordTypeTXT) || !p.CanWritePairedMember(provider.RecordTypeSRV) {
		t.Error("paired writes cover address, TXT and SRV members with legacy claims")
	}
}

// Claims 3.x wrote over HTTP stay readable and can be withdrawn with their
// answer: no migration step is needed.
func TestClaimsWrittenOverHTTPAreRecognisedAndWithdrawn(t *testing.T) {
	f := newFakePDNS(t)
	member := aRecord("app.example.com", "192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
	f.seed("app.example.com.", "A", 300, "192.0.2.10", false)
	f.seed("_dnsweaver.app.example.com.", "TXT", 300, quoteTXT(claim.Target), false)
	p := f.provider(t, f.config())
	p.EnableLegacyOwnership()
	ctx := context.Background()

	records, err := p.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(records, func(r provider.Record) bool {
		return r.Type == provider.RecordTypeTXT && r.Hostname == "_dnsweaver.app.example.com" && r.Target == claim.Target
	}) {
		t.Fatalf("List did not return the HTTP-written claim: %+v", records)
	}
	if err := p.DeletePairedMember(ctx, member, claim); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if len(f.enabled("app.example.com.", "A")) != 0 || len(f.enabled("_dnsweaver.app.example.com.", "TXT")) != 0 {
		t.Error("the answer or its HTTP-written claim survived the paired delete")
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
			f := newFakePDNS(t)
			p := f.provider(t, f.config())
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
