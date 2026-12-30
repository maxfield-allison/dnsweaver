package reconciler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/rfc2136"
)

const (
	rfcCatalogZone   = "catalog.test."
	rfcCatalogFirst  = "_dnsweaver-catalog-0." + rfcCatalogZone
	rfcCatalogTarget = "192.0.2.10"
	rfcCatalogOwner  = "loopback-owner"
	rfcCatalogKey    = "test-key.catalog.test."
)

var rfcCatalogSecret = base64.StdEncoding.EncodeToString([]byte("loopback-fixture"))

func TestRFC2136ReconcilePreservesRecordsDuringIncompleteCatalog(t *testing.T) {
	for _, mode := range []string{"legacy", "compact"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			server, authority := serveRFC2136Catalog(t, rfcCatalogZone)
			const keep, withdraw, add = "keep.catalog.test", "withdraw.catalog.test", "add.catalog.test"
			input := newTestMockSource("fixture",
				source.Hostname{Name: keep, Source: "fixture"},
				source.Hostname{Name: withdraw, Source: "fixture"})
			start := func() (*Reconciler, *provider.ProviderInstance) {
				return rfc2136CatalogReconciler(t, mode, server, rfcCatalogZone, input)
			}

			r, instance := start()
			assertRFC2136Reconciled(ctx, t, r)
			assertRFC2136CatalogState(ctx, t, authority, instance, []string{keep, withdraw}, []string{add})

			page := rfcCatalogFirst
			if mode == "compact" {
				page = authority.activePage(t)
			}
			updates := authority.setReadFailure(page, mode == "legacy")
			input.hostnames = []source.Hostname{{Name: keep, Source: "fixture"}, {Name: add, Source: "fixture"}}

			for _, restart := range []bool{false, true} {
				if restart {
					r, instance = start()
					if err := r.RecoverOwnership(ctx); err == nil {
						t.Fatal("startup recovered ownership from an incomplete catalog")
					}
				}
				_, err := r.Reconcile(ctx)
				if !rfc2136IncompleteCatalog(mode, err) {
					t.Fatalf("restart=%v: expected catalog read failure, got %v", restart, err)
				}
				authority.assertUnchangedDuringFailure(t, updates, keep, withdraw, add)
			}

			authority.setReadFailure("", false)
			if err := r.RecoverOwnership(ctx); err != nil {
				t.Fatalf("recovering durable ownership after repair: %v", err)
			}
			assertRFC2136Reconciled(ctx, t, r)
			assertRFC2136CatalogState(ctx, t, authority, instance, []string{add, keep}, []string{withdraw})

			// Another restart verifies the surviving claims remain enumerable.
			_, instance = start()
			assertRFC2136CatalogState(ctx, t, authority, instance, []string{add, keep}, []string{withdraw})
		})
	}
}

func longRFC2136CatalogZone(lastLabelLength int) string {
	return strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." +
		strings.Repeat("c", 60) + "." + strings.Repeat("d", lastLabelLength) + "."
}

func TestRFC2136LegacyReconcileWithEmptyCatalogAtWireNameLimit(t *testing.T) {
	ctx := t.Context()
	// Chunk 9 is exactly 255 wire octets. A second digit would exceed the limit.
	zone := longRFC2136CatalogZone(49)
	requested := "app." + strings.TrimSuffix(zone, ".")
	server, authority := serveRFC2136Catalog(t, zone)
	input := newTestMockSource("fixture", source.Hostname{Name: requested, Source: "fixture"})
	r, instance := rfc2136CatalogReconciler(t, "legacy", server, zone, input)

	assertRFC2136Reconciled(ctx, t, r)
	assertRFC2136CatalogState(ctx, t, authority, instance, []string{requested}, nil)
}

func TestRFC2136CompactReconcileHoldsHiddenForwardMigration(t *testing.T) {
	for _, tt := range []struct {
		name  string
		zone  string
		chunk int
	}{
		{name: "chunk 1 behind gap", zone: rfcCatalogZone, chunk: 1},
		{name: "chunk 9 at wire name limit", zone: longRFC2136CatalogZone(49), chunk: 9},
		{name: "chunk 999 in final batch", zone: longRFC2136CatalogZone(47), chunk: 999},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertRFC2136HiddenForwardMigrationHeld(t, tt.zone, tt.chunk)
		})
	}
}

func assertRFC2136HiddenForwardMigrationHeld(t *testing.T, zone string, chunkIndex int) {
	t.Helper()
	ctx := t.Context()
	server, authority := serveRFC2136Catalog(t, zone)
	hidden, requested := "hidden."+strings.TrimSuffix(zone, "."), "app."+strings.TrimSuffix(zone, ".")
	chunk := fmt.Sprintf("%s%d.%s", dnsupdate.CatalogPrefix, chunkIndex, zone)
	member := provider.Record{Hostname: hidden, Type: provider.RecordTypeA, Target: rfcCatalogTarget, TTL: 300}
	marker := provider.MemberOwnershipRecord(hidden, member.TTL, rfcCatalogOwner, member, nil)
	markerName := dns.Fqdn(marker.Hostname)
	authority.mu.Lock()
	authority.records[chunk] = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: chunk, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{hidden},
	}}
	authority.records[markerName] = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: markerName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{marker.Target},
	}}
	authority.records[dns.Fqdn(hidden)] = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(hidden), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(rfcCatalogTarget),
	}}
	authority.mu.Unlock()
	input := newTestMockSource("fixture", source.Hostname{Name: requested, Source: "fixture"})
	r, instance := rfc2136CatalogReconciler(t, "compact", server, zone, input)

	pending, err := instance.Provider.(*provider.CompactOwnershipProvider).OwnershipMigrationPending(ctx)
	if !errors.Is(err, dnsupdate.ErrCreatePrecondition) || !strings.Contains(err.Error(), "after a gap") || pending {
		t.Fatalf("hidden legacy chunk was not rejected by the storage check: pending=%t, err=%v", pending, err)
	}
	event, err := r.ReconcileHostname(ctx, requested)
	if err != nil || !slices.ContainsFunc(event.Skipped(), func(action Action) bool {
		return action.Hostname == requested && strings.Contains(action.Error, "ownership storage")
	}) {
		t.Fatalf("single-host reconcile did not hold the provider: %+v, %v", event, err)
	}
	if _, err := r.Reconcile(ctx); !errors.Is(err, dnsupdate.ErrCreatePrecondition) || !strings.Contains(err.Error(), "after a gap") {
		t.Fatalf("full reconciliation did not report the catalog gap: %v", err)
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.updates != 0 || len(authority.records) != 3 || len(authority.records[markerName]) != 1 {
		t.Fatalf("catalog gap changed DNS: %d data updates, records=%v", authority.updates, authority.records)
	}
	authority.assertData(t, []string{hidden}, []string{requested})
}

func TestClaimUntaggedRFC2136Removal(t *testing.T) {
	for _, layout := range []struct{ before, after string }{
		{"legacy", "legacy"}, {"compact", "compact"}, {"legacy", "compact"},
	} {
		t.Run(layout.before+" to "+layout.after, func(t *testing.T) {
			r, instance, authority, src := seedRFC2136UntaggedClaim(t, layout.before, layout.after)
			assertRFC2136Reconciled(t.Context(), t, r)
			assertClaimOwners(t, r, rfcCatalogOwner)
			assertRFC2136CatalogState(t.Context(), t, authority, instance, []string{"claim.catalog.test"}, nil)

			src.hostnames = nil
			r.config.ClaimUntaggedRecords = false
			assertRFC2136Reconciled(t.Context(), t, r)
			assertRFC2136CatalogState(t.Context(), t, authority, instance, nil, []string{"claim.catalog.test"})
			assertClaimOwners(t, r)
		})
	}
}

func TestClaimUntaggedRFC2136ExactReadFailure(t *testing.T) {
	r, _, authority, _ := seedRFC2136UntaggedClaim(t, "legacy", "legacy")
	markerName := dns.Fqdn(provider.OwnershipRecordName("claim.catalog.test"))
	authority.mu.Lock()
	authority.failAfterTaggedWrite = markerName
	authority.mu.Unlock()

	assertRFC2136Reconciled(t.Context(), t, r)
	authority.mu.Lock()
	failed := authority.failedRead
	authority.mu.Unlock()
	authority.setReadFailure("", false)
	assertClaimOwners(t, r, "", rfcCatalogOwner)
	if failed == 0 {
		t.Fatal("tagged marker was never checked after publication")
	}
	if got := r.claimSummaries["test-dns"]; got.remaining != 1 || len(got.details) != 1 ||
		!strings.Contains(got.details[0].Reason, "truncated") {
		t.Fatalf("exact read failure missing from takeover summary: %+v", got)
	}
}

func seedRFC2136UntaggedClaim(t *testing.T, before, after string) (*Reconciler, *provider.ProviderInstance, *rfc2136CatalogAuthority, *testMockSource) {
	t.Helper()
	const name = "claim.catalog.test"
	server, authority := serveRFC2136Catalog(t, rfcCatalogZone)
	src := newTestMockSource("fixture", source.Hostname{Name: name, Source: "fixture"})
	seed, _ := rfc2136CatalogReconcilerWithOwner(t, before, server, rfcCatalogZone, src, "")
	assertRFC2136Reconciled(t.Context(), t, seed)
	assertClaimOwners(t, seed, "")
	r, instance := rfc2136CatalogReconciler(t, after, server, rfcCatalogZone, src)
	r.config.ClaimUntaggedRecords = true
	return r, instance, authority, src
}

func rfc2136CatalogReconciler(t *testing.T, mode, server, zone string, input *testMockSource) (*Reconciler, *provider.ProviderInstance) {
	t.Helper()
	return rfc2136CatalogReconcilerWithOwner(t, mode, server, zone, input, rfcCatalogOwner)
}

func rfc2136CatalogReconcilerWithOwner(t *testing.T, mode, server, zone string, input *testMockSource, owner string) (*Reconciler, *provider.ProviderInstance) {
	t.Helper()
	logger := quietLogger()
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID(owner)
	registry.SetOwnershipStorage(mode)
	registry.RegisterFactory("rfc2136", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return rfc2136.New(cfg.Name, &rfc2136.Config{
			Server: server, Zone: zone, Timeout: 1, UseTCP: true, TTL: 300,
			TSIGKeyName: rfcCatalogKey, TSIGSecret: rfcCatalogSecret,
		}, rfc2136.WithProviderLogger(logger))
	})
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "test-dns", TypeName: "rfc2136", Mode: provider.ModeManaged,
		RecordType: provider.RecordTypeA, Target: rfcCatalogTarget, TTL: 300,
		Domains: []string{"*." + strings.TrimSuffix(zone, ".")},
	}); err != nil {
		t.Fatal(err)
	}
	instance, ok := registry.Get("test-dns")
	if !ok {
		t.Fatal("RFC2136 instance missing")
	}
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("fixture", nil)
	cfg := DefaultConfig()
	cfg.InstanceID = owner
	return New([]workload.Lister{lister}, testSourceRegistry(logger, input), registry, WithConfig(cfg), WithLogger(logger)), instance
}

func rfc2136IncompleteCatalog(mode string, err error) bool {
	if mode == "compact" {
		return errors.Is(err, provider.ErrOwnershipState)
	}
	return err != nil && strings.Contains(err.Error(), "catalog chunk 0") && strings.Contains(err.Error(), "truncated")
}

func assertRFC2136Reconciled(ctx context.Context, t *testing.T, r *Reconciler) {
	t.Helper()
	result, err := r.Reconcile(ctx)
	if err != nil || result.HasErrors() {
		t.Fatalf("reconciliation failed: result=%+v error=%v", result, err)
	}
}

func assertRFC2136CatalogState(ctx context.Context, t *testing.T, authority *rfc2136CatalogAuthority, instance *provider.ProviderInstance, want, absent []string) {
	t.Helper()
	owned, err := instance.RecoverOwnedHostnames(ctx)
	if err != nil {
		t.Fatalf("recovering ownership: %v", err)
	}
	got := make([]string, 0, len(owned))
	for _, h := range owned {
		got = append(got, h.Hostname)
	}
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, want) {
		t.Fatalf("owned names = %v, want %v", got, want)
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	authority.assertData(t, want, absent)
}

// rfc2136CatalogAuthority answers exact RRsets and applies the UPDATE operations
// used by the real provider. Missing names receive a synthesized wildcard alias.
type rfc2136CatalogAuthority struct {
	mu                   sync.Mutex
	zone                 string
	records              map[string][]dns.RR
	failAfterTaggedWrite string
	failedPage           string
	truncated            bool
	failedRead           int
	updates              int
}

func serveRFC2136Catalog(t *testing.T, zone string) (string, *rfc2136CatalogAuthority) {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authority := &rfc2136CatalogAuthority{zone: zone, records: make(map[string][]dns.RR)}
	started := make(chan struct{})
	server := &dns.Server{
		Listener:          listener,
		Net:               "tcp",
		TsigSecret:        map[string]string{rfcCatalogKey: rfcCatalogSecret},
		NotifyStartedFunc: func() { close(started) },
		MsgAcceptFunc:     func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			reply := authority.reply(req)
			if sig := req.IsTsig(); sig != nil && w.TsigStatus() == nil {
				reply.SetTsig(sig.Hdr.Name, sig.Algorithm, 300, time.Now().Unix())
			}
			if err := w.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		}),
	}
	done := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = server.ActivateAndServe()
		close(done)
	}()
	ready := false
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if ready {
			if err := server.ShutdownContext(ctx); err != nil {
				t.Errorf("shutting down DNS fixture: %v", err)
			}
		} else if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			// ShutdownContext cannot close the listener before the server starts.
			t.Errorf("closing DNS fixture listener: %v", err)
		}
		select {
		case <-done:
			if ready && serveErr != nil {
				t.Errorf("serving DNS fixture: %v", serveErr)
			}
		case <-ctx.Done():
			t.Errorf("waiting for DNS fixture to exit: %v", ctx.Err())
		}
	})
	select {
	case <-started:
		ready = true
	case <-done:
		t.Fatalf("starting DNS fixture: %v", serveErr)
	case <-time.After(time.Second):
		t.Fatal("DNS fixture did not start")
	}
	return listener.Addr().String(), authority
}

func (a *rfc2136CatalogAuthority) reply(req *dns.Msg) *dns.Msg {
	a.mu.Lock()
	defer a.mu.Unlock()
	resp := new(dns.Msg).SetReply(req)
	resp.Authoritative = true
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	switch req.Opcode {
	case dns.OpcodeUpdate:
		if len(req.Ns) != 0 {
			a.updates++
		}
		var wireName [255]byte
		for _, prerequisite := range req.Answer {
			if _, err := dns.PackDomainName(prerequisite.Header().Name, wireName[:], 0, nil, false); err != nil {
				resp.Rcode = dns.RcodeFormatError
				return resp
			}
		}
		for _, prerequisite := range req.Answer {
			header := prerequisite.Header()
			if header.Class == dns.ClassNONE && slices.ContainsFunc(a.records[header.Name], func(rr dns.RR) bool {
				return rr.Header().Rrtype == header.Rrtype
			}) {
				resp.Rcode = dns.RcodeYXRrset
				return resp
			}
		}
		for _, rr := range req.Ns {
			a.apply(rr)
		}
	case dns.OpcodeQuery:
		q := req.Question[0]
		if q.Name == a.failedPage {
			a.failedRead++
			resp.Truncated = a.truncated
		} else if records := a.records[q.Name]; len(records) != 0 || a.hasChildren(q.Name) {
			for _, rr := range records {
				if rr.Header().Rrtype == q.Qtype {
					resp.Answer = append(resp.Answer, dns.Copy(rr))
				}
			}
			if len(resp.Answer) == 0 {
				resp.Ns = []dns.RR{&dns.SOA{
					Hdr: dns.RR_Header{Name: a.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET},
					Ns:  "ns." + a.zone, Mbox: "hostmaster." + a.zone,
				}}
			}
			return resp
		}
		alias := "wildcard-target." + a.zone
		resp.Answer = []dns.RR{&dns.CNAME{
			Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: alias,
		}}
		if q.Qtype == dns.TypeTXT {
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: alias, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: []string{"unowned.catalog.test"},
			})
		}
	default:
		resp.Rcode = dns.RcodeNotImplemented
	}
	return resp
}

// An empty nonterminal exists in DNS and cannot receive a wildcard answer.
func (a *rfc2136CatalogAuthority) hasChildren(name string) bool {
	for owner, records := range a.records {
		if len(records) != 0 && strings.HasSuffix(owner, "."+name) {
			return true
		}
	}
	return false
}

func (a *rfc2136CatalogAuthority) apply(rr dns.RR) {
	header := rr.Header()
	current := a.records[header.Name]
	switch header.Class {
	case dns.ClassINET:
		if txt, ok := rr.(*dns.TXT); ok && header.Name == a.failAfterTaggedWrite &&
			provider.MatchesOwnership(strings.Join(txt.Txt, ""), rfcCatalogOwner) {
			a.failedPage, a.truncated = header.Name, true
		}
		if !slices.ContainsFunc(current, func(old dns.RR) bool { return dns.IsDuplicate(old, rr) }) {
			a.records[header.Name] = append(current, rr)
		}
	case dns.ClassANY:
		a.records[header.Name] = slices.DeleteFunc(current, func(old dns.RR) bool {
			return old.Header().Rrtype == header.Rrtype
		})
	case dns.ClassNONE:
		exact := dns.Copy(rr)
		exact.Header().Class = dns.ClassINET
		a.records[header.Name] = slices.DeleteFunc(current, func(old dns.RR) bool {
			return dns.IsDuplicate(old, exact)
		})
	}
}

func (a *rfc2136CatalogAuthority) activePage(t *testing.T) string {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	records := a.records[dns.Fqdn(provider.OwnershipManifestName(rfcCatalogZone))]
	var active provider.OwnershipManifest
	for _, rr := range records {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			t.Fatalf("manifest answer was %T", rr)
		}
		manifest, err := provider.DecodeOwnershipManifest(strings.Join(txt.Txt, ""))
		if err != nil {
			t.Fatal(err)
		}
		if manifest.Owner == rfcCatalogOwner && manifest.Revision > active.Revision {
			active = manifest
		}
	}
	if len(active.Pages) == 0 {
		t.Fatal("fixture did not publish a compact ownership page")
	}
	return dns.Fqdn(provider.OwnershipPageName(rfcCatalogZone, active.Owner, active.Pages[0]))
}

func (a *rfc2136CatalogAuthority) setReadFailure(name string, truncated bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failedPage, a.truncated, a.failedRead = name, truncated, 0
	return a.updates
}

func (a *rfc2136CatalogAuthority) assertUnchangedDuringFailure(t *testing.T, updates int, keep, withdraw, add string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failedRead == 0 || a.updates != updates {
		t.Fatalf("incomplete read caused or missed mutation check: faulty reads=%d updates before=%d after=%d", a.failedRead, updates, a.updates)
	}
	a.assertData(t, []string{keep, withdraw}, []string{add})
}

// Caller holds a.mu.
func (a *rfc2136CatalogAuthority) assertData(t *testing.T, want, absent []string) {
	t.Helper()
	for _, name := range want {
		found := slices.ContainsFunc(a.records[dns.Fqdn(name)], func(rr dns.RR) bool {
			address, ok := rr.(*dns.A)
			return ok && address.A.String() == rfcCatalogTarget
		})
		if !found {
			t.Errorf("missing exact data record for %s", name)
		}
	}
	for _, name := range absent {
		if got := a.records[dns.Fqdn(name)]; len(got) != 0 {
			t.Errorf("unexpected exact records for %s: %v", name, got)
		}
	}
}
