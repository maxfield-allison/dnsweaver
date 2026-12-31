//go:build integration

package rfc2136

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// These trials need a disposable zone that accepts signed dynamic updates for
// A and TXT records over TCP. They exercise the paired write against a real
// server: a lost acknowledgement, an RRset with a foreign TTL, a many-writer
// race and a conditional delete that another writer overtakes.

// updateProxy forwards DNS-over-TCP frames to a real server. It can run a hook
// before an UPDATE is forwarded and can discard the reply to an UPDATE, which
// is what a lost acknowledgement looks like to the sender.
type updateProxy struct {
	upstream    string
	listener    net.Listener
	dropReplies atomic.Bool
	beforeSend  atomic.Pointer[func()]
	dropped     atomic.Int32
	mu          sync.Mutex
	updateRcode []int // response code of every UPDATE the server answered
}

func newUpdateProxy(t *testing.T, upstream string) *updateProxy {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &updateProxy{upstream: upstream, listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go proxy.serve(conn)
		}
	}()
	return proxy
}

func (p *updateProxy) addr() string { return p.listener.Addr().String() }

func readFrame(conn net.Conn) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	frame := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(conn, frame)
	return frame, err
}

func writeFrame(conn net.Conn, frame []byte) error {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(frame)))
	_, err := conn.Write(append(out, frame...))
	return err
}

func (p *updateProxy) serve(client net.Conn) {
	defer func() { _ = client.Close() }()
	upstream, err := new(net.Dialer).DialContext(context.Background(), "tcp", p.upstream)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	for {
		request, err := readFrame(client)
		if err != nil {
			return
		}
		isUpdate := len(request) > 2 && (request[2]>>3)&0xf == dns.OpcodeUpdate
		if isUpdate {
			if hook := p.beforeSend.Load(); hook != nil {
				(*hook)()
			}
		}
		if err := writeFrame(upstream, request); err != nil {
			return
		}
		reply, err := readFrame(upstream)
		if err != nil {
			return
		}
		if isUpdate && len(reply) > 3 {
			p.mu.Lock()
			p.updateRcode = append(p.updateRcode, int(reply[3]&0xf))
			p.mu.Unlock()
		}
		if isUpdate && p.dropReplies.Load() {
			p.dropped.Add(1)
			return
		}
		if err := writeFrame(client, reply); err != nil {
			return
		}
	}
}

type pairedTrial struct {
	t      *testing.T
	cfg    *Config
	ctx    context.Context
	direct *Provider // talks to the server without the proxy
	host   string
}

func newPairedTrial(t *testing.T, name string) *pairedTrial {
	t.Helper()
	cfg := integrationConfig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	trial := &pairedTrial{t: t, cfg: cfg, ctx: ctx}
	trial.direct = trial.provider(cfg.Server)
	trial.host = fmt.Sprintf("paired-%s-%d.%s", name, time.Now().UnixNano(), strings.TrimSuffix(cfg.Zone, "."))
	t.Cleanup(func() { trial.cleanup() })
	return trial
}

func (tr *pairedTrial) provider(server string) *Provider {
	tr.t.Helper()
	cfg := *tr.cfg
	cfg.Server = server
	p, err := New("paired-trial", &cfg)
	if err != nil {
		tr.t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	if !p.CanWritePairedMember(provider.RecordTypeA) {
		tr.t.Fatal("the trial needs signed TCP updates; set the DNSUPDATE_TEST_TSIG_* and TCP variables")
	}
	return p
}

func (tr *pairedTrial) member(target string) provider.Record {
	return provider.Record{Hostname: tr.host, Type: provider.RecordTypeA, Target: target, TTL: 60}
}

func (tr *pairedTrial) claim(writer string, member provider.Record) provider.Record {
	return provider.MemberOwnershipRecord(member.Hostname, 60, writer, member, nil)
}

func (tr *pairedTrial) ttls(name string, qtype uint16) []uint32 {
	tr.t.Helper()
	// Use the same signed transport as the writers. An unsigned query can
	// be refused even after both writes succeeded.
	rows, err := tr.direct.client.ReadAuthoritativeRRset(tr.ctx, name, qtype)
	if err != nil {
		tr.t.Fatalf("reading authoritative TTLs: %v", err)
	}
	out := make([]uint32, 0, len(rows))
	for _, rr := range rows {
		out = append(out, rr.Header().Ttl)
	}
	return out
}

func (tr *pairedTrial) exists(name string, qtype uint16) int {
	tr.t.Helper()
	got, err := tr.direct.client.Query(tr.ctx, name, qtype)
	if err != nil {
		tr.t.Fatal(err)
	}
	return len(got)
}

func (tr *pairedTrial) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, qtype := range []uint16{dns.TypeA, dns.TypeTXT} {
		name := tr.host
		if qtype == dns.TypeTXT {
			name = provider.OwnershipRecordName(tr.host)
		}
		records, err := tr.direct.client.Query(ctx, name, qtype)
		if err != nil {
			continue
		}
		for _, record := range records {
			_ = tr.direct.client.Delete(ctx, record)
		}
	}
	_ = tr.direct.catalog.Remove(ctx, tr.host)
}

// Trial (a): the server applies the update and the acknowledgement is lost.
func TestIntegrationPairedLostAcknowledgementIsRecovered(t *testing.T) {
	tr := newPairedTrial(t, "lostack")
	proxy := newUpdateProxy(t, tr.cfg.Server)
	member := tr.member("192.0.2.40")
	// List the hostname first, so the only update the proxy sees is the pair.
	if err := tr.direct.catalog.Add(tr.ctx, member.Hostname); err != nil {
		t.Fatal(err)
	}
	proxy.dropReplies.Store(true)
	claim := tr.claim("writer-a", member)

	writer := tr.provider(proxy.addr())
	inserted, err := writer.CreatePairedMember(tr.ctx, member, claim)
	if err != nil {
		t.Fatalf("a lost acknowledgement must be recovered by reading, got %v", err)
	}
	if !inserted {
		t.Error("recovery read should report the pair as ours")
	}
	if proxy.dropped.Load() == 0 {
		t.Fatal("the proxy never discarded an acknowledgement; the trial proved nothing")
	}
	if tr.exists(member.Hostname, dns.TypeA) != 1 || tr.exists(claim.Hostname, dns.TypeTXT) != 1 {
		t.Fatal("answer and claim should both be present after the applied update")
	}

	// The next cycle, with the acknowledgement path healthy, sees its own claim.
	proxy.dropReplies.Store(false)
	again, err := writer.CreatePairedMember(tr.ctx, member, claim)
	if err != nil || again {
		t.Fatalf("next cycle = inserted %t, error %v; want an already-applied no-op", again, err)
	}
}

// Trial (b): adding a sibling to an RRset another writer created keeps its TTL.
func TestIntegrationPairedSiblingKeepsTheForeignTTL(t *testing.T) {
	tr := newPairedTrial(t, "ttl")
	foreign := tr.member("192.0.2.50")
	foreign.TTL = 777
	if err := tr.direct.Create(tr.ctx, foreign); err != nil {
		t.Fatal(err)
	}
	sibling := tr.member("192.0.2.51") // our TTL is 60
	if inserted, err := tr.direct.CreatePairedMember(tr.ctx, sibling, tr.claim("writer-a", sibling)); err != nil || !inserted {
		t.Fatalf("sibling insertion = %t, error = %v", inserted, err)
	}
	got := tr.ttls(tr.host, dns.TypeA)
	if len(got) != 2 {
		t.Fatalf("A RRset = %v; want the foreign member and the sibling", got)
	}
	t.Logf("paired insertion: RRset TTLs = %v", got)
	for _, ttl := range got {
		if ttl != 777 {
			t.Errorf("RRset TTLs = %v; the foreign TTL 777 must not change", got)
		}
	}
	// A plain add must produce a third member. Log the resulting TTLs
	// without assuming how the authority handles a mismatched TTL.
	plain := tr.member("192.0.2.52")
	if err := tr.direct.Create(tr.ctx, plain); err != nil {
		t.Fatal(err)
	}
	control := tr.ttls(tr.host, dns.TypeA)
	if len(control) != 3 {
		t.Fatalf("plain add returned TTLs %v, want three members", control)
	}
	t.Logf("control: RRset TTLs after a plain add at TTL 60 = %v", control)
}

// updateBarrier holds each writer's UPDATE at the proxy until every writer has
// one waiting, then releases them together. The writers read before they write,
// so without it their reads stagger their updates and the window in which a
// server can apply two updates at once is rarely hit. A writer that stops
// before it sends an update would hold the others up, so the wait is bounded.
type updateBarrier struct {
	mu      sync.Mutex
	need    int
	waiting int
	release chan struct{}
}

func newUpdateBarrier(writers int) *updateBarrier {
	return &updateBarrier{need: writers, release: make(chan struct{})}
}

func (b *updateBarrier) arrive() {
	b.mu.Lock()
	b.waiting++
	if b.waiting == b.need {
		close(b.release)
	}
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-time.After(5 * time.Second):
	}
}

// raceRound is what one round of simultaneous writers left behind.
type raceRound struct {
	owners     []int // writers whose create reported an insertion, in the race or a later cycle
	firstRace  int   // how many of the owners were reported by the race itself
	cycles     int   // later reconcile cycles the round needed, each retried by the writers that owned nothing
	contended  int   // writers that saw another claim and withdrew
	unverified int   // writers whose acknowledged update could not be verified
	failed     int   // writers that stopped on another error, such as a read the server answered oddly
	lost       int   // writers the server refused on a prerequisite
	answers    int
	claims     int
	leftover   bool // a claim or answer outlived every writer that withdrew it
}

// runPairedRace sends one paired create from every writer at the same moment,
// each with its own owner token, and reads back what the server holds. All
// writers share one hostname, so they share one claim RRset.
func runPairedRace(t *testing.T, tr *pairedTrial, writers, cycles int, sameMember bool, memberFor func(writer int) provider.Record) raceRound {
	t.Helper()
	var start, done sync.WaitGroup
	start.Add(1)
	// List the hostname first, so the only UPDATE each writer sends is the pair
	// and the barrier holds exactly that.
	if err := tr.direct.catalog.Add(tr.ctx, tr.host); err != nil {
		t.Fatal(err)
	}
	proxy := newUpdateProxy(t, tr.cfg.Server)
	barrier := newUpdateBarrier(writers)
	hold := barrier.arrive
	proxy.beforeSend.Store(&hold)
	providers := make([]*Provider, writers)
	for i := range providers {
		providers[i] = tr.provider(proxy.addr())
	}
	type outcome struct {
		inserted bool
		err      error
	}
	results := make([]outcome, writers)
	for i := range writers {
		done.Add(1)
		go func() {
			defer done.Done()
			member := memberFor(i)
			start.Wait()
			inserted, err := providers[i].CreatePairedMember(tr.ctx, member, tr.claim(fmt.Sprintf("writer-%02d", i), member))
			results[i] = outcome{inserted, err}
		}()
	}
	start.Done()
	done.Wait()

	var round raceRound
	for i, r := range results {
		switch {
		case r.err == nil && r.inserted:
			round.owners = append(round.owners, i)
		case r.err == nil:
			t.Errorf("writer %d reports success without inserting", i)
		case errors.Is(r.err, dnsupdate.ErrInsertionContended) && errors.Is(r.err, provider.ErrConflict):
			round.contended++
		case errors.Is(r.err, dnsupdate.ErrOwnershipUnverified):
			round.unverified++
		case errors.Is(r.err, provider.ErrConflict):
			round.lost++
		default:
			// Not a verdict on ownership. Whether it left anything behind is
			// for the round's invariants to show, so it only relaxes them.
			round.failed++
			t.Logf("writer %d stopped: %v", i, r.err)
		}
	}
	round.firstRace = len(round.owners)
	proxy.beforeSend.Store(nil) // later cycles run unsynchronized, as instances do
	for cycle := 1; cycle <= cycles && !raceSettled(round.owners, writers, sameMember); cycle++ {
		round.cycles = cycle
		round.owners = append(round.owners, runLaterCycle(tr, providers, round.owners, memberFor)...)
	}
	round.answers = tr.exists(tr.host, dns.TypeA)
	round.claims = tr.exists(provider.OwnershipRecordName(tr.host), dns.TypeTXT)
	return round
}

// raceSettled reports whether no further cycle is needed: writers that want the
// same member need one owner, writers that want different members need each to
// own its own.
func raceSettled(owners []int, writers int, sameMember bool) bool {
	if sameMember {
		return len(owners) > 0
	}
	return len(owners) == writers
}

// runLaterCycle is one more reconcile for the writers that own nothing yet: each
// asks again for its member. It returns the writers whose create reported an
// insertion this time. A writer that already owns its member is not asked, as
// the reconciler would find its claim and do nothing.
func runLaterCycle(tr *pairedTrial, providers []*Provider, owners []int, memberFor func(writer int) provider.Record) []int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var inserted []int
	for i, p := range providers {
		if slices.Contains(owners, i) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			member := memberFor(i)
			ok, err := p.CreatePairedMember(tr.ctx, member, tr.claim(fmt.Sprintf("writer-%02d", i), member))
			// A conflict is the expected answer for a writer that finds the
			// member claimed by another; only a created pair counts.
			if err == nil && ok {
				mu.Lock()
				inserted = append(inserted, i)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(inserted)
	return inserted
}

// checkRaceRound asserts what the claim-then-verify protocol promises: every
// writer that reports owning an insertion has its claim and answer stored, and
// when the writers want the same member at most one of them reports owning it.
// It returns the violations found.
//
// It also sets round.leftover when the server holds a claim or answer beyond
// what the owners account for. That is not a violation, but it is counted. Two
// withdrawals that reach a server at the same moment can undo each other,
// because a server that does not serialize updates may rebuild the claim RRset
// from the same starting point for both. A round with an unverified or stopped
// writer is not judged for leftovers, since that writer may have left the pair
// unfinished.
func checkRaceRound(t *testing.T, tr *pairedTrial, round *raceRound, sameMember bool, memberFor func(writer int) provider.Record) int {
	t.Helper()
	violations := 0
	fail := func(format string, args ...any) {
		violations++
		t.Errorf(format, args...)
	}
	stored, err := tr.direct.client.Query(tr.ctx, provider.OwnershipRecordName(tr.host), dns.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	answers, err := tr.direct.client.Query(tr.ctx, tr.host, dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range round.owners {
		member := memberFor(owner)
		want := tr.claim(fmt.Sprintf("writer-%02d", owner), member)
		if !slices.ContainsFunc(stored, func(c dnsupdate.Record) bool { return c.RData == want.Target }) {
			fail("writer %d reports owning the insertion, but its claim is not stored", owner)
		}
		if !slices.ContainsFunc(answers, func(a dnsupdate.Record) bool { return a.RData == member.Target }) {
			fail("writer %d reports owning the insertion, but its answer is not stored", owner)
		}
	}
	if sameMember && len(round.owners) > 1 {
		fail("writers %v all report owning the same insertion", round.owners)
	}
	// Every same-member round must settle on one owner within the cycles it was
	// given. A writer that could not verify or that stopped on another error
	// may have left the pair unfinished, so such a round is not judged.
	if sameMember && len(round.owners) == 0 && round.unverified == 0 && round.failed == 0 {
		fail("no writer owns the member after %d later cycles; the answer is left without a claim", round.cycles)
	}
	if round.unverified == 0 && round.failed == 0 {
		round.leftover = len(stored) > len(round.owners) || len(answers) > len(round.owners)
	}
	if violations != 0 {
		for _, c := range stored {
			t.Logf("claim present: %s", c.RData)
		}
	}
	return violations
}

// raceRounds reads the number of rounds from the environment; the default is one.
func raceRounds(t *testing.T) int {
	t.Helper()
	rounds := 1
	if raw := os.Getenv("DNSUPDATE_TEST_ROUNDS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			t.Fatalf("DNSUPDATE_TEST_ROUNDS = %q; want a positive number", raw)
		}
		rounds = n
	}
	return rounds
}

// raceCycles reads how many later reconcile cycles a round may use to settle.
func raceCycles(t *testing.T) int {
	t.Helper()
	cycles := 3
	if raw := os.Getenv("DNSUPDATE_TEST_CYCLES"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			t.Fatalf("DNSUPDATE_TEST_CYCLES = %q; want zero or a positive number", raw)
		}
		cycles = n
	}
	return cycles
}

func raceWriters(t *testing.T) int {
	t.Helper()
	writers := 16
	if raw := os.Getenv("DNSUPDATE_TEST_WRITERS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 2 {
			t.Fatalf("DNSUPDATE_TEST_WRITERS = %q; want a number of at least 2", raw)
		}
		writers = n
	}
	return writers
}

// runRaceTrial repeats a race and logs one RACE line per round and one
// RACE-SUMMARY line, which are the receipt: rounds with zero, one and two or
// more owners, and rounds that broke the promise.
func runRaceTrial(t *testing.T, label string, sameMember bool, memberFor func(writer int) provider.Record) {
	t.Helper()
	writers, rounds, cycles := raceWriters(t), raceRounds(t), raceCycles(t)
	if !sameMember {
		// Writers that want different members settle one at a time, because each
		// update guards the whole RRset, and take as many cycles as there are
		// writers. Only the same-member race has a settling promise to check.
		cycles = 0
	}
	byOwners, firstRace := map[int]int{}, map[int]int{}
	violations, orphans, leftovers, unverified, failed, usedCycles := 0, 0, 0, 0, 0, 0
	for r := range rounds {
		tr := newPairedTrial(t, fmt.Sprintf("%s%d", label, r))
		atHost := func(i int) provider.Record {
			member := memberFor(i)
			member.Hostname = tr.host
			return member
		}
		round := runPairedRace(t, tr, writers, cycles, sameMember, atHost)
		bad := checkRaceRound(t, tr, &round, sameMember, atHost)
		violations += bad
		unverified += round.unverified
		failed += round.failed
		usedCycles += round.cycles
		byOwners[min(len(round.owners), 2)]++
		firstRace[min(round.firstRace, 2)]++
		if len(round.owners) == 0 && round.answers > 0 {
			orphans++
		}
		if round.leftover {
			leftovers++
		}
		t.Logf("RACE %s writers=%d round=%d owners=%d owners_in_race=%d cycles=%d contended=%d unverified=%d failed=%d lost=%d answers=%d claims=%d leftover=%t violations=%d",
			label, writers, r, len(round.owners), round.firstRace, round.cycles, round.contended, round.unverified, round.failed, round.lost, round.answers, round.claims, round.leftover, bad)
	}
	t.Logf("RACE-SUMMARY %s writers=%d rounds=%d max_cycles=%d cycles_used=%d owners0=%d owners1=%d owners2plus=%d race_only_owners0=%d race_only_owners1=%d race_only_owners2plus=%d answer_left_without_owner=%d rounds_with_leftovers=%d unverified_writers=%d stopped_writers=%d violations=%d",
		label, writers, rounds, cycles, usedCycles, byOwners[0], byOwners[1], byOwners[2], firstRace[0], firstRace[1], firstRace[2], orphans, leftovers, unverified, failed, violations)
}

// Trial (c): many writers race to insert the same member, each with its own
// owner token. A writer that sees another claim withdraws, and the one that
// withdraws last claims the answer again, so a round must end with exactly one
// owner within the later cycles it is given, and never with two.
func TestIntegrationPairedWritersRaceForOneMember(t *testing.T) {
	runRaceTrial(t, "same", true, func(int) provider.Record {
		return provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.60", TTL: 60}
	})
}

// Trial (c2): the writers add different members to one hostname, so they share
// one claim RRset but not one answer. This is the shape of the Python trials.
func TestIntegrationPairedWritersRaceForOneClaimRRset(t *testing.T) {
	runRaceTrial(t, "distinct", false, func(i int) provider.Record {
		return provider.Record{Type: provider.RecordTypeA, Target: fmt.Sprintf("192.0.2.%d", 100+i), TTL: 60}
	})
}

// Trial (d): a conditional delete refuses when the claim is gone or altered.
func TestIntegrationPairedDeleteRefusesAnAlteredClaim(t *testing.T) {
	tr := newPairedTrial(t, "delete")
	member := tr.member("192.0.2.70")
	claim := tr.claim("writer-a", member)
	if _, err := tr.direct.CreatePairedMember(tr.ctx, member, claim); err != nil {
		t.Fatal(err)
	}

	t.Run("claim altered before the request is built", func(t *testing.T) {
		altered := tr.claim("writer-b", member)
		replaceClaim(t, tr, claim, altered)
		err := tr.direct.DeletePairedMember(tr.ctx, member, claim)
		if !errors.Is(err, provider.ErrConflict) {
			t.Fatalf("delete over another writer's claim: %v; want a conflict", err)
		}
		if tr.exists(member.Hostname, dns.TypeA) != 1 || tr.exists(claim.Hostname, dns.TypeTXT) != 1 {
			t.Fatal("a refused delete must leave the answer and the claim alone")
		}
		replaceClaim(t, tr, altered, claim)
	})

	t.Run("claim altered between the read and the update", func(t *testing.T) {
		proxy := newUpdateProxy(t, tr.cfg.Server)
		altered := tr.claim("writer-b", member)
		hook := func() { replaceClaim(t, tr, claim, altered) }
		proxy.beforeSend.Store(&hook)
		err := tr.provider(proxy.addr()).DeletePairedMember(tr.ctx, member, claim)
		if !errors.Is(err, provider.ErrConflict) {
			t.Fatalf("delete overtaken by another writer: %v; want a conflict", err)
		}
		if tr.exists(member.Hostname, dns.TypeA) != 1 || tr.exists(claim.Hostname, dns.TypeTXT) != 1 {
			t.Fatal("the server must refuse the whole update")
		}
		proxy.beforeSend.Store(nil)
		replaceClaim(t, tr, altered, claim)
	})

	t.Run("claim removed", func(t *testing.T) {
		removeClaim(t, tr, claim)
		err := tr.direct.DeletePairedMember(tr.ctx, member, claim)
		if err == nil {
			t.Fatal("deleting an answer whose claim is gone must be refused")
		}
		if tr.exists(member.Hostname, dns.TypeA) != 1 {
			t.Fatal("the answer must survive")
		}
	})
}

func claimRecord(t *testing.T, tr *pairedTrial, claim provider.Record) dnsupdate.Record {
	t.Helper()
	rec, err := tr.direct.toRFC2136Record(claim)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func removeClaim(t *testing.T, tr *pairedTrial, claim provider.Record) {
	t.Helper()
	if err := tr.direct.client.Delete(tr.ctx, claimRecord(t, tr, claim)); err != nil {
		t.Fatal(err)
	}
}

func replaceClaim(t *testing.T, tr *pairedTrial, from, to provider.Record) {
	t.Helper()
	removeClaim(t, tr, from)
	if err := tr.direct.client.Create(tr.ctx, claimRecord(t, tr, to)); err != nil {
		t.Fatal(err)
	}
}
