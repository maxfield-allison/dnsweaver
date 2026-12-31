package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type writableCatalog struct {
	mu        sync.Mutex
	records   map[string][]dns.RR
	updates   int
	refuse    bool
	dropReply bool
}

func serveWritableCatalog(t *testing.T, chunks [][]string) (*Client, *writableCatalog) {
	t.Helper()
	authority := newWritableCatalog(chunks)
	client, _ := serveCatalog(t, 2*catalogQueryLimit+20, authority.reply)
	return client, authority
}

func newWritableCatalog(chunks [][]string) *writableCatalog {
	authority := &writableCatalog{records: make(map[string][]dns.RR)}
	for index, chunk := range chunks {
		name := catalogOwner(index)
		authority.records[name] = []dns.RR{catalogTestTXT(name, chunk...)}
	}
	return authority
}

func catalogOwner(index int) string {
	return fmt.Sprintf("%s%d.%s", CatalogPrefix, index, catalogTestZone)
}

func (a *writableCatalog) reply(req *dns.Msg, _ int) *dns.Msg {
	a.mu.Lock()
	defer a.mu.Unlock()
	if req.Opcode == dns.OpcodeQuery {
		resp := catalogAnswer(req, a.records[req.Question[0].Name]...)
		if len(resp.Answer) == 0 {
			_, zone, _ := strings.Cut(req.Question[0].Name, ".")
			resp.Ns = []dns.RR{&dns.SOA{
				Hdr:  catalogTestHeader(zone, dns.TypeSOA),
				Ns:   "ns.catalog.test.",
				Mbox: "hostmaster.catalog.test.",
			}}
		}
		return resp
	}

	a.updates++
	if a.refuse {
		return new(dns.Msg).SetRcode(req, dns.RcodeRefused)
	}
	if rcode := a.checkPrerequisites(req.Answer); rcode != dns.RcodeSuccess {
		return new(dns.Msg).SetRcode(req, rcode)
	}
	for _, record := range req.Ns {
		header := record.Header()
		switch header.Class {
		case dns.ClassANY:
			delete(a.records, header.Name)
		case dns.ClassINET:
			a.records[header.Name] = append(a.records[header.Name], record)
		}
	}
	if a.dropReply {
		return nil
	}
	return catalogAnswer(req)
}

func (a *writableCatalog) checkPrerequisites(prerequisites []dns.RR) int {
	exact := make(map[string][]dns.RR)
	for _, rr := range prerequisites {
		h := rr.Header()
		if h.Rrtype == dns.TypeCNAME && h.Class == dns.ClassNONE && h.Ttl == 0 {
			if slices.ContainsFunc(a.records[h.Name], func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeCNAME }) {
				return dns.RcodeYXRrset
			}
			continue
		}
		if h.Rrtype != dns.TypeTXT || h.Ttl != 0 {
			return dns.RcodeFormatError
		}
		switch h.Class {
		case dns.ClassNONE:
			if len(a.records[h.Name]) != 0 {
				return dns.RcodeYXRrset
			}
		case dns.ClassANY:
			if len(a.records[h.Name]) == 0 {
				return dns.RcodeNXRrset
			}
		case dns.ClassINET:
			if !slices.ContainsFunc(exact[h.Name], func(other dns.RR) bool { return dns.IsDuplicate(other, rr) }) {
				exact[h.Name] = append(exact[h.Name], rr)
			}
		}
	}
	for owner, expected := range exact {
		current := a.records[owner]
		if len(current) != len(expected) {
			return dns.RcodeNXRrset
		}
		for _, rr := range expected {
			if !slices.ContainsFunc(current, func(other dns.RR) bool { return dns.IsDuplicate(other, rr) }) {
				return dns.RcodeNXRrset
			}
		}
	}
	return dns.RcodeSuccess
}

func assertCatalogHostnames(t *testing.T, catalog *Catalog, want []string) {
	t.Helper()
	got, err := catalog.Hostnames(t.Context())
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("hostnames = %v, error = %v; want %v, no error", got, err, want)
	}
}

func TestCatalogConcurrentAddsPreserveBothHostnames(t *testing.T) {
	const first, second = "first.catalog.test", "second.catalog.test"
	authority := newWritableCatalog([][]string{{"existing.catalog.test"}})
	var firstUpdate atomic.Bool
	var other atomic.Pointer[Catalog]
	client, _ := serveCatalog(t, 20, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate && firstUpdate.CompareAndSwap(false, true) {
			if err := other.Load().Add(t.Context(), second); err != nil {
				t.Errorf("second writer: %v", err)
			}
		}
		return authority.reply(req, index)
	})
	other.Store(newCatalogPeer(t, client))
	if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	assertCatalogHostnames(t, NewCatalog(client, catalogTestZone, nil), []string{"existing.catalog.test", first, second})
}

func newCatalogPeer(t *testing.T, client *Client) *Catalog {
	t.Helper()
	peer, err := NewClient(client.config)
	if err != nil {
		t.Fatal(err)
	}
	return NewCatalog(peer, catalogTestZone, nil)
}

func fullCatalogChunk() []string {
	hosts := make([]string, CatalogChunkSize)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("full-%03d.catalog.test", i)
	}
	return hosts
}

func TestCatalogConcurrentAddsKeepHostnameInOneChunk(t *testing.T) {
	const added, tail = "added.catalog.test", "tail.catalog.test"
	full := fullCatalogChunk()
	authority := newWritableCatalog([][]string{full, {tail}})
	var firstUpdate atomic.Bool
	var peer atomic.Pointer[Catalog]
	client, _ := serveCatalog(t, 30, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate && firstUpdate.CompareAndSwap(false, true) {
			if owner := req.Ns[0].Header().Name; owner != catalogOwner(1) {
				t.Errorf("first update targets %s, want chunk 1", owner)
			}
			if err := peer.Load().Remove(t.Context(), full[0]); err != nil {
				t.Errorf("freeing room in chunk 0: %v", err)
			}
			if err := peer.Load().Add(t.Context(), added); err != nil {
				t.Errorf("adding to chunk 0: %v", err)
			}
		}
		return authority.reply(req, index)
	})
	peer.Store(newCatalogPeer(t, client))
	if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), added); err != nil {
		t.Fatal(err)
	}
	reader := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, reader, append([]string{added}, append(slices.Clone(full[1:]), tail)...))
	if got := reader.Stats().ChunkHostnameCount; !slices.Equal(got, []int{100, 1}) {
		t.Errorf("hostnames per chunk = %v, want [100 1]", got)
	}
}

func TestCatalogReplansAfterConcurrentWrite(t *testing.T) {
	const added, removed, survivor = "added.catalog.test", "removed.catalog.test", "survivor.catalog.test"
	full := fullCatalogChunk()
	for _, tc := range []struct {
		name        string
		chunks      [][]string
		peerRemoves bool
		peerName    string
		want        []string
		wantUpdates int
		wantChunks  int
	}{
		{"add and remove in the same chunk", [][]string{{removed, survivor}}, true, removed, []string{added, survivor}, 3, 1},
		{"two appends to the same new chunk", [][]string{full}, false, survivor, append([]string{added}, append(slices.Clone(full), survivor)...), 3, 2},
		{"peer adds the same hostname", [][]string{{survivor}}, false, added, []string{added, survivor}, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := newWritableCatalog(tc.chunks)
			var firstUpdate atomic.Bool
			var peer atomic.Pointer[Catalog]
			client, _ := serveCatalog(t, 25, func(req *dns.Msg, index int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate && firstUpdate.CompareAndSwap(false, true) {
					run := peer.Load().Add
					if tc.peerRemoves {
						run = peer.Load().Remove
					}
					if err := run(t.Context(), tc.peerName); err != nil {
						t.Errorf("peer write: %v", err)
					}
				}
				return authority.reply(req, index)
			})
			peer.Store(newCatalogPeer(t, client))
			if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), added); err != nil {
				t.Fatal(err)
			}

			reader := NewCatalog(client, catalogTestZone, nil)
			assertCatalogHostnames(t, reader, tc.want)
			if got := reader.Stats().ChunkCount; got != tc.wantChunks {
				t.Errorf("chunk count = %d, want %d", got, tc.wantChunks)
			}
			authority.mu.Lock()
			defer authority.mu.Unlock()
			if authority.updates != tc.wantUpdates {
				t.Errorf("updates = %d, want %d", authority.updates, tc.wantUpdates)
			}
		})
	}
}

func TestCatalogTailRemovalAndAppendKeepChunksReachable(t *testing.T) {
	const added, last = "added.catalog.test", "full-000.catalog.test"
	authority := newWritableCatalog([][]string{fullCatalogChunk()})
	var peer atomic.Pointer[Catalog]
	var firstUpdate atomic.Bool
	client, _ := serveCatalog(t, 30, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate && firstUpdate.CompareAndSwap(false, true) {
			// Other removals have left one remaining member by the time
			// the peer reads chunk zero. The append is still in flight.
			authority.mu.Lock()
			authority.records[catalogOwner(0)] = []dns.RR{catalogTestTXT(catalogOwner(0), last)}
			authority.mu.Unlock()
			if err := peer.Load().Remove(t.Context(), last); err != nil {
				t.Errorf("removing the last hostname: %v", err)
			}
		}
		return authority.reply(req, index)
	})
	peer.Store(newCatalogPeer(t, client))
	if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), added); err != nil {
		t.Fatal(err)
	}

	reader := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, reader, []string{added})
	if got := reader.Stats().ChunkHostnameCount; !slices.Equal(got, []int{1}) {
		t.Errorf("hostnames per chunk = %v, want [1]", got)
	}
}

func TestCatalogTailRemovalLeavesMarkerAfterAnAppend(t *testing.T) {
	const added, last = "added.catalog.test", "last.catalog.test"
	authority := newWritableCatalog([][]string{{last}})
	var firstUpdate atomic.Bool
	client, _ := serveCatalog(t, 20, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate && firstUpdate.CompareAndSwap(false, true) {
			// A writer appended after the remover observed an absent chunk 1.
			// This is a valid layout even when the preceding chunk has room.
			authority.mu.Lock()
			authority.records[catalogOwner(1)] = []dns.RR{catalogTestTXT(catalogOwner(1), added)}
			authority.mu.Unlock()
		}
		return authority.reply(req, index)
	})
	if err := NewCatalog(client, catalogTestZone, nil).Remove(t.Context(), last); err != nil {
		t.Fatal(err)
	}
	reader := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, reader, []string{added})
	if got := reader.Stats().ChunkHostnameCount; !slices.Equal(got, []int{0, 1}) {
		t.Errorf("hostnames per chunk = %v, want [0 1]", got)
	}
}

func TestCatalogMatchesExactTXTRecordsBeforeWriting(t *testing.T) {
	const added, first, second = "added.catalog.test", "first.catalog.test", "second.catalog.test"
	authority := newWritableCatalog(nil)
	owner := catalogOwner(0)
	authority.records[owner] = []dns.RR{
		catalogTestTXT(owner, second, "FIRST.CATALOG.TEST.", second),
		catalogTestTXT(owner, first+" "+second),
	}
	client, _ := serveCatalog(t, 12, authority.reply)
	if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), added); err != nil {
		t.Fatal(err)
	}
	assertCatalogHostnames(t, NewCatalog(client, catalogTestZone, nil), []string{added, first, second})
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.updates != 1 {
		t.Errorf("updates = %d, want 1", authority.updates)
	}
}

func TestCatalogAddFitsFullChunksIntoOneUpdate(t *testing.T) {
	const added = "added.catalog.test"
	for _, tc := range []struct {
		name        string
		chunkCount  int
		appendChunk bool
		wantGuarded int
	}{
		{"rewrite with full guard", 17, false, 17},
		{"rewrite with partial guard", 18, false, 17},
		{"append with full guard", 18, true, 18},
		{"append with partial guard", 19, true, 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Fourteen 249-byte hostnames occupy the whole 3,500-byte TXT budget.
			chunks := make([][]string, tc.chunkCount)
			for index := range chunks {
				for member := range 14 {
					name := fmt.Sprintf("c%03d-h%03d-%s.%s.%s.%s.catalog.test", index, member,
						strings.Repeat("a", 50), strings.Repeat("b", 60), strings.Repeat("c", 60), strings.Repeat("d", 53))
					chunks[index] = append(chunks[index], name)
				}
			}
			target, neighbor := 0, 1
			hostname := added
			if tc.appendChunk {
				target, neighbor = tc.chunkCount, tc.chunkCount-1
			} else {
				hostname = "added" + chunks[0][0][5:]
				chunks[0] = chunks[0][1:]
			}
			authority := newWritableCatalog(chunks)
			var update atomic.Pointer[dns.Msg]
			client, _ := serveCatalog(t, 2*tc.chunkCount+10, func(req *dns.Msg, index int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate && !update.CompareAndSwap(nil, req) {
					t.Error("add sent more than one update")
				}
				return authority.reply(req, index)
			})
			if err := NewCatalog(client, catalogTestZone, nil).Add(t.Context(), hostname); err != nil {
				t.Fatal(err)
			}
			req := update.Load()
			if req == nil {
				t.Fatal("add sent no update")
			}
			if got := req.Ns[0].Header().Name; got != catalogOwner(target) {
				t.Errorf("update targets %s, want chunk %d", got, target)
			}
			guarded := make(map[string]uint16)
			for _, rr := range req.Answer {
				guarded[rr.Header().Name] = rr.Header().Class
			}
			if got := len(guarded); got != tc.wantGuarded+1 {
				t.Errorf("prerequisite owners = %d, want %d", got, tc.wantGuarded+1)
			}
			if guarded[catalogOwner(tc.chunkCount)] != dns.ClassNONE || guarded[catalogOwner(neighbor)] != dns.ClassINET ||
				(!tc.appendChunk && guarded[catalogOwner(target)] != dns.ClassINET) {
				t.Error("update omitted a required exact neighbor, exact target or terminal absence")
			}
			t.Logf("%d of %d observed chunks guarded in a %d-byte UPDATE", tc.wantGuarded, tc.chunkCount, req.Len())
		})
	}
}

func TestCatalogStopsAtItsConflictingWriteLimit(t *testing.T) {
	const existing, added = "existing.catalog.test", "added.catalog.test"
	const wantRequests = 12 * 3 // Two queries and one update per attempt.
	authority := newWritableCatalog([][]string{{existing}})
	client, requests := serveCatalog(t, wantRequests+1, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate {
			return new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
		}
		return authority.reply(req, index)
	})
	catalog := NewCatalog(client, catalogTestZone, nil)
	if err := catalog.Add(t.Context(), added); !errors.Is(err, ErrTXTReplacementPrecondition) {
		t.Fatalf("Add() = %v, want ErrTXTReplacementPrecondition", err)
	}
	if got := requests.Load(); got != wantRequests {
		t.Errorf("requests = %d, want %d", got, wantRequests)
	}
	if catalog.Stats().Loaded {
		t.Error("contention left the cache loaded")
	}
}

func TestCatalogDoesNotRetryUpdateTimeout(t *testing.T) {
	client, authority := serveWritableCatalog(t, [][]string{{"existing.catalog.test"}})
	client.dnsClient.Timeout = 100 * time.Millisecond
	authority.dropReply = true
	catalog := NewCatalog(client, catalogTestZone, nil)
	if err := catalog.Add(t.Context(), "added.catalog.test"); err == nil {
		t.Fatal("Add succeeded without an acknowledgment")
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.updates != 1 || catalog.Stats().Loaded {
		t.Errorf("timeout sent %d updates, catalog loaded = %t", authority.updates, catalog.Stats().Loaded)
	}
}

func TestCatalogRemovePreservesOtherChunksAfterReload(t *testing.T) {
	const first, middle, last = "first.catalog.test", "middle.catalog.test", "last.catalog.test"
	for _, tc := range []struct {
		name      string
		remove    string
		survivors []string
		counts    []int
	}{
		{"first", first, []string{last, middle}, []int{0, 1, 1}},
		{"middle", middle, []string{first, last}, []int{1, 0, 1}},
		{"last", last, []string{first, middle}, []int{1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := serveWritableCatalog(t, [][]string{{first}, {middle}, {last}})
			writer := NewCatalog(client, catalogTestZone, nil)
			if err := writer.Remove(t.Context(), tc.remove); err != nil {
				t.Fatal(err)
			}

			reader := NewCatalog(client, catalogTestZone, nil)
			assertCatalogHostnames(t, reader, tc.survivors)
			if stats := reader.Stats(); !slices.Equal(stats.ChunkHostnameCount, tc.counts) {
				t.Errorf("hostnames per chunk = %v, want %v", stats.ChunkHostnameCount, tc.counts)
			}

			if err := reader.Add(t.Context(), "ADDED.CATALOG.TEST."); err != nil {
				t.Fatal(err)
			}
			assertCatalogHostnames(t, NewCatalog(client, catalogTestZone, nil),
				append([]string{"added.catalog.test"}, tc.survivors...))
		})
	}
}

func TestCatalogWriteFailureReloadsAuthoritativeState(t *testing.T) {
	const existing, added = "first.catalog.test", "added.catalog.test"
	for _, operation := range []string{"add", "remove"} {
		for _, outcome := range []string{"refused", "acknowledgment lost"} {
			t.Run(operation+"/"+outcome, func(t *testing.T) {
				client, authority := serveWritableCatalog(t, [][]string{{existing}})
				authority.mu.Lock()
				authority.refuse = outcome == "refused"
				authority.dropReply = outcome == "acknowledgment lost"
				authority.mu.Unlock()
				catalog := NewCatalog(client, catalogTestZone, nil)

				ctx, cancel := context.WithTimeout(t.Context(), 750*time.Millisecond)
				defer cancel()
				var err error
				want := []string{existing}
				if operation == "add" {
					err = catalog.Add(ctx, added)
					if outcome == "acknowledgment lost" {
						want = []string{added, existing}
					}
				} else {
					err = catalog.Remove(ctx, existing)
					if outcome == "acknowledgment lost" {
						want = nil
					}
				}
				if err == nil {
					t.Fatal("write succeeded despite a rejected update or missing acknowledgment")
				}
				if outcome == "refused" && !errors.Is(err, ErrUpdateFailed) {
					t.Fatalf("write error = %v, want ErrUpdateFailed", err)
				}
				if stats := catalog.Stats(); stats.Loaded || stats.ChunkCount != 0 || stats.TotalHostnames != 0 {
					t.Errorf("failed write exposed cached inventory: %+v", stats)
				}
				assertCatalogHostnames(t, catalog, want)
				if outcome == "acknowledgment lost" {
					if operation == "add" {
						err = catalog.Add(t.Context(), added)
					} else {
						err = catalog.Remove(t.Context(), existing)
					}
					if err != nil {
						t.Fatalf("retry after a lost acknowledgment: %v", err)
					}
				}
				authority.mu.Lock()
				defer authority.mu.Unlock()
				if authority.updates != 1 {
					t.Errorf("updates = %d, want 1", authority.updates)
				}
			})
		}
	}
}

func TestCatalogRejectsInvalidWriteHostnames(t *testing.T) {
	client, requests := serveCatalog(t, 0, func(*dns.Msg, int) *dns.Msg { return nil })
	catalog := NewCatalog(client, catalogTestZone, nil)
	for _, operation := range []struct {
		name string
		run  func(context.Context, string) error
	}{
		{"add", catalog.Add},
		{"remove", catalog.Remove},
	} {
		t.Run(operation.name, func(t *testing.T) {
			for _, hostname := range []string{"", "multiple hosts", "bad/name", "bad..name", "K.catalog.test", "*.x..", strings.Repeat("x", CatalogMaxHostnameLen+1)} {
				err := operation.run(t.Context(), hostname)
				if err == nil {
					t.Errorf("%q was accepted", hostname)
				}
				if len(hostname) > CatalogMaxHostnameLen && !errors.Is(err, ErrHostnameTooLong) {
					t.Errorf("name too long error = %v, want ErrHostnameTooLong", err)
				}
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("invalid hostnames sent %d DNS requests", got)
	}
}

func TestCatalogDeduplicatesMembersWithinChunk(t *testing.T) {
	const repeated, survivor = "first.catalog.test", "second.catalog.test"
	client, _ := serveWritableCatalog(t, [][]string{{repeated, "FIRST.CATALOG.TEST.", repeated, survivor}})
	catalog := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, catalog, []string{repeated, survivor})
	if stats := catalog.Stats(); !slices.Equal(stats.ChunkHostnameCount, []int{2}) {
		t.Errorf("duplicate values consumed chunk space: %+v", stats)
	}
	if err := catalog.Remove(t.Context(), "FIRST.CATALOG.TEST."); err != nil {
		t.Fatal(err)
	}
	assertCatalogHostnames(t, NewCatalog(client, catalogTestZone, nil), []string{survivor})
}

func TestCatalogLegacyRepeatedMember(t *testing.T) {
	const repeated, survivor = "repeat.catalog.test", "survivor.catalog.test"
	// The v3 writer could fill chunk 0, delete all names in chunk 1,
	// and then recreate chunk 1 with a name still present in chunk 2.
	full := fullCatalogChunk()
	for _, tc := range []struct {
		name      string
		tail      []string
		edit      bool
		wantTail  []string
		wantTries int32
	}{
		{name: "identical singleton chunks are both removed", tail: []string{repeated}, wantTries: 1},
		{name: "empty interior chunk retains a marker", tail: []string{repeated, survivor}, wantTail: []string{survivor}, wantTries: 1},
		{name: "conflict replans without a partial removal", tail: []string{repeated, survivor}, edit: true, wantTail: []string{"peer.catalog.test", survivor}, wantTries: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := newWritableCatalog([][]string{full, {repeated}, tc.tail})
			var mutations atomic.Int32
			client, _ := serveCatalog(t, 75, func(req *dns.Msg, index int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate && len(req.Ns) > 0 && mutations.Add(1) == 1 && tc.edit {
					authority.mu.Lock()
					tail := catalogOwner(2)
					authority.records[tail] = []dns.RR{catalogTestTXT(tail, repeated, survivor, "peer.catalog.test")}
					authority.mu.Unlock()
					resp := authority.reply(req, index)
					if resp.Rcode != dns.RcodeNXRrset {
						t.Errorf("stale exact prerequisite returned %s", dns.RcodeToString[resp.Rcode])
					}
					authority.mu.Lock()
					defer authority.mu.Unlock()
					if len(authority.records[catalogOwner(1)]) == 0 {
						t.Error("conflicting request partially removed the member")
					}
					return resp
				}
				return authority.reply(req, index)
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			want := append(slices.Clone(full), tc.tail...)
			assertCatalogHostnames(t, catalog, want)
			if err := catalog.Add(t.Context(), repeated); err != nil || mutations.Load() != 0 {
				t.Fatalf("adding existing legacy member: %v, mutations=%d", err, mutations.Load())
			}
			if err := catalog.Remove(t.Context(), repeated); err != nil || mutations.Load() != tc.wantTries {
				t.Fatalf("removing legacy member: %v, mutations=%d; want %d", err, mutations.Load(), tc.wantTries)
			}
			want = append(slices.Clone(full), tc.wantTail...)
			assertCatalogHostnames(t, catalog, want)
			reader := NewCatalog(client, catalogTestZone, nil)
			assertCatalogHostnames(t, reader, want)
			wantCounts := []int{len(full)}
			if len(tc.wantTail) > 0 {
				wantCounts = append(wantCounts, 0, len(tc.wantTail))
			}
			if got := reader.Stats().ChunkHostnameCount; !slices.Equal(got, wantCounts) {
				t.Errorf("physical chunk sizes = %v, want %v", got, wantCounts)
			}
		})
	}
}

func TestAuthoritativeLegacyCatalogKeepsBothObservationsOfOneMember(t *testing.T) {
	const repeated = "repeat.catalog.test"
	client, _ := serveWritableCatalog(t, [][]string{{"first.catalog.test"}, {repeated}, {repeated, "survivor.catalog.test"}})
	for _, read := range []struct {
		name string
		run  func(context.Context) ([]string, error)
	}{
		{"ownership", client.ReadAuthoritativeLegacyCatalog},
		{"physical", client.ReadPhysicalLegacyCatalog},
	} {
		t.Run(read.name, func(t *testing.T) {
			want := []string{"first.catalog.test", repeated, "survivor.catalog.test"}
			if got, err := read.run(t.Context()); err != nil || !slices.Equal(got, want) {
				t.Fatalf("hostnames = %v, error = %v; want %v", got, err, want)
			}
		})
	}
	sets, matched, err := client.ReadLegacyCatalogMembership(t.Context(), repeated)
	if err != nil || !matched || len(sets) != 4 {
		t.Fatalf("membership matched=%t, observed sets=%d, error=%v; want a match and four observations", matched, len(sets), err)
	}
	for i, txt := range [][]string{{repeated}, {repeated, "survivor.catalog.test"}} {
		owner := catalogOwner(i + 1)
		set := sets[i+1]
		if set.Name != owner || len(set.Records) != 1 || !dns.IsDuplicate(set.Records[0], catalogTestTXT(owner, txt...)) {
			t.Errorf("chunk %d did not retain the observed TXT RRset: %v", i+1, set)
		}
	}
}

func TestCatalogRemoveLeavesCopiesWhenPhysicalProofFails(t *testing.T) {
	const repeated = "repeat.catalog.test"
	for _, changed := range []int{1, 2} {
		t.Run(catalogOwner(changed), func(t *testing.T) {
			authority := newWritableCatalog([][]string{{"first.catalog.test"}, {repeated}, {repeated}})
			owner := catalogOwner(changed)
			var mutations atomic.Int32
			client, _ := serveCatalog(t, 15, func(req *dns.Msg, index int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate {
					if len(req.Ns) != 0 {
						mutations.Add(1)
					} else {
						authority.mu.Lock()
						authority.records[owner] = []dns.RR{catalogTestTXT(owner, repeated, "survivor.catalog.test")}
						authority.mu.Unlock()
					}
				}
				return authority.reply(req, index)
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			err := catalog.Remove(t.Context(), repeated)
			if !errors.Is(err, ErrCreatePrecondition) || mutations.Load() != 0 || catalog.Stats().Loaded {
				t.Errorf("changed literal RRset returned error=%v, mutations=%d, loaded=%t", err, mutations.Load(), catalog.Stats().Loaded)
			}
			authority.mu.Lock()
			defer authority.mu.Unlock()
			for _, i := range []int{1, 2} {
				name := catalogOwner(i)
				want := []string{repeated}
				if i == changed {
					want = append(want, "survivor.catalog.test")
				}
				got := authority.records[name]
				if len(got) != 1 || !dns.IsDuplicate(got[0], catalogTestTXT(name, want...)) {
					t.Errorf("chunk %d lost a physical membership: %v", i, got)
				}
			}
		})
	}
}

func TestCatalogDoesNotPartiallyRemoveRepeatedMember(t *testing.T) {
	const repeated = "repeat.catalog.test"
	for _, tc := range []struct {
		name       string
		fullChunks int
		hasGap     bool
		wantError  string
	}{
		{name: "physical chunk beyond a gap", fullChunks: 1, hasGap: true, wantError: "checking for a legacy catalog gap"},
		{name: "oversized atomic update", fullChunks: 25, wantError: "exceed the DNS message size limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chunks [][]string
			for i := range tc.fullChunks {
				chunk := make([]string, CatalogChunkSize)
				for j := range chunk {
					chunk[j] = fmt.Sprintf("chunk-%02d-member-%03d.catalog.test", i, j)
				}
				chunks = append(chunks, chunk)
			}
			authority := newWritableCatalog(append(chunks, []string{repeated}, []string{repeated}))
			if tc.hasGap {
				owner := catalogOwner(len(chunks) + 3)
				authority.records[owner] = []dns.RR{catalogTestTXT(owner, "hidden.catalog.test")}
			}
			var mutations atomic.Int32
			client, _ := serveCatalog(t, tc.fullChunks+20, func(req *dns.Msg, index int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate && len(req.Ns) != 0 {
					mutations.Add(1)
				}
				return authority.reply(req, index)
			})
			err := NewCatalog(client, catalogTestZone, nil).Remove(t.Context(), repeated)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) || mutations.Load() != 0 {
				t.Fatalf("Remove error=%v, mutations=%d; want %q and no mutation", err, mutations.Load(), tc.wantError)
			}
		})
	}
}

func TestCatalogAddReservesTerminalQuery(t *testing.T) {
	const added = "added.catalog.test"
	full := make([][]string, catalogQueryLimit-1)
	for i := range full {
		chunk := make([]string, CatalogChunkSize)
		for j := range chunk {
			chunk[j] = fmt.Sprintf("c%d-h%d.catalog.test", i, j)
		}
		full[i] = chunk
	}
	t.Run("rejects a new chunk at capacity", func(t *testing.T) {
		client, authority := serveWritableCatalog(t, full)
		catalog := NewCatalog(client, catalogTestZone, nil)
		if err := catalog.Add(t.Context(), added); err == nil || !strings.Contains(err.Error(), "catalog is full") {
			t.Fatalf("Add() = %v, want catalog full error", err)
		}
		if count := catalog.Stats().ChunkCount; count != len(full) {
			t.Errorf("chunk count = %d, want %d", count, len(full))
		}
		authority.mu.Lock()
		defer authority.mu.Unlock()
		if authority.updates != 0 {
			t.Errorf("updates = %d, want 0", authority.updates)
		}
	})
	t.Run("can refill an empty marker at capacity", func(t *testing.T) {
		chunks := slices.Clone(full)
		chunks[1] = []string{""}
		client, authority := serveWritableCatalog(t, chunks)
		catalog := NewCatalog(client, catalogTestZone, nil)
		if err := catalog.Add(t.Context(), added); err != nil {
			t.Fatal(err)
		}
		reader := NewCatalog(client, catalogTestZone, nil)
		if found, err := reader.Contains(t.Context(), added); err != nil || !found {
			t.Fatalf("fresh reader found %s = %v, error = %v", added, found, err)
		}
		if count := reader.Stats().ChunkCount; count != len(full) {
			t.Errorf("chunk count = %d, want %d", count, len(full))
		}
		authority.mu.Lock()
		defer authority.mu.Unlock()
		if authority.updates != 1 {
			t.Errorf("updates = %d, want 1", authority.updates)
		}
	})
}

func TestCatalogAtWireNameLimit(t *testing.T) {
	// Chunk 9's owner is 255 wire octets. Chunk 10's would require 256.
	zone := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." +
		strings.Repeat("c", 60) + "." + strings.Repeat("d", 49) + "."
	const chunkCount = 10
	const added = "added.catalog.test"
	const lastMember = "c9-h98.catalog.test"
	authority := newWritableCatalog(nil)
	for i := range chunkCount {
		size := CatalogChunkSize
		if i == chunkCount-1 {
			size--
		}
		hosts := make([]string, size)
		for j := range hosts {
			hosts[j] = fmt.Sprintf("c%d-h%d.catalog.test", i, j)
		}
		owner := fmt.Sprintf("_dnsweaver-catalog-%d.%s", i, zone)
		authority.records[owner] = []dns.RR{catalogTestTXT(owner, hosts...)}
	}
	client, requests := serveCatalogInZone(t, zone, 5*chunkCount+1, nil, authority.reply)
	t.Run("catalog", func(t *testing.T) {
		hosts, err := NewCatalog(client, zone, nil).Hostnames(t.Context())
		if err != nil || len(hosts) != 999 || !slices.Contains(hosts, lastMember) {
			t.Fatalf("catalog returned %d hosts, error = %v; want 999 hosts including the last chunk", len(hosts), err)
		}
	})
	t.Run("authoritative inventory", func(t *testing.T) {
		hosts, err := client.ReadAuthoritativeLegacyCatalog(t.Context())
		if err != nil || len(hosts) != 999 || !slices.Contains(hosts, lastMember) {
			t.Fatalf("authoritative inventory returned %d hosts, error = %v; want 999 hosts including the last chunk", len(hosts), err)
		}
	})
	t.Run("write capacity", func(t *testing.T) {
		catalog := NewCatalog(client, zone, nil)
		if err := catalog.Add(t.Context(), added); err != nil {
			t.Fatalf("adding to the last representable chunk: %v", err)
		}
		lastOwner := fmt.Sprintf("_dnsweaver-catalog-9.%s", zone)
		authority.mu.Lock()
		lastContainsAdded := slices.Contains(authority.records[lastOwner][0].(*dns.TXT).Txt, added)
		authority.mu.Unlock()
		if !lastContainsAdded {
			t.Fatal("added hostname is missing from chunk 9")
		}

		before := requests.Load()
		if err := catalog.Add(t.Context(), "overflow.catalog.test"); err == nil || !strings.Contains(err.Error(), "maximum 10 chunks") {
			t.Fatalf("overflow Add() = %v, want a 10-chunk capacity error", err)
		}
		if got := requests.Load() - before; got != chunkCount {
			t.Errorf("overflow sent %d requests, want %d inventory queries", got, chunkCount)
		}
	})
}

func TestCatalogCompactAndClearKeepCatalogScannable(t *testing.T) {
	const existing = "first.catalog.test"
	client, _ := serveWritableCatalog(t, [][]string{{""}, {existing}})
	catalog := NewCatalog(client, catalogTestZone, nil)
	if err := catalog.Compact(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, reader, []string{existing})
	if count := reader.Stats().ChunkCount; count != 1 {
		t.Errorf("chunk count after Compact = %d, want 1", count)
	}

	if err := reader.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	empty := NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, empty, nil)
	if count := empty.Stats().ChunkCount; count != 0 {
		t.Errorf("chunk count after Clear = %d, want 0", count)
	}
	if err := empty.Compact(t.Context()); err != nil {
		t.Fatal(err)
	}
	empty = NewCatalog(client, catalogTestZone, nil)
	assertCatalogHostnames(t, empty, nil)
	if counts := empty.Stats().ChunkHostnameCount; !slices.Equal(counts, []int{0}) {
		t.Errorf("empty catalog chunk counts after Compact = %v, want [0]", counts)
	}
}

func TestCatalogCompactRejectsRepackBeyondReadableCapacity(t *testing.T) {
	chunks := make([][]string, 0, 1023)
	for i := range 1023 {
		// Each original chunk fits 13 long names and a short name. Sorting
		// groups the long names, leaving the short names to occupy more chunks.
		chunk := make([]string, 0, 14)
		for j := range 13 {
			chunk = append(chunk, fmt.Sprintf("a%04d-%02d.%stest", i, j, strings.Repeat("b.", 119)))
		}
		chunk = append(chunk, fmt.Sprintf("z%04d.%stest", i, strings.Repeat("b.", 100)))
		chunks = append(chunks, chunk)
	}
	client, authority := serveWritableCatalog(t, chunks)
	catalog := NewCatalog(client, catalogTestZone, nil)
	err := catalog.Compact(t.Context())
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "compacted catalog would exceed 1023 chunks") || authority.updates != 0 {
		t.Fatalf("Compact returned %v after %d DNS updates, want capacity error before writing", err, authority.updates)
	}
}
