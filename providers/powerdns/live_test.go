//go:build integration

package powerdns

// Live trials against a disposable PowerDNS Authoritative server. They need:
//
//	PDNS_URL   the HTTP API, e.g. http://127.0.0.1:15331
//	PDNS_KEY   its API key
//	PDNS_ZONE  an existing zone, e.g. trial.test
//	PDNS_DNS   host:port that takes TCP DNS UPDATE, e.g. 127.0.0.1:15330
//	PDNS_DNSUPDATE  "yes" or "no": how the server was started
//
// Each trial clears the zone's update metadata, dnsweaver keys and records
// first, so run them against a server that exists only for this purpose.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type liveEnv struct {
	url, key, zone, dns string
	dnsupdate           string
}

func liveSetup(t *testing.T) liveEnv {
	t.Helper()
	e := liveEnv{
		url: os.Getenv("PDNS_URL"), key: os.Getenv("PDNS_KEY"), zone: os.Getenv("PDNS_ZONE"),
		dns: os.Getenv("PDNS_DNS"), dnsupdate: os.Getenv("PDNS_DNSUPDATE"),
	}
	if e.url == "" || e.key == "" || e.zone == "" || e.dns == "" {
		t.Skip("set PDNS_URL, PDNS_KEY, PDNS_ZONE and PDNS_DNS to run the live trials")
	}
	// A second run against a restarted server keeps what the first one made.
	if os.Getenv("PDNS_NO_RESET") == "" {
		e.reset(t)
	}
	return e
}

// needUpdates skips a trial that needs the server started with dnsupdate on or off.
func (e liveEnv) needUpdates(t *testing.T, want string) {
	t.Helper()
	if e.dnsupdate != want {
		t.Skipf("this trial needs a server started with dnsupdate=%s (PDNS_DNSUPDATE=%q)", want, e.dnsupdate)
	}
}

func (e liveEnv) config(instance string) *Config {
	return &Config{URL: e.url, APIKey: e.key, Zone: e.zone, ServerID: "localhost", TTL: 60, DNSUpdateServer: e.dns}
}

func (e liveEnv) provider(t *testing.T, instance string, cfg *Config) *Provider {
	t.Helper()
	p, err := New(instance, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	return p
}

func (e liveEnv) api() *Client { return NewClient(e.url, e.key, "localhost") }

// raw sends one HTTP API call that the provider itself no longer makes.
func (e liveEnv) raw(t *testing.T, method, path string, body any) []byte {
	t.Helper()
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(payload)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, e.url+"/api/v1/servers/localhost"+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", e.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return out
}

func (e liveEnv) zonePath() string { return "/zones/" + url.PathEscape(e.zone+".") }

// reset returns the zone to a bare state: no update metadata, no dnsweaver
// keys, and no records but the apex and the name server.
func (e liveEnv) reset(t *testing.T) {
	t.Helper()
	for _, kind := range []string{metaTSIGAllowUpdate, metaAllowUpdateFrom} {
		e.raw(t, http.MethodDelete, e.zonePath()+"/metadata/"+kind, nil)
	}
	var keys []tsigKey
	if err := json.Unmarshal(e.raw(t, http.MethodGet, "/tsigkeys", nil), &keys); err == nil {
		for _, k := range keys {
			if strings.HasPrefix(k.Name, "dnsweaver-") || strings.HasPrefix(k.Name, "operator-") {
				e.raw(t, http.MethodDelete, "/tsigkeys/"+url.PathEscape(k.ID), nil)
			}
		}
	}
	var z zoneResponse
	if err := json.Unmarshal(e.raw(t, http.MethodGet, e.zonePath(), nil), &z); err != nil {
		t.Fatal(err)
	}
	var drop []map[string]any
	for _, rs := range z.RRsets {
		if rs.Type == "SOA" || rs.Type == "NS" || strings.EqualFold(rs.Name, "ns."+e.zone+".") {
			continue
		}
		drop = append(drop, map[string]any{"name": rs.Name, "type": rs.Type, "changetype": "DELETE"})
	}
	if len(drop) > 0 {
		e.raw(t, http.MethodPatch, e.zonePath(), map[string]any{"rrsets": drop})
	}
}

// rrsetOf reads one RRset over the HTTP API, or nil.
func (e liveEnv) rrsetOf(t *testing.T, name, rtype string) *rrset {
	t.Helper()
	rs, err := e.api().GetRRset(t.Context(), e.zone, name, rtype)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// snapshot is every RRset in the zone, for "nothing was written" comparisons.
func (e liveEnv) snapshot(t *testing.T) string {
	t.Helper()
	z, err := e.api().GetZone(t.Context(), e.zone)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, rs := range z.RRsets {
		for _, r := range rs.Records {
			lines = append(lines, fmt.Sprintf("%s %s %s disabled=%t", rs.Name, rs.Type, r.Content, r.Disabled))
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (e liveEnv) dnsweaverKeys(t *testing.T) []string {
	t.Helper()
	var keys []tsigKey
	if err := json.Unmarshal(e.raw(t, http.MethodGet, "/tsigkeys", nil), &keys); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, k := range keys {
		names = append(names, k.Name)
	}
	slices.Sort(names)
	return names
}

func startupFailureOf(t *testing.T, err error) *StartupCheckError {
	t.Helper()
	var sce *StartupCheckError
	if !errors.As(err, &sce) {
		t.Fatalf("error = %v; want a StartupCheckError", err)
	}
	return sce
}

// Trial (b): the server has dnsupdate=no. The instance names the cause and the
// fix, writes nothing, and refuses to fall back to the HTTP API.
func TestLive_DNSUpdateOffNamesTheFixAndWritesNothing(t *testing.T) {
	e := liveSetup(t)
	e.needUpdates(t, "no")
	before := e.snapshot(t)
	p := e.provider(t, "live-off", e.config("live-off"))

	err := p.Ping(t.Context())
	sce := startupFailureOf(t, err)
	t.Logf("RECEIPT startup-check error: %v", err)
	if !strings.Contains(sce.Problem, "dnsupdate=no") || !strings.Contains(sce.Fix, "dnsupdate=yes") {
		t.Errorf("problem %q / fix %q should name dnsupdate", sce.Problem, sce.Fix)
	}
	for _, write := range []func() error{
		func() error {
			return p.Create(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"})
		},
		func() error {
			_, err := p.CreateWithOutcome(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"})
			return err
		},
		func() error {
			return p.Delete(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"})
		},
	} {
		if err := write(); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("held write = %v; want a hold the reconciler reads as unsupported", err)
		}
	}
	if after := e.snapshot(t); after != before {
		t.Errorf("the zone changed while writes were held:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if keys := e.dnsweaverKeys(t); len(keys) != 0 {
		t.Errorf("a key was provisioned on a server that cannot take updates: %v", keys)
	}
}

// Trial (c): auto-provisioning is off. Without a key, with a key the operator
// made but never allowed on the zone, and with the key allowed, the check says
// what is missing, writes nothing, and passes once the operator has finished.
func TestLive_AutoProvisionOffNamesWhatIsMissing(t *testing.T) {
	e := liveSetup(t)
	e.needUpdates(t, "yes")
	before := e.snapshot(t)

	t.Run("no key configured", func(t *testing.T) {
		cfg := e.config("live-manual")
		cfg.DisableAutoProvision = true
		p := e.provider(t, "live-manual", cfg)
		err := p.Ping(t.Context())
		sce := startupFailureOf(t, err)
		t.Logf("RECEIPT auto off, no key: %v", err)
		if !strings.Contains(sce.Problem, "auto-provisioning is off") {
			t.Errorf("problem = %q", sce.Problem)
		}
		if keys := e.dnsweaverKeys(t); len(keys) != 0 {
			t.Errorf("auto-provisioning is off but a key appeared: %v", keys)
		}
		if err := p.Create(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"}); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("held write = %v", err)
		}
	})

	t.Run("operator key, zone metadata missing", func(t *testing.T) {
		created, err := e.api().CreateTSIGKey(t.Context(), "operator-key.", "hmac-sha256", "")
		if err != nil {
			t.Fatal(err)
		}
		cfg := e.config("live-manual")
		cfg.DisableAutoProvision = true
		cfg.TSIGKeyName, cfg.TSIGSecret = "operator-key.", created.Key
		p := e.provider(t, "live-manual", cfg)
		err = p.Ping(t.Context())
		sce := startupFailureOf(t, err)
		t.Logf("RECEIPT auto off, key but no zone metadata: %v", err)
		if !strings.Contains(sce.Problem+sce.Fix, metaTSIGAllowUpdate) {
			t.Errorf("the report should name %s: %v", metaTSIGAllowUpdate, err)
		}
		if err := p.Create(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"}); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("held write = %v", err)
		}

		// The operator finishes the setup by hand, as the report told them to.
		e.raw(t, http.MethodPut, e.zonePath()+"/metadata/"+metaTSIGAllowUpdate,
			metadataEntry{Kind: metaTSIGAllowUpdate, Metadata: []string{"operator-key."}})
		e.raw(t, http.MethodPut, e.zonePath()+"/metadata/"+metaAllowUpdateFrom,
			metadataEntry{Kind: metaAllowUpdateFrom, Metadata: anySource})
		if err := p.Ping(t.Context()); err != nil {
			t.Fatalf("the check should pass once the operator has set the metadata: %v", err)
		}
		if err := p.Create(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"}); err != nil {
			t.Fatalf("write after the manual setup: %v", err)
		}
		if got := e.rrsetOf(t, "w."+e.zone+".", "A"); got == nil || len(got.Records) != 1 {
			t.Fatalf("A rrset after the write = %+v", got)
		}
	})
	_ = before
}

// Trial (f): a restart finds the key it made and makes no second one.
func TestLive_RestartReusesTheKey(t *testing.T) {
	e := liveSetup(t)
	e.needUpdates(t, "yes")
	ctx := t.Context()

	first := e.provider(t, "live-restart", e.config("live-restart"))
	// After the server itself restarted, the key made before it must still be there.
	if os.Getenv("PDNS_EXPECT_KEY") != "" && countOf(e.dnsweaverKeys(t), strings.TrimSuffix(first.keyName, ".")) != 1 {
		t.Fatalf("the key made before the server restarted is gone: %v", e.dnsweaverKeys(t))
	}
	if err := first.Ping(ctx); err != nil {
		t.Fatalf("first start: %v", err)
	}
	keysAfterFirst := e.dnsweaverKeys(t)
	secret := func() string {
		key, err := e.api().GetTSIGKey(ctx, first.keyName)
		if err != nil || key == nil {
			t.Fatalf("reading the key back: %v", err)
		}
		return key.Key
	}
	secretAfterFirst := secret()

	for i := range 3 {
		restarted := e.provider(t, "live-restart", e.config("live-restart"))
		if err := restarted.Ping(ctx); err != nil {
			t.Fatalf("restart %d: %v", i+1, err)
		}
		if err := restarted.Create(ctx, provider.Record{Hostname: fmt.Sprintf("r%d.%s", i, e.zone), Type: provider.RecordTypeA, Target: "192.0.2.20"}); err != nil {
			t.Fatalf("write after restart %d: %v", i+1, err)
		}
	}
	keysAfterRestarts := e.dnsweaverKeys(t)
	t.Logf("RECEIPT keys after first start: %v; after three restarts: %v", keysAfterFirst, keysAfterRestarts)
	if !slices.Equal(keysAfterFirst, keysAfterRestarts) || countOf(keysAfterRestarts, strings.TrimSuffix(first.keyName, ".")) != 1 {
		t.Errorf("keys changed across restarts: %v then %v", keysAfterFirst, keysAfterRestarts)
	}
	if secret() != secretAfterFirst {
		t.Error("the key's secret changed across restarts")
	}
	allowed, err := e.api().GetZoneMetadata(ctx, e.zone, metaTSIGAllowUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if n := countOf(allowed, first.keyName); n != 1 {
		t.Errorf("%s lists the key %d times, want once: %v", metaTSIGAllowUpdate, n, allowed)
	}
	if os.Getenv("PDNS_EXPECT_KEY") != "" {
		t.Logf("RECEIPT key %s survived a server restart and was reused", first.keyName)
	}
}

func countOf(values []string, want string) int {
	n := 0
	for _, v := range values {
		if v == want {
			n++
		}
	}
	return n
}

// Trial (e): sixteen writers add the same address to one name at the same
// moment, each with its own owner token, for forty rounds. A round ends with at
// most one owner.

// updateProxy forwards DNS-over-TCP frames to the server and can hold each
// UPDATE until every writer has one waiting, so the writers' updates reach the
// server together instead of staggered by their reads.
type updateProxy struct {
	upstream string
	listener net.Listener
	hold     func()
	mu       sync.Mutex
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

func (p *updateProxy) setHold(hold func()) {
	p.mu.Lock()
	p.hold = hold
	p.mu.Unlock()
}

func (p *updateProxy) currentHold() func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hold
}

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
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(frame))), frame...))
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
		if len(request) > 2 && (request[2]>>3)&0xf == dns.OpcodeUpdate {
			if hold := p.currentHold(); hold != nil {
				hold()
			}
		}
		if writeFrame(upstream, request) != nil {
			return
		}
		reply, err := readFrame(upstream)
		if err != nil {
			return
		}
		if writeFrame(client, reply) != nil {
			return
		}
	}
}

type barrier struct {
	mu      sync.Mutex
	need    int
	waiting int
	release chan struct{}
}

func newBarrier(n int) *barrier { return &barrier{need: n, release: make(chan struct{})} }

func (b *barrier) arrive() {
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

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		t.Fatalf("%s = %q; want a positive number", name, raw)
	}
	return n
}

func TestLive_SixteenWritersRaceForOneMember(t *testing.T) {
	e := liveSetup(t)
	e.needUpdates(t, "yes")
	writers, rounds := envInt(t, "DNSUPDATE_TEST_WRITERS", 16), envInt(t, "DNSUPDATE_TEST_ROUNDS", 40)
	const cycles = 3

	proxy := newUpdateProxy(t, e.dns)
	providers := make([]*Provider, writers)
	for i := range providers {
		cfg := e.config("live-race")
		cfg.DNSUpdateServer = proxy.listener.Addr().String()
		providers[i] = e.provider(t, "live-race", cfg)
		if err := providers[i].Ping(t.Context()); err != nil {
			t.Fatalf("writer %d startup check: %v", i, err)
		}
	}
	if keys := e.dnsweaverKeys(t); len(keys) != 1 {
		t.Fatalf("sixteen writers sharing one instance name should share one key, got %v", keys)
	}

	var violations, owners0, owners1, owners2, raceOwners0, raceOwners1, raceOwners2, usedCycles int
	for round := range rounds {
		host := fmt.Sprintf("race-%d.%s", round, e.zone)
		member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.60", TTL: 60}
		claimFor := func(i int) provider.Record {
			return provider.MemberOwnershipRecord(host, 60, fmt.Sprintf("writer-%02d", i), member, nil)
		}

		b := newBarrier(writers)
		proxy.setHold(b.arrive)
		type outcome struct {
			inserted bool
			err      error
		}
		results := make([]outcome, writers)
		var start, done sync.WaitGroup
		start.Add(1)
		for i := range writers {
			done.Add(1)
			go func() {
				defer done.Done()
				start.Wait()
				ok, err := providers[i].CreatePairedMember(t.Context(), member, claimFor(i))
				results[i] = outcome{ok, err}
			}()
		}
		start.Done()
		done.Wait()
		proxy.setHold(nil)

		var owned []int
		var stopped int
		for i, r := range results {
			switch {
			case r.err == nil && r.inserted:
				owned = append(owned, i)
			case r.err == nil:
				t.Errorf("round %d writer %d reports success without inserting", round, i)
			case errors.Is(r.err, provider.ErrConflict), errors.Is(r.err, dnsupdate.ErrOwnershipUnverified):
			default:
				stopped++
				t.Logf("round %d writer %d stopped: %v", round, i, r.err)
			}
		}
		inRace := len(owned)
		cyclesUsed := 0
		for cycle := 1; cycle <= cycles && len(owned) == 0; cycle++ {
			cyclesUsed = cycle
			var wg sync.WaitGroup
			var mu sync.Mutex
			for i, p := range providers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, err := p.CreatePairedMember(t.Context(), member, claimFor(i)); err == nil && ok {
						mu.Lock()
						owned = append(owned, i)
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
		}
		usedCycles += cyclesUsed

		bad := 0
		fail := func(format string, args ...any) {
			bad++
			t.Errorf("round %d: "+format, append([]any{round}, args...)...)
		}
		answers, claims := e.rrsetOf(t, host+".", "A"), e.rrsetOf(t, provider.OwnershipRecordName(host)+".", "TXT")
		stored := map[string]bool{}
		if claims != nil {
			for _, r := range claims.Records {
				if payload, err := unquoteTXT(r.Content); err == nil {
					stored[payload] = true
				}
			}
		}
		if len(owned) > 1 {
			fail("writers %v all report owning one member", owned)
		}
		for _, i := range owned {
			if !stored[claimFor(i).Target] {
				fail("writer %d reports owning the member but its claim is not stored", i)
			}
			if answers == nil || len(answers.Records) == 0 {
				fail("writer %d reports owning the member but the answer is not stored", i)
			}
		}
		if len(owned) == 0 && stopped == 0 {
			fail("no writer owns the member after %d later cycles", cycles)
		}
		nAnswers, nClaims := 0, len(stored)
		if answers != nil {
			nAnswers = len(answers.Records)
		}
		violations += bad
		switch min(len(owned), 2) {
		case 0:
			owners0++
		case 1:
			owners1++
		default:
			owners2++
		}
		switch min(inRace, 2) {
		case 0:
			raceOwners0++
		case 1:
			raceOwners1++
		default:
			raceOwners2++
		}
		t.Logf("RACE round=%d owners=%d owners_in_race=%d cycles=%d stopped=%d answers=%d claims=%d violations=%d",
			round, len(owned), inRace, cyclesUsed, stopped, nAnswers, nClaims, bad)
	}
	t.Logf("RACE-SUMMARY writers=%d rounds=%d owners0=%d owners1=%d owners2plus=%d race_only_owners0=%d race_only_owners1=%d race_only_owners2plus=%d later_cycles_used=%d violations=%d",
		writers, rounds, owners0, owners1, owners2, raceOwners0, raceOwners1, raceOwners2, usedCycles, violations)
}

// A secret that does not match the key PowerDNS holds: the check reports it and
// writes nothing. The wording is whatever the real server's answer maps to.
func TestLive_WrongSecretIsReported(t *testing.T) {
	e := liveSetup(t)
	e.needUpdates(t, "yes")
	if _, err := e.api().CreateTSIGKey(t.Context(), "operator-key.", "hmac-sha256", ""); err != nil {
		t.Fatal(err)
	}
	e.raw(t, http.MethodPut, e.zonePath()+"/metadata/"+metaTSIGAllowUpdate,
		metadataEntry{Kind: metaTSIGAllowUpdate, Metadata: []string{"operator-key."}})
	e.raw(t, http.MethodPut, e.zonePath()+"/metadata/"+metaAllowUpdateFrom,
		metadataEntry{Kind: metaAllowUpdateFrom, Metadata: anySource})
	before := e.snapshot(t)

	cfg := e.config("live-wrong")
	cfg.DisableAutoProvision = true
	cfg.TSIGKeyName = "operator-key."
	// The server generated its own key. Use independent per-run test data.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	cfg.TSIGSecret = base64.StdEncoding.EncodeToString(raw)
	p := e.provider(t, "live-wrong", cfg)
	err := p.Ping(t.Context())
	sce := startupFailureOf(t, err)
	t.Logf("RECEIPT wrong secret: %v", err)
	if !strings.Contains(sce.Problem, "operator-key.") {
		t.Errorf("the report should name the key: %q", sce.Problem)
	}
	if after := e.snapshot(t); after != before {
		t.Errorf("a failed check changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if err := p.Create(t.Context(), provider.Record{Hostname: "w." + e.zone, Type: provider.RecordTypeA, Target: "192.0.2.10"}); !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Errorf("held write = %v", err)
	}
}
