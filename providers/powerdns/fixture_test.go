package powerdns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
)

// fakePDNS stands in for a PowerDNS Authoritative server: one record store seen
// through the HTTP API and through DNS, a TSIG key store, and zone metadata.
// It follows PowerDNS where dnsweaver depends on it: an UPDATE is accepted only
// when dnsupdate is on, the zone's source list is set or the server-wide one
// admits the sender, and the signing key is listed for the zone; an add keeps a
// disabled twin; a delete removes the disabled rows of its RRset too (observed
// on PowerDNS 5.1.4).
//
// The fixture models an update from a non-loopback address, so by default it
// refuses every update until the zone has a source list, as PowerDNS does.
type fakePDNS struct {
	t    *testing.T
	mu   sync.Mutex
	zone string // absolute, "example.com."

	rows []fakeRow
	keys map[string]string // key name with trailing dot -> base64 secret
	meta map[string][]string

	// Switches the tests flip.
	dnsupdateSetting string // value the config endpoint reports; "" hides the endpoint
	updatesEnabled   bool   // false: UPDATE is answered NOTIMP
	apiForbidden     bool   // key and metadata writes answer 403
	apiKeyReadable   bool   // false: a key GET answers 403
	notAuthoritative bool   // true: UPDATE is answered NOTAUTH, as for a zone this server does not serve
	allowFrom        string // value of the server-wide allow-dnsupdate-from
	allowFromHidden  bool   // true: the config endpoint does not list allow-dnsupdate-from
	serverAdmits     bool   // true: the server-wide list admits the sender
	// echoPath makes a request whose path ends with it fail with an answer that
	// repeats the API key and the request body.
	echoPath string

	// Observations.
	httpWrites   []string // method and path of every HTTP call that changes state
	updateCalls  int      // UPDATE messages received, including no-ops
	updateWrites int      // UPDATE messages that changed the store
	keyCreations int

	httpURL string
	dnsAddr string
}

type fakeRow struct {
	rr       dns.RR
	disabled bool
}

func newFakePDNS(t *testing.T) *fakePDNS { return newFakePDNSZone(t, "example.com.") }

// newFakePDNSZone starts the fixture for one zone, written absolute.
func newFakePDNSZone(t *testing.T, zone string) *fakePDNS {
	t.Helper()
	f := &fakePDNS{
		t: t, zone: zone,
		keys: map[string]string{}, meta: map[string][]string{},
		dnsupdateSetting: "yes", updatesEnabled: true, apiKeyReadable: true,
		allowFrom: "127.0.0.0/8,::1",
	}
	api := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(api.Close)
	f.httpURL = api.URL

	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{
		Listener: listener, Net: "tcp", TsigProvider: fakeTSIG{f},
		MsgAcceptFunc:     func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		NotifyStartedFunc: func() { close(ready) },
		Handler:           dns.HandlerFunc(f.serveDNS),
	}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("fake PowerDNS did not start")
	}
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-done
	})
	f.dnsAddr = listener.Addr().String()
	return f
}

// config returns a provider configuration pointed at the fixture.
func (f *fakePDNS) config() *Config {
	return &Config{
		URL: f.httpURL, APIKey: "api-key", Zone: strings.TrimSuffix(f.zone, "."), ServerID: "localhost",
		TTL: 300, DNSUpdateServer: f.dnsAddr,
	}
}

func (f *fakePDNS) provider(t *testing.T, cfg *Config) *Provider {
	t.Helper()
	p, err := New("test-pdns", cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

// seed stores a record as an operator or an earlier dnsweaver release would
// have written it over the HTTP API. content is PowerDNS presentation text.
func (f *fakePDNS) seed(name, rtype string, ttl int, content string, disabled bool) {
	f.t.Helper()
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", name, ttl, rtype, content))
	if err != nil {
		f.t.Fatalf("seed %s %s %q: %v", name, rtype, content, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, fakeRow{rr: rr, disabled: disabled})
}

// enableUpdates stores the key and zone metadata that make updates acceptable,
// as an operator would with pdnsutil.
func (f *fakePDNS) enableUpdates(keyName, secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[keyName] = secret
	f.meta[metaTSIGAllowUpdate] = []string{keyName}
	f.meta[metaAllowUpdateFrom] = []string{"0.0.0.0/0"}
}

func (f *fakePDNS) newSecret() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		f.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// enabled returns the enabled values of one RRset, in store order.
func (f *fakePDNS) enabled(name, rtype string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, row := range f.rows {
		if !row.disabled && strings.EqualFold(row.rr.Header().Name, name) && dns.TypeToString[row.rr.Header().Rrtype] == rtype {
			out = append(out, rdata(row.rr))
		}
	}
	return out
}

// disabledRows counts the disabled rows of one RRset.
func (f *fakePDNS) disabledRows(name, rtype string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, row := range f.rows {
		if row.disabled && strings.EqualFold(row.rr.Header().Name, name) && dns.TypeToString[row.rr.Header().Rrtype] == rtype {
			n++
		}
	}
	return n
}

func (f *fakePDNS) writes() (http []string, updates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.httpWrites), f.updateWrites
}

// rdata is the PowerDNS presentation of a record's data.
func rdata(rr dns.RR) string {
	return strings.Join(strings.Split(rr.String(), "\t")[4:], "\t")
}

// --- HTTP API

func (f *fakePDNS) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-API-Key") != "api-key" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		f.httpWrites = append(f.httpWrites, r.Method+" "+r.URL.Path)
	}
	if f.echoPath != "" && strings.HasSuffix(r.URL.Path, f.echoPath) {
		body, _ := io.ReadAll(r.Body) // a short read only weakens the echo
		w.WriteHeader(http.StatusUnprocessableEntity)
		writeJSON(w, apiErrorBody{Error: "rejected key " + r.Header.Get("X-API-Key") + " body " + string(body)})
		return
	}
	const base = "/api/v1/servers"
	path := strings.TrimPrefix(r.URL.Path, base)
	switch {
	case r.URL.Path == base:
		writeJSON(w, []map[string]string{{"id": "localhost"}})
	case path == "/localhost/config":
		if f.dnsupdateSetting == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		settings := []map[string]string{{"name": "dnsupdate", "value": f.dnsupdateSetting}}
		if !f.allowFromHidden {
			settings = append(settings, map[string]string{"name": "allow-dnsupdate-from", "value": f.allowFrom})
		}
		writeJSON(w, settings)
	case path == "/localhost/tsigkeys":
		f.createKey(w, r)
	case strings.HasPrefix(path, "/localhost/tsigkeys/"):
		f.getKey(w, strings.TrimPrefix(path, "/localhost/tsigkeys/"))
	case strings.HasPrefix(path, "/localhost/zones/"+f.zone+"/metadata/"):
		f.serveMetadata(w, r, strings.TrimPrefix(path, "/localhost/zones/"+f.zone+"/metadata/"))
	case path == "/localhost/zones/"+f.zone:
		f.serveZone(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakePDNS) createKey(w http.ResponseWriter, r *http.Request) {
	if f.apiForbidden {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var in tsigKey
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	name := strings.TrimSuffix(in.Name, ".") + "."
	secret := in.Key
	if secret == "" {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw) // a fixture secret; a short read only weakens a test key
		secret = base64.StdEncoding.EncodeToString(raw)
	}
	f.keys[name] = secret
	f.keyCreations++
	writeJSON(w, tsigKey{Name: strings.TrimSuffix(name, "."), ID: name, Algorithm: in.Algorithm, Key: secret})
}

func (f *fakePDNS) getKey(w http.ResponseWriter, id string) {
	if !f.apiKeyReadable {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	name := strings.TrimSuffix(id, ".") + "."
	secret, ok := f.keys[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	writeJSON(w, tsigKey{Name: strings.TrimSuffix(name, "."), ID: name, Algorithm: "hmac-sha256", Key: secret})
}

func (f *fakePDNS) serveMetadata(w http.ResponseWriter, r *http.Request, kind string) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, metadataEntry{Kind: kind, Metadata: f.meta[kind]})
	case http.MethodPut:
		if f.apiForbidden {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var in metadataEntry
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		f.meta[kind] = in.Metadata
		writeJSON(w, in)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakePDNS) serveZone(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		// Record data is written by DNS UPDATE only. The call is logged and
		// leaves the store unchanged, so a test sees the attempt.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	wantName, wantType := r.URL.Query().Get("rrset_name"), r.URL.Query().Get("rrset_type")
	type key struct{ name, rtype string }
	var order []key
	sets := map[key]*rrset{}
	for _, row := range f.rows {
		h := row.rr.Header()
		k := key{strings.ToLower(h.Name), dns.TypeToString[h.Rrtype]}
		if (wantName != "" && !strings.EqualFold(wantName, h.Name)) || (wantType != "" && wantType != k.rtype) {
			continue
		}
		// PowerDNS 4.9.20 hides disabled rows on name-filtered reads, even
		// when a different member of the same set is still enabled.
		if wantName != "" && row.disabled {
			continue
		}
		if sets[k] == nil {
			sets[k] = &rrset{Name: h.Name, Type: k.rtype, TTL: int(h.Ttl)}
			order = append(order, k)
		}
		sets[k].Records = append(sets[k].Records, apiRecord{Content: rdata(row.rr), Disabled: row.disabled})
	}
	out := zoneResponse{Name: f.zone, RRsets: []rrset{}}
	for _, k := range order {
		out.RRsets = append(out.RRsets, *sets[k])
	}
	writeJSON(w, out)
}

// --- DNS

// fakeTSIG verifies and signs with the fixture's current keys, HMAC-SHA256 only.
type fakeTSIG struct{ f *fakePDNS }

func (p fakeTSIG) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	p.f.mu.Lock()
	secret, ok := p.f.keys[strings.ToLower(t.Hdr.Name)]
	p.f.mu.Unlock()
	if !ok {
		return nil, dns.ErrSecret
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, raw)
	h.Write(msg)
	return h.Sum(nil), nil
}

func (p fakeTSIG) Verify(msg []byte, t *dns.TSIG) error {
	sum, err := p.Generate(msg, t)
	if err != nil {
		return err
	}
	mac, err := hex.DecodeString(t.MAC)
	if err != nil {
		return err
	}
	if !hmac.Equal(sum, mac) {
		return dns.ErrSig
	}
	return nil
}

func (f *fakePDNS) serveDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := f.answer(w, request)
	if tsig := request.IsTsig(); tsig != nil && w.TsigStatus() == nil && reply.Rcode != dns.RcodeNotAuth {
		reply.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
	}
	// Signing the reply reads the key store, so the store's lock is not held here.
	_ = w.WriteMsg(reply)
}

func (f *fakePDNS) answer(w dns.ResponseWriter, request *dns.Msg) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := new(dns.Msg).SetReply(request)
	reply.Authoritative = true
	if request.Opcode == dns.OpcodeUpdate {
		f.updateCalls++
		reply.Rcode = f.applyUpdate(w, request)
	} else {
		for _, q := range request.Question {
			for _, row := range f.rows {
				h := row.rr.Header()
				if !row.disabled && strings.EqualFold(h.Name, q.Name) && h.Rrtype == q.Qtype {
					reply.Answer = append(reply.Answer, dns.Copy(row.rr))
				}
			}
			reply.Answer = append(reply.Answer, testutil.WildcardAnswer(f.live(), q)...)
		}
		if len(reply.Answer) == 0 {
			reply.Ns = []dns.RR{&dns.SOA{
				Hdr: dns.RR_Header{Name: f.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
				Ns:  "ns." + f.zone, Mbox: "hostmaster." + f.zone,
			}}
		}
	}
	return reply
}

func (f *fakePDNS) applyUpdate(w dns.ResponseWriter, request *dns.Msg) int {
	if !f.updatesEnabled {
		return dns.RcodeNotImplemented
	}
	if f.notAuthoritative {
		return dns.RcodeNotAuth
	}
	tsig := request.IsTsig()
	if tsig != nil && w.TsigStatus() != nil {
		// PowerDNS 5.1.4 answers REFUSED, not NOTAUTH, to a signature it cannot
		// verify (observed against the real server).
		return dns.RcodeRefused
	}
	if len(f.meta[metaAllowUpdateFrom]) == 0 && !f.serverAdmits {
		return dns.RcodeRefused
	}
	if allowed := f.meta[metaTSIGAllowUpdate]; len(allowed) > 0 {
		if tsig == nil || !slices.ContainsFunc(allowed, func(n string) bool { return strings.EqualFold(n, tsig.Hdr.Name) }) {
			return dns.RcodeRefused
		}
	}
	if rcode := f.prerequisites(request.Answer); rcode != dns.RcodeSuccess {
		return rcode
	}
	changed := false
	for _, rr := range request.Ns {
		h := rr.Header()
		switch h.Class {
		case dns.ClassANY:
			changed = f.removeRRset(h.Name, h.Rrtype) || changed
		case dns.ClassNONE:
			plain := dns.Copy(rr)
			plain.Header().Class = dns.ClassINET
			changed = f.removeMember(plain) || changed
		case dns.ClassINET:
			changed = f.addMember(rr) || changed
		}
	}
	if changed {
		f.updateWrites++
	}
	return dns.RcodeSuccess
}

// live returns every enabled record.
func (f *fakePDNS) live() []dns.RR {
	var records []dns.RR
	for _, row := range f.rows {
		if !row.disabled {
			records = append(records, row.rr)
		}
	}
	return records
}

func (f *fakePDNS) prerequisites(prerequisites []dns.RR) int {
	for _, pre := range prerequisites {
		h := pre.Header()
		if h.Class == dns.ClassANY && h.Rrtype == dns.TypeANY {
			if !slices.ContainsFunc(f.rows, func(row fakeRow) bool { return !row.disabled && strings.EqualFold(row.rr.Header().Name, h.Name) }) {
				return dns.RcodeNameError
			}
			continue
		}
		var current []dns.RR
		for _, row := range f.rows {
			if !row.disabled && strings.EqualFold(row.rr.Header().Name, h.Name) && row.rr.Header().Rrtype == h.Rrtype {
				current = append(current, row.rr)
			}
		}
		switch h.Class {
		case dns.ClassNONE:
			if len(current) != 0 {
				return dns.RcodeYXRrset
			}
		case dns.ClassINET:
			var expected []dns.RR
			for _, other := range prerequisites {
				if other.Header().Class == h.Class && strings.EqualFold(other.Header().Name, h.Name) && other.Header().Rrtype == h.Rrtype {
					expected = append(expected, other)
				}
			}
			if len(expected) != len(current) {
				return dns.RcodeNXRrset
			}
			for _, want := range expected {
				if !slices.ContainsFunc(current, func(rr dns.RR) bool { return dns.IsDuplicate(want, rr) }) {
					return dns.RcodeNXRrset
				}
			}
		case dns.ClassANY:
			if len(current) == 0 {
				return dns.RcodeNXRrset
			}
		}
	}
	return dns.RcodeSuccess
}

func (f *fakePDNS) removeRRset(name string, rtype uint16) bool {
	before := len(f.rows)
	f.rows = slices.DeleteFunc(f.rows, func(row fakeRow) bool {
		return strings.EqualFold(row.rr.Header().Name, name) && row.rr.Header().Rrtype == rtype
	})
	return len(f.rows) != before
}

// removeMember deletes one enabled member and, as PowerDNS does, the disabled
// rows of the same RRset with it.
func (f *fakePDNS) removeMember(target dns.RR) bool {
	h := target.Header()
	found := slices.ContainsFunc(f.rows, func(row fakeRow) bool {
		return !row.disabled && dns.IsDuplicate(row.rr, target)
	})
	if !found {
		return false
	}
	f.rows = slices.DeleteFunc(f.rows, func(row fakeRow) bool {
		if !strings.EqualFold(row.rr.Header().Name, h.Name) || row.rr.Header().Rrtype != h.Rrtype {
			return false
		}
		return row.disabled || dns.IsDuplicate(row.rr, target)
	})
	return true
}

// addMember adds a member beside a disabled twin and keeps the RRset's TTL
// uniform by rewriting it, as a DNS server must.
func (f *fakePDNS) addMember(rr dns.RR) bool {
	h := rr.Header()
	if slices.ContainsFunc(f.rows, func(row fakeRow) bool { return !row.disabled && dns.IsDuplicate(row.rr, rr) }) {
		return false
	}
	for i := range f.rows {
		if strings.EqualFold(f.rows[i].rr.Header().Name, h.Name) && f.rows[i].rr.Header().Rrtype == h.Rrtype {
			f.rows[i].rr.Header().Ttl = h.Ttl
		}
	}
	f.rows = append(f.rows, fakeRow{rr: dns.Copy(rr)})
	return true
}
