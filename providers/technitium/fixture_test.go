package technitium

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// fakeTechnitium stands in for a Technitium DNS Server 15.6: one record store
// seen through the HTTP API and through DNS, a TSIG key list, and a zone's
// dynamic-update settings. It follows the server where dnsweaver depends on it
// (all measured on 15.6.0):
//
//   - settings/set replaces the whole TSIG key list.
//   - Deny refuses every update, signed or not. Allow with security policies
//     refuses an unsigned update, and a signed one unless a row covers its key,
//     name and type. Allow with no rows accepts an unsigned update. A network
//     ACL mode refuses a client the ACL does not list.
//   - "*.zone" matches names below the zone at any depth, never the apex.
//   - An add beside a disabled twin enables the twin and rewrites its TTL; an
//     add rewrites the TTL of the whole RRset; a delete removes a disabled
//     record too.
//   - The API lists the "." target of an HTTPS record as an empty string.
type fakeTechnitium struct {
	t    *testing.T
	mu   sync.Mutex
	zone string // "example.com"

	rows []fakeRow

	// Server state the setup code reads and writes over HTTP.
	keys         []tsigKey
	mode         string
	acl          []string
	policies     []updatePolicy
	zoneType     string
	zoneDisabled bool
	zoneMissing  bool
	clusterInit  bool
	nodes        []clusterNode

	// Switches the tests flip.
	apiForbidden   bool // settings and options writes answer an API error
	notImplemented bool // UPDATE is answered NOTIMP
	recordsBody    string
	recordsStatus  int
	// breakKeyWrite makes the next settings/set drop the first key it is given,
	// as a concurrent writer replacing the list would.
	breakKeyWrite bool
	// echoKeyWrite makes settings/set fail with an answer that repeats the
	// request, as a server or proxy that reports what it rejected would.
	echoKeyWrite bool

	// Observations.
	httpWrites   []string // method and path of every HTTP call that changes state
	keySets      int
	settingsRead int // settings/get calls
	policySets   int
	updateWrites int // UPDATE messages that changed the store
	updates      []fakeUpdate

	httpURL string
	dnsAddr string
}

type fakeRow struct {
	rr       dns.RR
	disabled bool
}

// fakeUpdate records one UPDATE: the key that signed it and its outcome.
type fakeUpdate struct {
	key   string
	rcode int
}

const fakeToken = "test-token"

func newFakeTechnitium(t *testing.T) *fakeTechnitium {
	t.Helper()
	f := &fakeTechnitium{t: t, zone: "example.com", zoneType: "Primary", mode: updateModeDeny}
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
		t.Fatal("fake Technitium did not start")
	}
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-done
	})
	f.dnsAddr = listener.Addr().String()
	return f
}

// config returns a provider configuration pointed at the fixture.
func (f *fakeTechnitium) config() *Config {
	return &Config{
		URL: f.httpURL, Token: fakeToken, Zone: f.zone, TTL: 300,
		DNSUpdateServer: f.dnsAddr, AutoHTTPSRecords: true, AutoHTTPSALPN: "h2",
	}
}

func (f *fakeTechnitium) provider(t *testing.T, cfg *Config) *Provider {
	t.Helper()
	p, err := New("test-tech", cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func (f *fakeTechnitium) newSecret() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		f.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// addKey stores a TSIG key as an operator would.
func (f *fakeTechnitium) addKey(name, secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, tsigKey{Name: name, SharedSecret: secret, Algorithm: "hmac-sha256"})
}

// openUpdates sets the zone the way an operator who wants this key to update it
// would: Allow, and rows covering everything dnsweaver writes.
func (f *fakeTechnitium) openUpdates(keyName, secret string) {
	f.addKey(keyName, secret)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = updateModeAllow
	f.policies = append(f.policies,
		updatePolicy{KeyName: keyName, Domain: "*." + f.zone, AllowedTypes: slices.Clone(updateTypes)},
		updatePolicy{KeyName: keyName, Domain: f.zone, AllowedTypes: slices.Clone(apexTypes)})
}

// seed stores a record as an operator or an earlier dnsweaver release would
// have written it over the HTTP API. content is presentation text.
func (f *fakeTechnitium) seed(name, rtype string, ttl int, content string, disabled bool) {
	f.t.Helper()
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", name, ttl, rtype, content))
	if err != nil {
		f.t.Fatalf("seed %s %s %q: %v", name, rtype, content, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, fakeRow{rr: rr, disabled: disabled})
}

// enabled returns the enabled values of one RRset, in store order.
func (f *fakeTechnitium) enabled(name, rtype string) []string {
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

// ttlOf returns the TTL of the first enabled record of an RRset, or -1.
func (f *fakeTechnitium) ttlOf(name, rtype string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.rows {
		if !row.disabled && strings.EqualFold(row.rr.Header().Name, name) && dns.TypeToString[row.rr.Header().Rrtype] == rtype {
			return int(row.rr.Header().Ttl)
		}
	}
	return -1
}

func (f *fakeTechnitium) disabledRows(name, rtype string) int {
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

// writes reports the HTTP calls that changed state and the UPDATEs that changed data.
func (f *fakeTechnitium) writes() (http []string, updates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.httpWrites), f.updateWrites
}

// stateSnapshot is the whole observable state a failed check must not change.
func (f *fakeTechnitium) stateSnapshot() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []string
	for _, row := range f.rows {
		rows = append(rows, fmt.Sprintf("%s|%v", row.rr.String(), row.disabled))
	}
	keys, _ := json.Marshal(f.keys)
	policies, _ := json.Marshal(f.policies)
	return strings.Join(rows, "\n") + string(keys) + string(policies) + f.mode
}

// rdata is the presentation of a record's data.
func rdata(rr dns.RR) string {
	return strings.Join(strings.Split(rr.String(), "\t")[4:], "\t")
}

// --- HTTP API

func apiOK(w http.ResponseWriter, response any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "response": response})
}

func apiError(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "errorMessage": message})
}

func (f *fakeTechnitium) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Form.Get("token") != fakeToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/get") {
		f.httpWrites = append(f.httpWrites, r.Method+" "+r.URL.Path)
	}
	switch r.URL.Path {
	case "/api/user/session/get":
		apiOK(w, map[string]string{"username": "admin"})
	case "/api/settings/get":
		f.serveSettingsGet(w)
	case "/api/settings/set":
		f.serveSettingsSet(w, r)
	case "/api/zones/options/get":
		f.serveOptionsGet(w, r)
	case "/api/zones/options/set":
		f.serveOptionsSet(w, r)
	case "/api/zones/records/get":
		f.serveRecordsGet(w, r)
	default:
		// Every record write by API lands here: it is logged above, so a test
		// sees the attempt, and refused.
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeTechnitium) serveSettingsGet(w http.ResponseWriter) {
	f.settingsRead++
	keys := f.keys
	if len(keys) == 0 {
		keys = []tsigKey{}
	}
	out := map[string]any{"version": "15.6", "tsigKeys": keys, "clusterInitialized": f.clusterInit}
	if f.clusterInit {
		out["clusterNodes"] = f.nodes
	}
	apiOK(w, out)
}

func (f *fakeTechnitium) serveSettingsSet(w http.ResponseWriter, r *http.Request) {
	if f.apiForbidden {
		apiError(w, "Access was denied.")
		return
	}
	if f.echoKeyWrite {
		apiError(w, "rejected tsigKeys="+r.Form.Get("tsigKeys")+" token="+r.Form.Get("token"))
		return
	}
	var keys []tsigKey
	if raw := r.Form.Get("tsigKeys"); raw != "" {
		parts := strings.Split(raw, "|")
		if len(parts)%3 != 0 {
			apiError(w, "invalid TSIG key list")
			return
		}
		for i := 0; i < len(parts); i += 3 {
			keys = append(keys, tsigKey{Name: parts[i], SharedSecret: parts[i+1], Algorithm: parts[i+2]})
		}
	}
	if f.breakKeyWrite && len(keys) > 0 {
		keys = keys[1:]
		f.breakKeyWrite = false
	}
	f.keys = keys
	f.keySets++
	apiOK(w, map[string]any{})
}

func (f *fakeTechnitium) serveOptionsGet(w http.ResponseWriter, r *http.Request) {
	if f.zoneMissing || !strings.EqualFold(r.Form.Get("zone"), f.zone) {
		apiError(w, "No such zone was found: "+r.Form.Get("zone"))
		return
	}
	policies := f.policies
	if policies == nil {
		policies = []updatePolicy{}
	}
	acl := f.acl
	if acl == nil {
		acl = []string{}
	}
	apiOK(w, map[string]any{
		"name": f.zone, "type": f.zoneType, "disabled": f.zoneDisabled,
		"update": f.mode, "updateNetworkACL": acl, "updateSecurityPolicies": policies,
	})
}

func (f *fakeTechnitium) serveOptionsSet(w http.ResponseWriter, r *http.Request) {
	if f.apiForbidden {
		apiError(w, "Access was denied.")
		return
	}
	if mode := r.Form.Get("update"); mode != "" {
		f.mode = mode
	}
	if r.Form.Has("updateSecurityPolicies") {
		var policies []updatePolicy
		if raw := r.Form.Get("updateSecurityPolicies"); raw != "" {
			parts := strings.Split(raw, "|")
			if len(parts)%3 != 0 {
				apiError(w, "invalid security policies")
				return
			}
			for i := 0; i < len(parts); i += 3 {
				policies = append(policies, updatePolicy{KeyName: parts[i], Domain: parts[i+1], AllowedTypes: strings.Split(parts[i+2], ",")})
			}
		}
		f.policies = policies
	}
	f.policySets++
	apiOK(w, map[string]any{})
}

type fakeAPIRecord struct {
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	TTL      int            `json:"ttl"`
	Disabled bool           `json:"disabled"`
	RData    map[string]any `json:"rData"`
}

func (f *fakeTechnitium) serveRecordsGet(w http.ResponseWriter, r *http.Request) {
	if f.zoneMissing || !strings.EqualFold(r.Form.Get("zone"), f.zone) {
		apiError(w, "No such zone was found: "+r.Form.Get("zone"))
		return
	}
	if f.recordsBody != "" {
		w.WriteHeader(f.recordsStatus)
		_, _ = w.Write([]byte(f.recordsBody))
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(r.Form.Get("domain")), ".")
	listZone := r.Form.Get("listZone") == "true"
	records := []fakeAPIRecord{}
	for _, row := range f.rows {
		name := strings.TrimSuffix(strings.ToLower(row.rr.Header().Name), ".")
		if !listZone && name != domain {
			continue
		}
		if record, ok := toAPIRecord(row); ok {
			records = append(records, record)
		}
	}
	apiOK(w, map[string]any{
		"zone":    map[string]any{"name": f.zone, "type": f.zoneType, "disabled": f.zoneDisabled},
		"records": records,
	})
}

// toAPIRecord renders a stored record as 15.6 lists it.
func toAPIRecord(row fakeRow) (fakeAPIRecord, bool) {
	h := row.rr.Header()
	out := fakeAPIRecord{Name: strings.TrimSuffix(h.Name, "."), Type: dns.TypeToString[h.Rrtype], TTL: int(h.Ttl), Disabled: row.disabled}
	switch v := row.rr.(type) {
	case *dns.A:
		out.RData = map[string]any{"ipAddress": v.A.String()}
	case *dns.AAAA:
		out.RData = map[string]any{"ipAddress": v.AAAA.String()}
	case *dns.CNAME:
		out.RData = map[string]any{"cname": strings.TrimSuffix(v.Target, ".")}
	case *dns.TXT:
		out.RData = map[string]any{"text": txtText(v.Txt)}
	case *dns.SRV:
		out.RData = map[string]any{"priority": v.Priority, "weight": v.Weight, "port": v.Port, "target": strings.TrimSuffix(v.Target, ".")}
	case *dns.HTTPS:
		params := map[string]any{}
		for _, value := range v.Value {
			if alpn, ok := value.(*dns.SVCBAlpn); ok {
				params["alpn"] = alpn.Alpn
			} else {
				params[value.Key().String()] = value.String()
			}
		}
		target := strings.TrimSuffix(v.Target, ".")
		out.RData = map[string]any{"svcPriority": v.Priority, "svcTargetName": target, "svcParams": params}
	default:
		return out, false
	}
	return out, true
}

// --- DNS

// fakeTSIG verifies and signs with the fixture's current keys, HMAC-SHA256 only.
type fakeTSIG struct{ f *fakeTechnitium }

func (p fakeTSIG) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	p.f.mu.Lock()
	var secret string
	found := false
	for _, key := range p.f.keys {
		if strings.EqualFold(key.Name+".", t.Hdr.Name) {
			secret, found = key.SharedSecret, true
		}
	}
	p.f.mu.Unlock()
	if !found {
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

func (f *fakeTechnitium) serveDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := f.answer(w, request)
	if tsig := request.IsTsig(); tsig != nil && w.TsigStatus() == nil {
		reply.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
	}
	// Signing the reply reads the key list, so the store's lock is not held here.
	_ = w.WriteMsg(reply)
}

func (f *fakeTechnitium) answer(w dns.ResponseWriter, request *dns.Msg) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := new(dns.Msg).SetReply(request)
	reply.Authoritative = true
	if request.Opcode == dns.OpcodeUpdate {
		reply.Rcode = f.applyUpdate(w, request)
		return reply
	}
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
			Hdr: dns.RR_Header{Name: f.zone + ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns." + f.zone + ".", Mbox: "hostmaster." + f.zone + ".",
		}}
	}
	return reply
}

// policyAllows is how the fixture reads a security policy row.
func (f *fakeTechnitium) policyAllows(key, name string, rtype uint16) bool {
	key = strings.TrimSuffix(key, ".")
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	typeName := dns.TypeToString[rtype]
	for _, row := range f.policies {
		if !strings.EqualFold(row.KeyName, key) {
			continue
		}
		domain := strings.ToLower(row.Domain)
		matches := domain == name || (strings.HasPrefix(domain, "*.") && strings.HasSuffix(name, domain[1:]))
		if matches && slices.ContainsFunc(row.AllowedTypes, func(t string) bool { return strings.EqualFold(t, typeName) || strings.EqualFold(t, "ANY") }) {
			return true
		}
	}
	return false
}

func (f *fakeTechnitium) applyUpdate(w dns.ResponseWriter, request *dns.Msg) int {
	tsig := request.IsTsig()
	key := ""
	if tsig != nil {
		key = strings.TrimSuffix(strings.ToLower(tsig.Hdr.Name), ".")
	}
	rcode := f.decideUpdate(w, request, tsig)
	f.updates = append(f.updates, fakeUpdate{key: key, rcode: rcode})
	return rcode
}

func (f *fakeTechnitium) decideUpdate(w dns.ResponseWriter, request *dns.Msg, tsig *dns.TSIG) int {
	if f.notImplemented {
		return dns.RcodeNotImplemented
	}
	if tsig != nil && w.TsigStatus() != nil {
		// A wrong secret or an unknown key is a TSIG-level failure.
		return dns.RcodeNotAuth
	}
	if f.mode == updateModeDeny {
		return dns.RcodeRefused
	}
	if f.mode != updateModeAllow && !slices.Contains(f.acl, "127.0.0.1") && !slices.Contains(f.acl, "0.0.0.0/0") {
		return dns.RcodeRefused
	}
	if len(f.policies) > 0 {
		if tsig == nil {
			return dns.RcodeRefused
		}
		for _, rr := range request.Ns {
			h := rr.Header()
			if !f.policyAllows(tsig.Hdr.Name, h.Name, h.Rrtype) {
				return dns.RcodeRefused
			}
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
func (f *fakeTechnitium) live() []dns.RR {
	var records []dns.RR
	for _, row := range f.rows {
		if !row.disabled {
			records = append(records, row.rr)
		}
	}
	return records
}

func (f *fakeTechnitium) prerequisites(prerequisites []dns.RR) int {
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

func (f *fakeTechnitium) removeRRset(name string, rtype uint16) bool {
	before := len(f.rows)
	f.rows = slices.DeleteFunc(f.rows, func(row fakeRow) bool {
		return strings.EqualFold(row.rr.Header().Name, name) && row.rr.Header().Rrtype == rtype
	})
	return len(f.rows) != before
}

// removeMember deletes one exact record, enabled or disabled.
func (f *fakeTechnitium) removeMember(target dns.RR) bool {
	before := len(f.rows)
	f.rows = slices.DeleteFunc(f.rows, func(row fakeRow) bool { return dns.IsDuplicate(row.rr, target) })
	return len(f.rows) != before
}

// addMember adds a member. A disabled twin is enabled in place, and the whole
// RRset takes the new TTL, as Technitium does.
func (f *fakeTechnitium) addMember(rr dns.RR) bool {
	h := rr.Header()
	changed, exists := false, false
	for i := range f.rows {
		row := &f.rows[i]
		if !strings.EqualFold(row.rr.Header().Name, h.Name) || row.rr.Header().Rrtype != h.Rrtype {
			continue
		}
		if row.rr.Header().Ttl != h.Ttl {
			row.rr.Header().Ttl = h.Ttl
			changed = true
		}
		if dns.IsDuplicate(row.rr, rr) {
			exists = true
			if row.disabled {
				row.disabled, changed = false, true
			}
		}
	}
	if exists {
		return changed
	}
	f.rows = append(f.rows, fakeRow{rr: dns.Copy(rr)})
	return true
}

// txtText returns the raw text of a TXT record's strings. The DNS library hands
// back strings in presentation form (a quote or backslash escaped, an unusual
// byte as \DDD), and Technitium's API lists the raw text.
func txtText(parts []string) string {
	var out strings.Builder
	for _, part := range parts {
		for i := 0; i < len(part); i++ {
			switch {
			case part[i] != '\\' || i+1 >= len(part):
				out.WriteByte(part[i])
			case i+3 < len(part) && part[i+1] >= '0' && part[i+1] <= '9':
				out.WriteByte((part[i+1]-'0')*100 + (part[i+2]-'0')*10 + (part[i+3] - '0'))
				i += 3
			default:
				out.WriteByte(part[i+1])
				i++
			}
		}
	}
	return out.String()
}
