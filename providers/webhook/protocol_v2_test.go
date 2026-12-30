package webhook_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

// seen is one request a receiver got.
type seen struct {
	method, path, instance, key string
}

// tap records every request before passing it on.
type tap struct {
	next http.Handler
	mu   sync.Mutex
	log  []seen
}

func (t *tap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	t.log = append(t.log, seen{
		method: r.Method, path: r.URL.Path,
		instance: r.Header.Get(webhook.HeaderInstance), key: r.Header.Get(webhook.HeaderIdempotencyKey),
	})
	t.mu.Unlock()
	t.next.ServeHTTP(w, r)
}

func (t *tap) requests() []seen {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]seen(nil), t.log...)
}

func (t *tap) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.log = nil
}

func serve(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return server
}

func newProvider(t *testing.T, url, instanceID string, retries int, opts ...webhook.ProviderOption) *webhook.Provider {
	t.Helper()
	p, err := webhook.New("hook", &webhook.Config{
		URL: url, Timeout: 2 * time.Second, Retries: retries, RetryDelay: time.Millisecond, InstanceID: instanceID,
	}, append([]webhook.ProviderOption{webhook.WithProviderLogger(slog.New(slog.DiscardHandler))}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func addressRecord(host, target string) provider.Record {
	return provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: target, TTL: 300}
}

func TestDryRunWebhookReadsWithoutProbingOrWriting(t *testing.T) {
	receiver := &tap{next: example.NewHandlerV2("", "")}
	server := serve(t, receiver)
	p, err := webhook.Factory()(provider.FactoryConfig{
		Name:           "hook",
		InstanceID:     "test-owner",
		DryRun:         true,
		ProviderConfig: map[string]string{"URL": server.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if pingErr := p.Ping(t.Context()); pingErr != nil {
			t.Fatalf("dry-run Ping: %v", pingErr)
		}
	}
	if _, listErr := p.List(t.Context()); listErr != nil {
		t.Fatalf("dry-run List: %v", listErr)
	}
	if _, ownedErr := p.(provider.OwnedMemberLister).ListOwnedMembers(t.Context()); ownedErr != nil {
		t.Fatalf("dry-run ListOwnedMembers: %v", ownedErr)
	}
	if p.(provider.InsertionCapability).CanConfirmInsertionFor(provider.RecordTypeA) {
		t.Error("dry run reported successful insertion qualification")
	}
	record := addressRecord("app.example.com", "192.0.2.1")
	writes := map[string]error{
		"create": p.Create(t.Context(), record),
		"delete": p.Delete(t.Context(), record),
		"update": p.(provider.Updater).Update(t.Context(), record, addressRecord(record.Hostname, "192.0.2.2")),
	}
	for name, writeErr := range writes {
		if writeErr == nil || !strings.Contains(writeErr.Error(), "dry-run mode") {
			t.Errorf("dry-run %s returned %v, want an error", name, writeErr)
		}
	}
	got := receiver.requests()
	want := []seen{
		{method: http.MethodGet, path: "/ping"},
		{method: http.MethodGet, path: "/capabilities"},
		{method: http.MethodGet, path: "/ping"},
		{method: http.MethodGet, path: "/list"},
		{method: http.MethodGet, path: "/owned", instance: "test-owner"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("expected only inventory, readiness and negotiation requests, got %+v", got)
	}
}

var allTypes = []provider.RecordType{
	provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT,
}

func TestProtocol1WarnsOnceAboutHeldRecords(t *testing.T) {
	server := serve(t, example.NewHandler("", ""))
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p := newProvider(t, server.URL, "inst", 0, webhook.WithProviderLogger(logger))
	for range 2 {
		if err := p.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	got := logs.String()
	if strings.Count(got, "holds new data records") != 1 || !strings.Contains(got, "provider=hook") ||
		!strings.Contains(got, "retains orphaned records and their exact ownership markers even when orphan cleanup is enabled") ||
		!strings.Contains(got, "Records for removed workloads can become stale") ||
		!strings.Contains(got, "Upgrade the receiver to protocol 2 and restart dnsweaver to resume creation and cleanup") {
		t.Fatalf("want one actionable protocol 1 warning for hook, got %q", got)
	}
}

func TestHandshakeProtocol1ReceiverKeepsThe3xContract(t *testing.T) {
	receiver := &tap{next: example.NewHandler("", "")}
	server := serve(t, receiver)
	p := newProvider(t, server.URL, "inst", 0)

	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("Ping against a protocol 1 receiver: %v", err)
	}
	for _, typ := range allTypes {
		if p.CanConfirmInsertionFor(typ) || p.InsertionProvenanceFor(typ) != provider.ProvenanceNone {
			t.Errorf("%s: a protocol 1 receiver confirms insertion or declares %s provenance", typ, p.InsertionProvenanceFor(typ))
		}
	}

	record := addressRecord("app.example.com", "192.0.2.10")
	if created, err := p.CreateWithOutcome(t.Context(), record); err != nil || !created {
		t.Fatalf("first create = %v, %v; want true (HTTP 201)", created, err)
	}
	if created, err := p.CreateWithOutcome(t.Context(), record); err != nil || created {
		t.Fatalf("repeated create = %v, %v; want false, no error (HTTP 204)", created, err)
	}
	updated := addressRecord(record.Hostname, "192.0.2.11")
	if err := p.Update(t.Context(), record, updated); err != nil {
		t.Fatalf("update against a protocol 1 receiver: %v", err)
	}
	if err := p.Delete(t.Context(), updated); err != nil {
		t.Fatalf("delete against a protocol 1 receiver: %v", err)
	}
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 0 {
		t.Fatalf("ListOwnedMembers = %v, %v; want none", owned, err)
	}
	for _, s := range receiver.requests() {
		if s.instance != "" || s.key != "" || s.path == "/owned" {
			t.Errorf("protocol 1 request %s %s carries protocol 2 detail (instance %q, key %q)", s.method, s.path, s.instance, s.key)
		}
	}
}

func TestHandshakeReadsWhatTheReceiverDeclares(t *testing.T) {
	capabilityAnswer := func(status int, body string) http.Handler {
		base := example.NewHandler("", "")
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/capabilities" {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
				return
			}
			base.ServeHTTP(w, r)
		})
	}
	tests := []struct {
		name       string
		handler    http.Handler
		wantRow    bool
		wantPingOK bool
	}{
		{"protocol 2 with insertion provenance", example.NewHandlerV2("", ""), true, true},
		{"protocol 2 without the capability", capabilityAnswer(200, `{"protocol":2,"capabilities":[]}`), false, true},
		{"protocol 3", capabilityAnswer(200, `{"protocol":3,"capabilities":["insertion-provenance"]}`), false, true},
		{"a catch-all page that is not a declaration", capabilityAnswer(200, `<html>hello</html>`), false, true},
		{"a JSON answer that names no protocol", capabilityAnswer(200, `{"status":"ok"}`), false, true},
		{"405 from a receiver with no such route", capabilityAnswer(405, ``), false, true},
		{"a refused handshake is unknown, not protocol 1", capabilityAnswer(403, `{"error":"no"}`), false, false},
		{"a failing receiver is unknown, not protocol 1", capabilityAnswer(500, ``), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t, serve(t, tt.handler).URL, "inst", 0)
			err := p.Ping(t.Context())
			if (err == nil) != tt.wantPingOK {
				t.Fatalf("Ping = %v, want success %v", err, tt.wantPingOK)
			}
			for _, typ := range allTypes {
				got := p.InsertionProvenanceFor(typ)
				if tt.wantRow && (got != provider.ProvenanceRow || !p.CanConfirmInsertionFor(typ)) {
					t.Errorf("%s: provenance %s, want row", typ, got)
				}
				if !tt.wantRow && (got != provider.ProvenanceNone || p.CanConfirmInsertionFor(typ)) {
					t.Errorf("%s: provenance %s, want none", typ, got)
				}
			}
		})
	}
}

func TestProvenanceIsNoneBeforeTheHandshake(t *testing.T) {
	p := newProvider(t, serve(t, example.NewHandlerV2("", "")).URL, "inst", 0)
	if p.CanConfirmInsertionFor(provider.RecordTypeA) || p.InsertionProvenanceFor(provider.RecordTypeA) != provider.ProvenanceNone {
		t.Fatal("a provider that has not asked the receiver declares provenance")
	}
}

func TestStartupProbeLeavesNothingBehind(t *testing.T) {
	server := serve(t, example.NewHandlerV2("", ""))
	p := newProvider(t, server.URL, "inst", 0)
	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	all, err := p.List(t.Context())
	if err != nil || len(all) != 0 {
		t.Fatalf("receiver holds %v (%v) after the probe; want nothing", all, err)
	}
}

func TestStartupProbeClearsARecordAnEarlierProbeLeft(t *testing.T) {
	handler := example.NewHandlerV2("", "")
	server := serve(t, handler)
	leftover := `{"hostname":"` + webhook.DefaultProbeName + `","type":"A","value":"192.0.2.1","ttl":60}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/create", strings.NewReader(leftover))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(webhook.HeaderInstance, "inst")
	req.Header.Set(webhook.HeaderIdempotencyKey, t.Name())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seeding the leftover answered %d", resp.StatusCode)
	}

	p := newProvider(t, server.URL, "inst", 0)
	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("Ping with a leftover probe record: %v", err)
	}
}

// freshConnections sends each request on a new connection. Go otherwise repeats
// a request whose kept-alive connection was closed, which would hide a lost
// reply from the code under test.
func freshConnections() webhook.ProviderOption {
	return webhook.WithProviderHTTPClient(&http.Client{Transport: &http.Transport{DisableKeepAlives: true}})
}

// dropFirstReply passes the first create to the receiver, so it applies, and
// then closes the connection without answering: the reply is lost.
func dropFirstReply(next http.Handler, armed *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/create" && armed.CompareAndSwap(true, false) {
			next.ServeHTTP(httptest.NewRecorder(), r)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestCreateAfterALostReplyResolvesWithoutAnOperator(t *testing.T) {
	record := addressRecord("app.example.com", "192.0.2.10")

	t.Run("retry within the call", func(t *testing.T) {
		receiver := &tap{next: example.NewHandlerV2("", "")}
		var armed atomic.Bool
		server := serve(t, dropFirstReply(receiver, &armed))
		p := newProvider(t, server.URL, "inst", 2, freshConnections())
		if err := p.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		receiver.reset()
		armed.Store(true)

		inserted, err := p.CreateWithOutcome(t.Context(), record)
		if err != nil || !inserted {
			t.Fatalf("CreateWithOutcome after a lost reply = %v, %v; want true, no error", inserted, err)
		}
		var keys []string
		for _, s := range receiver.requests() {
			if s.method == http.MethodPost && s.path == "/create" {
				keys = append(keys, s.key)
			}
		}
		if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
			t.Fatalf("create attempts carried keys %q; want two attempts with one key", keys)
		}
		owned, err := p.ListOwnedMembers(t.Context())
		if err != nil || len(owned) != 1 {
			t.Fatalf("owned = %v, %v; want the one member", owned, err)
		}
	})

	t.Run("repeated on a later cycle after a restart", func(t *testing.T) {
		receiver := &tap{next: example.NewHandlerV2("", "")}
		var armed atomic.Bool
		server := serve(t, dropFirstReply(receiver, &armed))
		first := newProvider(t, server.URL, "inst", 0, freshConnections())
		if err := first.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		armed.Store(true)
		if inserted, err := first.CreateWithOutcome(t.Context(), record); err == nil || inserted {
			t.Fatalf("create with a lost reply and no retries = %v, %v; want an error", inserted, err)
		}

		// A new process asks again. The key is a function of the write, so it
		// meets the same key and is told it already inserted the member.
		second := newProvider(t, server.URL, "inst", 0)
		if err := second.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		inserted, err := second.CreateWithOutcome(t.Context(), record)
		if err != nil || !inserted {
			t.Fatalf("repeat after restart = %v, %v; want true, no error", inserted, err)
		}
	})

	t.Run("another instance does not inherit the insertion", func(t *testing.T) {
		server := serve(t, example.NewHandlerV2("", ""))
		first := newProvider(t, server.URL, "one", 0)
		other := newProvider(t, server.URL, "two", 0)
		for _, p := range []*webhook.Provider{first, other} {
			if err := p.Ping(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if inserted, err := first.CreateWithOutcome(t.Context(), record); err != nil || !inserted {
			t.Fatalf("first create = %v, %v", inserted, err)
		}
		inserted, err := other.CreateWithOutcome(t.Context(), record)
		if inserted || !errors.Is(err, provider.ErrConflict) {
			t.Fatalf("create of another instance's member = %v, %v; want false and ErrConflict", inserted, err)
		}
	})
}

// scriptedCreate answers every create after the probe with a fixed status.
func scriptedCreate(next http.Handler, status *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s := int(status.Load()); s != 0 && r.Method == http.MethodPost && r.URL.Path == "/create" {
			w.WriteHeader(s)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestProtocol2CreateStatusMeaning(t *testing.T) {
	tests := []struct {
		status       int
		wantInserted bool
		wantConflict bool
		wantFail     bool
	}{
		{status: http.StatusCreated, wantInserted: true},
		{status: http.StatusOK, wantInserted: true},
		{status: http.StatusConflict, wantConflict: true},
		{status: http.StatusNoContent, wantConflict: true},
		{status: http.StatusAccepted, wantFail: true},
		{status: http.StatusInternalServerError, wantFail: true},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			var status atomic.Int32
			server := serve(t, scriptedCreate(example.NewHandlerV2("", ""), &status))
			p := newProvider(t, server.URL, "inst", 0)
			if err := p.Ping(t.Context()); err != nil {
				t.Fatal(err)
			}
			status.Store(int32(tt.status))
			record := addressRecord("app.example.com", "192.0.2.10")

			inserted, err := p.CreateWithOutcome(t.Context(), record)
			if inserted != tt.wantInserted || errors.Is(err, provider.ErrConflict) != tt.wantConflict || (err != nil && !tt.wantConflict) != tt.wantFail {
				t.Errorf("CreateWithOutcome = %v, %v; want inserted %v, conflict %v, failure %v", inserted, err, tt.wantInserted, tt.wantConflict, tt.wantFail)
			}
			// A plain create keeps the 3.x meaning: a member that exists is a success.
			err = p.Create(t.Context(), record)
			if (err != nil) != tt.wantFail {
				t.Errorf("Create = %v, want failure %v", err, tt.wantFail)
			}
		})
	}
}

func TestOwnedListingNamesOnlyWhatThisInstanceCreated(t *testing.T) {
	server := serve(t, example.NewHandlerV2("", ""))
	ours := newProvider(t, server.URL, "ours", 0)
	theirs := newProvider(t, server.URL, "theirs", 0)
	for _, p := range []*webhook.Provider{ours, theirs} {
		if err := p.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	a1 := addressRecord("a1.example.com", "192.0.2.1")
	a2 := addressRecord("a2.example.com", "192.0.2.2")
	b1 := addressRecord("b1.example.com", "192.0.2.3")
	srv := provider.Record{
		Hostname: "_svc._tcp.example.com", Type: provider.RecordTypeSRV, Target: "a1.example.com", TTL: 300,
		SRV: &provider.SRVData{Priority: 1, Weight: 2, Port: 3},
	}
	for _, c := range []struct {
		p *webhook.Provider
		r provider.Record
	}{{ours, a1}, {ours, a2}, {ours, srv}, {theirs, b1}} {
		if inserted, err := c.p.CreateWithOutcome(t.Context(), c.r); err != nil || !inserted {
			t.Fatalf("create %s = %v, %v", c.r.Hostname, inserted, err)
		}
	}

	assertOwned := func(p *webhook.Provider, want ...provider.Record) {
		t.Helper()
		got, err := p.ListOwnedMembers(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("owned = %v, want %v", got, want)
		}
		for _, w := range want {
			found := false
			for _, g := range got {
				found = found || (g.Hostname == w.Hostname && provider.SameRecordMember(g, w))
			}
			if !found {
				t.Errorf("owned list lacks %s %s", w.Type, w.Hostname)
			}
		}
	}
	assertOwned(ours, a1, a2, srv)
	assertOwned(theirs, b1)

	// A restarted process has no memory and reads the same list.
	restarted := newProvider(t, server.URL, "ours", 0)
	if err := restarted.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertOwned(restarted, a1, a2, srv)

	// The other instance's member is neither ours to delete nor to update.
	if err := ours.Delete(t.Context(), b1); err == nil {
		t.Error("deleting another instance's member succeeded")
	}
	if err := ours.Update(t.Context(), b1, addressRecord("b1.example.com", "192.0.2.99")); err == nil {
		t.Error("updating another instance's member succeeded")
	}
	assertOwned(theirs, b1)

	// Updating our own keeps it ours.
	moved := addressRecord("a1.example.com", "192.0.2.77")
	if err := ours.Update(t.Context(), a1, moved); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := ours.Delete(t.Context(), a2); err != nil {
		t.Fatalf("delete: %v", err)
	}
	assertOwned(ours, moved, srv)
}

// swapReceiver lets a test change what answers between pings.
type swapReceiver struct{ current atomic.Pointer[http.Handler] }

func (s *swapReceiver) set(h http.Handler) { s.current.Store(&h) }

func (s *swapReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*s.current.Load()).ServeHTTP(w, r)
}

// rewriteStatus runs the receiver and changes the status of selected answers.
func rewriteStatus(next http.Handler, change func(r *http.Request, body string, status int) int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(change(r, string(body), rec.Code))
		_, _ = w.Write(rec.Body.Bytes())
	})
}

// forgetsKeys answers a repeated create 201, as a receiver that does not
// remember its keys would.
func forgetsKeys() http.Handler {
	return rewriteStatus(example.NewHandlerV2("", ""), func(r *http.Request, _ string, status int) int {
		if r.Method == http.MethodPost && r.URL.Path == "/create" && status == http.StatusOK {
			return http.StatusCreated
		}
		return status
	})
}

func TestFailedProbeHoldsWritesUntilTheReceiverPasses(t *testing.T) {
	var swap swapReceiver
	receiver := &tap{next: &swap}
	swap.set(forgetsKeys())
	server := serve(t, receiver)
	p := newProvider(t, server.URL, "inst", 0)

	err := p.Ping(t.Context())
	if err == nil {
		t.Fatal("Ping passed a receiver that does not remember its keys")
	}
	var probeErr *webhook.ProbeError
	if !errors.As(err, &probeErr) || !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Fatalf("Ping error = %v; want a ProbeError that reads as a hold", err)
	}
	for _, want := range []string{"replay", "answered 201, want 200", "holds workload writes", "reserved probe name", "dnsweaver webhook conformance"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Ping error lacks %q: %v", want, err)
		}
	}
	if p.CanConfirmInsertionFor(provider.RecordTypeA) || p.InsertionProvenanceFor(provider.RecordTypeA) != provider.ProvenanceNone {
		t.Error("a receiver that failed the probe declares provenance")
	}

	receiver.reset()
	record := addressRecord("app.example.com", "192.0.2.10")
	for name, write := range map[string]func() error{
		"create":       func() error { _, e := p.CreateWithOutcome(t.Context(), record); return e },
		"plain create": func() error { return p.Create(t.Context(), record) },
		"update":       func() error { return p.Update(t.Context(), record, addressRecord("app.example.com", "192.0.2.11")) },
		"delete":       func() error { return p.Delete(t.Context(), record) },
		"owned list":   func() error { _, e := p.ListOwnedMembers(t.Context()); return e },
	} {
		if err := write(); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Errorf("%s while held = %v; want a hold", name, err)
		}
	}
	if sent := receiver.requests(); len(sent) != 0 {
		t.Errorf("a held provider sent %d requests: %v", len(sent), sent)
	}

	// The receiver is fixed; the next ping probes again and releases the writes.
	swap.set(example.NewHandlerV2("", ""))
	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("Ping after the receiver was fixed: %v", err)
	}
	if inserted, err := p.CreateWithOutcome(t.Context(), record); err != nil || !inserted {
		t.Fatalf("create after the probe passed = %v, %v", inserted, err)
	}
}

func TestWritesCarryTheInstanceAndAStableKey(t *testing.T) {
	receiver := &tap{next: example.NewHandlerV2("", "")}
	server := serve(t, receiver)
	p := newProvider(t, server.URL, "inst-7", 0)
	if err := p.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	receiver.reset()
	record := addressRecord("app.example.com", "192.0.2.10")
	other := addressRecord("app.example.com", "192.0.2.11")
	_, _ = p.CreateWithOutcome(t.Context(), record)
	_, _ = p.CreateWithOutcome(t.Context(), record)
	_, _ = p.CreateWithOutcome(t.Context(), other)
	_ = p.Delete(t.Context(), record)
	_, _ = p.ListOwnedMembers(t.Context())

	var keys []string
	for _, s := range receiver.requests() {
		if s.instance != "inst-7" {
			t.Errorf("%s %s carried instance %q, want inst-7", s.method, s.path, s.instance)
		}
		if s.method != http.MethodGet && s.key == "" {
			t.Errorf("%s %s carried no idempotency key", s.method, s.path)
		}
		if s.path == "/create" {
			keys = append(keys, s.key)
		}
	}
	if len(keys) != 3 || keys[0] != keys[1] || keys[0] == keys[2] {
		t.Errorf("create keys = %q; want the same key for the same member and another for a different member", keys)
	}
}

func TestHandshakeBodyShape(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/capabilities", nil)
	example.NewHandlerV2("", "").ServeHTTP(rec, req)
	var got webhook.Capabilities
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || !got.DeclaresInsertionProvenance() {
		t.Fatalf("reference receiver answered %d %s", rec.Code, rec.Body.String())
	}
}
