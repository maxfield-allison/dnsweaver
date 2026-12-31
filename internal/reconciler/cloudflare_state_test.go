package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/cloudflare"
	dnsweaversource "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
)

// =============================================================================
// Issue #170 against the real Cloudflare provider
//
// The Cloudflare provider is wired to an in-memory stand-in for the DNS
// records API so the reconciler, the provider's proxied resolution and its
// List/Update round trip are all exercised together. The fake applies the one
// Cloudflare rule that matters for churn: a proxied record is stored and
// listed with TTL 1 ("automatic"), whatever TTL was sent.
// =============================================================================

type fakeCFRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
}

type fakeCloudflareAPI struct {
	// quoteTXT stores TXT content the way Cloudflare does: content written
	// without quotes is saved as quoted character strings of at most 255
	// bytes each.
	quoteTXT bool
	// loseCreateReply stores data records but answers their create with a
	// gateway error.
	loseCreateReply bool

	mu          sync.Mutex
	nextID      int
	records     []fakeCFRecord
	patches     []fakeCFRecord // bodies of PATCH requests, in order
	posts       int
	batches     int
	deletes     int
	postTypes   []string
	deleteTypes []string
}

func (f *fakeCloudflareAPI) add(recordType, name, content string, ttl int, proxied bool) {
	f.insert(fakeCFRecord{Type: recordType, Name: name, Content: content, TTL: ttl, Proxied: proxied})
}

// insert stores a record unless an identical one exists, as Cloudflare does.
func (f *fakeCloudflareAPI) insert(record fakeCFRecord) (fakeCFRecord, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if record.Proxied {
		record.TTL = 1
	}
	if f.quoteTXT && record.Type == "TXT" && !strings.HasPrefix(record.Content, "\"") {
		record.Content = quoteTXTStrings(record.Content)
	}
	for _, existing := range f.records {
		if existing.Type == record.Type && existing.Name == record.Name && existing.Content == record.Content {
			return fakeCFRecord{}, false
		}
	}
	f.nextID++
	record.ID = "rec-" + strconv.Itoa(f.nextID)
	f.records = append(f.records, record)
	return record, true
}

func quoteTXTStrings(content string) string {
	var chunks []string
	for len(content) > 255 {
		chunks = append(chunks, strconv.Quote(content[:255]))
		content = content[255:]
	}
	return strings.Join(append(chunks, strconv.Quote(content)), " ")
}

func (f *fakeCloudflareAPI) find(recordType, name string) (fakeCFRecord, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.records {
		if r.Type == recordType && r.Name == name {
			return r, true
		}
	}
	return fakeCFRecord{}, false
}

func (f *fakeCloudflareAPI) addresses(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var addresses []string
	for _, r := range f.records {
		if r.Type == "A" && r.Name == name {
			addresses = append(addresses, r.Content)
		}
	}
	return addresses
}

func (f *fakeCloudflareAPI) patchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.patches)
}

func writeCFResult(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true, "errors": []any{}, "messages": []any{}, "result": result,
	})
}

func (f *fakeCloudflareAPI) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /zones/{zone}", func(w http.ResponseWriter, r *http.Request) {
		writeCFResult(w, map[string]string{"id": r.PathValue("zone"), "name": "example.com", "status": "active"})
	})

	mux.HandleFunc("GET /zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		defer f.mu.Unlock()
		out := make([]fakeCFRecord, 0)
		for _, rec := range f.records {
			if t := q.Get("type"); t != "" && rec.Type != t {
				continue
			}
			if n := q.Get("name"); n != "" && !strings.EqualFold(rec.Name, n) {
				continue
			}
			out = append(out, rec)
		}
		writeCFResult(w, out)
	})

	mux.HandleFunc("POST /zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var body fakeCFRecord
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.posts++
		f.postTypes = append(f.postTypes, body.Type)
		f.mu.Unlock()
		stored, inserted := f.insert(body)
		switch {
		case !inserted:
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false, "errors": []any{map[string]any{"code": 81058, "message": "An identical record already exists."}},
			})
		case f.loseCreateReply && body.Comment != "":
			w.WriteHeader(http.StatusBadGateway)
		default:
			writeCFResult(w, stored)
		}
	})

	mux.HandleFunc("POST /zones/{zone}/dns_records/batch", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Deletes, Patches, Posts []fakeCFRecord }
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.batches++
		for _, change := range body.Deletes {
			f.records = slices.DeleteFunc(f.records, func(rec fakeCFRecord) bool { return rec.ID == change.ID })
		}
		for _, change := range body.Patches {
			for i := range f.records {
				if f.records[i].ID == change.ID && change.Comment != "" {
					f.records[i].Comment = change.Comment
				}
			}
		}
		f.mu.Unlock()
		posts := []fakeCFRecord{}
		for _, change := range body.Posts {
			stored, _ := f.insert(change)
			posts = append(posts, stored)
		}
		if f.loseCreateReply {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		writeCFResult(w, map[string]any{"deletes": body.Deletes, "posts": posts})
	})

	mux.HandleFunc("PATCH /zones/{zone}/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body fakeCFRecord
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.patches = append(f.patches, body)
		id := r.PathValue("id")
		for i := range f.records {
			if f.records[i].ID != id {
				continue
			}
			f.records[i].Content = body.Content
			f.records[i].Proxied = body.Proxied
			f.records[i].TTL = body.TTL
			if body.Proxied {
				f.records[i].TTL = 1
			}
			writeCFResult(w, f.records[i])
			return
		}
		w.WriteHeader(http.StatusNotFound)
		writeCFResult(w, nil)
	})

	mux.HandleFunc("DELETE /zones/{zone}/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.deletes++
		id := r.PathValue("id")
		kept := f.records[:0]
		for _, rec := range f.records {
			if rec.ID == id {
				f.deleteTypes = append(f.deleteTypes, rec.Type)
				continue
			}
			kept = append(kept, rec)
		}
		f.records = kept
		writeCFResult(w, map[string]string{"id": id})
	})

	return mux
}

func (f *fakeCloudflareAPI) mutationCount(method, recordType string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	types := f.postTypes
	if method == http.MethodDelete {
		types = f.deleteTypes
	}
	count := 0
	for _, current := range types {
		if current == recordType {
			count++
		}
	}
	return count
}

// rewriteTransport sends every request to base instead of the Cloudflare API,
// dropping the /client/v4 prefix the provider's client adds.
type rewriteTransport struct {
	base *url.URL
}

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = t.base.Scheme
	req.URL.Host = t.base.Host
	req.URL.Path = strings.TrimPrefix(req.URL.Path, "/client/v4")
	return http.DefaultTransport.RoundTrip(req)
}

// newCloudflareStateFixture returns a reconciler whose single instance is a real
// Cloudflare provider (PROXIED as given, TTL 300, A records at target) backed
// by the fake API, plus the workload lister feeding it.
func newCloudflareStateFixture(t *testing.T, api *fakeCloudflareAPI, proxiedDefault bool, target string) (*Reconciler, *testMockWorkloadLister) {
	t.Helper()
	return newCloudflareStorageFixture(t, api, proxiedDefault, target, "")
}

// newCloudflareStorageFixture is newCloudflareStateFixture with the registry
// ownership storage mode set before the instance is created, as the binary
// configures it. An empty storage leaves the provider undecorated.
func newCloudflareStorageFixture(t *testing.T, api *fakeCloudflareAPI, proxiedDefault bool, target, storage string) (*Reconciler, *testMockWorkloadLister) {
	t.Helper()
	return newCloudflareInstanceFixture(t, api, proxiedDefault, target, storage, "")
}

// newCloudflareInstanceFixture is newCloudflareStorageFixture for a dnsweaver
// with the given instance ID.
func newCloudflareInstanceFixture(t *testing.T, api *fakeCloudflareAPI, proxiedDefault bool, target, storage, instanceID string) (*Reconciler, *testMockWorkloadLister) {
	t.Helper()
	return newCloudflareFixture(t, api, target, storage, &cloudflare.Config{Proxied: proxiedDefault, InstanceID: instanceID})
}

// newCloudflareFixture runs settings against the fake zone. The caller sets the
// proxy default, the instance ID and where ownership is kept.
func newCloudflareFixture(t *testing.T, api *fakeCloudflareAPI, target, storage string, settings *cloudflare.Config) (*Reconciler, *testMockWorkloadLister) {
	t.Helper()
	instanceID := settings.InstanceID
	settings.Token, settings.ZoneID, settings.TTL = "test-token", "zone-123", 300

	server := httptest.NewServer(api.handler())
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	logger := quietLogger()
	cf, err := cloudflare.New("external",
		settings,
		cloudflare.WithProviderHTTPClient(&http.Client{Transport: rewriteTransport{base: base}}),
		cloudflare.WithProviderLogger(logger),
	)
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}

	providers := provider.NewRegistry(logger)
	providers.SetInstanceID(instanceID)
	if storage != "" {
		providers.SetOwnershipStorage(storage)
	}
	providers.RegisterFactory("cloudflare-fake", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return cf, nil
	})
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "external",
		TypeName:   "cloudflare-fake",
		RecordType: provider.RecordTypeA,
		Target:     target,
		TTL:        300,
		Domains:    []string{"*.example.com"},
	}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}

	sources := source.NewRegistry(logger)
	sources.Register(dnsweaversource.New(dnsweaversource.WithLogger(logger)))
	lister := newTestMockWorkloadLister(workload.PlatformDocker)

	config := DefaultConfig()
	config.InstanceID = instanceID
	r := New([]workload.Lister{lister}, sources, providers,
		WithConfig(config),
		WithLogger(logger),
	)
	return r, lister
}

func TestReconcile_CloudflareCreatesAndRetiresItsOwnRecord(t *testing.T) {
	const host, target, manual = "app.example.com", "203.0.113.10", "203.0.113.99"
	tests := []struct {
		name, storage, instanceID string
		wantBatches               int // one to publish and one to withdraw
	}{
		{name: "record and claim together", storage: "legacy", instanceID: "home", wantBatches: 2},
		{name: "no instance ID", storage: "legacy"},
		{name: "compact claims", storage: "compact", instanceID: "home"},
	}
	for _, tt := range tests {
		for _, loseReply := range []bool{false, true} {
			t.Run(tt.name+"/lost reply="+strconv.FormatBool(loseReply), func(t *testing.T) {
				api := &fakeCloudflareAPI{quoteTXT: true, loseCreateReply: loseReply}
				// A second address someone entered by hand at the same name.
				api.add("A", host, manual, 300, false)
				r, lister := newCloudflareInstanceFixture(t, api, true, target, tt.storage, tt.instanceID)
				lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})
				for cycle := 1; cycle <= 2; cycle++ {
					if _, err := r.Reconcile(t.Context()); err != nil {
						t.Fatalf("Reconcile %d: %v", cycle, err)
					}
				}
				if got := api.addresses(host); !slices.Equal(got, []string{manual, target}) {
					t.Fatalf("addresses after two cycles = %q, want the manual one and ours once", got)
				}

				// Ownership rests on the TXT claim, so it survives a restart and
				// an operator rewriting the comments.
				for i := range api.records {
					api.records[i].Comment = "edited in the dashboard"
				}
				lister.workloads = nil
				restarted := New(r.listers, r.sources, r.providers, WithConfig(r.config), WithLogger(quietLogger()))
				if _, err := restarted.Reconcile(t.Context()); err != nil {
					t.Fatalf("Reconcile after withdrawal: %v", err)
				}
				if got := api.addresses(host); !slices.Equal(got, []string{manual}) {
					t.Fatalf("addresses after withdrawal = %q, want only the manual one", got)
				}
				if got := api.txtContents(provider.OwnershipRecordName(host)); tt.storage == "legacy" && len(got) != 0 {
					t.Fatalf("claims left behind = %q", got)
				}
				if api.batches != tt.wantBatches {
					t.Fatalf("%d batches, want %d", api.batches, tt.wantBatches)
				}
			})
		}
	}
}

func TestReconcile_CloudflareProxiedLabelUpdatesExistingRecord(t *testing.T) {
	// The reporter's scenario from #170: PROXIED=true, records created
	// proxied, then dnsweaver.proxied=false added to the container.
	const target = "203.0.113.10"
	hosts := []string{"mail.example.com", "autodiscover.example.com"}

	api := &fakeCloudflareAPI{}
	for _, h := range hosts {
		api.add("A", h, target, 300, true)
		api.add("TXT", provider.OwnershipRecordName(h), provider.OwnershipValue, 300, false)
	}

	r, lister := newCloudflareStateFixture(t, api, true, target)
	lister.AddWorkload("mail", map[string]string{
		"dnsweaver.hostnames": strings.Join(hosts, ","),
		"dnsweaver.proxied":   "false",
	})

	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := len(result.Updated()); got != len(hosts) {
		t.Errorf("first pass: updated = %d, want %d", got, len(hosts))
	}
	if got := api.patchCount(); got != len(hosts) {
		t.Errorf("first pass: PATCH requests = %d, want %d", got, len(hosts))
	}
	for _, h := range hosts {
		rec, ok := api.find("A", h)
		if !ok {
			t.Fatalf("record for %s disappeared", h)
		}
		if rec.Proxied {
			t.Errorf("%s is still proxied after the label flip", h)
		}
		if rec.TTL != 300 {
			t.Errorf("%s TTL = %d after unproxying, want 300", h, rec.TTL)
		}
	}

	result, err = r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := len(result.Updated()); got != 0 {
		t.Errorf("second pass: updated = %d, want 0", got)
	}
	if got := api.patchCount(); got != len(hosts) {
		t.Errorf("second pass issued %d extra PATCH requests", got-len(hosts))
	}
	if got := api.mutationCount(http.MethodPost, "TXT"); got != len(hosts) {
		t.Errorf("ownership marker creates = %d, want %d for one-time legacy migration", got, len(hosts))
	}
	if got := api.mutationCount(http.MethodDelete, "TXT"); got != len(hosts) {
		t.Errorf("ownership marker deletes = %d, want %d for one-time legacy migration", got, len(hosts))
	}
	if got := api.mutationCount(http.MethodPost, "A"); got != 0 {
		t.Errorf("A record creates = %d, want 0", got)
	}
	if got := api.mutationCount(http.MethodDelete, "A"); got != 0 {
		t.Errorf("A record deletes = %d, want 0", got)
	}
}

func TestReconcile_CloudflareProxiedSteadyStateIsNotChurn(t *testing.T) {
	// A proxied record lists with TTL 1 while the instance is configured with
	// TTL 300. Matching proxied state must not produce a write, pass after pass.
	const target = "203.0.113.10"
	const host = "app.example.com"

	tests := []struct {
		name           string
		proxiedDefault bool
		recordProxied  bool
		labels         map[string]string
	}{
		{
			name:           "default true, record proxied, no label",
			proxiedDefault: true,
			recordProxied:  true,
			labels:         map[string]string{"dnsweaver.hostname": host},
		},
		{
			name:           "default true, record DNS-only, label false",
			proxiedDefault: true,
			recordProxied:  false,
			labels:         map[string]string{"dnsweaver.hostname": host, "dnsweaver.proxied": "false"},
		},
		{
			name:           "default false, record proxied, label true",
			proxiedDefault: false,
			recordProxied:  true,
			labels:         map[string]string{"dnsweaver.hostname": host, "dnsweaver.proxied": "true"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeCloudflareAPI{}
			api.add("A", host, target, 300, tt.recordProxied)
			var metadata map[string]string
			if proxied, ok := tt.labels["dnsweaver.proxied"]; ok {
				metadata = map[string]string{"proxied": proxied}
			}
			member := provider.Record{
				Hostname: host,
				Type:     provider.RecordTypeA,
				Target:   target,
				TTL:      300,
				Metadata: metadata,
			}
			marker := provider.MemberOwnershipRecord(host, 300, "", member, metadata)
			api.add("TXT", marker.Hostname, marker.Target, marker.TTL, false)

			r, lister := newCloudflareStateFixture(t, api, tt.proxiedDefault, target)
			lister.AddWorkload("app", tt.labels)

			for pass := 1; pass <= 2; pass++ {
				result, err := r.Reconcile(context.Background())
				if err != nil {
					t.Fatalf("pass %d: Reconcile: %v", pass, err)
				}
				if got := len(result.Updated()); got != 0 {
					t.Errorf("pass %d: updated = %d, want 0", pass, got)
				}
			}
			if got := api.patchCount(); got != 0 {
				t.Errorf("PATCH requests = %d, want 0", got)
			}
			if api.posts != 0 || api.deletes != 0 {
				t.Errorf("expected no creates or deletes, got %d POST and %d DELETE", api.posts, api.deletes)
			}
		})
	}
}

func TestReconcile_CloudflareProxiedDefaultFlipUpdatesExistingRecord(t *testing.T) {
	// Operator changes DNSWEAVER_EXTERNAL_PROXIED from true to false with no
	// per-record label: every existing proxied record is updated once.
	const target = "203.0.113.10"
	const host = "app.example.com"

	api := &fakeCloudflareAPI{}
	api.add("A", host, target, 300, true)
	api.add("TXT", provider.OwnershipRecordName(host), provider.OwnershipValue, 300, false)

	r, lister := newCloudflareStateFixture(t, api, false, target)
	lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})

	for pass, wantUpdates := 1, 1; pass <= 2; pass, wantUpdates = pass+1, 0 {
		result, err := r.Reconcile(context.Background())
		if err != nil {
			t.Fatalf("pass %d: Reconcile: %v", pass, err)
		}
		if got := len(result.Updated()); got != wantUpdates {
			t.Errorf("pass %d: updated = %d, want %d", pass, got, wantUpdates)
		}
	}
	if got := api.patchCount(); got != 1 {
		t.Errorf("PATCH requests = %d, want 1", got)
	}
	rec, _ := api.find("A", host)
	if rec.Proxied || rec.TTL != 300 {
		t.Errorf("record after default flip = proxied %v TTL %d, want DNS-only TTL 300", rec.Proxied, rec.TTL)
	}
}

func TestReconcile_CloudflareNonRoutableTargetIsNotChurn(t *testing.T) {
	// PROXIED=true with a private target: the provider demotes the record to
	// DNS-only on every write, and the comparison must apply the same rule or
	// it would request a proxied record each pass and never settle.
	const target = "10.0.0.5"
	const host = "app.example.com"

	api := &fakeCloudflareAPI{}
	api.add("A", host, target, 300, false)
	api.add("TXT", provider.OwnershipRecordName(host), provider.OwnershipValue, 300, false)

	r, lister := newCloudflareStateFixture(t, api, true, target)
	lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})

	for pass := 1; pass <= 2; pass++ {
		result, err := r.Reconcile(context.Background())
		if err != nil {
			t.Fatalf("pass %d: Reconcile: %v", pass, err)
		}
		if got := len(result.Updated()); got != 0 {
			t.Errorf("pass %d: updated = %d, want 0", pass, got)
		}
	}
	if got := api.patchCount(); got != 0 {
		t.Errorf("PATCH requests = %d, want 0", got)
	}
}

func (f *fakeCloudflareAPI) txtContents(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var contents []string
	for _, rec := range f.records {
		if rec.Type == "TXT" && strings.EqualFold(rec.Name, name) {
			contents = append(contents, rec.Content)
		}
	}
	return contents
}

func (f *fakeCloudflareAPI) txtWrites() int {
	return f.mutationCount(http.MethodPost, "TXT") + f.mutationCount(http.MethodDelete, "TXT") + f.patchCount()
}

func TestReconcile_CloudflareTXTDeclarationsConverge(t *testing.T) {
	long := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 400)
	tests := []struct {
		name     string
		declared string
		stored   string
	}{
		{"unquoted", "v=spf1 -all", `"v=spf1 -all"`},
		{"quoted", `"v=spf1 -all"`, `"v=spf1 -all"`},
		{"split strings", long, quoteTXTStrings(long)},
		{"quoted split strings", quoteTXTStrings(long), quoteTXTStrings(long)},
		{"quoted data containing quotes", `"\"hello\""`, `"\"hello\""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeCloudflareAPI{quoteTXT: true}
			r, lister := newCloudflareStateFixture(t, api, false, "203.0.113.10")
			lister.AddWorkload("mail", map[string]string{
				"dnsweaver.records.spf.hostname": "mail.example.com",
				"dnsweaver.records.spf.type":     "TXT",
				"dnsweaver.records.spf.target":   tt.declared,
			})

			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatalf("first Reconcile: %v", err)
			}
			if got := api.txtContents("mail.example.com"); len(got) != 1 || got[0] != tt.stored {
				t.Fatalf("stored TXT = %q, want [%q]", got, tt.stored)
			}
			writes := api.txtWrites()
			for cycle := 2; cycle <= 3; cycle++ {
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("Reconcile %d: %v", cycle, err)
				}
			}
			if got := api.txtWrites(); got != writes {
				t.Fatalf("converged TXT caused %d further writes", got-writes)
			}
		})
	}
}

func TestReconcile_CloudflareTXTKeepsOwnershipAcrossQuoting(t *testing.T) {
	// A record and marker written by an earlier release for a quoted
	// declaration stay owned when the declaration is quoted or not, and the
	// owned record is retired when the declaration goes away.
	for _, declared := range []string{`"v=spf1 -all"`, "v=spf1 -all"} {
		t.Run(declared, func(t *testing.T) {
			api := &fakeCloudflareAPI{quoteTXT: true}
			member := provider.Record{Hostname: "mail.example.com", Type: provider.RecordTypeTXT, Target: `"v=spf1 -all"`}
			api.add("TXT", member.Hostname, member.Target, 300, false)
			// Earlier releases recorded the declared spelling as the marker target.
			marker := provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil)
			api.add("TXT", marker.Hostname, marker.Target, 300, false)

			r, lister := newCloudflareStateFixture(t, api, false, "203.0.113.10")
			lister.AddWorkload("mail", map[string]string{
				"dnsweaver.records.spf.hostname": "mail.example.com",
				"dnsweaver.records.spf.type":     "TXT",
				"dnsweaver.records.spf.target":   declared,
			})
			// The first cycle may rewrite the marker to the declared spelling;
			// the data record itself is never recreated.
			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			if got := api.txtContents("mail.example.com"); len(got) != 1 {
				t.Fatalf("data TXT after adoption = %q, want the one existing record", got)
			}
			writes := api.txtWrites()
			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatalf("second Reconcile: %v", err)
			}
			if got := api.txtWrites(); got != writes {
				t.Fatalf("owned TXT caused %d further writes", got-writes)
			}

			lister.workloads = nil
			if _, err := r.Reconcile(context.Background()); err != nil {
				t.Fatalf("Reconcile after removal: %v", err)
			}
			if got := api.txtContents("mail.example.com"); len(got) != 0 {
				t.Fatalf("TXT after removing the declaration = %q, want none", got)
			}
		})
	}
}

func TestReconcile_CloudflareTXTKeepsQuotedDataDistinct(t *testing.T) {
	// The manual record's data is "hello" with its quotes; declaring plain
	// hello is a different value and must be published beside it.
	api := &fakeCloudflareAPI{quoteTXT: true}
	api.add("TXT", "mail.example.com", `"\"hello\""`, 300, false)
	r, lister := newCloudflareStateFixture(t, api, false, "203.0.113.10")
	lister.AddWorkload("mail", map[string]string{
		"dnsweaver.records.txt.hostname": "mail.example.com",
		"dnsweaver.records.txt.type":     "TXT",
		"dnsweaver.records.txt.target":   "hello",
	})

	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	got := api.txtContents("mail.example.com")
	if len(got) != 2 || !slices.Contains(got, `"\"hello\""`) || !slices.Contains(got, `"hello"`) {
		t.Fatalf("TXT records = %q, want the manual quoted data and the declared hello", got)
	}
	writes := api.txtWrites()
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if got := api.txtWrites(); got != writes {
		t.Fatalf("converged TXT caused %d further writes", got-writes)
	}

	lister.workloads = nil
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile after removal: %v", err)
	}
	if got := api.txtContents("mail.example.com"); len(got) != 1 || got[0] != `"\"hello\""` {
		t.Fatalf("TXT after withdrawing hello = %q, want only the manual record", got)
	}
}

func TestReconcile_CloudflareQuotedTXTDataOwnershipSurvivesRestart(t *testing.T) {
	// The marker is the only proof of ownership after a restart, so its target
	// must round-trip quoted data through Cloudflare's presentation text.
	api := &fakeCloudflareAPI{quoteTXT: true}
	r, lister := newCloudflareStateFixture(t, api, false, "203.0.113.10")
	lister.AddWorkload("app", map[string]string{
		"dnsweaver.records.txt.hostname": "mail.example.com",
		"dnsweaver.records.txt.type":     "TXT",
		"dnsweaver.records.txt.target":   `"\"hello\""`,
	})
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	lister.workloads = nil
	restarted := New(r.listers, r.sources, r.providers, WithConfig(DefaultConfig()), WithLogger(quietLogger()))
	if _, err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile after restart: %v", err)
	}
	if got := api.txtContents("mail.example.com"); len(got) != 0 {
		t.Fatalf("TXT after withdrawal across a restart = %q, want none", got)
	}
	if got := api.txtContents(provider.OwnershipRecordName("mail.example.com")); len(got) != 0 {
		t.Fatalf("markers left behind = %q", got)
	}
}

func TestReconcile_CloudflareQuotedTXTThroughOwnershipStorage(t *testing.T) {
	// The binary always sets an ownership storage mode, which decorates the
	// provider. Cloudflare's TXT conversion must survive the decorator: the
	// stored content is the declared presentation text, not a quoted copy.
	for _, storage := range []string{"legacy", "compact"} {
		for _, declared := range []string{`"v=spf1 -all"`, `"\"hello\""`, "v=spf1 -all"} {
			t.Run(storage+"/"+declared, func(t *testing.T) {
				api := &fakeCloudflareAPI{quoteTXT: true}
				r, lister := newCloudflareStorageFixture(t, api, false, "203.0.113.10", storage)
				lister.AddWorkload("app", map[string]string{
					"dnsweaver.records.txt.hostname": "mail.example.com",
					"dnsweaver.records.txt.type":     "TXT",
					"dnsweaver.records.txt.target":   declared,
				})
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("Reconcile: %v", err)
				}
				want := quoteTXTStrings(provider.TXTPayload(declared))
				if strings.HasPrefix(declared, `"`) {
					want = declared
				}
				if got := api.txtContents("mail.example.com"); len(got) != 1 || got[0] != want {
					t.Fatalf("stored TXT = %q, want [%q]", got, want)
				}
				writes := api.txtWrites()
				for cycle := 2; cycle <= 3; cycle++ {
					if _, err := r.Reconcile(context.Background()); err != nil {
						t.Fatalf("Reconcile %d: %v", cycle, err)
					}
				}
				if got := api.txtWrites(); got != writes {
					t.Fatalf("converged TXT caused %d further writes", got-writes)
				}
				lister.workloads = nil
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatalf("Reconcile after withdrawal: %v", err)
				}
				if got := api.txtContents("mail.example.com"); len(got) != 0 {
					t.Fatalf("TXT after withdrawal = %q, want none", got)
				}
			})
		}
	}
}

// verbatimTXT hides the Cloudflare provider's TXTPresentationText, which is
// how earlier releases saw it when they wrote compact ownership entries.
type verbatimTXT struct{ provider.Provider }

func TestReconcile_CloudflareCompactEntryFromEarlierReleaseKeepsOwnership(t *testing.T) {
	const host = "mail.example.com"
	api := &fakeCloudflareAPI{quoteTXT: true}
	api.add("TXT", host, `"v=spf1 -all"`, 300, false)

	// An earlier release published the claim for the quoted declaration as a
	// compact entry holding the declared spelling.
	server := httptest.NewServer(api.handler())
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	cf, err := cloudflare.New("external", &cloudflare.Config{Token: "test-token", ZoneID: "zone-123", TTL: 300},
		cloudflare.WithProviderHTTPClient(&http.Client{Transport: rewriteTransport{base: base}}),
		cloudflare.WithProviderLogger(quietLogger()))
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}
	earlier, err := provider.NewCompactOwnershipProvider(verbatimTXT{cf}, "", "example.com", quietLogger(), nil)
	if err != nil {
		t.Fatalf("NewCompactOwnershipProvider: %v", err)
	}
	member := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: `"v=spf1 -all"`}
	if err := earlier.Create(context.Background(), provider.MemberOwnershipRecord(host, 300, "", member, nil)); err != nil {
		t.Fatalf("publishing the earlier compact entry: %v", err)
	}

	seeded := api.mutationCount(http.MethodPost, "TXT")
	r, lister := newCloudflareStorageFixture(t, api, false, "203.0.113.10", "compact")
	lister.AddWorkload("app", map[string]string{
		"dnsweaver.records.txt.hostname": host,
		"dnsweaver.records.txt.type":     "TXT",
		"dnsweaver.records.txt.target":   member.Target,
	})
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile after upgrade: %v", err)
	}
	if posts := api.mutationCount(http.MethodPost, "TXT") - seeded; posts != 0 {
		t.Fatalf("upgrade wrote %d TXT records, want the earlier claim recognized as is", posts)
	}
	if got := api.txtContents(host); len(got) != 1 {
		t.Fatalf("data TXT after upgrade = %q, want the one existing record", got)
	}

	lister.workloads = nil
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile after withdrawal: %v", err)
	}
	if got := api.txtContents(host); len(got) != 0 {
		t.Fatalf("TXT after withdrawal = %q, want the owned record retired", got)
	}
}

func (f *fakeCloudflareAPI) setComment(recordType, name, content, comment string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.records {
		if r := &f.records[i]; r.Type == recordType && r.Name == name && r.Content == content {
			r.Comment = comment
		}
	}
}

func (f *fakeCloudflareAPI) count(recordType string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.records {
		if r.Type == recordType {
			n++
		}
	}
	return n
}

func reconcileOnce(t *testing.T, r *Reconciler) {
	t.Helper()
	result, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, action := range result.Actions {
		if action.Status == StatusFailed {
			t.Fatalf("failed action: %+v", action)
		}
	}
}

func TestReconcile_CloudflareCommentOwnershipUsesNoTXTRecords(t *testing.T) {
	const target, manual = "203.0.113.10", "203.0.113.99"
	api := &fakeCloudflareAPI{quoteTXT: true}
	settings := func() *cloudflare.Config {
		return &cloudflare.Config{InstanceID: "home", OwnershipMarker: cloudflare.OwnershipMarkerComment}
	}
	api.add("A", "app.example.com", manual, 300, false)
	r, lister := newCloudflareFixture(t, api, target, "legacy", settings())
	for _, name := range []string{"app", "released"} {
		lister.AddWorkload(name, map[string]string{"dnsweaver.hostname": name + ".example.com"})
	}
	reconcileOnce(t, r)
	reconcileOnce(t, r)
	if a, txt := api.count("A"), api.count("TXT"); a != 3 || txt != 0 {
		t.Fatalf("zone holds %d A and %d TXT records, want 3 and 0", a, txt)
	}

	// Someone clears one comment to take that record over, then dnsweaver
	// restarts with neither workload left.
	api.setComment("A", "released.example.com", target, "")
	restarted, _ := newCloudflareFixture(t, api, target, "legacy", settings())
	reconcileOnce(t, restarted)
	if got := api.addresses("app.example.com"); !slices.Equal(got, []string{manual}) {
		t.Fatalf("addresses after withdrawal = %q, want only the manual one", got)
	}
	if got := api.addresses("released.example.com"); !slices.Equal(got, []string{target}) {
		t.Fatalf("addresses of the released name = %q, want it left alone", got)
	}
}

func TestReconcile_CloudflareClearedCommentReleasesWithoutARestart(t *testing.T) {
	const host, target = "app.example.com", "203.0.113.10"
	for _, tt := range []struct {
		name           string
		adopt, removed bool
	}{
		{name: "workload present"},
		{name: "workload removed", removed: true},
		{name: "workload present with adoption", adopt: true},
		{name: "workload removed with adoption", adopt: true, removed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeCloudflareAPI{quoteTXT: true}
			r, lister := newCloudflareFixture(t, api, target, "legacy",
				&cloudflare.Config{InstanceID: "home", OwnershipMarker: cloudflare.OwnershipMarkerComment})
			r.config.AdoptExisting = tt.adopt
			lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})
			reconcileOnce(t, r)
			reconcileOnce(t, r) // lists the record with its owner comment

			api.setComment("A", host, target, "")
			if tt.removed {
				lister.workloads = nil
			}
			reconcileOnce(t, r)
			reconcileOnce(t, r)
			// The workload going away after the release changes nothing either.
			lister.workloads = nil
			reconcileOnce(t, r)

			record, found := api.find("A", host)
			if !found || record.Comment != "" {
				t.Fatalf("record = %+v, present %v; want it kept with no comment", record, found)
			}
			if patches, deletes, batches := api.patchCount(), api.deletes, api.batches; patches+deletes+batches != 0 {
				t.Fatalf("%d patches, %d deletes and %d batches after the release, want none", patches, deletes, batches)
			}
		})
	}
}

func TestReconcile_CloudflareCommentClearedBeforeTheNextListingReleases(t *testing.T) {
	// The mark goes out with the create, so a listing without it is somebody's choice.
	const host, target = "app.example.com", "203.0.113.10"
	api := &fakeCloudflareAPI{quoteTXT: true}
	r, lister := newCloudflareFixture(t, api, target, "legacy",
		&cloudflare.Config{InstanceID: "home", OwnershipMarker: cloudflare.OwnershipMarkerComment})
	lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})
	reconcileOnce(t, r)
	api.setComment("A", host, target, "")
	reconcileOnce(t, r)
	if record, found := api.find("A", host); !found || record.Comment != "" {
		t.Fatalf("record = %+v, present %v; want it kept with no comment", record, found)
	}
}

func TestReconcile_CloudflareLeavesARecordCreatedAgainBySomebodyElse(t *testing.T) {
	const host, target = "app.example.com", "203.0.113.10"
	for _, removed := range []bool{false, true} {
		t.Run(fmt.Sprintf("workload removed=%t", removed), func(t *testing.T) {
			api := &fakeCloudflareAPI{quoteTXT: true}
			r, lister := newCloudflareFixture(t, api, target, "legacy",
				&cloudflare.Config{InstanceID: "home", OwnershipMarker: cloudflare.OwnershipMarkerComment})
			lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})
			reconcileOnce(t, r)
			reconcileOnce(t, r) // lists the record with its owner comment

			api.mu.Lock()
			api.records = nil
			api.mu.Unlock()
			api.add("A", host, target, 300, false)
			if removed {
				lister.workloads = nil
			}
			reconcileOnce(t, r)
			lister.workloads = nil
			reconcileOnce(t, r)

			if record, found := api.find("A", host); !found || record.Comment != "" {
				t.Fatalf("record = %+v, present %v; want the other writer's record untouched", record, found)
			}
		})
	}
}

func TestReconcile_CloudflareOwnershipMovesBothWays(t *testing.T) {
	// Ownership goes from TXT to comments and back. Each restart also finds one
	// workload gone, so every mode has to act on proof the other one wrote.
	const target = "203.0.113.10"
	names := []string{"one", "two", "three"}
	api := &fakeCloudflareAPI{quoteTXT: true}
	run := func(marker string, workloads []string) {
		t.Helper()
		r, lister := newCloudflareFixture(t, api, target, "legacy", &cloudflare.Config{InstanceID: "home", OwnershipMarker: marker})
		for _, name := range workloads {
			lister.AddWorkload(name, map[string]string{"dnsweaver.hostname": name + ".example.com"})
		}
		reconcileOnce(t, r)
		reconcileOnce(t, r)
	}
	for step, tt := range []struct {
		marker  string
		wantTXT int
	}{
		{cloudflare.OwnershipMarkerTXT, 3},
		{cloudflare.OwnershipMarkerComment, 0},
		{cloudflare.OwnershipMarkerTXT, 1},
	} {
		run(tt.marker, names[step:])
		if a, txt := api.count("A"), api.count("TXT"); a != len(names)-step || txt != tt.wantTXT {
			t.Fatalf("step %d (%s): zone holds %d A and %d TXT records, want %d and %d", step, tt.marker, a, txt, len(names)-step, tt.wantTXT)
		}
	}
}

func TestReconcile_CloudflareCommentReplacesAHostnameClaim(t *testing.T) {
	// 3.0 wrote one marker for the whole hostname. It goes once the record it
	// covers carries the owner mark.
	const host, target = "app.example.com", "203.0.113.10"
	api := &fakeCloudflareAPI{quoteTXT: true}
	api.add("A", host, target, 300, false)
	api.add("TXT", provider.OwnershipRecordName(host), provider.OwnershipValue+",instance=home", 300, false)
	r, lister := newCloudflareFixture(t, api, target, "legacy",
		&cloudflare.Config{InstanceID: "home", OwnershipMarker: cloudflare.OwnershipMarkerComment})
	lister.AddWorkload("app", map[string]string{"dnsweaver.hostname": host})
	reconcileOnce(t, r)
	if txt := api.count("TXT"); txt != 0 {
		t.Fatalf("%d TXT records left, want none", txt)
	}
	lister.workloads = nil
	reconcileOnce(t, r)
	if got := api.addresses(host); len(got) != 0 {
		t.Fatalf("addresses after withdrawal = %q, want none", got)
	}
}

func TestReconcile_CloudflareOwnershipStaysPutInDockerAutoMode(t *testing.T) {
	// Docker auto mode cannot vouch for every claim in the zone, so a changed
	// setting holds the provider instead of moving ownership.
	const host, target = "app.example.com", "203.0.113.10"
	api := &fakeCloudflareAPI{quoteTXT: true}
	run := func(marker, scope string, workloads ...string) {
		t.Helper()
		r, lister := newCloudflareFixture(t, api, target, "legacy", &cloudflare.Config{InstanceID: "home", OwnershipMarker: marker})
		r.dockerScope = scope
		for _, name := range workloads {
			lister.AddWorkload(name, map[string]string{"dnsweaver.hostname": name + ".example.com"})
		}
		if _, err := r.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	run(cloudflare.OwnershipMarkerTXT, "", "app")
	run(cloudflare.OwnershipMarkerComment, "manager-a", "app", "new")
	if a, txt := api.count("A"), api.count("TXT"); a != 1 || txt != 1 {
		t.Fatalf("zone holds %d A and %d TXT records, want the first record and its claim untouched", a, txt)
	}
	if got := api.addresses(host); !slices.Equal(got, []string{target}) {
		t.Fatalf("addresses = %q", got)
	}
}
