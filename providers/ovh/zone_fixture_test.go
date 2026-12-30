package ovh

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// fakeZone is a small stand-in for the record endpoints of one OVH zone. It
// follows the shapes the client already reads: create returns the new record,
// a record that is not there is a 404 with an OVH error body, and the list
// call returns IDs in ascending order.
type fakeZone struct {
	t           *testing.T
	mu          sync.Mutex
	records     map[int64]ovhRecord
	nextID      int64
	refreshes   int
	failRefresh bool
	deleted     []int64
}

func newFakeZone(t *testing.T) (*fakeZone, *httptest.Server) {
	t.Helper()
	z := &fakeZone{t: t, records: map[int64]ovhRecord{}, nextID: 100}
	server := ovhMux(t, z.handle)
	t.Cleanup(server.Close)
	return z, server
}

// seed stores a record under an explicit ID, as another writer's record.
func (z *fakeZone) seed(id int64, subDomain, fieldType, target string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.records[id] = ovhRecord{ID: id, Zone: "example.com", SubDomain: subDomain, FieldType: fieldType, Target: target, TTL: 3600}
}

func (z *fakeZone) get(id int64) (ovhRecord, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	rec, ok := z.records[id]
	return rec, ok
}

func (z *fakeZone) count() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return len(z.records)
}

// repoint changes a stored record's target, as someone using the OVH panel would.
func (z *fakeZone) repoint(id int64, target string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	rec, ok := z.records[id]
	if !ok {
		z.t.Fatalf("no record %d to repoint", id)
	}
	rec.Target = target
	z.records[id] = rec
}

func (z *fakeZone) remove(id int64) {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.records, id)
}

func (z *fakeZone) deletedIDs() []int64 {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]int64(nil), z.deleted...)
}

const zoneRecordPath = "/domain/zone/example.com/record"

func (z *fakeZone) handle(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()

	switch {
	case r.URL.Path == "/domain/zone/example.com/refresh" && r.Method == http.MethodPost:
		z.refreshes++
		if z.failRefresh {
			http.Error(w, `{"message":"refresh failed"}`, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == zoneRecordPath && r.Method == http.MethodPost:
		var req recordCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec := ovhRecord{ID: z.nextID, Zone: "example.com", SubDomain: req.SubDomain, FieldType: req.FieldType, Target: req.Target, TTL: req.TTL}
		z.nextID++
		z.records[rec.ID] = rec
		_ = json.NewEncoder(w).Encode(rec)
	case r.URL.Path == zoneRecordPath && r.Method == http.MethodGet:
		ids := []int64{}
		for id, rec := range z.records {
			if kind := r.URL.Query().Get("fieldType"); kind != "" && kind != rec.FieldType {
				continue
			}
			if name := r.URL.Query().Get("subDomain"); name != "" && name != rec.SubDomain {
				continue
			}
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		_ = json.NewEncoder(w).Encode(ids)
	case strings.HasPrefix(r.URL.Path, zoneRecordPath+"/"):
		z.handleRecord(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (z *fakeZone) handleRecord(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, zoneRecordPath+"/"), 10, 64)
	rec, ok := z.records[id]
	if !ok {
		http.Error(w, `{"message":"The requested object (id = `+strconv.FormatInt(id, 10)+`) does not exist"}`, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(rec)
	case http.MethodPut:
		var req recordUpdateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec.SubDomain, rec.Target, rec.TTL = req.SubDomain, req.Target, req.TTL
		z.records[id] = rec
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(z.records, id)
		z.deleted = append(z.deleted, id)
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// zoneFixture builds providers against one fake zone, the way the application
// does: through Factory, with STATE_DIR in the provider configuration.
type zoneFixture struct {
	t         *testing.T
	zone      *fakeZone
	url       string
	dir       string
	logs      *bytes.Buffer
	transport http.RoundTripper
}

func newZoneFixture(t *testing.T) *zoneFixture {
	t.Helper()
	zone, server := newFakeZone(t)
	return &zoneFixture{t: t, zone: zone, url: server.URL, dir: t.TempDir(), logs: &bytes.Buffer{}}
}

// provider builds a provider that keeps its IDs in the fixture's directory. A
// second call models a restart: nothing but the directory carries over.
func (f *zoneFixture) provider(instanceID string) *Provider {
	return f.providerWith(instanceID, f.dir)
}

// providerWith is provider with a chosen STATE_DIR; empty keeps no IDs.
func (f *zoneFixture) providerWith(instanceID, stateDir string) *Provider {
	f.t.Helper()
	config := map[string]string{
		"APPLICATION_KEY": testAppKey, "APPLICATION_SECRET": testAppSecret, "CONSUMER_KEY": testConsumer,
		"ZONE": "example.com",
	}
	if stateDir != "" {
		config["STATE_DIR"] = stateDir
	}
	logger := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	built, err := Factory()(provider.FactoryConfig{Name: "test-ovh", InstanceID: instanceID, ProviderConfig: config})
	if err != nil {
		f.t.Fatal(err)
	}
	p, ok := built.(*Provider)
	if !ok {
		f.t.Fatalf("Factory built %T, want *Provider", built)
	}
	p.logger = logger
	opts := []ClientOption{WithLogger(logger)}
	if f.transport != nil {
		opts = append(opts, WithHTTPClient(&http.Client{Transport: f.transport}))
	}
	p.client = NewClient(f.url, testAppKey, testAppSecret, testConsumer, opts...)
	return p
}

// TestDeleteOfAnOwnedRecordLeavesAnIdenticalTwin is the regression for deleting
// by content. dnsweaver creates a record and someone else adds the same name,
// type and value under a lower ID. Handed the record dnsweaver created, Delete
// must remove that record and not the first one that reads the same.
func TestDeleteOfAnOwnedRecordLeavesAnIdenticalTwin(t *testing.T) {
	f := newZoneFixture(t)
	p := f.providerWith("prod-01", f.dir)
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 3600}
	if err := p.Create(t.Context(), member); err != nil {
		t.Fatal(err)
	}
	const ours, twin = int64(100), int64(50)
	f.zone.seed(twin, "app", "A", "10.0.0.1")

	handed := member
	handed.ProviderID = strconv.FormatInt(ours, 10)
	if err := p.Delete(t.Context(), handed); err != nil {
		t.Fatalf("Delete() = %v", err)
	}

	if _, held := f.zone.get(twin); !held {
		t.Error("the identical record dnsweaver did not create was deleted")
	}
	if _, held := f.zone.get(ours); held {
		t.Error("the record dnsweaver created was not deleted")
	}
}
