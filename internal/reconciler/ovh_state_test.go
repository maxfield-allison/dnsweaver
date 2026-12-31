package reconciler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/ovh"
	dnsweaversource "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
)

// These tests run the real OVH provider through the application's registry
// against an in-memory zone that already holds what a 3.x release wrote: a data
// record and its TXT claim, and no ID file entry for either.

const (
	ovhTestHost     = "app.example.com"
	ovhRecordsPath  = "/1.0/domain/zone/example.com/record"
	ovhNeighborID   = int64(5)
	ovh3xRecordID   = int64(10)
	ovh3xClaimID    = int64(11)
	ovhTestInstance = "test-instance"
)

type ovhZoneRecord struct {
	ID        int64  `json:"id"`
	Zone      string `json:"zone"`
	SubDomain string `json:"subDomain"`
	FieldType string `json:"fieldType"`
	Target    string `json:"target"`
	TTL       int    `json:"ttl"`
}

type fakeOVHZone struct {
	mu          sync.Mutex
	records     map[int64]ovhZoneRecord
	nextID      int64
	failDeletes map[int64]bool // record IDs whose DELETE answers 500
	refreshes   int
	failRefresh bool
	failList    bool
}

// newOVH3xZone holds one 3.x record, its claim, and a record nobody claimed.
func newOVH3xZone(recordType provider.RecordType, target string) *fakeOVHZone {
	z := &fakeOVHZone{records: map[int64]ovhZoneRecord{}, nextID: 100, failDeletes: map[int64]bool{}}
	member := provider.Record{Hostname: ovhTestHost, Type: recordType, Target: target, TTL: 300}
	claim := provider.MemberOwnershipRecord(ovhTestHost, 300, ovhTestInstance, member, nil)
	z.put(ovhNeighborID, "hand-made", "A", "192.0.2.99")
	z.put(ovh3xRecordID, "app", string(recordType), target)
	z.put(ovh3xClaimID, strings.TrimSuffix(claim.Hostname, ".example.com"), "TXT", strconv.Quote(claim.Target))
	return z
}

func (z *fakeOVHZone) put(id int64, subDomain, fieldType, target string) {
	z.records[id] = ovhZoneRecord{ID: id, Zone: "example.com", SubDomain: subDomain, FieldType: fieldType, Target: target, TTL: 300}
}

// dump lists the zone as "id type name target" lines in ID order.
func (z *fakeOVHZone) dump() string {
	z.mu.Lock()
	defer z.mu.Unlock()
	var lines []string
	for id, r := range z.records {
		lines = append(lines, fmt.Sprintf("%04d %s %s %s", id, r.FieldType, r.SubDomain, r.Target))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (z *fakeOVHZone) has(id int64) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	_, ok := z.records[id]
	return ok
}

func (z *fakeOVHZone) setDeleteFailure(id int64, fail bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.failDeletes[id] = fail
}

func (z *fakeOVHZone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	switch {
	case r.URL.Path == "/1.0/auth/time":
		fmt.Fprint(w, "1700000000")
	case strings.HasSuffix(r.URL.Path, "/refresh"):
		z.refreshes++
		if z.failRefresh {
			http.Error(w, `{"message":"refresh unavailable"}`, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == ovhRecordsPath && r.Method == http.MethodGet:
		if z.failList {
			http.Error(w, `{"message":"inventory unavailable"}`, http.StatusInternalServerError)
			return
		}
		ids := []int64{}
		query := r.URL.Query()
		for id, record := range z.records {
			if kind := query.Get("fieldType"); kind != "" && kind != record.FieldType {
				continue
			}
			if name := query.Get("subDomain"); name != "" && name != record.SubDomain {
				continue
			}
			ids = append(ids, id)
		}
		slices.Sort(ids)
		_ = json.NewEncoder(w).Encode(ids)
	case r.URL.Path == ovhRecordsPath && r.Method == http.MethodPost:
		var record ovhZoneRecord
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		record.ID, record.Zone = z.nextID, "example.com"
		z.nextID++
		z.records[record.ID] = record
		_ = json.NewEncoder(w).Encode(record)
	case strings.HasPrefix(r.URL.Path, ovhRecordsPath+"/"):
		z.serveRecord(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (z *fakeOVHZone) serveRecord(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, ovhRecordsPath+"/"), 10, 64)
	record, held := z.records[id]
	switch {
	case !held:
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(record)
	case r.Method == http.MethodPut:
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		z.records[id] = record
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodDelete && z.failDeletes[id]:
		http.Error(w, `{"message":"unavailable"}`, http.StatusInternalServerError)
	case r.Method == http.MethodDelete:
		delete(z.records, id)
	default:
		http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
	}
}

// redirectTransport sends the provider's fixed API host to the test server.
type redirectTransport struct{ target *url.URL }

func (rt redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rt.target.Scheme, rt.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

// ovhProcess models one start of dnsweaver: only the zone and stateDir carry
// over between two of them. storage is the application's ownership storage mode.
func ovhProcess(t *testing.T, zone *fakeOVHZone, stateDir, storage string, lister *testMockWorkloadLister) *Reconciler {
	t.Helper()
	server := httptest.NewServer(zone)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.SetInstanceID(ovhTestInstance)
	providers.SetOwnershipStorage(storage)
	providers.RegisterFactory("ovh", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return ovh.New(cfg.Name, &ovh.Config{
			ApplicationKey: "key", ApplicationSecret: "secret", ConsumerKey: "consumer",
			Endpoint: "ovh-eu", Zone: "example.com", TTL: 300,
			StateDir: cfg.ProviderConfig["STATE_DIR"], InstanceID: cfg.InstanceID,
		}, ovh.WithProviderLogger(logger), ovh.WithProviderHTTPClient(&http.Client{Transport: redirectTransport{target}}))
	})
	if err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "ovh", TypeName: "ovh", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
		Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
		ProviderConfig: map[string]string{"ZONE": "example.com", "STATE_DIR": stateDir},
	}); err != nil {
		t.Fatal(err)
	}
	sources := source.NewRegistry(logger)
	sources.Register(dnsweaversource.New(dnsweaversource.WithLogger(logger)))
	cfg := DefaultConfig()
	cfg.InstanceID = ovhTestInstance
	return New([]workload.Lister{lister}, sources, providers, WithConfig(cfg), WithLogger(logger))
}

func ovhWorkload(lister *testMockWorkloadLister, recordType, target string) {
	lister.workloads = nil
	lister.AddWorkload("app", map[string]string{
		"dnsweaver.records.app.hostname": ovhTestHost,
		"dnsweaver.records.app.type":     recordType,
		"dnsweaver.records.app.target":   target,
	})
}

// ovhStorageModes are the two layouts that keep one TXT record per claim: the
// bare provider and the application's default, which wraps the provider.
var ovhStorageModes = map[string]string{"bare": "", "default storage": "legacy"}

// A 3.x record has a TXT claim and no ID file entry. Setting STATE_DIR must not
// strand it when its workload goes away.
func TestReconcile_OVHStateDirectoryStillDeletesClaimed3xRecords(t *testing.T) {
	for name, storage := range ovhStorageModes {
		for _, record := range []struct {
			kind   provider.RecordType
			target string
		}{
			{provider.RecordTypeA, "192.0.2.10"},
			{provider.RecordTypeAAAA, "2001:db8::10"},
			{provider.RecordTypeCNAME, "old.example.com"},
		} {
			t.Run(name+"/"+string(record.kind), func(t *testing.T) {
				zone := newOVH3xZone(record.kind, record.target)
				lister := newTestMockWorkloadLister(workload.PlatformDocker)

				result := safetyReconcile(t, ovhProcess(t, zone, t.TempDir(), storage, lister))

				if result.FailedCount() != 0 || len(result.Deleted()) != 1 {
					t.Fatalf("actions = %+v, want one successful delete", result.Actions)
				}
				if zone.has(ovh3xRecordID) || zone.has(ovh3xClaimID) || !zone.has(ovhNeighborID) {
					t.Fatalf("zone after cleanup, want only the hand-made record:\n%s", zone.dump())
				}
			})
		}
	}
}

// The claim is retired before the delete. When that delete fails, the record
// must stay provably dnsweaver's, so a restarted process finishes the job.
func TestReconcile_OVHFailedDeleteOfClaimed3xRecordIsRetriedAfterRestart(t *testing.T) {
	for name, storage := range ovhStorageModes {
		t.Run(name, func(t *testing.T) {
			zone := newOVH3xZone(provider.RecordTypeA, "192.0.2.10")
			zone.setDeleteFailure(ovh3xRecordID, true)
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			stateDir := t.TempDir()

			first := safetyReconcile(t, ovhProcess(t, zone, stateDir, storage, lister))
			if first.FailedCount() == 0 || !zone.has(ovh3xRecordID) {
				t.Fatalf("actions = %+v, want the failed delete reported", first.Actions)
			}

			zone.setDeleteFailure(ovh3xRecordID, false)
			second := safetyReconcile(t, ovhProcess(t, zone, stateDir, storage, lister))
			if second.FailedCount() != 0 || zone.has(ovh3xRecordID) || !zone.has(ovhNeighborID) {
				t.Fatalf("actions = %+v, zone after the retry:\n%s", second.Actions, zone.dump())
			}
		})
	}
}

// Changing the record type deletes the claimed 3.x record on another path.
func TestReconcile_OVHTypeChangeReplacesClaimed3xRecord(t *testing.T) {
	for name, storage := range ovhStorageModes {
		t.Run(name, func(t *testing.T) {
			zone := newOVH3xZone(provider.RecordTypeA, "192.0.2.10")
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			ovhWorkload(lister, "CNAME", "new.example.com")

			result := safetyReconcile(t, ovhProcess(t, zone, t.TempDir(), storage, lister))

			dump := zone.dump()
			if result.FailedCount() != 0 || zone.has(ovh3xRecordID) || zone.has(ovh3xClaimID) ||
				!zone.has(ovhNeighborID) || !strings.Contains(dump, "CNAME app new.example.com") {
				t.Fatalf("actions = %+v, zone:\n%s", result.Actions, dump)
			}
		})
	}
}

// The claim is the only proof of a 3.x record. If dnsweaver cannot save the
// record's ID, it keeps the claim and the record rather than lose track of both.
func TestReconcile_OVHUnusableStateDirectoryKeepsTheClaim(t *testing.T) {
	zone := newOVH3xZone(provider.RecordTypeA, "192.0.2.10")
	before := zone.dump()
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	stateDir := filepath.Join(t.TempDir(), "file-in-the-way")
	if err := os.WriteFile(stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _ = ovhProcess(t, zone, stateDir, "legacy", lister).Reconcile(t.Context())

	if got := zone.dump(); got != before {
		t.Fatalf("zone changed:\n%s\nwant:\n%s", got, before)
	}
}

// The saved ID proves one row. An identical row beside it is somebody else's or
// the result of a lost reply, and the count must not hide it.
func TestReconcile_OVHDuplicateOfAnOwnedRecordCountsAsUnowned(t *testing.T) {
	zone := newOVH3xZone(provider.RecordTypeA, "192.0.2.10")
	delete(zone.records, ovh3xRecordID)
	delete(zone.records, ovh3xClaimID)
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	ovhWorkload(lister, "A", "192.0.2.10")
	r := ovhProcess(t, zone, t.TempDir(), "legacy", lister)
	if result := safetyReconcile(t, r); len(result.Created()) != 1 {
		t.Fatalf("actions = %+v, want one create", result.Actions)
	}
	safetyReconcile(t, r)
	assertRecordsUnowned(t, "ovh", 0)

	zone.put(ovh3xRecordID, "app", "A", "192.0.2.10")
	safetyReconcile(t, r)
	assertRecordsUnowned(t, "ovh", 1)
}

// Without a claim nothing shows who wrote the record, so it stays.
func TestReconcile_OVHUnclaimedRecordIsLeftAlone(t *testing.T) {
	zone := newOVH3xZone(provider.RecordTypeA, "192.0.2.10")
	delete(zone.records, ovh3xClaimID)
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	ovhWorkload(lister, "A", "192.0.2.10")
	r := ovhProcess(t, zone, t.TempDir(), "legacy", lister)
	safetyReconcile(t, r)
	assertRecordsUnowned(t, "ovh", 1)

	lister.workloads = nil
	result := safetyReconcile(t, r)
	assertRecordsUnowned(t, "ovh", 0)

	if len(result.Deleted()) != 0 || !zone.has(ovh3xRecordID) || !zone.has(ovhNeighborID) {
		t.Fatalf("actions = %+v, zone:\n%s", result.Actions, zone.dump())
	}
}
