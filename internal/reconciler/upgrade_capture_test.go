package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
	dnsweaversrc "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
	"github.com/maxfield-allison/dnsweaver/sources/traefik"
)

func TestReconcileCapturesUpgradeEvidenceOnce(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	for _, name := range []string{"app", "duplicate", "disabled"} {
		addUpgradeCaptureWorkload(lister, name)
	}
	server := upgradeCaptureAdGuard(t)
	registry := upgradeCaptureRegistry(t, server.URL, dir)
	cfg := DefaultConfig()
	cfg.CleanupOrphans = false
	newReconciler := func() *Reconciler {
		logger := quietLogger()
		sources := source.NewRegistry(logger)
		sources.Register(traefik.New(traefik.WithLogger(logger)))
		return New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithConfig(cfg), WithUpgradeEvidenceVersion("v3.7.0"))
	}
	lister.SetListError(workload.ErrIncompleteListing)
	reconcileWithoutEvidence(t, newReconciler(), dir)
	lister.SetListError(nil)
	cfg.DryRun = true
	reconcileWithoutEvidence(t, newReconciler(), dir)
	cfg.DryRun = false
	addUpgradeCaptureWorkload(lister, "missing")
	reconcileWithoutEvidence(t, newReconciler(), dir)
	lister.workloads = lister.workloads[:3]

	if result, err := newReconciler().Reconcile(ctx); err != nil || result.FailedCount() != 0 {
		t.Fatalf("reconcile: %v, error %v", result, err)
	}
	inst := registry.All()[0]
	ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), inst.InstanceID, inst.Identity)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ledger.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const exact = `{"domain":"app.example.com", "answer":"192.0.2.1","enabled":true}`
	if first.ProducerVersion != "v3.7.0" || len(first.Candidates) != 1 ||
		first.Candidates[0].Section != "rewrite/list" || string(first.Candidates[0].Raw) != exact {
		t.Fatalf("unexpected capture: %+v", first)
	}
	addUpgradeCaptureWorkload(lister, "manual")
	if result, err := newReconciler().Reconcile(ctx); err != nil || result.FailedCount() != 0 {
		t.Fatalf("reconcile after restart: %v, error %v", result, err)
	}
	after, err := ledger.Load(ctx)
	if err != nil || after.CaptureID != first.CaptureID || len(after.Candidates) != 1 {
		t.Fatalf("restart changed capture: %+v, error %v", after, err)
	}
}

func TestReconcileLeavesDNSAvailableWhenUpgradeStateCannotBeWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(dir, []byte("existing file"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := upgradeCaptureAdGuard(t)
	registry := upgradeCaptureRegistry(t, server.URL, dir)
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	addUpgradeCaptureWorkload(lister, "app")
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))
	rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithUpgradeEvidenceVersion("v3.7.0"))
	if result, err := rec.Reconcile(context.Background()); err != nil || result.FailedCount() != 0 {
		t.Fatalf("reconcile: %v, error %v", result, err)
	}
	if !strings.Contains(logs.String(), "upgrade evidence unavailable") {
		t.Fatalf("missing persistence warning: %s", logs.String())
	}
}

func TestUpgradeEvidenceSavedLineNamesCapturedHosts(t *testing.T) {
	var many, firstFifty []string
	for i := range 53 {
		many = append(many, fmt.Sprintf("host%02d.example.com", i))
	}
	firstFifty = many[:50]
	for _, tc := range []struct {
		name       string
		hosts      []string
		candidates int
		want       []string
		omitted    int
	}{
		{name: "empty capture", want: []string{}},
		{
			name:       "sorted without duplicates",
			hosts:      []string{"web.example.com", "App.Example.Com.", "app.example.com"},
			candidates: 3,
			want:       []string{"app.example.com", "web.example.com"},
		},
		{name: "long list is cut off", hosts: many, candidates: 53, want: firstFifty, omitted: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			registry := upgradeCaptureRegistry(t, upgradeCaptureAdGuard(t).URL, dir)
			inst := registry.All()[0]
			ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), inst.InstanceID, inst.Identity)
			if err != nil {
				t.Fatal(err)
			}
			// Each address differs, so two spellings of one name are both valid rows.
			var candidates []upgradeevidence.Candidate
			for i, host := range tc.hosts {
				candidates = append(candidates, upgradeevidence.Candidate{
					Section: "rewrite/list",
					Raw:     []byte("row"),
					Member:  provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: fmt.Sprintf("192.0.2.%d", i+1)},
				})
			}
			if _, err := ledger.CaptureOnce(ctx, "v3.7.0", candidates); err != nil {
				t.Fatal(err)
			}
			var logs strings.Builder
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			sources := source.NewRegistry(quietLogger())
			sources.Register(traefik.New(traefik.WithLogger(quietLogger())))
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			addUpgradeCaptureWorkload(lister, "app")
			rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithUpgradeEvidenceVersion("v3.7.0"))

			for range 2 {
				if result, err := rec.Reconcile(ctx); err != nil || result.FailedCount() != 0 {
					t.Fatalf("reconcile: %v, error %v", result, err)
				}
			}

			var saved []upgradeSavedLine
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				// Other lines reuse these keys with other types.
				if !strings.Contains(line, "upgrade evidence saved") {
					continue
				}
				var entry upgradeSavedLine
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatal(err)
				}
				saved = append(saved, entry)
			}
			if len(saved) != 1 {
				t.Fatalf("got %d saved lines, want 1: %s", len(saved), logs.String())
			}
			got := saved[0]
			if got.Level != "INFO" || got.Candidates != tc.candidates || got.Omitted != tc.omitted ||
				got.Hostnames == nil || !slices.Equal(got.Hostnames, tc.want) {
				t.Fatalf("unexpected saved line: %+v", got)
			}
		})
	}
}

type upgradeSavedLine struct {
	Level      string   `json:"level"`
	Candidates int      `json:"candidates"`
	Hostnames  []string `json:"hostnames"`
	Omitted    int      `json:"hostnames_omitted"`
}

func reconcileWithoutEvidence(t *testing.T, rec *Reconciler, dir string) {
	t.Helper()
	if _, err := rec.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeevidence.Filename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected evidence file: %v", err)
	}
}

// Evidence saved without an instance ID is bound to "default", and a later run
// may only reuse it under the same binding.
func TestReconcileBindsUpgradeEvidenceToDefaultWithoutInstanceID(t *testing.T) {
	for _, typeName := range []string{"adguard", "pihole"} {
		t.Run(typeName, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			endpoint := upgradeCaptureEndpoint(t, typeName)
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			addUpgradeCaptureWorkload(lister, "app")

			registry := upgradeCaptureRegistryFor(t, typeName, "", endpoint, dir)
			reconcileUpgradeCapture(t, registry, lister)
			inst := registry.All()[0]
			ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), "default", inst.Identity)
			if err != nil {
				t.Fatal(err)
			}
			first, err := ledger.Load(ctx)
			if err != nil || len(first.Candidates) != 1 || first.InstanceID != "default" {
				t.Fatalf("capture without an instance ID: %+v, error %v", first, err)
			}
			if inst.InstanceID != "" {
				t.Fatalf("provider instance ID changed to %q", inst.InstanceID)
			}

			addUpgradeCaptureWorkload(lister, "manual")
			logs := reconcileUpgradeCapture(t, upgradeCaptureRegistryFor(t, typeName, "", endpoint, dir), lister)
			after, err := ledger.Load(ctx)
			if err != nil || after.CaptureID != first.CaptureID || !strings.Contains(logs, "upgrade evidence saved") {
				t.Fatalf("restart did not reuse the saved list: %+v, error %v, logs %s", after, err, logs)
			}
		})
	}
}

func TestReconcileKeepsUpgradeEvidenceWhenInstanceIDChanges(t *testing.T) {
	for _, tc := range []struct {
		name, savedAs, restartAs, wantSaved string
	}{
		{name: "ID added", restartAs: "later", wantSaved: "default"},
		{name: "ID removed", savedAs: "earlier", wantSaved: "earlier"},
		{name: "ID replaced", savedAs: "earlier", restartAs: "later", wantSaved: "earlier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			endpoint := upgradeCaptureEndpoint(t, "adguard")
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			addUpgradeCaptureWorkload(lister, "app")
			reconcileUpgradeCapture(t, upgradeCaptureRegistryFor(t, "adguard", tc.savedAs, endpoint, dir), lister)
			path := filepath.Join(dir, upgradeevidence.Filename)
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			logs := reconcileUpgradeCapture(t, upgradeCaptureRegistryFor(t, "adguard", tc.restartAs, endpoint, dir), lister)

			kept, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(kept, saved) {
				t.Fatalf("saved evidence changed: %v", err)
			}
			// The text handler escapes the quotes around the saved ID.
			want := `saved for instance ID \"` + tc.wantSaved + `\"`
			if !strings.Contains(logs, want) || !strings.Contains(logs, "keep the existing file") || strings.Contains(logs, "upgrade evidence saved") {
				t.Fatalf("expected a warning naming %q: %s", tc.wantSaved, logs)
			}
		})
	}
}

func reconcileUpgradeCapture(t *testing.T, registry *provider.Registry, lister *testMockWorkloadLister) string {
	t.Helper()
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	sources := source.NewRegistry(quietLogger())
	sources.Register(traefik.New(traefik.WithLogger(quietLogger())))
	cfg := DefaultConfig()
	cfg.CleanupOrphans = false
	rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithConfig(cfg), WithUpgradeEvidenceVersion("v3.7.1"))
	if result, err := rec.Reconcile(context.Background()); err != nil || result.FailedCount() != 0 {
		t.Fatalf("reconcile: %v, error %v", result, err)
	}
	return logs.String()
}

// upgradeCaptureEndpoint serves existing rows for app and manual, and refuses writes.
func upgradeCaptureEndpoint(t *testing.T, typeName string) string {
	t.Helper()
	if typeName == "adguard" {
		return upgradeCaptureAdGuard(t).URL
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"test-sid","validity":300}}`)
		case "/api/config/dns":
			_, _ = fmt.Fprint(w, `{"config":{"dns":{"hosts":["192.0.2.1 app.example.com","192.0.2.1 manual.example.com"],"cnameRecords":[]}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func addUpgradeCaptureWorkload(lister *testMockWorkloadLister, name string) {
	lister.AddWorkload(name, map[string]string{
		"traefik.http.routers.app.rule": "Host(`" + name + ".example.com`)",
	})
}

func upgradeCaptureAdGuard(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/control/rewrite/list" {
			http.Error(w, "fixture refused the write", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, `[
			{"domain":"app.example.com", "answer":"192.0.2.1","enabled":true},
			{"domain":"manual.example.com","answer":"192.0.2.1"},
			{"domain":"duplicate.example.com","answer":"192.0.2.1"},
			{"domain":"duplicate.example.com","answer":"192.0.2.1"},
			{"domain":"disabled.example.com","answer":"192.0.2.1"},
			{"domain":"disabled.example.com","answer":"192.0.2.1","enabled":false}
		]`)
	}))
	t.Cleanup(server.Close)
	return server
}

func upgradeCaptureRegistry(t *testing.T, endpoint, stateDir string) *provider.Registry {
	t.Helper()
	return upgradeCaptureRegistryFor(t, "adguard", "upgrade-test", endpoint, stateDir)
}

func upgradeCaptureRegistryFor(t *testing.T, typeName, instanceID, endpoint, stateDir string) *provider.Registry {
	t.Helper()
	registry := provider.NewRegistry(quietLogger())
	registry.SetInstanceID(instanceID)
	registry.RegisterFactory("adguard", adguard.Factory())
	registry.RegisterFactory("pihole", pihole.Factory())
	err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "upgrades", TypeName: typeName, RecordType: provider.RecordTypeA, TTL: 300,
		Target: "192.0.2.1", Domains: []string{"*.example.com"},
		ProviderConfig: map[string]string{"url": endpoint, "username": "fixture-user", "password": "fixture-password", "api_version": "v6", "state_dir": stateDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func TestUpgradeCaptureRequiresStableReadyProviderRoster(t *testing.T) {
	for _, tc := range []struct {
		name         string
		startReady   bool
		lateProvider bool
	}{
		{name: "pending at start"},
		{name: "provider joins mid-cycle", startReady: true, lateProvider: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := upgradeCaptureAdGuard(t)
			dir := t.TempDir()
			registry := upgradeCaptureRegistry(t, server.URL, dir)
			ready := tc.startReady
			lister := &upgradeCaptureLister{testMockWorkloadLister: newTestMockWorkloadLister(workload.PlatformDocker)}
			addUpgradeCaptureWorkload(lister.testMockWorkloadLister, "app")
			lister.onList = func() {
				ready = true
				if !tc.lateProvider {
					return
				}
				if err := registry.CreateInstance(provider.ProviderInstanceConfig{
					Name: "late", TypeName: "adguard", RecordType: provider.RecordTypeA, TTL: 300,
					Target: "192.0.2.1", Domains: []string{"elsewhere.example.com"},
					ProviderConfig: map[string]string{"url": server.URL, "username": "fixture-user", "password": "fixture-password", "zone": "elsewhere.example.com"},
				}); err != nil {
					t.Fatal(err)
				}
			}
			logger := quietLogger()
			sources := source.NewRegistry(logger)
			sources.Register(traefik.New(traefik.WithLogger(logger)))
			rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithUpgradeEvidenceVersion("v3.7.0"),
				WithUpgradeEvidenceReadiness(func() bool { return ready }))
			reconcileWithoutEvidence(t, rec, dir)
		})
	}
}

type upgradeCaptureLister struct {
	*testMockWorkloadLister
	onList func()
}

func (l *upgradeCaptureLister) ListWorkloads(ctx context.Context) ([]workload.Workload, error) {
	l.onList()
	return l.testMockWorkloadLister.ListWorkloads(ctx)
}

func TestUpgradeCaptureIncludesFirstCycleAdGuardUpdate(t *testing.T) {
	var updated atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/rewrite/list":
			answer := "old.example.net"
			if updated.Load() {
				answer = "new.example.net"
			}
			_, _ = fmt.Fprintf(w, `[{"domain":"app.example.com","answer":%q}]`, answer)
		case "/control/rewrite/update":
			updated.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	logger := quietLogger()
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID("upgrade-test")
	registry.RegisterFactory("adguard", adguard.Factory())
	err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "upgrades", TypeName: "adguard", RecordType: provider.RecordTypeCNAME, TTL: 42,
		Target: "new.example.net", Domains: []string{"*.example.com"}, Mode: provider.ModeAuthoritative,
		ProviderConfig: map[string]string{"url": server.URL, "username": "fixture-user", "password": "fixture-password", "state_dir": dir},
	})
	if err != nil {
		t.Fatal(err)
	}
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	addUpgradeCaptureWorkload(lister, "app")
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))
	rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithUpgradeEvidenceVersion("v3.7.0"))
	ctx := context.Background()
	if result, err := rec.Reconcile(ctx); err != nil || !updated.Load() || result.UpdatedCount() != 1 {
		t.Fatalf("expected update in first reconcile: %v, error %v", result, err)
	}
	inst := registry.All()[0]
	ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), inst.InstanceID, inst.Identity)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ledger.Load(ctx)
	if err != nil || len(snapshot.Candidates) != 1 || snapshot.Candidates[0].Member.Target != "new.example.net" || snapshot.Candidates[0].Member.TTL != 42 {
		t.Fatalf("expected updated member in evidence: %+v, error %v", snapshot, err)
	}
}

func TestUpgradeCaptureUsesRoutedPiHoleTTLAfterConflictClears(t *testing.T) {
	const raw = "app.example.com,target.example.net,42"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"test-sid","validity":300}}`)
		case "/api/config/dns":
			_, _ = fmt.Fprintf(w, `{"config":{"dns":{"hosts":[],"cnameRecords":[%q]}}}`, raw)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	logger := quietLogger()
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID("upgrade-test")
	registry.RegisterFactory("pihole", pihole.Factory())
	err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "local", TypeName: "pihole", RecordType: provider.RecordTypeCNAME, TTL: 42,
		Target: "target.example.net", Domains: []string{"*.example.com"},
		// Pi-hole's provider config keeps its independent default TTL of 300.
		ProviderConfig: map[string]string{"url": server.URL, "password": "fixture-password", "api_version": "v6", "state_dir": dir},
	})
	if err != nil {
		t.Fatal(err)
	}

	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	addUpgradeCaptureWorkload(lister, "app")
	lister.AddWorkload("conflicting", map[string]string{
		"dnsweaver.records.app.hostname": "app.example.com",
		"dnsweaver.records.app.ttl":      "99",
	})
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))
	sources.Register(dnsweaversrc.New(dnsweaversrc.WithLogger(logger)))
	rec := New([]workload.Lister{lister}, sources, registry, WithLogger(logger), WithUpgradeEvidenceVersion("v3.7.0"))
	ctx := context.Background()
	path := filepath.Join(dir, upgradeevidence.Filename)
	for _, scenario := range []string{"across workloads", "within one workload"} {
		if scenario == "within one workload" {
			lister.workloads = lister.workloads[:1]
			lister.workloads[0].Labels = map[string]string{
				"dnsweaver.records.app.hostname":   "app.example.com",
				"dnsweaver.records.app.ttl":        "42",
				"dnsweaver.records.other.hostname": "app.example.com",
				"dnsweaver.records.other.ttl":      "99",
			}
		}
		result, err := rec.Reconcile(ctx)
		if err != nil || result.DesiredMembers != 1 || result.FailedCount() != 0 || result.CreatedCount() != 0 || result.UpdatedCount() != 0 {
			t.Fatalf("conflicting TTLs %s changed normal reconciliation: %v, error %v", scenario, result, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("conflicting TTLs %s allowed the ledger to seal: %v", scenario, err)
		}
	}
	delete(lister.workloads[0].Labels, "dnsweaver.records.other.hostname")
	delete(lister.workloads[0].Labels, "dnsweaver.records.other.ttl")
	if result, err := rec.Reconcile(ctx); err != nil || result.FailedCount() != 0 {
		t.Fatalf("reconcile after resolving conflicting TTLs: %v, error %v", result, err)
	}
	inst := registry.All()[0]
	ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), inst.InstanceID, inst.Identity)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ledger.Load(ctx)
	if err != nil || len(snapshot.Candidates) != 1 ||
		snapshot.Candidates[0].Member.TTL != 42 || string(snapshot.Candidates[0].Raw) != raw {
		t.Fatalf("expected routed TTL and exact raw CNAME: %+v, error %v", snapshot, err)
	}
}
