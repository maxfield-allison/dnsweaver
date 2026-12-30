//go:build unix

package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/matcher"
	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
)

const (
	adGuardLegacyRow = `{ "domain":"app.example.com", "answer":"192.0.2.42", "enabled":true }`
	adGuardPeerRow   = `{"domain":"peer.example.com","answer":"192.0.2.7","enabled":true}`
	adGuardOwner     = "test-instance"
)

type adGuardReconcileFixture struct {
	mu              sync.Mutex
	filterPath      string
	rows            []string
	activeRules     map[string]string
	failPublish     bool
	filteringOff    bool
	publishes       int
	deletes         int
	checkpointFault func()
	afterDelete     func()
	failList        func() bool
}

func (f *adGuardReconcileFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "GET /control/rewrite/list":
		if f.failList != nil && f.failList() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprintf(w, "[%s]", strings.Join(f.rows, ","))
	case "GET /control/filtering/status":
		filters := []any{}
		if f.activeRules != nil {
			filters = append(filters, map[string]any{"url": f.filterPath, "name": "dnsweaver",
				"enabled": true, "rules_count": len(f.activeRules)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": !f.filteringOff, "filters": filters})
	case "POST /control/filtering/add_url", "POST /control/filtering/refresh":
		f.publishes++
		if f.failPublish {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		content, err := os.ReadFile(f.filterPath)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.activeRules = make(map[string]string)
		for line := range strings.SplitSeq(string(content), "\n") {
			name, value, ok := strings.Cut(strings.TrimPrefix(line, "|"), "^$dnsrewrite=NOERROR;")
			if ok {
				f.activeRules[name] = value
			}
		}
	case "POST /control/rewrite/delete":
		f.deletes++
		var deleted adGuardFixtureRow
		if err := json.NewDecoder(r.Body).Decode(&deleted); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.rows = slices.DeleteFunc(f.rows, func(raw string) bool {
			var row adGuardFixtureRow
			return json.Unmarshal([]byte(raw), &row) == nil && row == deleted
		})
		if f.afterDelete != nil {
			f.afterDelete()
			f.afterDelete = nil
		}
	default:
		http.NotFound(w, r)
	}
}

type adGuardFixtureRow struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

func (f *adGuardReconcileFixture) startResolver(t *testing.T) string {
	t.Helper()
	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		f.serveDNS(t, w, req)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = socket.Close() })
	return socket.LocalAddr().String()
}

func (f *adGuardReconcileFixture) serveDNS(t *testing.T, w dns.ResponseWriter, req *dns.Msg) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	q := req.Question[0]
	name := strings.TrimSuffix(q.Name, ".")
	reply := new(dns.Msg).SetReply(req)
	if value, exists := f.activeRules[name]; exists {
		kind, data, _ := strings.Cut(value, ";")
		rr, err := dns.NewRR(fmt.Sprintf("%s 0 IN %s %s", q.Name, kind, data))
		if err != nil {
			t.Error(err)
			return
		}
		reply.Answer = []dns.RR{rr}
	} else if f.deletes != 0 && strings.HasPrefix(name, "dnsweaver-upgrade-") && f.checkpointFault != nil {
		f.checkpointFault()
		f.checkpointFault = nil
	}
	_ = w.WriteMsg(reply)
}

type adGuardUpgradeHarness struct {
	r       *Reconciler
	config  adguard.Config
	backend *adguard.Provider
	fixture *adGuardReconcileFixture
	source  *testMockSource
	ledger  string
}

func newAdGuardUpgradeHarness(t *testing.T) adGuardUpgradeHarness {
	t.Helper()
	dir := t.TempDir()
	f := &adGuardReconcileFixture{
		filterPath: filepath.Join(dir, "managed.txt"), rows: []string{adGuardLegacyRow, adGuardPeerRow},
	}
	server := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(server.Close)
	cfg := adguard.Config{
		URL: server.URL, Username: "fixture", Password: "fixture", InstanceID: adGuardOwner,
		FilterDir: dir, FilterFile: "managed.txt", TTL: 300,
		UpgradeStateDir: dir, UpgradeWritersPaused: true, UpgradeDNSAddress: f.startResolver(t),
	}
	src := newTestMockSource("native", *hintedA("app.example.com", "192.0.2.42"))
	r, _, _ := liveSetHarness(t, setTestCapabilities(false, false), src, []workload.Workload{
		{ID: "one", Name: "one", Platform: workload.PlatformDocker},
	})
	r.config.CleanupOrphans = true
	r.upgradeEvidence = upgradeEvidencePolicy{producers: []string{upgradeTestProducer}, ready: func() bool { return true }}
	h := adGuardUpgradeHarness{r: r, config: cfg, fixture: f, source: src, ledger: filepath.Join(dir, upgradeevidence.Filename)}
	h.restart(t)
	return h
}

func (h *adGuardUpgradeHarness) restart(t *testing.T) {
	t.Helper()
	backend, err := adguard.New("dns", &h.config, adguard.WithProviderLogger(quietLogger()))
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := h.r.providers.Get("dns")
	instance.Provider, instance.Identity, instance.InstanceID = backend, backend.Identity(), h.config.InstanceID
	h.backend = backend
	cfg := h.r.config
	cfg.InstanceID = h.config.InstanceID
	h.r = New(h.r.listers, h.r.sources, h.r.providers, WithConfig(cfg), WithLogger(quietLogger()),
		WithUpgradeEvidence(h.r.upgradeEvidence.producers, h.r.upgradeEvidence.ready))
}

func TestAdGuardUpgradeConsumerDefaultOwnerSurvivesRestart(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.config.InstanceID = ""
	h.restart(t)
	ledger, err := upgradeevidence.Open(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.CaptureOnce(t.Context(), upgradeTestProducer, []upgradeevidence.Candidate{
		adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow),
	})
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	h.r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	safetyReconcile(t, h.r)
	h.assertEffects(t, 2, 1, []string{adGuardPeerRow})
	if got, err := ledger.Load(t.Context()); err != nil || !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("default evidence was not checkpointed: %+v, %v", got, err)
	}
	if filter := h.readFilter(t); !strings.HasPrefix(filter, "! dnsweaver-owner=v1 instance=default\n") {
		t.Fatalf("filter owner is not default: %q", filter)
	}

	h.restart(t)
	h.r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	h.source.hostnames = nil
	safetyReconcile(t, h.r)
	h.assertEffects(t, 3, 1, []string{adGuardPeerRow})
	if filter := h.readFilter(t); strings.Contains(filter, "app.example.com") {
		t.Fatalf("adopted rewrite remained after withdrawal: %q", filter)
	}
	assertUpgradeAdoptionLog(t, &logs, "A", "192.0.2.42", 1)
}

func adGuardEvidenceCandidate(hostname, target, raw string) upgradeevidence.Candidate {
	return upgradeevidence.Candidate{Section: "rewrite/list", Raw: []byte(raw), Member: provider.Record{
		Hostname: hostname, Type: provider.RecordTypeA, Target: target, TTL: 300,
	}}
}

func (h adGuardUpgradeHarness) capture(t *testing.T, producer string, candidates ...upgradeevidence.Candidate) upgradeevidence.Snapshot {
	t.Helper()
	ledger, err := upgradeevidence.Open(h.ledger, adGuardOwner, h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ledger.CaptureOnce(t.Context(), producer, candidates)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func (h adGuardUpgradeHarness) snapshot(t *testing.T) upgradeevidence.Snapshot {
	t.Helper()
	snapshot, err := upgradeevidence.ReadSnapshot(h.ledger, adGuardOwner, h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func (h adGuardUpgradeHarness) assertEffects(t *testing.T, publishes, deletes int, rows []string) {
	t.Helper()
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	if h.fixture.publishes != publishes || h.fixture.deletes != deletes || !slices.Equal(h.fixture.rows, rows) {
		t.Errorf("publications/deletes = %d/%d, legacy = %q. Want %d/%d and %q",
			h.fixture.publishes, h.fixture.deletes, h.fixture.rows, publishes, deletes, rows)
	}
}

func (h adGuardUpgradeHarness) seedPendingPublish(t *testing.T) {
	t.Helper()
	h.fixture.mu.Lock()
	h.fixture.failPublish = true
	h.fixture.mu.Unlock()
	err := h.backend.Create(t.Context(), provider.Record{Hostname: "retired.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9"})
	if err == nil || !h.backend.PublishPending() {
		t.Fatalf("failed fixture publication did not leave pending state: %v", err)
	}
	h.fixture.mu.Lock()
	h.fixture.failPublish = false
	h.fixture.mu.Unlock()
	h.source.hostnames = append(h.source.hostnames, *hintedA("fresh.example.com", "192.0.2.11"))
}

func (h adGuardUpgradeHarness) readFilter(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile(h.fixture.filterPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestAdGuardUpgradeConsumerHoldsWholeProviderAndPendingPublish(t *testing.T) {
	for _, tt := range []struct {
		name, producer string
		missing        bool
		malformed      bool
		witness        bool
		change         func(adGuardUpgradeHarness)
	}{
		{name: "dry run", change: func(h adGuardUpgradeHarness) { h.r.SetDryRun(true) }},
		{name: "unknown producer", producer: "unknown"},
		{name: "witness without ledger", missing: true, witness: true},
		{name: "witness with malformed ledger", malformed: true, witness: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.seedPendingPublish(t)
			if tt.witness {
				// Any witness marker holds ordinary publication, even when
				// incomplete or detached from its original evidence.
				filter := h.readFilter(t) + "! dnsweaver-upgrade-witness=v1 incomplete\n"
				if err := os.WriteFile(h.fixture.filterPath, []byte(filter), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tt.malformed {
				if err := os.WriteFile(h.ledger, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if !tt.missing {
				producer := tt.producer
				if producer == "" {
					producer = upgradeTestProducer
				}
				h.capture(t, producer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
			}
			if tt.change != nil {
				tt.change(h)
			}
			before := h.readFilter(t)

			safetyReconcile(t, h.r)

			h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
			if h.readFilter(t) != before || !h.backend.PublishPending() {
				t.Fatal("held cycle modified the owned filter or cleared pending publication")
			}
			if tt.missing {
				if _, err := os.Lstat(h.ledger); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("held cycle created missing evidence: %v", err)
				}
			} else if tt.malformed {
				if data, err := os.ReadFile(h.ledger); err != nil || string(data) != "{" {
					t.Fatalf("held cycle modified invalid evidence: %v", err)
				}
			} else if h.snapshot(t).Finished {
				t.Fatal("held cycle checkpointed adoption")
			}
		})
	}
}

func TestAdGuardUpgradeConsumerStopsAfterFirstCandidateFailure(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.source.hostnames = append(h.source.hostnames, *hintedA("peer.example.com", "192.0.2.7"), *hintedA("new.example.com", "192.0.2.21"))
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow),
		adGuardEvidenceCandidate("peer.example.com", "192.0.2.7", adGuardPeerRow))
	h.fixture.failPublish = true

	safetyReconcile(t, h.r)

	h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	if got := h.snapshot(t); len(got.Verified) != 0 {
		t.Fatalf("reconciliation advanced past the first candidate failure: %v", got.Verified)
	}
	if filter := h.readFilter(t); strings.Contains(filter, "peer.example.com") || strings.Contains(filter, "new.example.com") {
		t.Fatalf("another name was written during an unfinished migration: %q", filter)
	}
}

func TestAdGuardUpgradeConsumerWaitsOnChangedRowAndAdoptsTheNext(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.source.hostnames = append(h.source.hostnames, *hintedA("peer.example.com", "192.0.2.7"))
	h.capture(t, upgradeTestProducer,
		adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow),
		adGuardEvidenceCandidate("peer.example.com", "192.0.2.7", adGuardPeerRow))
	const disabled = `{"domain":"app.example.com","answer":"192.0.2.42","enabled":false}`
	h.setRows(disabled, adGuardPeerRow)

	safetyReconcile(t, h.r)

	// The disabled row stays untouched. Ordinary reconciliation publishes
	// the desired answer at that name in addition to the peer's adoption.
	h.assertEffects(t, 3, 1, []string{disabled})
	if got := h.snapshot(t); len(got.Skipped) != 0 || !slices.Equal(got.Verified, []int{1}) {
		t.Fatalf("verified %v, skipped %v, want [1] and none", got.Verified, got.Skipped)
	}
}

func TestAdGuardUpgradeConsumerRecoversCheckpointWithoutRepeatingDelete(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.fixture.mu.Lock()
	h.fixture.checkpointFault = func() {
		if err := os.Rename(h.ledger, h.ledger+".old"); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(h.ledger, 0o700); err != nil {
			t.Error(err)
		}
	}
	h.fixture.mu.Unlock()

	safetyReconcile(t, h.r)

	h.assertEffects(t, 2, 1, []string{adGuardPeerRow})
	if err := os.Remove(h.ledger); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.ledger+".old", h.ledger); err != nil {
		t.Fatal(err)
	}
	if h.snapshot(t).Finished {
		t.Fatal("checkpoint unexpectedly completed")
	}

	h.restart(t)
	safetyReconcile(t, h.r)

	h.assertEffects(t, 4, 1, []string{adGuardPeerRow})
	if got := h.snapshot(t); !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("recovery did not checkpoint the original candidate: %+v", got)
	}
	filter := h.readFilter(t)
	if strings.Contains(filter, "dnsweaver-upgrade-witness") || !strings.Contains(filter, "|app.example.com^$dnsrewrite=NOERROR;A;192.0.2.42") {
		t.Fatal("recovery did not leave only the expected owned rule")
	}
}

type joinAdGuardDuringDiscovery struct {
	workload.Lister
	once sync.Once
	join func()
}

func (l *joinAdGuardDuringDiscovery) ListWorkloads(ctx context.Context) ([]workload.Workload, error) {
	l.once.Do(l.join)
	return l.Lister.ListWorkloads(ctx)
}

func (h adGuardUpgradeHarness) registerSibling(t *testing.T, name, domain string) string {
	t.Helper()
	cfg := h.config
	cfg.Zone = domain
	cfg.FilterFile = name + ".txt"
	cfg.UpgradeStateDir, cfg.UpgradeDNSAddress, cfg.UpgradeWritersPaused = "", "", false
	h.r.providers.RegisterFactory(name, func(provider.FactoryConfig) (provider.Provider, error) {
		return adguard.New(name, &cfg, adguard.WithProviderLogger(quietLogger()))
	})
	err := h.r.providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: name, TypeName: name, RecordType: provider.RecordTypeA, Domains: []string{domain}, Target: "192.0.2.12", TTL: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg.ListPath()
}

func (h adGuardUpgradeHarness) narrowPeerRoute(t *testing.T) {
	t.Helper()
	instance, _ := h.r.providers.Get("dns")
	route, err := matcher.NewDomainMatcher(matcher.DomainMatcherConfig{Includes: []string{"app.example.com", "fresh.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	instance.Matcher = route
}

func TestAdGuardUpgradeConsumerHoldsFrozenAndChangedRoster(t *testing.T) {
	for _, tt := range []struct {
		name, late string
		replace    bool
	}{
		{name: "provider joins", late: "late-adguard"},
		{name: "provider replaced", late: "dns", replace: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.narrowPeerRoute(t)
			h.seedPendingPublish(t)
			h.source.hostnames = append(h.source.hostnames, *hintedA("late.example.com", "192.0.2.12"))
			var lateFilter string
			h.r.listers = []workload.Lister{&joinAdGuardDuringDiscovery{Lister: h.r.listers[0], join: func() {
				if tt.replace && !h.r.providers.Remove("dns") {
					t.Fatal("fixture could not remove the original provider")
				}
				lateFilter = h.registerSibling(t, tt.late, "late.example.com")
			}}}
			before := h.readFilter(t)

			safetyReconcile(t, h.r)

			h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
			if lateFilter == "" {
				t.Fatal("fixture did not register the late provider during discovery")
			}
			if _, err := os.Lstat(lateFilter); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("late provider changed the filter during an unstable roster: %v", err)
			}
			if h.readFilter(t) != before || !h.backend.PublishPending() {
				t.Fatal("frozen provider changed the owned filter or cleared its pending publication")
			}
		})
	}
}

func TestAdGuardUpgradeConsumerHoldsEventOnSiblingWithoutStateDir(t *testing.T) {
	for _, reason := range []string{"saved backup", "witness"} {
		t.Run(reason, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.narrowPeerRoute(t)
			const hostname = "sibling.example.com"
			siblingFilter := h.registerSibling(t, "sibling-adguard", hostname)
			if reason == "saved backup" {
				capture := h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
				backup := upgradeRewriteBackup(h.ledger, capture.CaptureID, 0)
				if err := backup.Save(t.Context(), [][]byte{[]byte(adGuardLegacyRow), []byte(adGuardPeerRow)}); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(h.fixture.filterPath,
				[]byte("! dnsweaver-owner=v1 instance="+adGuardOwner+"\n! dnsweaver-upgrade-witness=v1 incomplete\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			result, err := h.r.ReconcileHostname(t.Context(), hostname)

			if err != nil || len(result.Skipped()) == 0 {
				t.Fatalf("same-endpoint event did not report a hold: %+v, %v", result, err)
			}
			h.assertEffects(t, 0, 0, []string{adGuardLegacyRow, adGuardPeerRow})
			if _, err := os.Lstat(siblingFilter); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sibling event wrote a filter with evidence held on its peer: %v", err)
			}
		})
	}
}

// A pending publication is not a migration, so it must not hold the provider.
// The ordinary retry settles it first, and the next cycle migrates.
func TestAdGuardUpgradeConsumerSettlesPendingPublicationBeforeMigration(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.seedPendingPublish(t)

	safetyReconcile(t, h.r)

	h.assertEffects(t, 4, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	filter := h.readFilter(t)
	if h.backend.PublishPending() || h.snapshot(t).Finished {
		t.Fatal("publication stayed pending, or evidence advanced in the same cycle")
	}
	if strings.Contains(filter, "retired.example.com") || !strings.Contains(filter, "|fresh.example.com^") {
		t.Fatalf("other names were not reconciled: %q", filter)
	}

	safetyReconcile(t, h.r)
	if got := h.snapshot(t); !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("migration did not follow the publication: %+v", got)
	}
}

func TestAdGuardUpgradeConsumerStopsOtherBackendAfterCacheLoss(t *testing.T) {
	first := newAdGuardUpgradeHarness(t)
	first.narrowPeerRoute(t)
	second := newAdGuardUpgradeHarness(t)
	first.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	second.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("peer.example.com", "192.0.2.7", adGuardPeerRow))
	const secondary = "secondary-adguard"
	first.r.providers.RegisterFactory(secondary, func(provider.FactoryConfig) (provider.Provider, error) {
		return adguard.New(secondary, &second.config, adguard.WithProviderLogger(quietLogger()))
	})
	err := first.r.providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: secondary, TypeName: secondary, RecordType: provider.RecordTypeA,
		Domains: []string{"peer.example.com"}, Target: "192.0.2.7", TTL: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	first.source.hostnames = append(first.source.hostnames, *hintedA("peer.example.com", "192.0.2.7"))
	first.fixture.mu.Lock()
	first.fixture.failList = func() bool {
		// All verification requests before the first durable checkpoint
		// succeed. The subsequent cache refresh loses the inventory.
		snapshot, err := upgradeevidence.ReadSnapshot(first.ledger, adGuardOwner, first.backend.Identity())
		return err == nil && snapshot.Finished
	}
	first.fixture.mu.Unlock()

	safetyReconcile(t, first.r)

	first.assertEffects(t, 2, 1, []string{adGuardPeerRow})
	if !first.snapshot(t).Finished {
		t.Fatal("fixture failed before the first provider's adoption checkpoint")
	}
	second.assertEffects(t, 0, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	if second.snapshot(t).Finished {
		t.Fatal("second provider adopted a candidate after inventory was lost on the first")
	}
}

func TestAdGuardUpgradeConsumerRecoversDesiredPublicationBeforeMigration(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	const host, target = "kept.example.com", "192.0.2.9"
	desired := hintedA(host, target)
	h.source.hostnames = append(h.source.hostnames, *desired)
	original := h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.fixture.mu.Lock()
	h.fixture.failPublish = true
	h.fixture.mu.Unlock()
	err := h.backend.Create(t.Context(), provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: target})
	if err == nil || !h.backend.PublishPending() {
		t.Fatalf("fixture did not leave a failed ordinary publication pending: %v", err)
	}
	assertPending := func(publishes int) {
		t.Helper()
		h.assertEffects(t, publishes, 0, []string{adGuardLegacyRow, adGuardPeerRow})
		saved := h.snapshot(t)
		if saved.CaptureID != original.CaptureID || len(saved.Verified) != 0 {
			t.Fatal("publication cycle modified upgrade evidence")
		}
	}

	safetyReconcile(t, h.r)
	assertPending(2)
	if !h.backend.PublishPending() {
		t.Fatal("failed refresh cleared pending publication")
	}

	h.fixture.mu.Lock()
	h.fixture.failPublish = false
	h.fixture.mu.Unlock()
	safetyReconcile(t, h.r)
	assertPending(3)
	if h.backend.PublishPending() {
		t.Fatal("successful ordinary refresh did not clear pending publication")
	}
	h.fixture.mu.Lock()
	value, activated := h.fixture.activeRules[host]
	activeCount := len(h.fixture.activeRules)
	h.fixture.mu.Unlock()
	if !activated || value != "A;"+target || activeCount != 1 {
		t.Fatal("ordinary recovery did not activate exactly the still-desired owned rule")
	}

	safetyReconcile(t, h.r)
	h.assertEffects(t, 5, 1, []string{adGuardPeerRow})
	if saved := h.snapshot(t); !saved.Finished || !slices.Equal(saved.Verified, []int{0}) {
		t.Fatalf("next complete cycle did not migrate and checkpoint: %+v", saved)
	}
}

func TestAdGuardUpgradeConsumerRestoresRuleAfterFailedDeleteRefresh(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	const host, target = "returned.example.com", "192.0.2.9"
	record := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: target}
	if err := h.backend.Create(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	saved := h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.fixture.mu.Lock()
	h.fixture.failPublish = true
	h.fixture.mu.Unlock()
	err := h.backend.Delete(t.Context(), record)
	if err == nil || !h.backend.PublishPending() {
		t.Fatalf("fixture did not leave a failed ordinary delete refresh pending: %v", err)
	}
	filter := h.readFilter(t)
	if strings.Contains(filter, host) {
		t.Fatal("failed refresh did not leave the desired-again rule absent from the physical filter")
	}
	assertServed := func() {
		t.Helper()
		query := new(dns.Msg).SetQuestion(dns.Fqdn(host), dns.TypeA)
		reply, _, queryErr := (&dns.Client{}).ExchangeContext(t.Context(), query, h.config.UpgradeDNSAddress)
		if queryErr != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("expected the serving resolver to retain the record: %v, %v", reply, queryErr)
		}
		answer, ok := reply.Answer[0].(*dns.A)
		if !ok || answer.A.String() != target {
			t.Fatalf("served answer = %v, want %s", reply.Answer, target)
		}
	}
	assertServed()
	h.source.hostnames = append(h.source.hostnames, *hintedA(host, target))
	h.fixture.mu.Lock()
	h.fixture.failPublish = false
	h.fixture.mu.Unlock()

	safetyReconcile(t, h.r)

	h.assertEffects(t, 4, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	assertServed()
	if !strings.Contains(h.readFilter(t), host) || h.backend.PublishPending() {
		t.Fatal("reconciliation did not restore and publish the desired rule")
	}
	if current := h.snapshot(t); current.CaptureID != saved.CaptureID || len(current.Verified) != 0 {
		t.Fatalf("held reconciliation advanced migration evidence: %+v", current)
	}
}
