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

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
)

const (
	upgradeTestProducer = "3.7.9-fixture"
	upgradeTestAlias    = "app.example.com,target.example.com,42"
	upgradeTestControl  = "control.example.com,other.example.com"
	upgradeTestMarker   = " # dnsweaver-owner=v1 instance=test-instance"
)

type upgradeHTTPFixture struct {
	mu               sync.Mutex
	hosts, aliases   []string
	patches, deletes int
	puts             int
	failList         bool
	listBody         string
}

func (f *upgradeHTTPFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
		_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture","validity":300}}`)
	case r.Header.Get("X-FTL-SID") != "fixture":
		w.WriteHeader(http.StatusUnauthorized)
	case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
		if f.failList {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if f.listBody != "" {
			_, _ = fmt.Fprint(w, f.listBody)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{
			"dns": map[string][]string{"hosts": f.hosts, "cnameRecords": f.aliases},
		}})
	case r.Method == http.MethodPatch && r.URL.Path == "/api/config":
		f.patches++
		var payload struct {
			Config struct {
				DNS struct {
					CnameRecords []string
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Config.DNS.CnameRecords == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.aliases = payload.Config.DNS.CnameRecords
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/config/dns/hosts/"):
		f.puts++
		f.hosts = append(f.hosts, strings.TrimPrefix(r.URL.Path, "/api/config/dns/hosts/"))
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/config/dns/cnameRecords/"):
		f.puts++
		f.aliases = append(f.aliases, strings.TrimPrefix(r.URL.Path, "/api/config/dns/cnameRecords/"))
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/config/dns/hosts/"):
		f.deletes++
		raw := strings.TrimPrefix(r.URL.Path, "/api/config/dns/hosts/")
		f.hosts = slices.DeleteFunc(f.hosts, func(row string) bool { return row == raw })
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/config/dns/cnameRecords/"):
		f.deletes++
		raw := strings.TrimPrefix(r.URL.Path, "/api/config/dns/cnameRecords/")
		f.aliases = slices.DeleteFunc(f.aliases, func(row string) bool { return row == raw })
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func upgradeResolverFixture(t *testing.T, beforeReply func()) string {
	t.Helper()
	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if beforeReply != nil {
			beforeReply()
		}
		reply := new(dns.Msg).SetReply(req)
		q := req.Question[0]
		value := "target.example.com."
		switch q.Qtype {
		case dns.TypeA:
			value = "192.0.2.42"
		case dns.TypeAAAA:
			value = "2001:db8::42"
		}
		rr, err := dns.NewRR(fmt.Sprintf("%s 42 IN %s %s", q.Name, dns.TypeToString[q.Qtype], value))
		if err == nil {
			reply.Answer = []dns.RR{rr}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = socket.Close() })
	return socket.LocalAddr().String()
}

type upgradeHarness struct {
	r       *Reconciler
	backend *pihole.Provider
	config  pihole.Config
	client  *http.Client
	fixture *upgradeHTTPFixture
	source  *testMockSource
	ledger  string
}

func newUpgradeHarness(t *testing.T, stateDir string, ctxSetup func()) upgradeHarness {
	t.Helper()
	raw := &upgradeHTTPFixture{hosts: []string{}, aliases: []string{upgradeTestAlias, upgradeTestControl}}
	httpServer := httptest.NewServer(http.HandlerFunc(raw.serveHTTP))
	t.Cleanup(httpServer.Close)
	cfg := pihole.Config{
		Mode: pihole.ModeAPI, APIVersion: "v6", InstanceID: "test-instance", TTL: 300,
		URL: httpServer.URL, Password: "fixture",
		UpgradeStateDir: stateDir, UpgradeWritersPaused: true, UpgradeDNSAddress: upgradeResolverFixture(t, ctxSetup),
	}
	claim := source.Hostname{Name: "app.example.com", Source: "native", RecordHints: &source.RecordHints{
		Type: "CNAME", Target: "target.example.com",
	}}
	sourceMock := newTestMockSource("native", claim)
	r, _, _ := liveSetHarness(t, setTestCapabilities(false, false), sourceMock, []workload.Workload{
		{ID: "one", Name: "one", Platform: workload.PlatformDocker},
	})
	r.upgradeEvidence = upgradeEvidencePolicy{producers: []string{upgradeTestProducer}, ready: func() bool { return true }}
	r.config.AdoptExisting = true
	r.config.CleanupOrphans = true
	h := upgradeHarness{r: r, config: cfg, client: httpServer.Client(), fixture: raw, source: sourceMock, ledger: filepath.Join(stateDir, upgradeevidence.Filename)}
	h.restart(t)
	return h
}

func (h *upgradeHarness) restart(t *testing.T) {
	t.Helper()
	backend, err := pihole.New("dns", &h.config, pihole.WithProviderHTTPClient(h.client), pihole.WithProviderLogger(quietLogger()))
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := h.r.providers.Get("dns")
	inst.Provider, inst.Identity, inst.InstanceID = backend, backend.Identity(), h.config.InstanceID
	h.backend = backend
	cfg := h.r.config
	cfg.InstanceID = h.config.InstanceID
	h.r = New(h.r.listers, h.r.sources, h.r.providers, WithConfig(cfg), WithLogger(quietLogger()),
		WithUpgradeEvidence(h.r.upgradeEvidence.producers, h.r.upgradeEvidence.ready))
}

// setWindow restarts with the paused-writer setting changed, as an operator would.
func (h *upgradeHarness) setWindow(t *testing.T, open bool) {
	t.Helper()
	h.config.UpgradeWritersPaused = open
	h.restart(t)
}

func TestUpgradeConsumerDefaultOwnerSurvivesRestart(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.config.InstanceID = ""
	h.restart(t)
	capture := h.capture(t, upgradeTestProducer, ownedfile.DefaultOwner)

	var logs bytes.Buffer
	h.r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + " # dnsweaver-owner=v1 instance=default", upgradeTestControl})
	got, err := upgradeevidence.ReadSnapshot(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
	if err != nil || got.CaptureID != capture.CaptureID || !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("default evidence was not checkpointed: %+v, %v", got, err)
	}

	h.restart(t)
	h.r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	inst, _ := h.r.providers.Get("dns")
	if h.r.upgradeInstanceEventHeld(t.Context(), inst, "app.example.com") {
		t.Fatal("event reconciliation held on completed default evidence after restart")
	}
	h.source.hostnames = nil
	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 1, 1, []string{upgradeTestControl})
	assertUpgradeAdoptionLog(t, &logs, "CNAME", "target.example.com", 1)
}

func assertUpgradeAdoptionLog(t *testing.T, logs *bytes.Buffer, recordType, target string, want int) {
	t.Helper()
	count := 0
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if !strings.Contains(line, `msg="upgrade record adopted"`) {
			continue
		}
		count++
		for _, field := range []string{"level=INFO", "provider=dns", "hostname=app.example.com", "type=" + recordType, "target=" + target} {
			if !strings.Contains(line, field) {
				t.Errorf("adoption log missing %q: %s", field, line)
			}
		}
	}
	if count != want {
		t.Fatalf("adoption log entries = %d, want %d", count, want)
	}
}

func TestUpgradeConsumerRefusesDefaultEvidenceWithNamedOwner(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	capture := h.capture(t, upgradeTestProducer, ownedfile.DefaultOwner)

	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
	got, err := upgradeevidence.ReadSnapshot(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
	if err != nil || got.CaptureID != capture.CaptureID || got.Finished || len(got.Verified) != 0 || len(got.Skipped) != 0 {
		t.Fatalf("refusal did not preserve default evidence: %+v, %v", got, err)
	}
}

func (h upgradeHarness) capture(t *testing.T, producer, owner string) upgradeevidence.Snapshot {
	t.Helper()
	return h.captureAlias(t, producer, owner, upgradeTestAlias, "target.example.com")
}

func (h upgradeHarness) captureAlias(t *testing.T, producer, owner, raw, target string) upgradeevidence.Snapshot {
	t.Helper()
	ledger, err := upgradeevidence.Open(h.ledger, owner, h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	candidate := upgradeevidence.Candidate{Section: "dns.cnameRecords", Raw: []byte(raw), Member: provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: target, TTL: 300,
	}}
	snapshot, err := ledger.CaptureOnce(t.Context(), producer, []upgradeevidence.Candidate{candidate})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func (h upgradeHarness) progress(t *testing.T) upgradeevidence.Snapshot {
	t.Helper()
	snapshot, err := upgradeevidence.ReadSnapshot(h.ledger, "test-instance", h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func (h upgradeHarness) assertMutations(t *testing.T, puts, patches, deletes int, aliases []string) {
	t.Helper()
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	if h.fixture.puts != puts || h.fixture.patches != patches || h.fixture.deletes != deletes || !slices.Equal(h.fixture.aliases, aliases) {
		t.Errorf("PUT/PATCH/DELETE = %d/%d/%d, aliases %q. Want %d/%d/%d and %q",
			h.fixture.puts, h.fixture.patches, h.fixture.deletes, h.fixture.aliases, puts, patches, deletes, aliases)
	}
}

func TestUpgradeConsumerRecoversAfterCheckpointFailsAndAllowsOwnedWithdrawal(t *testing.T) {
	for _, tt := range []struct {
		name      string
		withdrawn bool
	}{{name: "workload stays"}, {name: "workload leaves before recovery", withdrawn: true}} {
		t.Run(tt.name, func(t *testing.T) { testUpgradeCheckpointRecovery(t, tt.withdrawn) })
	}
}

func testUpgradeCheckpointRecovery(t *testing.T, withdrawn bool) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, upgradeevidence.Filename)
	var checkpointFault sync.Once
	h := newUpgradeHarness(t, dir, func() {
		checkpointFault.Do(func() {
			if err := os.Rename(path, path+".old"); err != nil {
				t.Error(err)
				return
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
			}
		})
	})
	capture := h.capture(t, upgradeTestProducer, "test-instance")

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	h.r.logger = logger
	safetyReconcile(t, h.r)
	assertUpgradeAdoptionLog(t, &logs, "CNAME", "target.example.com", 0)
	h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + upgradeTestMarker, upgradeTestControl})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if h.progress(t).Finished {
		t.Fatal("checkpoint unexpectedly completed")
	}
	backupPath := fmt.Sprintf("%s.%s.0.cname-backup.json", path, capture.CaptureID)
	info, err := os.Stat(backupPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("durable backup = %v, %v", info, err)
	}

	h.r = New(h.r.listers, h.r.sources, h.r.providers, WithConfig(h.r.config), WithLogger(logger),
		WithUpgradeEvidence([]string{upgradeTestProducer}, func() bool { return true }))
	if !withdrawn {
		safetyReconcile(t, h.r)
		h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + upgradeTestMarker, upgradeTestControl})
		if !h.progress(t).Finished {
			t.Fatal("exact retry did not checkpoint")
		}
	}
	h.source.hostnames = nil
	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 1, 1, []string{upgradeTestControl})
	// The marked row was already dnsweaver's, so withdrawal records it as
	// migrated and ordinary cleanup removes it.
	if got := h.progress(t); got.CaptureID != capture.CaptureID || !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("withdrawal did not leave completed evidence: %+v", got)
	}
	assertUpgradeAdoptionLog(t, &logs, "CNAME", "target.example.com", 1)
}

func TestUpgradeConsumerRejectsAmbiguousSelfReferentialAndAdditiveAdoption(t *testing.T) {
	for _, tt := range []struct {
		name, raw, target string
		addTarget         string
		mode              provider.OperationalMode
	}{
		{name: "ambiguous CNAME", raw: upgradeTestAlias, target: "target.example.com", addTarget: "conflict.example.com"},
		{name: "self-referential CNAME", raw: "app.example.com,APP.example.com.,42", target: "APP.example.com."},
		{name: "additive mode", raw: upgradeTestAlias, target: "target.example.com", mode: provider.ModeAdditive},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			h.captureAlias(t, upgradeTestProducer, "test-instance", tt.raw, tt.target)
			h.source.hostnames[0].RecordHints.Target = tt.target
			if tt.addTarget != "" {
				h.source.hostnames = append(h.source.hostnames, source.Hostname{Name: "app.example.com", Source: "native",
					RecordHints: &source.RecordHints{Type: "CNAME", Target: tt.addTarget}})
			}
			if tt.mode != "" {
				instance, _ := h.r.providers.Get("dns")
				instance.Mode = tt.mode
			}
			h.fixture.mu.Lock()
			h.fixture.aliases[0] = tt.raw
			h.fixture.mu.Unlock()

			safetyReconcile(t, h.r)

			h.assertMutations(t, 0, 0, 0, []string{tt.raw, upgradeTestControl})
			if h.progress(t).Finished {
				t.Fatal("invalid adoption was checkpointed")
			}
		})
	}
}

func (h upgradeHarness) assertHosts(t *testing.T, want []string) {
	t.Helper()
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	if !slices.Equal(h.fixture.hosts, want) {
		t.Errorf("hosts = %q, want %q", h.fixture.hosts, want)
	}
}

func TestUpgradeConsumerHoldsUnsafeCyclesAndEvidence(t *testing.T) {
	for _, tt := range []struct {
		name       string
		setup      func(*testing.T, upgradeHarness)
		noEvidence bool
	}{
		{name: "missing evidence", noEvidence: true},
		{name: "wrong owner", noEvidence: true, setup: func(t *testing.T, h upgradeHarness) { h.capture(t, upgradeTestProducer, "another") }},
		{name: "unsupported producer", noEvidence: true, setup: func(t *testing.T, h upgradeHarness) { h.capture(t, "other", "test-instance") }},
		{name: "malformed evidence", noEvidence: true, setup: func(t *testing.T, h upgradeHarness) {
			if err := os.WriteFile(h.ledger, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "paused provider manager", setup: func(_ *testing.T, h upgradeHarness) { h.r.upgradeEvidence.ready = func() bool { return false } }},
		{name: "late provider", setup: func(t *testing.T, h upgradeHarness) {
			var calls int
			h.r.upgradeEvidence.ready = func() bool {
				calls++
				if calls == 2 {
					err := h.r.providers.CreateInstance(provider.ProviderInstanceConfig{
						Name: "late", TypeName: "mock", RecordType: provider.RecordTypeA, Domains: []string{"*.fixture.invalid"}, Target: "192.0.2.1", TTL: 300,
					})
					if err != nil {
						t.Error(err)
					}
				}
				return true
			}
		}},
		{name: "duplicate binding", setup: func(t *testing.T, h upgradeHarness) {
			h.r.providers.RegisterFactory("duplicate", func(provider.FactoryConfig) (provider.Provider, error) { return h.backend, nil })
			err := h.r.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "duplicate", TypeName: "duplicate", RecordType: provider.RecordTypeA, Domains: []string{"*.fixture.invalid"}, Target: "192.0.2.1", TTL: 300,
			})
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "partial source", setup: func(_ *testing.T, h upgradeHarness) { h.source.err = errors.New("partial discovery") }},
		{name: "unavailable provider list", setup: func(_ *testing.T, h upgradeHarness) {
			h.fixture.mu.Lock()
			defer h.fixture.mu.Unlock()
			h.fixture.failList = true
		}},
		{name: "dry run", setup: func(_ *testing.T, h upgradeHarness) { h.r.SetDryRun(true) }},
		{name: "disabled", setup: func(_ *testing.T, h upgradeHarness) { h.r.SetEnabled(false) }},
		{name: "desired drift", setup: func(_ *testing.T, h upgradeHarness) { h.source.hostnames[0].RecordHints.Target = "changed.example.com" }},
		{name: "raw drift", setup: func(_ *testing.T, h upgradeHarness) {
			h.fixture.mu.Lock()
			defer h.fixture.mu.Unlock()
			h.fixture.aliases[0] += " "
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			if !tt.noEvidence {
				h.capture(t, upgradeTestProducer, "test-instance")
			}
			if tt.setup != nil {
				tt.setup(t, h)
			}
			h.fixture.mu.Lock()
			aliases := slices.Clone(h.fixture.aliases)
			h.fixture.mu.Unlock()

			safetyReconcile(t, h.r)

			h.assertMutations(t, 0, 0, 0, aliases)
			if tt.noEvidence {
				return
			}
			if got := h.progress(t); len(got.Verified)+len(got.Skipped) != 0 {
				t.Fatalf("unsafe cycle advanced the evidence: %+v", got)
			}
		})
	}
}

func TestUpgradeConsumerAdoptsExactAddressWithHTTPAndDNS(t *testing.T) {
	for _, tt := range []struct {
		kind            provider.RecordType
		address, manual string
	}{
		{kind: provider.RecordTypeA, address: "192.0.2.42", manual: "192.0.2.43 app.example.com"},
		{kind: provider.RecordTypeAAAA, address: "2001:db8::42", manual: "2001:db8::43 app.example.com"},
	} {
		t.Run(string(tt.kind), func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			raw := tt.address + "  app.example.com"
			h.fixture.mu.Lock()
			h.fixture.hosts = []string{raw, tt.manual}
			h.fixture.aliases = []string{}
			h.fixture.mu.Unlock()
			h.source.hostnames = []source.Hostname{{Name: "app.example.com", Source: "native",
				RecordHints: &source.RecordHints{Type: string(tt.kind), Target: tt.address}}}
			ledger, err := upgradeevidence.Open(h.ledger, "test-instance", h.backend.Identity())
			if err != nil {
				t.Fatal(err)
			}
			_, err = ledger.CaptureOnce(t.Context(), upgradeevidence.ReviewedImportProducer, []upgradeevidence.Candidate{{
				Section: "dns.hosts", Raw: []byte(raw), Member: provider.Record{
					Type: tt.kind, Hostname: "app.example.com", Target: tt.address, TTL: 300,
				},
			}})
			if err != nil {
				t.Fatal(err)
			}

			safetyReconcile(t, h.r)
			h.assertMutations(t, 1, 0, 1, nil)
			if !h.progress(t).Finished {
				t.Fatal("address adoption was not checkpointed")
			}
			h.assertHosts(t, []string{tt.manual, raw + upgradeTestMarker})

			h.source.hostnames = nil
			safetyReconcile(t, h.r)

			h.assertMutations(t, 1, 0, 2, nil)
			h.assertHosts(t, []string{tt.manual})
			if !h.progress(t).Finished {
				t.Fatal("ordinary withdrawal altered completed evidence")
			}
		})
	}
}

func TestUpgradeBackupRejectsConflictingOriginal(t *testing.T) {
	dir := t.TempDir()
	backup := upgradeAliasBackup(filepath.Join(dir, upgradeevidence.Filename), "capture", 0)
	original := []string{upgradeTestAlias, upgradeTestControl}
	if err := backup.Save(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	if err := backup.Save(context.Background(), []string{upgradeTestAlias}); err == nil {
		t.Fatal("conflicting backup was accepted")
	}
	got, err := backup.Load(context.Background())
	if err != nil || !slices.Equal(got, original) {
		t.Fatalf("retained backup = %v, %v", got, err)
	}
}

func TestUpgradeConsumerStopsLaterCandidateAndOrdinaryWritesAtFailedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, upgradeevidence.Filename)
	var checkpointFault sync.Once
	h := newUpgradeHarness(t, dir, func() {
		checkpointFault.Do(func() {
			if err := os.Rename(path, path+".old"); err != nil {
				t.Error(err)
				return
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
			}
		})
	})
	h.source.hostnames = append(h.source.hostnames, source.Hostname{Name: "control.example.com", Source: "native",
		RecordHints: &source.RecordHints{Type: "CNAME", Target: "other.example.com"}},
		*hintedA("new.example.com", "192.0.2.42"))
	ledger, err := upgradeevidence.Open(path, "test-instance", h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.CaptureOnce(t.Context(), upgradeTestProducer, []upgradeevidence.Candidate{
		{Section: "dns.cnameRecords", Raw: []byte(upgradeTestAlias), Member: provider.Record{
			Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "target.example.com", TTL: 300,
		}},
		{Section: "dns.cnameRecords", Raw: []byte(upgradeTestControl), Member: provider.Record{
			Hostname: "control.example.com", Type: provider.RecordTypeCNAME, Target: "other.example.com", TTL: 300,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	safetyReconcile(t, h.r)

	h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + upgradeTestMarker, upgradeTestControl})
}

func TestUpgradeConsumerMissingEvidenceAllowsNormalConfirmedCreate(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.42"))

	safetyReconcile(t, h.r)

	h.assertMutations(t, 1, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
	if _, err := os.Lstat(h.ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("normal creation created upgrade evidence: %v", err)
	}
}

func TestPiHoleUpgradeWaitsForConflictingRoutedTTLs(t *testing.T) {
	for _, tt := range []struct {
		name                string
		sameWorkload        bool
		firstTTL, secondTTL int
	}{
		{"across workloads", false, 42, 99},
		{"across workloads reversed", false, 99, 42},
		{"within one workload", true, 42, 99},
		{"within one workload reversed", true, 99, 42},
		{"routed default versus explicit TTL", true, 0, 99},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			h.r.upgradeEvidence.producers = []string{"v3.7.1"}
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			sources := source.NewRegistry(quietLogger())
			claims := &upgradeClaimsByWorkload{testMockSource: newTestMockSource("native")}
			sources.Register(claims)
			h.r.listers, h.r.sources = []workload.Lister{lister}, sources
			instance, _ := h.r.providers.Get("dns")
			instance.TTL = 42
			h.restart(t)
			if h.r.dockerScope != "" || h.config.TTL != 300 {
				t.Fatal("fixture requires explicit discovery and an independent Pi-hole default TTL")
			}
			captureID := writeV371Ledger(t, h.ledger, "test-instance", "pihole", h.config.URL, v371PiHoleAlias)
			first, second := upgradeAliasClaim(tt.firstTTL), upgradeAliasClaim(tt.secondTTL)
			lister.AddWorkload("one", nil)
			if tt.sameWorkload {
				claims.byName = map[string][]source.Hostname{"one": {first, second}}
			} else {
				lister.AddWorkload("two", nil)
				claims.byName = map[string][]source.Hostname{"one": {first}, "two": {second}}
			}

			result := safetyReconcile(t, h.r)

			h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
			if got := h.progress(t); got.Finished || !slices.Equal(got.Pending(), []int{0}) {
				t.Fatalf("TTL disagreement consumed the candidate: %+v", got)
			}
			key := upgradeCandidateKey{h.backend.Identity(), captureID, 0}
			if reason := h.r.upgradeWaitingReason(key); reason != "workloads currently want different TTLs for this record" {
				t.Fatalf("wait reason = %q", reason)
			}
			if result.DesiredMembers != 1 || result.FailedCount() != 0 {
				t.Fatalf("conflicting declarations changed the ordinary desired member: %+v", result)
			}

			lister.workloads = lister.workloads[:1]
			claims.byName["one"] = []source.Hostname{upgradeAliasClaim(42)}
			safetyReconcile(t, h.r)
			h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + upgradeTestMarker, upgradeTestControl})
			if got := h.progress(t); !got.Finished || !slices.Equal(got.Verified, []int{0}) || len(got.Skipped) != 0 {
				t.Fatalf("candidate was not adopted after TTLs agreed: %+v", got)
			}
		})
	}
}

type upgradeClaimsByWorkload struct {
	*testMockSource
	byName map[string][]source.Hostname
}

func (s *upgradeClaimsByWorkload) Extract(_ context.Context, w workload.Workload) ([]source.Hostname, error) {
	return s.byName[w.Name], nil
}

func upgradeAliasClaim(ttl int) source.Hostname {
	claim := hintedCNAME("app.example.com", "target.example.com")
	claim.RecordHints.TTL = ttl
	return *claim
}
