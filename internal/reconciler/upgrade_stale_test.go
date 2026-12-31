//go:build unix

package reconciler

import (
	"bytes"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

const piHoleLegacyHost = "192.0.2.42 app.example.com"

func hintedCNAME(hostname, target string) *source.Hostname {
	return &source.Hostname{Name: hostname, Source: "native", RecordHints: &source.RecordHints{Type: "CNAME", Target: target}}
}

// unrelatedClaims is the desired state for names that share the provider with
// the candidate: one to create, one address to update and two to keep. Neither
// provider can retarget a CNAME in place, so the update is an address.
// old.example.com is left out, so its owned record must be deleted. The kept
// names keep those removals below the mass-removal limit.
func unrelatedClaims() []source.Hostname {
	return []source.Hostname{*hintedA("new.example.com", "192.0.2.21"), *hintedA("moved.example.com", "192.0.2.31"),
		*hintedA("kept-one.example.com", "192.0.2.51"), *hintedA("kept-two.example.com", "192.0.2.52")}
}

func assertUnrelatedNamesReconciled(t *testing.T, result *Result) {
	t.Helper()
	has := func(actions []Action, hostname, target string) bool {
		return slices.ContainsFunc(actions, func(a Action) bool {
			return a.Status == StatusSuccess && a.Hostname == hostname && a.Target == target
		})
	}
	if !has(result.Created(), "new.example.com", "192.0.2.21") ||
		!has(result.Created(), "moved.example.com", "192.0.2.31") ||
		!has(result.Deleted(), "moved.example.com", "192.0.2.30") ||
		!has(result.Deleted(), "old.example.com", "192.0.2.20") {
		t.Errorf("unrelated names were not created, updated and deleted: %+v", result.Actions)
	}
}

func (h adGuardUpgradeHarness) seedUnrelated(t *testing.T) {
	t.Helper()
	for _, record := range []provider.Record{
		{Hostname: "old.example.com", Type: provider.RecordTypeA, Target: "192.0.2.20"},
		{Hostname: "moved.example.com", Type: provider.RecordTypeA, Target: "192.0.2.30"},
		{Hostname: "kept-one.example.com", Type: provider.RecordTypeA, Target: "192.0.2.51"},
		{Hostname: "kept-two.example.com", Type: provider.RecordTypeA, Target: "192.0.2.52"},
	} {
		if err := h.backend.Create(t.Context(), record); err != nil {
			t.Fatal(err)
		}
	}
	h.source.hostnames = append(h.source.hostnames, unrelatedClaims()...)
}

func (h adGuardUpgradeHarness) setRows(rows ...string) {
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	h.fixture.rows = rows
}

func (h adGuardUpgradeHarness) hasRow(raw string) bool {
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	return slices.Contains(h.fixture.rows, raw)
}

func TestAdGuardStaleCandidateLeavesOtherNamesReconciling(t *testing.T) {
	for _, tt := range []struct {
		name              string
		change            func(adGuardUpgradeHarness)
		verified, skipped []int
		legacyRow         bool
	}{
		{name: "workload removed", legacyRow: true, change: func(h adGuardUpgradeHarness) {
			h.source.hostnames = h.source.hostnames[1:]
		}},
		{name: "workload retargeted", legacyRow: true, change: func(h adGuardUpgradeHarness) {
			h.source.hostnames[0].RecordHints.Target = "192.0.2.10"
		}},
		{name: "several desired members", legacyRow: true, change: func(h adGuardUpgradeHarness) {
			h.source.hostnames = append(h.source.hostnames, source.Hostname{Name: "app.example.com", Source: "native",
				RecordHints: &source.RecordHints{Type: "AAAA", Target: "2001:db8::42"}})
		}},
		{name: "row gone", skipped: []int{0}, change: func(h adGuardUpgradeHarness) { h.setRows(adGuardPeerRow) }},
		{name: "TTL hint on a row without a TTL", verified: []int{0}, change: func(h adGuardUpgradeHarness) {
			h.source.hostnames[0].RecordHints.TTL = 60
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.seedUnrelated(t)
			h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
			tt.change(h)

			result := safetyReconcile(t, h.r)

			assertUnrelatedNamesReconciled(t, result)
			got := h.snapshot(t)
			if !slices.Equal(got.Verified, tt.verified) || !slices.Equal(got.Skipped, tt.skipped) {
				t.Errorf("verified %v, skipped %v; want %v, %v", got.Verified, got.Skipped, tt.verified, tt.skipped)
			}
			if h.hasRow(adGuardLegacyRow) != tt.legacyRow {
				t.Errorf("legacy row live = %t, want %t", !tt.legacyRow, tt.legacyRow)
			}
		})
	}
}

func TestAdGuardWaitingCandidateIsAdoptedWhenWorkloadReturns(t *testing.T) {
	for _, tt := range []struct {
		name string
		away func() []source.Hostname
	}{
		{name: "absent", away: func() []source.Hostname { return nil }},
		{name: "retargeted", away: func() []source.Hostname {
			return []source.Hostname{*hintedA("app.example.com", "192.0.2.10")}
		}},
		{name: "several members", away: func() []source.Hostname {
			return []source.Hostname{*hintedA("app.example.com", "192.0.2.42"), {Name: "app.example.com", Source: "native",
				RecordHints: &source.RecordHints{Type: "AAAA", Target: "2001:db8::42"}}}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
			wanted := h.source.hostnames
			h.source.hostnames = tt.away()
			safetyReconcile(t, h.r)
			if got := h.snapshot(t); got.Finished || !h.hasRow(adGuardLegacyRow) {
				t.Fatalf("waiting candidate was not kept: %+v", got)
			}

			h.source.hostnames = wanted
			// A rule written while the workload was away has to be withdrawn
			// before the saved row can move.
			safetyReconcile(t, h.r)
			safetyReconcile(t, h.r)

			if got := h.snapshot(t); !slices.Equal(got.Verified, []int{0}) || h.hasRow(adGuardLegacyRow) {
				t.Fatalf("returned workload was not adopted: %+v", got)
			}
			if filter := h.readFilter(t); strings.Count(filter, "|app.example.com^") != 1 ||
				!strings.Contains(filter, "|app.example.com^$dnsrewrite=NOERROR;A;192.0.2.42") {
				t.Fatalf("filter does not hold exactly the adopted rule: %q", filter)
			}
		})
	}
}

func TestUpgradeServedRowKeepsRoutesOnOtherBackends(t *testing.T) {
	here := replacementKey{provider.ProviderIdentity{Type: "adguard", Endpoint: "http://192.0.2.1"}, "app.example.com"}
	there := replacementKey{provider.ProviderIdentity{Type: "pihole", Endpoint: "http://192.0.2.2"}, "app.example.com"}
	other := replacementKey{there.Identity, "other.example.com"}
	compiled := desiredCompilation{UpgradeServed: map[replacementKey]struct{}{here: {}}}
	if compiled.servedElsewhere(here) || !compiled.servedElsewhere(there) || compiled.servedElsewhere(other) {
		t.Fatal("an unowned served row must hold routes for its own name on other backends only")
	}
}

func TestAdGuardDroppedCandidateIsNotAdoptedAfterIdenticalRowReturns(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	wanted := h.source.hostnames
	h.source.hostnames = nil
	h.setRows(adGuardPeerRow)
	safetyReconcile(t, h.r)
	h.setRows(adGuardLegacyRow, adGuardPeerRow)
	h.source.hostnames = wanted
	h.restart(t)

	safetyReconcile(t, h.r)

	h.assertEffects(t, 0, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	if got := h.snapshot(t); !got.Finished || !slices.Equal(got.Skipped, []int{0}) || len(got.Verified) != 0 {
		t.Fatalf("dropped candidate changed: %+v", got)
	}
}

func TestAdGuardWaitingCandidateDoesNotNeedAWriterPause(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.config.UpgradeWritersPaused = false
	h.restart(t)
	h.seedUnrelated(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	wanted := h.source.hostnames
	h.source.hostnames = wanted[1:]

	assertUnrelatedNamesReconciled(t, safetyReconcile(t, h.r))

	// The workload is back after the operator closed the window.
	h.source.hostnames = append(slices.Clone(wanted), *hintedA("later.example.com", "192.0.2.22"))
	result := safetyReconcile(t, h.r)
	if created := result.Created(); len(created) != 1 || created[0].Hostname != "later.example.com" {
		t.Errorf("candidate without a writer pause held another name: %+v", result.Actions)
	}
	if got := h.snapshot(t); len(got.Verified) != 0 || !h.hasRow(adGuardLegacyRow) {
		t.Errorf("candidate was migrated without a writer pause: %+v", got)
	}
}

func TestAdGuardWaitingCandidateAllowsWritesWhileAnotherProviderIsDown(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.r.upgradeEvidence.ready = func() bool { return false }
	h.source.hostnames = []source.Hostname{*hintedA("new.example.com", "192.0.2.21")}
	h.restart(t)

	result := safetyReconcile(t, h.r)

	if len(result.Created()) != 1 {
		t.Fatalf("waiting candidate blocked a create at startup: %+v", result.Actions)
	}
	event, err := h.r.ReconcileHostname(t.Context(), "event.example.com")
	if err != nil || len(event.Created()) != 1 {
		t.Fatalf("waiting candidate blocked an event for another name: %+v, %v", event, err)
	}
	event, err = h.r.ReconcileHostname(t.Context(), "app.example.com")
	if err != nil || len(event.Created()) != 0 || len(event.Skipped()) == 0 {
		t.Fatalf("event for the waiting name did not defer to a full reconciliation: %+v, %v", event, err)
	}
}

func TestAdGuardWaitingCandidateDoesNotBlockPendingPublication(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.source.hostnames = append(h.source.hostnames, *hintedA("peer.example.com", "192.0.2.7"), *hintedA("kept.example.com", "192.0.2.9"))
	h.capture(t, upgradeTestProducer,
		adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow),
		adGuardEvidenceCandidate("peer.example.com", "192.0.2.7", adGuardPeerRow))
	h.source.hostnames[0].RecordHints.Target = "192.0.2.10"
	h.fixture.mu.Lock()
	h.fixture.failPublish = true
	h.fixture.mu.Unlock()
	if err := h.backend.Create(t.Context(), provider.Record{Hostname: "kept.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9"}); err == nil {
		t.Fatal("fixture did not leave a pending publication")
	}
	h.fixture.mu.Lock()
	h.fixture.failPublish = false
	h.fixture.mu.Unlock()

	safetyReconcile(t, h.r)
	safetyReconcile(t, h.r)

	if got := h.snapshot(t); h.backend.PublishPending() || !slices.Equal(got.Verified, []int{1}) {
		t.Fatalf("waiting candidate blocked publication or the next adoption: pending %t, %+v", h.backend.PublishPending(), got)
	}
}

// interruptAdGuardCleanup stops a migration after the old rewrite is deleted and
// before the temporary record is cleaned up.
func (h adGuardUpgradeHarness) interruptAdGuardCleanup(t *testing.T) {
	t.Helper()
	h.fixture.mu.Lock()
	h.fixture.afterDelete = func() { h.fixture.failPublish = true }
	h.fixture.mu.Unlock()
	safetyReconcile(t, h.r)
	h.fixture.mu.Lock()
	h.fixture.failPublish = false
	h.fixture.mu.Unlock()
	if !strings.Contains(h.readFilter(t), "dnsweaver-upgrade-witness") || h.hasRow(adGuardLegacyRow) {
		t.Fatal("fixture did not stop between the deletion and the cleanup")
	}
}

func TestAdGuardInterruptedMigrationFinishesAfterWorkloadLeaves(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer,
		adGuardEvidenceCandidate("peer.example.com", "192.0.2.7", adGuardPeerRow),
		adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.interruptAdGuardCleanup(t)
	// The earlier candidate becomes ready first. It must not start while the
	// later one is unfinished.
	h.source.hostnames = []source.Hostname{*hintedA("peer.example.com", "192.0.2.7")}
	h.restart(t)

	safetyReconcile(t, h.r)
	safetyReconcile(t, h.r)

	if got := h.snapshot(t); !slices.Equal(got.Verified, []int{0, 1}) {
		t.Fatalf("interrupted migration did not finish: %+v", got)
	}
	if filter := h.readFilter(t); strings.Contains(filter, "app.example.com") || strings.Contains(filter, "witness") ||
		!strings.Contains(filter, "|peer.example.com^") {
		t.Fatalf("normal cleanup did not remove the migrated rule: %q", filter)
	}
}

func TestAdGuardInterruptedMigrationHoldsProviderWithoutWriterPause(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.interruptAdGuardCleanup(t)
	before := h.readFilter(t)
	h.source.hostnames = []source.Hostname{*hintedA("new.example.com", "192.0.2.21")}
	h.config.UpgradeWritersPaused = false
	h.restart(t)

	safetyReconcile(t, h.r)

	if h.readFilter(t) != before || h.snapshot(t).Finished {
		t.Fatal("a filter with a temporary record was changed outside the writer pause")
	}
}

func (h upgradeHarness) setInventory(hosts, aliases []string) {
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	h.fixture.hosts, h.fixture.aliases = hosts, aliases
}

func (h upgradeHarness) hasEntry(raw string) bool {
	h.fixture.mu.Lock()
	defer h.fixture.mu.Unlock()
	return slices.Contains(h.fixture.hosts, raw) || slices.Contains(h.fixture.aliases, raw)
}

func (h upgradeHarness) captureHost(t *testing.T) {
	t.Helper()
	h.captureHosts(t, piHoleLegacyHost)
}

func (h upgradeHarness) captureHosts(t *testing.T, rows ...string) {
	t.Helper()
	candidates := make([]upgradeevidence.Candidate, len(rows))
	for i, row := range rows {
		target, hostname, _ := strings.Cut(row, " ")
		candidates[i] = upgradeevidence.Candidate{Section: "dns.hosts", Raw: []byte(row),
			Member: provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: target, TTL: 300}}
	}
	ledger, err := upgradeevidence.Open(h.ledger, "test-instance", h.backend.Identity())
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.CaptureOnce(t.Context(), upgradeTestProducer, candidates)
	if err != nil {
		t.Fatal(err)
	}
}

func TestPiHoleStaleCandidateLeavesOtherNamesReconciling(t *testing.T) {
	for _, tt := range []struct {
		name              string
		host              bool
		claim             *source.Hostname
		gone              bool
		verified, skipped []int
	}{
		{name: "alias workload removed"},
		{name: "address workload removed", host: true},
		{name: "alias workload retargeted", claim: hintedCNAME("app.example.com", "changed.example.com")},
		{name: "address workload retargeted", host: true, claim: hintedA("app.example.com", "192.0.2.10")},
		{name: "alias TTL differs from the row", claim: &source.Hostname{Name: "app.example.com", Source: "native",
			RecordHints: &source.RecordHints{Type: "CNAME", Target: "target.example.com", TTL: 60}}},
		{name: "TTL hint on an address row", host: true, verified: []int{0}, claim: &source.Hostname{Name: "app.example.com", Source: "native",
			RecordHints: &source.RecordHints{Type: "A", Target: "192.0.2.42", TTL: 60}}},
		{name: "alias row gone", gone: true, skipped: []int{0}, claim: hintedCNAME("app.example.com", "target.example.com")},
		{name: "address row gone", host: true, gone: true, skipped: []int{0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			raw := upgradeTestAlias
			hosts := []string{"192.0.2.20 old.example.com" + upgradeTestMarker, "192.0.2.30 moved.example.com" + upgradeTestMarker,
				"192.0.2.51 kept-one.example.com" + upgradeTestMarker, "192.0.2.52 kept-two.example.com" + upgradeTestMarker}
			aliases := []string{upgradeTestControl}
			if tt.host {
				raw = piHoleLegacyHost
				h.captureHost(t)
			} else {
				h.capture(t, upgradeTestProducer, "test-instance")
			}
			switch {
			case tt.gone:
			case tt.host:
				hosts = append(hosts, raw)
			default:
				aliases = append(aliases, raw)
			}
			h.setInventory(hosts, aliases)
			h.source.hostnames = unrelatedClaims()
			if tt.claim != nil {
				h.source.hostnames = append(h.source.hostnames, *tt.claim)
			}

			result := safetyReconcile(t, h.r)

			assertUnrelatedNamesReconciled(t, result)
			got := h.progress(t)
			if !slices.Equal(got.Verified, tt.verified) || !slices.Equal(got.Skipped, tt.skipped) {
				t.Errorf("verified %v, skipped %v; want %v, %v", got.Verified, got.Skipped, tt.verified, tt.skipped)
			}
			if live, want := h.hasEntry(raw), !tt.gone && tt.verified == nil; live != want {
				t.Errorf("legacy row live = %t, want %t", live, want)
			}
		})
	}
}

func TestPiHoleWaitingCandidateIsAdoptedWhenWorkloadReturns(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	wanted := h.source.hostnames
	h.source.hostnames = nil
	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})

	h.source.hostnames = wanted
	safetyReconcile(t, h.r)

	h.assertMutations(t, 0, 1, 0, []string{upgradeTestAlias + upgradeTestMarker, upgradeTestControl})
	if got := h.progress(t); !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("returned workload was not adopted: %+v", got)
	}
}

func TestPiHoleDroppedCandidateIsNotAdoptedAfterIdenticalRowReturns(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	wanted := h.source.hostnames
	h.source.hostnames = nil
	h.setInventory([]string{}, []string{upgradeTestControl})
	safetyReconcile(t, h.r)
	h.setInventory([]string{}, []string{upgradeTestAlias, upgradeTestControl})
	h.source.hostnames = wanted
	h.r = New(h.r.listers, h.r.sources, h.r.providers, WithConfig(h.r.config), WithLogger(quietLogger()),
		WithUpgradeEvidence([]string{upgradeTestProducer}, func() bool { return true }))

	safetyReconcile(t, h.r)

	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
	if got := h.progress(t); !got.Finished || !slices.Equal(got.Skipped, []int{0}) || len(got.Verified) != 0 {
		t.Fatalf("dropped candidate changed: %+v", got)
	}
}

// A backup saved by an attempt that never changed Pi-hole goes stale once other
// aliases change. It protects no change, so it holds only its own candidate.
func TestPiHoleStaleBackupHoldsOnlyItsCandidate(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	capture := h.capture(t, upgradeTestProducer, "test-instance")
	backup := upgradeAliasBackup(h.ledger, capture.CaptureID, 0)
	if err := backup.Save(t.Context(), []string{upgradeTestAlias}); err != nil {
		t.Fatal(err)
	}
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))

	result := safetyReconcile(t, h.r)

	if len(result.Created()) != 1 || len(h.progress(t).Verified) != 0 {
		t.Fatalf("stale backup held another name or was ignored: %+v", result.Actions)
	}
	h.assertMutations(t, 1, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
}

func TestAdGuardStaleBackupHoldsOnlyItsCandidate(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	capture := h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	backup := upgradeRewriteBackup(h.ledger, capture.CaptureID, 0)
	if err := backup.Save(t.Context(), [][]byte{[]byte(adGuardLegacyRow)}); err != nil {
		t.Fatal(err)
	}
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))

	result := safetyReconcile(t, h.r)

	if len(result.Created()) != 1 || len(h.snapshot(t).Verified) != 0 {
		t.Fatalf("stale backup held another name or was ignored: %+v", result.Actions)
	}
	h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
}

func TestPiHoleUnrecordedDropStillRefusesALaterRow(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory mode this test relies on")
	}
	dir := t.TempDir()
	h := newUpgradeHarness(t, dir, nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	h.setInventory([]string{}, []string{upgradeTestControl})
	wanted := h.source.hostnames
	h.source.hostnames = nil
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	safetyReconcile(t, h.r)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if h.progress(t).Finished {
		t.Fatal("fixture recorded the skip")
	}
	h.setInventory([]string{}, []string{upgradeTestAlias, upgradeTestControl})
	h.source.hostnames = wanted

	safetyReconcile(t, h.r)

	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
	if got := h.progress(t); !slices.Equal(got.Skipped, []int{0}) {
		t.Fatalf("later row was not refused: %+v", got)
	}
}

func TestUpgradeCandidateWarnsOnceForEachStateChange(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	var log bytes.Buffer
	h.r.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	warnings := func() []string {
		var lines []string
		for line := range strings.Lines(log.String()) {
			if strings.Contains(line, "hostname=app.example.com") && strings.Contains(line, "type=CNAME") &&
				strings.Contains(line, "target=target.example.com") && strings.Contains(line, "reason=") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	h.source.hostnames = nil

	safetyReconcile(t, h.r)
	safetyReconcile(t, h.r)
	if got := warnings(); len(got) != 1 {
		t.Fatalf("two cycles in one state logged %d warnings: %q", len(got), got)
	}
	h.source.hostnames = []source.Hostname{*hintedCNAME("app.example.com", "changed.example.com")}
	safetyReconcile(t, h.r)
	if got := warnings(); len(got) != 2 {
		t.Fatalf("a new reason logged %d warnings in total: %q", len(got), got)
	}
	h.setInventory([]string{}, []string{upgradeTestControl})
	safetyReconcile(t, h.r)
	safetyReconcile(t, h.r)
	if got := warnings(); len(got) != 3 {
		t.Fatalf("a dropped candidate logged %d warnings in total: %q", len(got), got)
	}
}

func TestPiHoleWaitingCandidateSurvivesUnreadableInventory(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	h.source.hostnames = nil
	// The strict migration reader refuses a zoned address, so this inventory
	// proves nothing about the missing row.
	h.setInventory([]string{"fe80::1%eth0 router.example.com"}, []string{upgradeTestControl})

	safetyReconcile(t, h.r)

	if got := h.progress(t); got.Finished || len(got.Skipped) != 0 {
		t.Fatalf("unverified inventory dropped a candidate: %+v", got)
	}
}

func TestPiHoleInterruptedAddressFinishesAfterWorkloadLeaves(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.captureHost(t)
	h.source.hostnames = nil
	h.setInventory([]string{piHoleLegacyHost, piHoleLegacyHost + upgradeTestMarker}, []string{})

	safetyReconcile(t, h.r)
	safetyReconcile(t, h.r)

	h.assertHosts(t, []string{})
	if got := h.progress(t); !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("interrupted address migration did not finish: %+v", got)
	}
}

func TestPiHoleCaseVariantInventoryKeepsV371EvidencePending(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.r.upgradeEvidence.producers = []string{"v3.7.1"}
	h.source.hostnames[0].RecordHints.TTL = 42
	writeV371Ledger(t, h.ledger, "test-instance", "pihole", h.config.URL, v371PiHoleAlias)
	h.fixture.mu.Lock()
	h.fixture.listBody = `{"config":{"DNS":{"hosts":[],"cnameRecords":[]}}}`
	h.fixture.mu.Unlock()

	safetyReconcile(t, h.r)

	if got := h.progress(t); got.Finished || !slices.Equal(got.Pending(), []int{0}) {
		t.Fatalf("unverified inventory consumed a candidate: %+v", got)
	}
	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})

	h.fixture.mu.Lock()
	h.fixture.listBody = ""
	h.fixture.mu.Unlock()
	safetyReconcile(t, h.r)
	if got := h.progress(t); !got.Finished || !slices.Equal(got.Verified, []int{0}) || len(got.Skipped) != 0 {
		t.Fatalf("candidate was not adopted when the inventory recovered: %+v", got)
	}
}
