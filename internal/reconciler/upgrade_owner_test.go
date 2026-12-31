//go:build unix

package reconciler

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

func TestPiHoleUpgradeEvidenceAfterInstanceIDChange(t *testing.T) {
	for _, scenario := range []string{"finished", "identical row added later", "identical row added later with the same ID", "leftover backup", "unfinished", "different provider"} {
		t.Run(scenario, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			h.config.InstanceID = ""
			h.restart(t)
			var capture upgradeevidence.Snapshot
			if strings.HasPrefix(scenario, "identical row") {
				h.setInventory([]string{piHoleLegacyHost}, []string{upgradeTestControl})
				ledger, err := upgradeevidence.Open(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
				if err != nil {
					t.Fatal(err)
				}
				candidate := upgradeevidence.Candidate{
					Section: "dns.hosts", Raw: []byte(piHoleLegacyHost),
					Member: provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.42", TTL: 300},
				}
				capture, err = ledger.CaptureOnce(t.Context(), upgradeTestProducer, []upgradeevidence.Candidate{candidate})
				if err != nil {
					t.Fatal(err)
				}
				if err := ledger.Verify(t.Context(), capture.CaptureID, 0, func(upgradeevidence.Candidate) error { return nil }); err != nil {
					t.Fatal(err)
				}
				h.setInventory([]string{piHoleLegacyHost, piHoleLegacyHost + " # dnsweaver-owner=v1 instance=default"}, []string{upgradeTestControl})
			} else {
				capture = h.capture(t, upgradeTestProducer, ownedfile.DefaultOwner)
				switch scenario {
				case "finished", "different provider":
					safetyReconcile(t, h.r)
				case "leftover backup":
					ledger, err := upgradeevidence.Open(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
					if err != nil {
						t.Fatal(err)
					}
					if err := ledger.Verify(t.Context(), capture.CaptureID, 0, func(upgradeevidence.Candidate) error { return nil }); err != nil {
						t.Fatal(err)
					}
					if err := upgradeAliasBackup(h.ledger, capture.CaptureID, 0).Save(t.Context(), []string{upgradeTestAlias, upgradeTestControl}); err != nil {
						t.Fatal(err)
					}
				}
			}
			beforeChange, err := upgradeevidence.ReadSnapshot(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
			currentID := strings.HasSuffix(scenario, "same ID")
			if err != nil || beforeChange.Finished != (scenario != "unfinished") {
				t.Fatalf("fixture progress is wrong: finished=%t, error=%v", beforeChange.Finished, err)
			}
			if !currentID {
				h.config.InstanceID = "later"
			}
			h.config.UpgradeWritersPaused = scenario == "leftover backup"
			if scenario == "different provider" {
				h.config.Zone = "example.com"
			}
			h.restart(t)
			held := scenario == "unfinished" || scenario == "different provider"
			assertUpgradeAfterIDChange(t, h.r, h.source, h.ledger, held, !held && !currentID)
		})
	}
}

func TestAdGuardUpgradeEvidenceAfterInstanceIDChange(t *testing.T) {
	for _, scenario := range []string{"finished", "unfinished", "witness with finished evidence"} {
		t.Run(scenario, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.config.InstanceID = ""
			h.config.FilterFile = ""
			h.fixture.filterPath = h.config.ListPath()
			h.restart(t)
			ledger, err := upgradeevidence.Open(h.ledger, ownedfile.DefaultOwner, h.backend.Identity())
			if err != nil {
				t.Fatal(err)
			}
			candidate := adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow)
			capture, err := ledger.CaptureOnce(t.Context(), upgradeTestProducer, []upgradeevidence.Candidate{candidate})
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "finished":
				safetyReconcile(t, h.r)
			case "witness with finished evidence":
				h.interruptAdGuardCleanup(t)
				if err := ledger.Verify(t.Context(), capture.CaptureID, 0, func(upgradeevidence.Candidate) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			beforeChange, err := ledger.Load(t.Context())
			if err != nil || beforeChange.Finished != (scenario != "unfinished") {
				t.Fatalf("fixture progress is wrong: finished=%t, error=%v", beforeChange.Finished, err)
			}
			h.config.InstanceID = "later"
			h.config.UpgradeWritersPaused = false
			h.fixture.mu.Lock()
			h.fixture.filterPath = h.config.ListPath()
			h.fixture.activeRules = nil
			h.fixture.mu.Unlock()
			h.restart(t)
			assertUpgradeAfterIDChange(t, h.r, h.source, h.ledger, scenario != "finished", scenario == "finished")
			if scenario != "finished" {
				if _, err := os.Stat(filepath.Join(h.config.FilterDir, "dnsweaver-later.txt")); !os.IsNotExist(err) {
					t.Errorf("held provider created a new filter: %v", err)
				}
			}
		})
	}
}

func assertUpgradeAfterIDChange(t *testing.T, r *Reconciler, src *testMockSource, path string, held, warned bool) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	r.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	event, err := r.ReconcileHostname(t.Context(), "event.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(event.Created()) == 0 && len(event.Skipped()) > 0; got != held || (!held && len(event.Created()) != 1) {
		t.Errorf("event held = %t, want %t: %+v", got, held, event.Actions)
	}
	src.hostnames = []source.Hostname{*hintedA("new.example.com", "192.0.2.21")}
	cycle := safetyReconcile(t, r)
	if got := createdNames(cycle); held && len(got) > 0 || !held && !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("full cycle created %v, held = %t: %+v", got, held, cycle.Actions)
	}
	wantWarnings := 0
	if warned {
		wantWarnings = 1
	}
	if strings.Count(logs.String(), "finished upgrade evidence ignored") != wantWarnings ||
		warned && !strings.Contains(logs.String(), "saved_instance_id=default") {
		t.Errorf("wanted %d warnings naming the saved ID, got %s", wantWarnings, &logs)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("evidence changed after ID change: %v", err)
	}
}

const v371PiHoleAlias = `[{"section":"dns.cnameRecords","raw":"YXBwLmV4YW1wbGUuY29tLHRhcmdldC5leGFtcGxlLmNvbSw0Mg==","member":{"hostname":"app.example.com","type":"CNAME","target":"target.example.com","ttl":42}}]`

const v371AdGuardRewrite = `[{"section":"rewrite/list","raw":"eyAiZG9tYWluIjoiYXBwLmV4YW1wbGUuY29tIiwgImFuc3dlciI6IjE5Mi4wLjIuNDIiLCAiZW5hYmxlZCI6dHJ1ZSB9","member":{"hostname":"app.example.com","type":"A","target":"192.0.2.42","ttl":300}}]`

// writeV371Ledger uses the 3.7.1 wire order and digest input. Only the owner and
// the test server's endpoint vary. When DNSWEAVER_INSTANCE_ID was unset, the
// release writer serialized "instance_id": "default".
func writeV371Ledger(t *testing.T, path, owner, kind, endpoint, candidates string) string {
	t.Helper()
	capture := fmt.Sprintf(`{"format":"dnsweaver-upgrade-evidence/v1","producer_version":"v3.7.1","instance_id":%q,"provider":{"type":%q,"endpoint":%q,"zone":""},"candidates":%s}`, owner, kind, endpoint, candidates)
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(capture)))
	doc := fmt.Sprintf(`%s,"capture_id":%q,"verified":[],"finished":false}`, strings.TrimSuffix(capture, "}"), id)
	var data bytes.Buffer
	if err := json.Indent(&data, []byte(doc), "", "  "); err != nil {
		t.Fatal(err)
	}
	data.WriteByte('\n')
	if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPiHoleV371EvidenceBindsUnsetInstanceIDAndSurvivesChange(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.config.InstanceID = ""
	h.r.upgradeEvidence.producers = []string{"v3.7.1"}
	h.source.hostnames[0].RecordHints.TTL = 42
	h.restart(t)
	captureID := writeV371Ledger(t, h.ledger, "default", "pihole", h.config.URL, v371PiHoleAlias)

	h.config.InstanceID = "later"
	h.restart(t)
	assertUpgradeAfterIDChange(t, h.r, h.source, h.ledger, true, false)
	h.assertMutations(t, 0, 0, 0, []string{upgradeTestAlias, upgradeTestControl})

	h.config.InstanceID = ""
	h.source.hostnames = []source.Hostname{*hintedCNAME("app.example.com", "target.example.com")}
	h.source.hostnames[0].RecordHints.TTL = 42
	h.restart(t)
	safetyReconcile(t, h.r)
	h.assertMutations(t, 0, 1, 0, []string{"app.example.com,target.example.com,42 # dnsweaver-owner=v1 instance=default", upgradeTestControl})
	got, err := upgradeevidence.ReadSnapshot(h.ledger, "default", h.backend.Identity())
	if err != nil || got.CaptureID != captureID || !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("default-owner release evidence was not adopted: %+v, %v", got, err)
	}
}
