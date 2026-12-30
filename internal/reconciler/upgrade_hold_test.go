//go:build unix

package reconciler

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// misrouted names a provider that does not exist, so routing never completes.
func misrouted() source.Hostname {
	claim := *hintedA("bad.example.com", "192.0.2.77")
	claim.RecordHints.Provider = "no-such-provider"
	return claim
}

func createdNames(result *Result) []string {
	var names []string
	for _, action := range result.Created() {
		names = append(names, action.Hostname)
	}
	slices.Sort(names)
	return names
}

func TestIncompleteDiscoveryHoldsOnlyTheCandidateName(t *testing.T) {
	for _, windowOpen := range []bool{false, true} {
		for _, wanted := range []bool{true, false} {
			name := map[bool]string{true: "window open", false: "window closed"}[windowOpen] +
				map[bool]string{true: ", wanted", false: ", absent"}[wanted]
			t.Run("AdGuard "+name, func(t *testing.T) {
				h := newAdGuardUpgradeHarness(t)
				h.config.UpgradeWritersPaused = windowOpen
				h.restart(t)
				h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
				if !wanted {
					h.source.hostnames = nil
				}
				h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"), misrouted())

				result := safetyReconcile(t, h.r)

				if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
					t.Errorf("created %v, want only the unrelated name: %+v", got, result.Actions)
				}
				h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
				if got := h.snapshot(t); len(got.Verified)+len(got.Skipped) != 0 {
					t.Errorf("incomplete discovery advanced the evidence: %+v", got)
				}
			})
			t.Run("Pi-hole "+name, func(t *testing.T) {
				h := newUpgradeHarness(t, t.TempDir(), nil)
				h.setWindow(t, windowOpen)
				h.capture(t, upgradeTestProducer, "test-instance")
				if !wanted {
					h.source.hostnames = nil
				}
				h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"), misrouted())

				result := safetyReconcile(t, h.r)

				if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
					t.Errorf("created %v, want only the unrelated name: %+v", got, result.Actions)
				}
				h.assertMutations(t, 1, 0, 0, []string{upgradeTestAlias, upgradeTestControl})
				if got := h.progress(t); len(got.Verified)+len(got.Skipped) != 0 {
					t.Errorf("incomplete discovery advanced the evidence: %+v", got)
				}
			})
		}
	}
}

// A missing row proves nothing while a workload may still be undiscovered, and
// the candidate's own name must not gain a record that hides what happened.
func TestIncompleteDiscoveryNeitherSkipsNorRecreatesTheCandidate(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.setRows(adGuardPeerRow)
	h.source.hostnames = append(h.source.hostnames, misrouted())

	result := safetyReconcile(t, h.r)

	if len(result.Created()) != 0 || len(h.snapshot(t).Skipped) != 0 {
		t.Fatalf("partial cycle acted on the candidate: %+v, %+v", h.snapshot(t), result.Actions)
	}
	h.source.hostnames = h.source.hostnames[:1]
	safetyReconcile(t, h.r)
	if got := h.snapshot(t); !slices.Equal(got.Skipped, []int{0}) {
		t.Fatalf("complete cycle did not skip the missing row: %+v", got)
	}
}

func TestEventAfterRestartHoldsOnlyTheCandidateName(t *testing.T) {
	for _, windowOpen := range []bool{false, true} {
		h := newAdGuardUpgradeHarness(t)
		h.config.UpgradeWritersPaused = windowOpen
		h.restart(t)
		h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))

		other, err := h.r.ReconcileHostname(t.Context(), "event.example.com")
		if err != nil || len(other.Created()) != 1 {
			t.Errorf("window open %t: event for another name was held: %+v, %v", windowOpen, other, err)
		}
		own, err := h.r.ReconcileHostname(t.Context(), "app.example.com")
		if err != nil || len(own.Created()) != 0 || len(own.Skipped()) == 0 {
			t.Errorf("window open %t: event for the candidate did not wait: %+v, %v", windowOpen, own, err)
		}
	}
}

func TestAdditiveModeWaitsWithoutHoldingOtherNames(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	instance, _ := h.r.providers.Get("dns")
	instance.Mode = provider.ModeAdditive
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))

	result := safetyReconcile(t, h.r)

	if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
	}
	h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	if got := h.snapshot(t); len(got.Verified)+len(got.Skipped) != 0 {
		t.Errorf("additive mode advanced the evidence: %+v", got)
	}
}

// A backup is the first durable step of a migration. While the window is open
// it holds other writes, so the next complete cycle can still use it. With the
// window closed, live rows that never changed prove that nothing is in flight.
func TestSavedBackupHoldsPartialCyclesOnlyWhileAMigrationIsPossible(t *testing.T) {
	for _, tt := range []struct {
		name       string
		windowOpen bool
		converted  bool
		unreadable bool
		held       bool
	}{
		{name: "window open", windowOpen: true, held: true},
		{name: "window closed, original row intact"},
		{name: "window closed, row converted", converted: true, held: true},
		{name: "window closed, inventory unverified", unreadable: true, held: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			h.setWindow(t, tt.windowOpen)
			capture := h.capture(t, upgradeTestProducer, "test-instance")
			backup := upgradeAliasBackup(h.ledger, capture.CaptureID, 0)
			if err := backup.Save(t.Context(), []string{upgradeTestAlias, upgradeTestControl}); err != nil {
				t.Fatal(err)
			}
			hosts, aliases := []string{}, []string{upgradeTestAlias, upgradeTestControl}
			if tt.converted {
				aliases[0] += upgradeTestMarker
			}
			if tt.unreadable {
				hosts = append(hosts, "fe80::1%eth0 router.example.com")
			}
			h.setInventory(hosts, aliases)
			h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"), misrouted())

			event, err := h.r.ReconcileHostname(t.Context(), "event.example.com")
			if err != nil || (len(event.Skipped()) != 0) != tt.held {
				t.Errorf("event held = %t, want %t: %+v, %v", len(event.Skipped()) != 0, tt.held, event.Actions, err)
			}
			result := safetyReconcile(t, h.r)

			if held := len(result.Created()) == 0; held != tt.held {
				t.Errorf("provider held = %t, want %t: %+v", held, tt.held, result.Actions)
			}
		})
	}
}

// The strict migration reader refuses a zoned address. No backup exists, so
// nothing can be in flight and only the candidate waits.
func TestUnverifiedInventoryHoldsOnlyTheCandidateName(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	h.setInventory([]string{"fe80::1%eth0 router.example.com"}, []string{upgradeTestAlias, upgradeTestControl})
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))

	result := safetyReconcile(t, h.r)

	if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
	}
	if got := h.progress(t); len(got.Verified)+len(got.Skipped) != 0 {
		t.Errorf("unverified inventory advanced the evidence: %+v", got)
	}
}

func TestFailedAttemptThatChangedNothingHoldsOnlyItsCandidate(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))
	// Migration checks this before it saves a backup.
	h.fixture.filteringOff = true

	result := safetyReconcile(t, h.r)

	if got := createdNames(result); !slices.Contains(got, "new.example.com") {
		t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
	}
	if backups, err := os.ReadDir(h.config.UpgradeStateDir); err != nil || slices.ContainsFunc(backups, func(e os.DirEntry) bool {
		return strings.Contains(e.Name(), "rewrite-backup")
	}) {
		t.Errorf("fixture reached the first durable step: %v, %v", backups, err)
	}
	if !h.hasRow(adGuardLegacyRow) || len(h.snapshot(t).Verified) != 0 {
		t.Error("a refused attempt changed its candidate")
	}
}

// Pi-hole changes an alias in one write, so two copies of it are not a half
// finished migration, and they must not hold the provider.
func TestPiHoleDuplicateAliasHoldsOnlyItsName(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	h.capture(t, upgradeTestProducer, "test-instance")
	aliases := []string{upgradeTestAlias, upgradeTestAlias + upgradeTestMarker, upgradeTestControl}
	h.setInventory([]string{}, aliases)
	h.source.hostnames = append(h.source.hostnames, *hintedA("new.example.com", "192.0.2.21"))

	result := safetyReconcile(t, h.r)

	if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
	}
	h.assertMutations(t, 1, 0, 0, aliases)
}

// One address proves its new row but not its DNS answer. The resolver is shared,
// so later rows must stay as they are, and other names must keep reconciling.
func TestUnprovenAddressStopsLaterAdoptionsButNotOtherNames(t *testing.T) {
	h := newUpgradeHarness(t, t.TempDir(), nil)
	const second = "192.0.2.43 next.example.com"
	h.captureHosts(t, piHoleLegacyHost, second)
	h.setInventory([]string{piHoleLegacyHost, second}, []string{})
	h.config.UpgradeDNSAddress = "127.0.0.1:1"
	h.setWindow(t, true)
	h.source.hostnames = []source.Hostname{*hintedA("app.example.com", "192.0.2.42"), *hintedA("next.example.com", "192.0.2.43"),
		*hintedA("new.example.com", "192.0.2.21")}

	result := safetyReconcile(t, h.r)

	if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
	}
	if !h.hasEntry(second) || h.hasEntry(piHoleLegacyHost) || len(h.progress(t).Verified) != 0 {
		t.Errorf("a failed DNS proof did not stop the next adoption: %+v", h.progress(t))
	}
	var log bytes.Buffer
	h.r.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	safetyReconcile(t, h.r)
	if strings.Contains(log.String(), "upgrade") {
		t.Errorf("an unchanged failure was reported again: %s", log.String())
	}
}

func TestPartialDiscoveryKeepsAPendingPublicationUnpublished(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.seedPendingPublish(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.source.err = errors.New("partial discovery")

	safetyReconcile(t, h.r)

	h.assertEffects(t, 1, 0, []string{adGuardLegacyRow, adGuardPeerRow})
	if !h.backend.PublishPending() || h.snapshot(t).Finished {
		t.Fatal("partial discovery activated a pending publication or advanced the evidence")
	}
}
