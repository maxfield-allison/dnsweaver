//go:build unix

package reconciler

import (
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

const (
	adGuardImplicitEnabled = `{"domain":"app.example.com","answer":"192.0.2.42"}`
	adGuardReformattedRow  = `{"enabled":true,"answer":"192.0.2.42","domain":"app.example.com"}`
	adGuardReformattedPeer = `{ "answer": "192.0.2.7", "enabled": true, "domain": "peer.example.com" }`
)

func TestAdGuardExplicitEnabledRowIsAdoptedAndWithdrawn(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	capture := h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardImplicitEnabled))
	h.setRows(adGuardReformattedRow, adGuardReformattedPeer)

	safetyReconcile(t, h.r)

	h.assertEffects(t, 2, 1, []string{adGuardReformattedPeer})
	if got := h.snapshot(t); !slices.Equal(got.Verified, []int{0}) || len(got.Skipped) != 0 {
		t.Fatalf("reformatted row was not adopted: %+v", got)
	}
	saved, err := upgradeRewriteBackup(h.ledger, capture.CaptureID, 0).Load(t.Context())
	if err != nil || len(saved) != 2 || string(saved[0]) != adGuardReformattedRow || string(saved[1]) != adGuardReformattedPeer {
		t.Fatalf("backup does not hold the live rows' own bytes: %q, %v", saved, err)
	}

	h.source.hostnames = nil
	safetyReconcile(t, h.r)
	if filter := h.readFilter(t); strings.Contains(filter, "app.example.com") {
		t.Fatalf("adopted rule was not withdrawn: %q", filter)
	}
}

func TestAdGuardInterruptedMigrationSurvivesExplicitEnabledAndReformattedRows(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardImplicitEnabled))
	h.interruptAdGuardCleanup(t)
	// The surviving row loses its explicit enabled field after the delete.
	h.setRows(`{"answer":"192.0.2.7","domain":"peer.example.com"}`)
	h.restart(t)

	safetyReconcile(t, h.r)

	h.assertEffects(t, 3, 1, []string{`{"answer":"192.0.2.7","domain":"peer.example.com"}`})
	if got := h.snapshot(t); !got.Finished || !slices.Equal(got.Verified, []int{0}) {
		t.Fatalf("recovery refused rows with the same content: %+v", got)
	}
	if filter := h.readFilter(t); strings.Contains(filter, "witness") || !strings.Contains(filter, "|app.example.com^") {
		t.Fatalf("recovery did not finish its cleanup: %q", filter)
	}
}

func TestAdGuardChangedRowWaits(t *testing.T) {
	for _, tt := range []struct{ name, row string }{
		{"new field", `{"domain":"app.example.com","answer":"192.0.2.42","enabled":true,"comment":"kept"}`},
		{"disabled", `{"domain":"app.example.com","answer":"192.0.2.42","enabled":false}`},
		{"other spelling", `{"domain":"APP.example.com","answer":"192.0.2.42","enabled":true}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.seedUnrelated(t)
			h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
			h.setRows(tt.row, adGuardPeerRow)

			assertUnrelatedNamesReconciled(t, safetyReconcile(t, h.r))
			safetyReconcile(t, h.r)

			if got := h.snapshot(t); len(got.Verified)+len(got.Skipped) != 0 || !h.hasRow(tt.row) {
				t.Fatalf("changed row did not wait: %+v", got)
			}

			h.setRows(adGuardLegacyRow, adGuardPeerRow)
			safetyReconcile(t, h.r)
			if got := h.snapshot(t); !slices.Equal(got.Verified, []int{0}) || h.hasRow(adGuardLegacyRow) {
				t.Fatalf("restored row was not adopted: %+v", got)
			}
		})
	}
}

func TestAdGuardChangedRowIsSkippedOnceItIsDeleted(t *testing.T) {
	h := newAdGuardUpgradeHarness(t)
	h.capture(t, upgradeTestProducer, adGuardEvidenceCandidate("app.example.com", "192.0.2.42", adGuardLegacyRow))
	h.source.hostnames = nil
	h.setRows(`{"domain":"app.example.com","answer":"192.0.2.42","enabled":false}`, adGuardPeerRow)
	safetyReconcile(t, h.r)
	if got := h.snapshot(t); len(got.Skipped) != 0 {
		t.Fatalf("changed row was skipped: %+v", got)
	}

	// Another answer at the name is not a row for the same record.
	h.setRows(`{"domain":"app.example.com","answer":"192.0.2.90","enabled":true}`, adGuardPeerRow)
	safetyReconcile(t, h.r)
	if got := h.snapshot(t); !slices.Equal(got.Skipped, []int{0}) {
		t.Fatalf("deleted row was not skipped: %+v", got)
	}
}

func TestPiHoleChangedRowWaits(t *testing.T) {
	const foreign = " # dnsweaver-owner=v1 instance=another"
	for _, tt := range []struct {
		name, row string
		host      bool
	}{
		{name: "alias whitespace", row: upgradeTestAlias + " "},
		{name: "alias comment", row: upgradeTestAlias + " # kept"},
		{name: "alias TTL", row: "app.example.com,target.example.com,43"},
		{name: "alias of another instance", row: upgradeTestAlias + foreign},
		{name: "address comment", row: piHoleLegacyHost + " # kept", host: true},
		{name: "address shared", row: piHoleLegacyHost + " also.example.com", host: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t, t.TempDir(), nil)
			hosts, aliases := []string{}, []string{upgradeTestControl}
			if tt.host {
				h.captureHost(t)
				hosts = append(hosts, tt.row)
			} else {
				h.capture(t, upgradeTestProducer, "test-instance")
				aliases = append(aliases, tt.row)
			}
			h.setInventory(hosts, aliases)
			h.source.hostnames = append(h.source.hostnames[:0:0], *hintedA("new.example.com", "192.0.2.21"))

			result := safetyReconcile(t, h.r)

			if got := createdNames(result); !slices.Equal(got, []string{"new.example.com"}) {
				t.Errorf("created %v, want the unrelated name: %+v", got, result.Actions)
			}
			if got := h.progress(t); len(got.Verified)+len(got.Skipped) != 0 || !h.hasEntry(tt.row) {
				t.Errorf("changed row did not wait: %+v", got)
			}
		})
	}
}

func TestLiveStateSkipsOnlyWithoutAnyRowForTheRecord(t *testing.T) {
	for _, tt := range []struct {
		state          upgradeevidence.LiveState
		gone, migrated bool
	}{
		{state: upgradeevidence.LiveState{}, gone: true},
		{state: upgradeevidence.LiveState{Contested: true}, gone: true},
		{state: upgradeevidence.LiveState{Changed: true}},
		{state: upgradeevidence.LiveState{Owned: true}, migrated: true},
		{state: upgradeevidence.LiveState{Owned: true, Changed: true}},
		{state: upgradeevidence.LiveState{Owned: true, Witness: true}},
	} {
		if tt.state.Gone() != tt.gone || tt.state.Migrated() != tt.migrated {
			t.Errorf("%+v: gone %t, migrated %t; want %t, %t", tt.state, tt.state.Gone(), tt.state.Migrated(), tt.gone, tt.migrated)
		}
	}
}

func TestAdGuardAmbiguousInventoryKeepsV371EvidencePending(t *testing.T) {
	for _, tt := range []struct{ name, row string }{
		{"case variant domain", `{"domain":"other.example.com","Domain":"app.example.com","answer":"192.0.2.42"}`},
		{"duplicate enabled", `{"domain":"app.example.com","answer":"192.0.2.42","enabled":false,"enabled":true}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newAdGuardUpgradeHarness(t)
			h.r.upgradeEvidence.producers = []string{"v3.7.1"}
			writeV371Ledger(t, h.ledger, "test-instance", "adguard", h.config.URL, v371AdGuardRewrite)
			h.setRows(tt.row, adGuardPeerRow)

			safetyReconcile(t, h.r)

			h.assertEffects(t, 0, 0, []string{tt.row, adGuardPeerRow})
			if got := h.snapshot(t); got.Finished || !slices.Equal(got.Pending(), []int{0}) {
				t.Fatalf("ambiguous inventory consumed a candidate: %+v", got)
			}

			h.setRows(adGuardLegacyRow, adGuardPeerRow)
			safetyReconcile(t, h.r)
			h.assertEffects(t, 2, 1, []string{adGuardPeerRow})
			if got := h.snapshot(t); !got.Finished || !slices.Equal(got.Verified, []int{0}) || len(got.Skipped) != 0 {
				t.Fatalf("candidate was not adopted when the inventory recovered: %+v", got)
			}
		})
	}
}
