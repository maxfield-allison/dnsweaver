package reconciler

import (
	"errors"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// restartScoped returns a reconciler with no memory of earlier cycles whose
// Docker adapter reports an automatic scope, as a restarted dnsweaver does.
func (h *ownedHarness) restartScoped() *Reconciler {
	cfg := DefaultConfig()
	cfg.InstanceID = "test-instance"
	lister := scopedDockerFixture{h.lister, "manager"}
	return New([]workload.Lister{lister}, h.sources, h.providers, WithConfig(cfg), WithLogger(quietLogger()))
}

func heldAsUnverified(result *Result) bool {
	for _, action := range result.Skipped() {
		if strings.Contains(action.Error, errVolatileDockerScope) {
			return true
		}
	}
	return false
}

// With a Docker scope, a member of a backend that proves ownership itself is
// verified from the owned list the backend returned, so a restart does not
// hold it and its withdrawal does not leave it behind.
func TestDockerScopeUsesTheOwnedListWhereProvenanceAllowsIt(t *testing.T) {
	for name, newBackend := range map[string]func(string) *ownedBackend{
		"container": newContainerBackend,
		"row":       newRowBackend,
	} {
		t.Run(name, func(t *testing.T) {
			backend := newBackend("dns")
			backend.seedOwned(ownedA("app.example.com", "192.0.2.10"))
			// Same type and target at another name, written by someone else.
			backend.AddRecord(ownedA("twin.example.com", "192.0.2.10"))
			h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"))

			kept := h.reconcile(h.restartScoped())
			if heldAsUnverified(kept) {
				t.Fatalf("an owned member was held as unverified after a restart: %+v", kept.Actions)
			}

			h.setDesired()
			h.lister.workloads[0].Labels = map[string]string{} // explicit labels: the workload no longer claims it
			withdrawn := h.reconcile(h.restartScoped())
			if got := deletedTargets(withdrawn); len(got) != 1 || got[0] != "app.example.com 192.0.2.10" {
				t.Fatalf("withdrawal deleted %v, want only the owned member (actions %+v)", got, withdrawn.Actions)
			}
			if !recordMemberPresent(backend.records, ownedA("twin.example.com", "192.0.2.10")) {
				t.Errorf("the foreign twin was removed; records now %+v", backend.records)
			}
		})
	}
}

func TestDockerScopeHoldsAMemberTheOwnedListDoesNotName(t *testing.T) {
	tests := []struct {
		name  string
		build func() *ownedBackend
	}{
		{"a record the backend does not list as owned", func() *ownedBackend {
			b := newContainerBackend("dns")
			b.AddRecord(ownedA("app.example.com", "192.0.2.10"))
			return b
		}},
		{"an owned list that could not be read", func() *ownedBackend {
			b := newContainerBackend("dns")
			b.seedOwned(ownedA("app.example.com", "192.0.2.10"))
			b.ownedErr = errors.New("container unreadable")
			return b
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := tt.build()
			h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"))
			h.lister.workloads[0].Labels = map[string]string{}

			result := h.reconcile(h.restartScoped())
			if len(backend.GetDeleted()) != 0 || len(backend.GetCreated()) != 0 {
				t.Fatalf("changed the backend without proof: created %v deleted %v", backend.GetCreated(), backend.GetDeleted())
			}
			if tt.name == "a record the backend does not list as owned" && !heldAsUnverified(result) {
				t.Errorf("an unlisted record was not held as unverified: %+v", result.Actions)
			}
		})
	}
}

// A backend with no TXT records and no owned list keeps the old rule: only the
// process that inserted the member can vouch for it.
func TestDockerScopeKeepsTheMemoryRuleWithoutAnOwnedList(t *testing.T) {
	backend := newTestMockProvider("dns")
	backend.capabilities = noTXTCapabilities()
	h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"))

	writer := h.restartScoped()
	if got := len(h.reconcile(writer).Created()); got != 1 {
		t.Fatalf("first cycle created %d members, want 1", got)
	}
	if held := h.reconcile(writer); heldAsUnverified(held) {
		t.Fatalf("the process that wrote the member held it as unverified: %+v", held.Actions)
	}
	if restarted := h.reconcile(h.restartScoped()); !heldAsUnverified(restarted) {
		t.Fatalf("a restarted process did not hold a member it cannot verify: %+v", restarted.Actions)
	}
}
