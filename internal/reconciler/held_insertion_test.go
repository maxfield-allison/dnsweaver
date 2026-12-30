package reconciler

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// heldInsertion is what a backend returns when it declines a write after
// looking at the zone, with the reason in its message.
type heldInsertion struct{ reason string }

func (e heldInsertion) Error() string        { return e.reason }
func (e heldInsertion) Is(target error) bool { return target == provider.ErrInsertionUnsupported }
func (e heldInsertion) Unwrap() error        { return nil }
func (heldInsertion) Timeout() bool          { return false }
func (heldInsertion) Temporary() bool        { return false }

// A backend that holds a first insertion with its own reason is a skip that
// carries the reason, not a failed write, and it changes nothing.
func TestHeldFirstInsertionIsASkipWithTheBackendsReason(t *testing.T) {
	const hostname, target = "app.example.com", "192.0.2.10"
	const reason = "app.example.com A holds a record that is disabled in PowerDNS; dnsweaver leaves it disabled"
	src := newTestMockSource("native", *hintedA(hostname, target))
	base, store, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
	inst, _ := reg.Get("dns")
	backend := &insertionTestBackend{testMockProvider: store, canConfirm: true, missing: true, outcome: heldInsertion{reason}}
	inst.Provider = backend
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("app", nil)

	result, err := New([]workload.Lister{lister}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger())).Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	skipped := result.Skipped()
	if len(skipped) != 1 || skipped[0].Error != reason || skipped[0].Status != StatusSkipped {
		t.Fatalf("skipped = %+v, want one skip carrying %q", skipped, reason)
	}
	if result.HasErrors() {
		t.Errorf("a hold is not an error: %+v", result.Actions)
	}
	if backend.attempts != 1 || len(store.GetCreated()) != 0 || len(store.GetDeleted()) != 0 {
		t.Errorf("attempts = %d, created = %v, deleted = %v; want one held attempt and no change",
			backend.attempts, store.GetCreated(), store.GetDeleted())
	}
}
