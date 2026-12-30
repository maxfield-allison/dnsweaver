package upgradeevidence

import (
	"fmt"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// Owner returns the instance ID stored in evidence for the given configuration.
func Owner(instanceID string) string {
	if instanceID == "" {
		return ownedfile.DefaultOwner
	}
	return instanceID
}

// InstanceMismatchError reports the owner of evidence bound to a different instance.
type InstanceMismatchError struct {
	SavedID  string
	snapshot Snapshot
}

// FinishedSnapshot reports a settled capture for the requested provider and
// another instance. Callers can report it; they cannot use it to adopt rows or
// change the ledger.
func (e *InstanceMismatchError) FinishedSnapshot() (Snapshot, bool) {
	if !e.snapshot.Finished {
		return Snapshot{}, false
	}
	return e.snapshot, true
}

func (e *InstanceMismatchError) Error() string {
	setting := fmt.Sprintf("set DNSWEAVER_INSTANCE_ID to %q", e.SavedID)
	if e.SavedID == ownedfile.DefaultOwner {
		setting = "leave DNSWEAVER_INSTANCE_ID unset and omit instance_id from the configuration"
	}
	return fmt.Sprintf("upgrade evidence was saved for instance %q; keep this file and run with the original provider configuration (%s) to use it", e.SavedID, setting)
}
