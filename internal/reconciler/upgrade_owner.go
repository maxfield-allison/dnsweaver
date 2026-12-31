package reconciler

import (
	"context"

	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
)

// handleUpgradeOwnerMismatch decides about evidence that another instance ID
// saved. Every candidate in a finished file is settled, so nothing is left to
// migrate and the file is ignored. A row that looks like an old candidate now
// is someone else's and holds nothing. An unfinished file, or a witness left in
// the saved owner's AdGuard Home filter, still holds the provider.
func (r *Reconciler) handleUpgradeOwnerMismatch(ctx context.Context, target upgradeTarget, mismatch *upgradeevidence.InstanceMismatchError) error {
	if _, finished := mismatch.FinishedSnapshot(); !finished {
		return mismatch
	}
	if backend, ok := target.backend.(*adguard.Provider); ok {
		pending, err := backend.PendingUpgradeForOwner(ctx, mismatch.SavedID)
		if err != nil {
			return err
		}
		if pending {
			return errUpgradeWitnessHeld
		}
	}
	r.warnOnce("upgrade-evidence-ignored|"+target.instance.Name()+"|"+mismatch.SavedID,
		"finished upgrade evidence ignored; keep the evidence file",
		"provider", target.instance.Name(), "saved_instance_id", mismatch.SavedID)
	return nil
}
