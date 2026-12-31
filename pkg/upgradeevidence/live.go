package upgradeevidence

// LiveState describes where one saved candidate stands on the backend. It
// comes from a complete inventory read, so a false field is proven absence.
type LiveState struct {
	// Original reports the saved row with its original content.
	Original bool
	// Changed reports another row for the same record: its content differs
	// from the saved row, so it can be neither adopted nor treated as gone.
	Changed bool
	// Owned reports the exact replacement that carries this instance's
	// ownership.
	Owned bool
	// Witness reports a migration of this candidate that has not finished
	// cleaning up its temporary record.
	Witness bool
	// Contested reports other rows at the name that prevent an exact adoption.
	Contested bool
}

// Gone reports that no row for the saved record is left.
func (s LiveState) Gone() bool { return !s.Original && !s.Changed && !s.Owned && !s.Witness }

// Migrated reports that only the owned replacement is left.
func (s LiveState) Migrated() bool { return s.Owned && !s.Original && !s.Changed && !s.Witness }
