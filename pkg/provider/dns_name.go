package provider

import (
	"fmt"
	"strings"
)

// ZoneRelativeName splits a name at its zone boundary, ignoring case and a
// final dot. A name outside the zone is returned without its final dot.
func ZoneRelativeName(zone, name string) (string, bool) {
	zone = strings.TrimSuffix(zone, ".")
	name = strings.TrimSuffix(name, ".")
	if zone == "" {
		return name, false
	}
	if strings.EqualFold(name, zone) {
		return "", true
	}
	offset := len(name) - len(zone)
	if offset > 0 && name[offset-1] == '.' && strings.EqualFold(name[offset:], zone) {
		return name[:offset-1], true
	}
	return name, false
}

// WorkloadNameReserver identifies names the backend uses for its own DNS data.
type WorkloadNameReserver interface {
	ReservedWorkloadName(name string) error
}

// ValidateWorkloadName rejects names used for internal DNS data.
func (pi *ProviderInstance) ValidateWorkloadName(name string) error {
	label := normalizeOwnershipName(name)
	// A relative owner can become a reserved name when the backend adds its zone.
	switch {
	case IsOwnershipStateRecord(name) || label == ownershipManifestLabel || label == ownershipPageLabel:
		return fmt.Errorf("hostname %s is reserved for compact ownership state", name)
	case IsOwnershipRecord(name) || label == OwnershipPrefix:
		return fmt.Errorf("hostname %s is reserved for ownership claims", name)
	}
	if backend, ok := pi.backend().(WorkloadNameReserver); ok {
		return backend.ReservedWorkloadName(name)
	}
	return nil
}
