package opnsense

import (
	"strings"
	"unicode"
)

// ownershipPrefix marks a host override description as dnsweaver-managed.
// Format: "dnsweaver:{instance}"
//
// Neither Unbound nor Dnsmasq host overrides expose TXT records, so we
// piggy-back ownership signaling on the description field. The prefix lets
// operators see at a glance which OPNsense records dnsweaver owns, and lets
// List() ignore operator-managed host overrides so orphan cleanup can never
// delete them.
const ownershipPrefix = "dnsweaver:"

// ownershipDescription returns the description string to write on records
// this instance manages. Operators viewing the OPNsense UI see the marker
// plus the instance name — enough to answer "why does this record exist?"
func ownershipDescription(instanceName string) string {
	return ownershipPrefix + instanceName
}

// isOwnedBy returns true if a description was written by any dnsweaver
// instance. Used by List() to filter to dnsweaver-managed records only.
func isOwnedBy(description string) bool {
	return strings.HasPrefix(strings.TrimSpace(description), ownershipPrefix)
}

// supportsOwnershipMarker reports whether the instance name can be
// distinguished from an older marker followed by an operator annotation.
func supportsOwnershipMarker(instanceName string) bool {
	return instanceName != "" && !strings.ContainsFunc(instanceName, func(r rune) bool {
		return r == '|' || unicode.IsSpace(r)
	})
}

// ownedByInstance requires an unambiguous exact marker for mutations.
func ownedByInstance(description, instanceName string) bool {
	return supportsOwnershipMarker(instanceName) && description == ownershipDescription(instanceName)
}
