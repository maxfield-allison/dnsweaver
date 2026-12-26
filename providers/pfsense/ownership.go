package pfsense

import (
	"strings"
	"unicode"
)

// ownershipPrefix marks a host override description as dnsweaver-managed.
// Format for new rows: "dnsweaver:{instance}"
//
// pfSense host overrides expose no TXT records, so we piggy-back ownership
// signaling on the description field. The prefix lets operators see at a glance
// which pfSense records dnsweaver owns, and lets List() ignore operator-managed
// host overrides so orphan cleanup can never delete them.
const ownershipPrefix = "dnsweaver:"

// ownershipDescription returns the description string to write on records this
// instance manages.
func ownershipDescription(instanceName string) string {
	return ownershipPrefix + instanceName
}

// canMarkOwnership rejects names that could be mistaken for an older marker
// followed by an annotation.
func canMarkOwnership(instanceName string) bool {
	return instanceName != "" && !strings.ContainsRune(instanceName, '|') &&
		strings.IndexFunc(instanceName, unicode.IsSpace) == -1
}

// isOwnedBy returns true if a description was written by any dnsweaver instance.
// Used by List() to filter to dnsweaver-managed records only.
func isOwnedBy(description string) bool {
	return strings.HasPrefix(strings.TrimSpace(description), ownershipPrefix)
}

// ownedByInstance requires an exact, unambiguous marker before a write.
func ownedByInstance(description, instanceName string) bool {
	return canMarkOwnership(instanceName) && description == ownershipDescription(instanceName)
}
