// Package rowmarker writes and reads the ownership marker that the OPNsense
// and pfSense providers keep in a host override's description.
//
// Neither firewall's host overrides can hold a TXT claim, so the description is
// the only field the provider writes in the same call as the row. Two formats
// carry the prefix:
//
//	dnsweaver:v2|{instance-id}|{provider-name}   written by dnsweaver 4
//	dnsweaver:{provider-name}                    written by dnsweaver 3.x
//
// The 4 marker names the dnsweaver instance as well as the provider, so two
// dnsweaver processes that use one provider name on one firewall no longer own
// each other's rows. A provider name can contain neither '|' nor whitespace
// (SupportsName), so a 4 marker can never be read as a 3.x marker, and a 3.x
// marker followed by an operator's note is never read as an exact marker.
package rowmarker

import (
	"strings"
	"unicode"
)

// Prefix starts every description dnsweaver wrote, in either format.
const Prefix = "dnsweaver:"

const versionPrefix = Prefix + "v2|"

// Description returns the description written on a row this instance creates.
// owner is the dnsweaver instance's owner token (see ownedfile.Owner) and
// name is the provider instance name.
func Description(owner, name string) string {
	return versionPrefix + owner + "|" + name
}

// Legacy returns the exact marker dnsweaver 3.x wrote for a provider name.
func Legacy(name string) string {
	return Prefix + name
}

// IsDnsweaver reports whether a description was written by any dnsweaver
// instance. It is for listing, never for deciding to modify a row.
func IsDnsweaver(description string) bool {
	return strings.HasPrefix(strings.TrimSpace(description), Prefix)
}

// SupportsName reports whether a provider name can be told apart from a 3.x
// marker followed by an operator's note.
func SupportsName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return r == '|' || unicode.IsSpace(r)
	})
}

// Owned requires an exact marker before a write: this instance's 4 marker, or
// the exact 3.x marker for the same provider name. The 3.x marker is read as
// ours so a restart after an upgrade keeps managing the rows 3.x wrote; the
// next write replaces it (see IsLegacy).
func Owned(description, owner, name string) bool {
	if !SupportsName(name) {
		return false
	}
	return description == Description(owner, name) || description == Legacy(name)
}

// IsLegacy reports whether the row carries the exact 3.x marker for this
// provider name, which a write replaces with the 4 marker.
func IsLegacy(description, name string) bool {
	return SupportsName(name) && description == Legacy(name)
}
