package cloudflare

import "strings"

// parseBool reads the per-record "proxied" hint carried in record metadata
// (see the metadata read in provider.go). It is not a DNSWEAVER_* setting, so
// it stays outside the settings catalog, and it sits in this file so the
// catalog's scan test can allow this one parser without exempting the
// configuration loaders in config.go.
//
// Accepts true, 1, yes and on (case-insensitive, trimmed); anything else is false.
func parseBool(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}
