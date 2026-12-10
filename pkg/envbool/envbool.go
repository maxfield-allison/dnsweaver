// Package envbool parses boolean settings from environment variables and
// configuration maps. Every DNSWEAVER_* boolean accepts the same spellings, and
// an unrecognized value is reported to the caller so a typo such as "ture" can
// be rejected instead of silently reading as false.
package envbool

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalid is wrapped by Setting when a value is not a recognized boolean.
var ErrInvalid = errors.New("invalid boolean")

// Parse converts a boolean setting to its value. It accepts true/false, 1/0,
// yes/no and on/off, case-insensitively and ignoring surrounding whitespace.
// ok is false for an empty or unrecognized value; callers decide whether empty
// means "use the default" and report an unrecognized value as a config error.
func Parse(s string) (value, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "on":
		return true, true
	case "false", "0", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// Setting resolves the boolean setting called name. An empty value returns def.
// A value that Parse does not recognize returns def and an error wrapping
// ErrInvalid, so the caller can fail at load instead of guessing.
func Setting(name, value string, def bool) (bool, error) {
	if value == "" {
		return def, nil
	}
	parsed, ok := Parse(value)
	if !ok {
		return def, fmt.Errorf("%w value %q for %s: use true, false, 1, 0, yes, no, on or off", ErrInvalid, value, name)
	}
	return parsed, nil
}
