// Package settings is the catalog of dnsweaver's environment settings.
//
// Every boolean DNSWEAVER_* setting is described once, in catalog.go: its
// variable name (or name pattern, for per-instance settings), default, one-line
// description and how dnsweaver 3.x reads its value. Code that needs a boolean
// setting reads it through its Spec, never with a private parser, so the
// startup warnings, the "config check" command and the generated documentation
// all come from the same table.
//
// # Reading, today and in 4.0
//
// dnsweaver 3.x reads each setting with its own historical rules. Some of them
// ignore spellings such as "yes" or "on", and several read a typo as false.
// dnsweaver 4.0 reads every boolean the same way (see pkg/envbool) and refuses
// to start on a value it does not recognize. This release keeps the 3.x
// reading (Spec.Read) and uses the 4.0 parser only to report what will change
// (Spec.Audit).
//
// To make the 4.0 switch, change Spec.Read to apply the strict parser, delete
// the Legacy field and the Reading type, and turn Audit into a validation that
// returns an error.
//
// # Adding a setting
//
// Add a define call to catalog.go and read the value with the returned Spec.
// TestNoBooleanParsingOutsideTheCatalog fails when code parses a boolean
// value by other means, and TestDocsTableIsCurrent fails until the generated
// table in docs/configuration/boolean-settings.md is regenerated with
// go test ./internal/settings -run TestDocsTableIsCurrent -update.
package settings
