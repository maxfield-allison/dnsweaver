package settings

import (
	"fmt"
	"slices"
	"strings"
)

// Markers that bracket the generated tables in the settings reference page.
const (
	DocsBegin = "<!-- BEGIN GENERATED: boolean settings (go test ./internal/settings -run TestDocsTableIsCurrent -update) -->"
	DocsEnd   = "<!-- END GENERATED: boolean settings -->"
)

// MarkdownTables renders the global and per-provider boolean settings as two
// Markdown tables. The settings reference page embeds the result between
// DocsBegin and DocsEnd. Library settings are left out because dnsweaver
// itself never reads them.
func MarkdownTables() string {
	var b strings.Builder
	b.WriteString("#### Global settings\n\n")
	writeTable(&b, ScopeGlobal)
	b.WriteString("\n#### Per-provider settings\n\n")
	b.WriteString("Write each as `DNSWEAVER_{NAME}_` followed by the key, where `{NAME}` is the instance name in upper case with dashes turned into underscores.\n\n")
	writeTable(&b, ScopeInstance)
	return b.String()
}

func writeTable(b *strings.Builder, scope Scope) {
	b.WriteString("| Variable | Default | What it does | dnsweaver 3.x reads |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, s := range All() {
		if s.Scope != scope {
			continue
		}
		fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", s.Pattern(), s.defaultText(), s.Description, s.legacyDocsText())
	}
}

func (s *Spec) defaultText() string {
	if s.DefaultNote != "" {
		return "Inherits " + s.DefaultNote
	}
	return fmt.Sprintf("`%t`", s.Default)
}

// legacyDocsText describes how 3.x reads the setting. A global setting that
// keeps the current value for an unrecognized one keeps whatever the config
// file set, so its text does not say "the default stays" (see AuditStandalone).
func (s *Spec) legacyDocsText() string {
	if s.NewInFourZero {
		return "Introduced in 4.0."
	}
	if s == UseTLS {
		return "Ignored by stock 3.x. Some downstream builds use this switch."
	}
	if s == TLSSkipVerify || s == InsecureSkipVerify {
		return "Accepts the 4.0 spellings. If the effective value is invalid, `--validate` warns and can succeed. At startup, dnsweaver queues the affected provider for retry."
	}
	r := s.Legacy
	if s.Scope == ScopeGlobal && r.Other == FallbackDefault && r.sameSpellingsAsFourZero() {
		return "Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere."
	}
	return r.docsText()
}

func (r Reading) docsText() string {
	switch {
	case r.matchesFourZero():
		return "Same as 4.0"
	case r.sameSpellingsAsFourZero():
		return "Same spellings as 4.0; " + r.otherText()
	default:
		return r.Describe()
	}
}

// sameSpellingsAsFourZero reports whether only the handling of an
// unrecognized value differs from 4.0.
func (r Reading) sameSpellingsAsFourZero() bool {
	four := readingLikeFour0()
	return r.Trim == four.Trim && sameSet(r.True, four.True) && sameSet(r.False, four.False)
}

// matchesFourZero reports whether the reading accepts exactly the 4.0
// spellings and refuses everything else, so nothing changes in 4.0.
func (r Reading) matchesFourZero() bool {
	four := readingLikeFour0()
	return r.Other == FallbackError && r.Trim == four.Trim &&
		sameSet(r.True, four.True) && sameSet(r.False, four.False)
}

func sameSet(a, b []string) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(b, x) })
}
