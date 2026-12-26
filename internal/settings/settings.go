package settings

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/envbool"
)

// Kind is the type of value a setting holds. Only booleans are cataloged
// today; the other settings are still read where they are defined.
type Kind int

// Setting kinds.
const (
	KindBool Kind = iota
)

// Scope says how a setting's variable name is built.
type Scope int

// Setting scopes.
const (
	// ScopeGlobal settings are one variable with a fixed name, such as
	// DNSWEAVER_DRY_RUN. Spec.Name is the whole variable name.
	ScopeGlobal Scope = iota

	// ScopeInstance settings exist once per provider instance, as
	// DNSWEAVER_<NAME>_<KEY>. Spec.Name is the KEY part.
	ScopeInstance

	// ScopeLibrary settings are read only by the public pkg/* loaders, which
	// take the variable prefix from their caller. The dnsweaver binary never
	// reads them, so the startup warnings and "config check" skip them.
	ScopeLibrary
)

// Fallback is what a reading does with a non-empty value it does not recognize.
type Fallback int

// Fallbacks for unrecognized values.
const (
	// FallbackDefault ignores the value and keeps the current one.
	FallbackDefault Fallback = iota

	// FallbackFalse reads the value as false.
	FallbackFalse

	// FallbackError rejects the value as a configuration error.
	FallbackError
)

// Reading is a table-driven description of how one release parses a boolean
// value, so the catalog can state each historical rule as data.
type Reading struct {
	// True and False list the accepted spellings in lower case.
	True  []string
	False []string

	// Trim ignores whitespace around the value before comparing.
	Trim bool

	// Other says what any other non-empty value does.
	Other Fallback
}

// Spec describes one setting in the catalog.
type Spec struct {
	// Name is the variable name for ScopeGlobal and the key suffix otherwise.
	Name string

	Scope Scope
	Kind  Kind

	// AppliesTo names the provider type that reads an instance setting. It is
	// empty when every type reads it or the setting is not per-provider.
	AppliesTo string

	// Default is the value used when the setting is unset.
	Default bool

	// DefaultNote replaces Default in the documentation when the effective
	// default depends on another setting.
	DefaultNote string

	// Description is one line for the settings reference.
	Description string

	// Legacy is how dnsweaver 3.x reads the value. It is the reading in force
	// until 4.0 (see the package comment).
	Legacy Reading
}

// guide locations. The path is relative to the repository root.
const (
	GuidePath = "docs/upgrading/4.0.md"
	GuideURL  = "https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/"
)

const strictHint = "use true, false, 1, 0, yes, no, on or off"

// EnvName returns the variable name for this setting. prefix is the instance
// prefix including the trailing underscore (for example "DNSWEAVER_INTERNAL_DNS_")
// and is ignored for global settings.
func (s *Spec) EnvName(prefix string) string {
	if s.Scope == ScopeGlobal {
		return s.Name
	}
	return prefix + s.Name
}

// Pattern returns the variable name as documentation writes it.
func (s *Spec) Pattern() string {
	switch s.Scope {
	case ScopeGlobal:
		return s.Name
	case ScopeInstance:
		return "DNSWEAVER_{NAME}_" + s.Name
	default:
		return "{PREFIX}" + s.Name
	}
}

// Read resolves the raw value of the variable called variable the way this
// release does. An empty value returns current, which is the default or a value
// already loaded from the configuration file. An error is returned only for
// settings whose 3.x reading already rejects unrecognized values.
func (s *Spec) Read(variable, raw string, current bool) (bool, error) {
	if raw == "" {
		return current, nil
	}
	if value, matched := s.Legacy.apply(raw); matched {
		return value, nil
	}
	switch s.Legacy.Other {
	case FallbackFalse:
		return false, nil
	case FallbackError:
		return current, fmt.Errorf("%w for %s: %s", envbool.ErrInvalid, variable, strictHint)
	default:
		return current, nil
	}
}

// ReadStrict resolves the raw value the way dnsweaver 4.0 will: one spelling
// table for every setting, and an error for anything else.
func (s *Spec) ReadStrict(variable, raw string, current bool) (bool, error) {
	return envbool.Setting(variable, raw, current)
}

func (r Reading) apply(raw string) (value, matched bool) {
	s := strings.ToLower(raw)
	if r.Trim {
		s = strings.TrimSpace(s)
	}
	if slices.Contains(r.True, s) {
		return true, true
	}
	if slices.Contains(r.False, s) {
		return false, true
	}
	return false, false
}

// Describe states the reading in one plain sentence for the documentation.
func (r Reading) Describe() string {
	var parts []string
	if len(r.True) > 0 {
		parts = append(parts, "true for "+quoteList(r.True))
	}
	if len(r.False) > 0 {
		parts = append(parts, "false for "+quoteList(r.False))
	}
	return capitalize(strings.Join(append(parts, r.otherText()), "; "))
}

// otherText says what the reading does with a value it does not recognize.
func (r Reading) otherText() string {
	switch r.Other {
	case FallbackDefault:
		return "any other value is ignored and the default stays"
	case FallbackFalse:
		return "any other value is false"
	case FallbackError:
		return "any other value is a startup error"
	default:
		return ""
	}
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = "`" + item + "`"
	}
	return strings.Join(quoted, ", ")
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// AppliesToType reports whether a provider of the given type reads this
// setting. Settings with no AppliesTo apply to every type.
func (s *Spec) AppliesToType(providerType string) bool {
	return s.AppliesTo == "" || strings.EqualFold(s.AppliesTo, providerType)
}

// Finding reports one value that dnsweaver 4.0 will read differently, or
// refuse. It carries everything the startup warning and "config check" print.
type Finding struct {
	Spec *Spec

	// Variable is the name the operator wrote, such as DNSWEAVER_DNS_USE_TCP.
	Variable string

	// Value is the value as written.
	Value string

	// Today and Next describe the reading in 3.x and in 4.0 as verb phrases
	// ("reads it as false", "will refuse to start").
	Today string
	Next  string

	// Replacement is the value that keeps today's behavior under 4.0:
	// "true" or "false". It is empty when 3.x already refuses the value, so
	// there is no behavior to keep and the operator has to choose.
	Replacement string

	// Unrecognized is true when 4.0 will refuse the value instead of reading it.
	Unrecognized bool
}

// Audit compares the 3.x and 4.0 readings of raw and returns a finding when
// they differ, or when 4.0 would reject the value. It returns nil when the
// value is empty or both readings agree. A value that 3.x already refuses gets
// a finding with no Replacement: dnsweaver cannot start on it today, which a
// check run wants to say, but a startup warning never sees it. current is the value kept when 3.x ignores raw: the default, or the value
// loaded from the configuration file.
func (s *Spec) Audit(variable, raw string, current bool) *Finding {
	if raw == "" {
		return nil
	}
	today, err := s.Read(variable, raw, current)
	if err != nil {
		return &Finding{
			Spec:         s,
			Variable:     variable,
			Value:        raw,
			Today:        "already refuses to start on it",
			Next:         "will refuse to start",
			Unrecognized: true,
		}
	}
	next, err := s.ReadStrict(variable, raw, current)
	unrecognized := err != nil
	if !unrecognized && next == today {
		return nil
	}

	finding := &Finding{
		Spec:         s,
		Variable:     variable,
		Value:        raw,
		Replacement:  fmt.Sprintf("%t", today),
		Unrecognized: unrecognized,
	}
	finding.Today = s.describeToday(raw, today, current)
	if unrecognized {
		finding.Next = "will refuse to start"
	} else {
		finding.Next = fmt.Sprintf("will read it as %t", next)
	}
	return finding
}

// AuditStandalone audits a value without knowing what the setting held before
// the variable was applied. A global setting whose 3.x reading keeps the
// current value for an unrecognized one may be keeping a value from the
// configuration file, which only the running process can see, so such a finding
// names that source and carries no Replacement: rewriting it to the default
// could silently change the value the file sets.
func (s *Spec) AuditStandalone(variable, raw string) *Finding {
	f := s.Audit(variable, raw, s.Default)
	if f == nil || !f.Unrecognized || f.Replacement == "" {
		return f
	}
	if s.Scope == ScopeGlobal && s.Legacy.Other == FallbackDefault {
		f.Today = fmt.Sprintf("does not recognize it and keeps the value from the config file, or the default (%t) if the file sets none", s.Default)
		f.Replacement = ""
	}
	return f
}

func (s *Spec) describeToday(raw string, value, current bool) string {
	if _, matched := s.Legacy.apply(raw); matched {
		return fmt.Sprintf("reads it as %t", value)
	}
	if s.Legacy.Other == FallbackFalse {
		return "does not recognize it and uses false"
	}
	return fmt.Sprintf("does not recognize it and keeps %t", current)
}

// DisplayValue keeps invalid input out of migration reports and startup logs.
// An operator may have supplied unrelated configuration in a boolean field.
func (f Finding) DisplayValue() string {
	if f.Unrecognized {
		return "[invalid]"
	}
	return f.Value
}

// Message is the one-line warning for a finding.
func (f *Finding) Message() string {
	var advice string
	switch {
	case f.Replacement == "":
		advice = "Replace it with true or false."
	case f.Unrecognized:
		advice = fmt.Sprintf("Replace it with true or false; %s keeps today's behavior.", f.Replacement)
	default:
		advice = fmt.Sprintf("Set %s=%s to keep today's behavior.", f.Variable, f.Replacement)
	}
	return fmt.Sprintf("%s=%q: dnsweaver 3.x %s; dnsweaver 4.0 %s. %s See %s.",
		f.Variable, f.DisplayValue(), f.Today, f.Next, advice, GuidePath)
}

// LogFindings writes one warning per finding, with the facts as attributes so
// JSON logs stay searchable.
func LogFindings(logger *slog.Logger, findings []Finding) {
	for _, f := range findings {
		logger.Warn("setting will be read differently in dnsweaver 4.0",
			slog.String("variable", f.Variable),
			slog.String("value", f.DisplayValue()),
			slog.String("today", "dnsweaver 3.x "+f.Today),
			slog.String("in_4_0", "dnsweaver 4.0 "+f.Next),
			slog.String("replacement", f.Replacement),
			slog.String("guide", GuidePath),
			slog.String("guide_url", GuideURL),
		)
	}
}
