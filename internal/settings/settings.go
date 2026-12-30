package settings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/envbool"
)

// ErrInvalidBoolean is wrapped by Read and ReadStrict when a value is not a
// boolean the setting accepts. Callers use it instead of importing pkg/envbool,
// which TestNoBooleanParsingOutsideTheCatalog keeps inside this package.
var ErrInvalidBoolean = envbool.ErrInvalid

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

	// AppliesTo names the provider types that read an instance setting, separated by commas. It is
	// empty when every type reads it or the setting is not per-provider.
	AppliesTo string

	// Default is the value used when the setting is unset.
	Default bool

	// DefaultNote replaces Default in the documentation when the effective
	// default depends on another setting.
	DefaultNote string

	// Description is one line for the settings reference.
	Description string

	// Legacy is how dnsweaver 3.x reads the value.
	Legacy Reading

	// NewInFourZero indicates that stock 3.x ignored this setting.
	NewInFourZero bool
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

// Read resolves the named variable using the 3.x behavior. An empty value
// returns current, which is the default or a value already loaded from the
// configuration file. Only settings that rejected unrecognized values in 3.x
// return an error.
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
		return current, fmt.Errorf("%w for %s: %s", ErrInvalidBoolean, variable, strictHint)
	default:
		return current, nil
	}
}

// ReadStrict resolves a variable using the 4.0 spelling rules. An empty value
// keeps current. Errors name the variable and omit its value, since environment
// values may be copied from the wrong setting and contain secrets.
func (s *Spec) ReadStrict(variable, raw string, current bool) (bool, error) {
	value, err := envbool.Setting(variable, raw, current)
	if err != nil {
		return value, fmt.Errorf("%s: %w: %s", variable, ErrInvalidBoolean, strictHint)
	}
	return value, nil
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
	if s.AppliesTo == "" {
		return true
	}
	for kind := range strings.SplitSeq(s.AppliesTo, ",") {
		if strings.EqualFold(strings.TrimSpace(kind), providerType) {
			return true
		}
	}
	return false
}

// Finding reports one value that dnsweaver 4.0 reads differently or refuses.
// It includes the original value for the migration checker.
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
	const refusal = "will refuse to start"
	if raw == "" {
		return nil
	}
	if s == UseTLS || s.NewInFourZero {
		if _, err := s.ReadStrict(variable, raw, false); err != nil {
			return &Finding{Spec: s, Variable: variable, Value: raw, Today: "ignored by stock 3.x", Next: refusal, Unrecognized: true}
		}
		return nil
	}
	today, err := s.Read(variable, raw, current)
	if err != nil {
		return &Finding{
			Spec:         s,
			Variable:     variable,
			Value:        raw,
			Today:        "already refuses to start on it",
			Next:         refusal,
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
		finding.Next = refusal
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
