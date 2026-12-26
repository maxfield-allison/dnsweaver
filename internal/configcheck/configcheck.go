// Package configcheck finds boolean DNSWEAVER_* settings that dnsweaver 4.0
// will read differently, and rewrites .env and Docker Compose files so they
// keep today's behavior.
//
// It reads variables from three places: the process environment, a dotenv file
// and the environment sections of a Compose file. Each place becomes a Block;
// the catalog in internal/settings decides what every variable means. Only
// the exact characters of a value are ever replaced, so comments, quoting,
// ordering and line endings of the file stay as the author wrote them.
package configcheck

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// Var is one variable assignment found in a source.
type Var struct {
	Name  string
	Value string

	// Line is the 1-based line of the assignment; 0 for the process environment.
	Line int

	// Start and End are the byte offsets of the value text within its line,
	// excluding any quotes. They are meaningful only when Editable is true.
	Start, End int

	// Editable is true when the parser knows the whole assignment and its
	// decoded value for certain, so the text between Start and End can be
	// replaced in place. A value that spans lines, uses an escape the parser
	// does not decode or sits in a block scalar is not editable.
	Editable bool

	// Literal is set for a single-quoted dotenv value.
	Literal bool

	// unresolvedValue explains why the source spelling cannot be audited as
	// the value that reaches dnsweaver.
	unresolvedValue string
}

func (v Var) usesSubstitution(resolved bool) bool {
	return !resolved && !v.Literal && len(referencedNames(v.Value)) > 0
}

// Block is a set of variables that dnsweaver would see together: a whole
// dotenv file, the process environment, or one environment section of a
// Compose file. A provider's TYPE variable is looked up inside its block.
type Block struct {
	// Source names where the block came from, for example ".env".
	Source string
	Vars   []Var

	// Resolved is true when the values are final, as in the process
	// environment: no later step expands "$" in them, so a "$" is part of the
	// value. A file block is not resolved, because Compose and the shell
	// expand its values when dnsweaver starts.
	Resolved bool

	references             []reader
	quoteBoundaryUncertain bool
}

// Result is one finding together with where it was found.
type Result struct {
	Source  string
	Var     Var
	Finding settings.Finding

	// Review is set when the finding needs a person to decide, though a
	// replacement exists: a rewrite here could change another setting, or the
	// finding holds only if a substitution resolves a certain way. It says why.
	// A result with a Review is never rewritten.
	Review string
}

// Rewritable reports whether Rewrite can fix this result: the value is
// editable, 3.x gives a value to keep and nothing asks for a manual review.
func (r Result) Rewritable() bool {
	return r.Var.Editable && r.Finding.Replacement != "" && r.Review == ""
}

// Skipped is a manual review for a value the checker cannot safely judge or
// for a reference that prevents a rewrite.
type Skipped struct {
	Source   string
	Variable string
	Line     int

	// Reason describes an additional manual review requirement. A plain
	// unresolved substitution also requires review.
	Reason string
}

// Check audits every cataloged boolean in the blocks. Findings come back
// ordered by source, then line.
//
// A value that reads another variable ("${NAME}") or whose final spelling is
// uncertain is not judged. Rewriting a variable that another assignment
// reads would also change that assignment, so the finding is held for review
// and the reader is listed with a Reason. A setting that applies to one
// provider type is also held for review if TYPE is itself a substitution.
func Check(blocks []Block) ([]Result, []Skipped) {
	var results []Result
	var skipped []Skipped
	reported := map[place]bool{}
	uncertainFiles := map[string]bool{}
	for _, block := range blocks {
		if block.quoteBoundaryUncertain && !uncertainFiles[block.Source] {
			uncertainFiles[block.Source] = true
			skipped = append(skipped, Skipped{Source: block.Source, Reason: uncertainQuote})
		}
	}
	for _, block := range blocks {
		byName := make(map[string]Var, len(block.Vars))
		for _, v := range block.Vars {
			byName[v.Name] = v
		}
		for _, v := range block.Vars {
			spec, prefix, ok := settings.Match(v.Name)
			if !ok {
				continue
			}
			// A value shared through a Compose anchor appears in every block
			// that uses it. Report it, and skip it, once.
			at := place{block.Source, v.Name, v.Line, v.Start}
			if v.Line > 0 && reported[at] {
				continue
			}
			if v.unresolvedValue != "" || v.usesSubstitution(block.Resolved) {
				reported[at] = true
				skipped = append(skipped, Skipped{Source: block.Source, Variable: v.Name, Line: v.Line, Reason: v.unresolvedValue})
				continue
			}
			f := spec.AuditStandalone(v.Name, v.Value)
			if f == nil {
				continue
			}
			review := ""
			switch typeKind(spec, prefix, byName, block.Resolved) {
			case typeOther:
				if !f.Unrecognized {
					continue
				}
			case typeUnknown:
				review = fmt.Sprintf("%sTYPE is set through a substitution, so the provider type is not known; "+
					"%s matters only if it resolves to %s", prefix, v.Name, spec.AppliesTo)
			case typeUnnamed, typeMatches:
				// Judged on its own, as the setting reads in 3.x.
			}
			if uncertainFiles[block.Source] {
				review = joinReview(review, uncertainQuote)
			}
			reported[at] = true
			results = append(results, Result{Source: block.Source, Var: v, Finding: *f, Review: review})
		}
	}
	skipped = holdReferencedResults(blocks, results, skipped)
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Source != results[j].Source {
			return results[i].Source < results[j].Source
		}
		return results[i].Var.Line < results[j].Var.Line
	})
	return results, skipped
}

const uncertainQuote = "a dotenv quote boundary could not be established"

// place identifies one assignment in one source.
type place struct {
	source, name string
	line, start  int
}

// reader is an assignment whose value reads another variable.
type reader struct {
	place
	names []string
}

// holdReferencedResults marks every result whose variable another assignment
// reads, and records each such reader. Rewriting the value would silently
// change what the reader resolves to: for example
//
//	DNSWEAVER_DNS_USE_TCP=yes
//	DNSWEAVER_DRY_RUN=${DNSWEAVER_DNS_USE_TCP}
//
// would turn dry-run from true into false. Resolved blocks are not searched:
// their values hold no substitutions.
func holdReferencedResults(blocks []Block, results []Result, skipped []Skipped) []Skipped {
	var readers, supplemental []reader
	seen := map[place]bool{}
	type referenceLine struct {
		source string
		line   int
	}
	assignmentNames := map[referenceLine][]string{}
	for _, block := range blocks {
		if block.Resolved {
			continue
		}
		supplemental = append(supplemental, block.references...)
		for _, v := range block.Vars {
			at := place{block.Source, v.Name, v.Line, v.Start}
			if v.Literal || seen[at] {
				continue
			}
			seen[at] = true
			if names := referencedNames(v.Value); len(names) > 0 {
				readers = append(readers, reader{at, names})
				line := referenceLine{at.source, at.line}
				assignmentNames[line] = append(assignmentNames[line], names...)
			}
		}
	}
	for _, rd := range supplemental {
		// Prefer the assignment name for references already reported there.
		known := assignmentNames[referenceLine{rd.source, rd.line}]
		names := slices.DeleteFunc(slices.Clone(rd.names), func(name string) bool {
			return slices.Contains(known, name)
		})
		if len(names) > 0 {
			readers = append(readers, reader{rd.place, names})
		}
	}
	for i := range results {
		r := &results[i]
		if r.Finding.Replacement == "" {
			continue
		}
		for _, rd := range readers {
			if !slices.Contains(rd.names, r.Var.Name) {
				continue
			}
			where := fmt.Sprintf("%s:%d", rd.source, rd.line)
			note := fmt.Sprintf("%s (%s) reads %s, which would otherwise be rewritten to %s",
				rd.name, where, r.Var.Name, r.Finding.Replacement)
			r.Review = joinReview(r.Review, fmt.Sprintf("%s (%s) reads this value through a substitution, so rewriting it would change that setting too", rd.name, where))
			skipped = noteReader(skipped, rd.place, note)
		}
	}
	return skipped
}

// noteReader attaches a reason to the reader's entry in skipped, adding the
// entry when the reader is not a cataloged setting.
func noteReader(skipped []Skipped, at place, reason string) []Skipped {
	for i := range skipped {
		if skipped[i].Source == at.source && skipped[i].Variable == at.name && skipped[i].Line == at.line {
			skipped[i].Reason = joinReview(skipped[i].Reason, reason)
			return skipped
		}
	}
	return append(skipped, Skipped{Source: at.source, Variable: at.name, Line: at.line, Reason: reason})
}

func joinReview(existing, more string) string {
	if existing == "" {
		return more
	}
	return existing + "; " + more
}

// referencedNames lists the variables a value reads: $NAME and ${NAME...}.
// "$$" is a literal dollar sign and reads nothing.
func referencedNames(value string) []string {
	var names []string
	for i := 0; i < len(value); i++ {
		if value[i] != '$' {
			continue
		}
		i++
		if i >= len(value) {
			break
		}
		if value[i] == '$' {
			continue
		}
		if value[i] == '{' {
			i++
		}
		j := i
		for j < len(value) && isNameByte(value[j], j == i) {
			j++
		}
		if j > i {
			names = append(names, value[i:j])
		}
		i = j - 1
	}
	return names
}

func isNameByte(c byte, first bool) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (!first && c >= '0' && c <= '9')
}

// typeState says what a block tells about the provider type an instance
// setting applies to.
type typeState int

const (
	typeUnnamed typeState = iota // the block names no type, or the setting applies to every type
	typeMatches                  // the type is known and reads this setting
	typeOther                    // the type is known and does not read this setting
	typeUnknown                  // the type is a substitution that is not resolved yet
)

// typeKind reports what the block says about the provider type that reads this
// variable's instance setting. Without a TYPE variable in the block the
// setting is judged on its own.
func typeKind(spec *settings.Spec, prefix string, vars map[string]Var, resolved bool) typeState {
	if spec.Scope != settings.ScopeInstance || spec.AppliesTo == "" {
		return typeUnnamed
	}
	providerType, ok := vars[prefix+"TYPE"]
	switch {
	case !ok || providerType.Value == "":
		return typeUnnamed
	case providerType.usesSubstitution(resolved):
		return typeUnknown
	case spec.AppliesToType(providerType.Value):
		return typeMatches
	default:
		return typeOther
	}
}

// Format renders one result as the lines "config check" prints.
func Format(r Result) string {
	where := r.Source
	if r.Var.Line > 0 {
		where = fmt.Sprintf("%s:%d", r.Source, r.Var.Line)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s=%s\n", where, r.Finding.Variable, r.Finding.DisplayValue())
	fmt.Fprintf(&b, "    dnsweaver 3.x %s; dnsweaver 4.0 %s.\n", r.Finding.Today, r.Finding.Next)
	switch {
	case r.Finding.Replacement == "":
		fmt.Fprintf(&b, "    Choose true or false for %s.\n", r.Finding.Variable)
	case r.Finding.Unrecognized:
		fmt.Fprintf(&b, "    Use true or false. To keep today's behavior: %s=%s\n", r.Finding.Variable, r.Finding.Replacement)
	default:
		fmt.Fprintf(&b, "    To keep today's behavior: %s=%s\n", r.Finding.Variable, r.Finding.Replacement)
	}
	if r.Review != "" {
		fmt.Fprintf(&b, "    Needs a manual review, not rewritten: %s.\n", r.Review)
	}
	return b.String()
}
