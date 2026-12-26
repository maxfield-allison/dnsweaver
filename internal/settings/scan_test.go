package settings

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// notEnvironmentBooleans lists the files that compare boolean-looking strings
// without reading a DNSWEAVER_* setting. Each reason must say what the value
// is. A new entry needs the same: a setting read from the environment or a
// configuration file belongs in the catalog instead.
var notEnvironmentBooleans = map[string]string{
	"providers/cloudflare/proxied_hint.go": "per-record proxied hint carried in record metadata, not a setting",
	"internal/proxmox/client.go":           "Proxmox API payload field",
	"pkg/source/registry.go":               "workload label values (dnsweaver.dev/enabled and similar)",
	"sources/kubernetes/annotations.go":    "workload annotation values",
	"sources/dnsweaver/parser.go":          "workload label values",
}

// TestNoBooleanParsingOutsideTheCatalog fails when non-test code parses a
// boolean by its own means instead of reading the setting through its Spec.
// It looks for the shapes that earlier hand-written parsers took: strconv's
// ParseBool, importing pkg/envbool, EqualFold or ==/!= against "true" or
// "false", a case clause for either word, comparisons with yes/no/on/off, and
// a case list holding both "true" and "1". An allowlisted file is exempt as a
// whole, so a file listed here holds only the parser its reason names.
// It cannot see a parser written some other way, so review still matters; it
// catches the usual copy of an existing one.
func TestNoBooleanParsingOutsideTheCatalog(t *testing.T) {
	root := filepath.Join("..", "..")
	var hits []string
	used := map[string]bool{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch {
			case rel == ".cache":
				// GitLab CI restores Go dependencies here.
				return filepath.SkipDir
			case rel == ".git", rel == "website", rel == "website-tests", rel == "docs-theme", rel == "testdata",
				rel == "internal/settings", rel == "pkg/envbool", strings.HasPrefix(rel, "docs/"):
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		if found := booleanParsing(file); len(found) > 0 {
			if _, ok := notEnvironmentBooleans[rel]; ok {
				used[rel] = true
				return nil
			}
			for _, f := range found {
				hits = append(hits, rel+": "+f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(hits)
	for _, h := range hits {
		t.Errorf("boolean parsed outside the catalog (%s); read it through a settings.Spec", h)
	}
	for rel := range notEnvironmentBooleans {
		if !used[rel] {
			t.Errorf("notEnvironmentBooleans lists %s, which no longer parses booleans; remove the entry", rel)
		}
	}
}

func booleanParsing(file *ast.File) []string {
	var found []string
	for _, imp := range file.Imports {
		if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/pkg/envbool") {
			found = append(found, "imports pkg/envbool")
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				switch name := selectorName(sel); name {
				case "strconv.ParseBool":
					found = append(found, "calls strconv.ParseBool")
				case "strings.EqualFold":
					for _, arg := range node.Args {
						if lit := stringLiteral(arg); lit == "true" || lit == "false" {
							found = append(found, `compares with EqualFold to "`+lit+`"`)
						}
					}
				}
			}
		case *ast.CaseClause:
			found = append(found, spellingsIn(node.List)...)
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				found = append(found, spellingsIn([]ast.Expr{node.X, node.Y})...)
			}
		}
		return true
	})
	return found
}

// spellingsIn reports boolean spellings in a case list or comparison.
func spellingsIn(exprs []ast.Expr) []string {
	var lits []string
	for _, e := range exprs {
		if lit := stringLiteral(e); lit != "" {
			lits = append(lits, strings.ToLower(lit))
		}
	}
	var found []string
	for _, lit := range lits {
		switch {
		case slices.Contains([]string{"yes", "no", "on", "off"}, lit):
			found = append(found, `uses the spelling "`+lit+`"`)
		case lit == "true" || lit == "false":
			found = append(found, `compares with "`+lit+`"`)
		}
	}
	if slices.Contains(lits, "true") && slices.Contains(lits, "1") {
		found = append(found, `lists "true" and "1" together`)
	}
	return found
}

func selectorName(sel *ast.SelectorExpr) string {
	if id, ok := sel.X.(*ast.Ident); ok {
		return id.Name + "." + sel.Sel.Name
	}
	return ""
}

func stringLiteral(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}

func TestBooleanParsingDetector(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{"ParseBool", `package p; import "strconv"; func f(s string) { _, _ = strconv.ParseBool(s) }`, 1},
		{"EqualFold true", `package p; import "strings"; func f(s string) bool { return strings.EqualFold(s, "true") }`, 1},
		{"case yes", `package p; func f(s string) bool { switch s { case "yes": return true }; return false }`, 1},
		{"compare on", `package p; func f(s string) bool { return s == "on" }`, 1},
		{"case true alone", `package p; func f(s string) bool { switch s { case "true": return true }; return false }`, 1},
		{"case false alone", `package p; func f(s string) bool { switch s { case "false": return false }; return true }`, 1},
		{"equals true", `package p; func f(s string) bool { return s == "true" }`, 1},
		{"not equals false", `package p; func f(s string) bool { return "false" != s }`, 1},
		{"true and 1", `package p; func f(s string) bool { switch s { case "true", "1": return true }; return false }`, 2},
		{"envbool import", `package p; import _ "github.com/maxfield-allison/dnsweaver/pkg/envbool"`, 1},
		{"unrelated strings", `package p; func f(s string) bool { return s == "enabled" || s == "x" }`, 0},
		{"EqualFold on a name", `package p; import "strings"; func f(a, b string) bool { return strings.EqualFold(a, b) }`, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), "x.go", tt.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(booleanParsing(file)); got != tt.want {
				t.Errorf("booleanParsing found %d, want %d", got, tt.want)
			}
		})
	}
}
