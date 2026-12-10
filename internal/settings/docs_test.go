package settings

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated settings table in docs/configuration/boolean-settings.md")

// TestDocsTableIsCurrent keeps the settings reference page in step with the
// catalog. Run it with -update after changing a setting.
func TestDocsTableIsCurrent(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "configuration", "boolean-settings.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	begin := strings.Index(page, DocsBegin)
	end := strings.Index(page, DocsEnd)
	if begin < 0 || end < begin {
		t.Fatalf("%s must contain the markers %q and %q", path, DocsBegin, DocsEnd)
	}

	want := page[:begin+len(DocsBegin)] + "\n\n" + MarkdownTables() + "\n" + page[end:]
	if page == want {
		return
	}
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil { //nolint:gosec // documentation file in the repository
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s is out of date with the settings catalog; run: go test ./internal/settings -run TestDocsTableIsCurrent -update", path)
}

func TestMarkdownTables(t *testing.T) {
	const tlsOutcome = "Accepts the 4.0 spellings. If the effective value is invalid, `--validate` warns and can succeed. At startup, dnsweaver queues the affected provider for retry."
	tables := MarkdownTables()

	for _, want := range []string{
		"| `DNSWEAVER_DRY_RUN` | `false` |",
		"| `DNSWEAVER_{NAME}_USE_TCP` | `false` | RFC 2136: send updates over TCP instead of UDP. | True for `true`, `1`; any other value is false |",
		"| `DNSWEAVER_{NAME}_TLS_SKIP_VERIFY` | `false` | Skip TLS certificate verification for this provider. Prefer a CA file. | " + tlsOutcome + " |",
		"| `DNSWEAVER_{NAME}_INSECURE_SKIP_VERIFY` | `false` | Deprecated alias of TLS_SKIP_VERIFY. | " + tlsOutcome + " |",
		"| Same as 4.0 |",
	} {
		if !strings.Contains(tables, want) {
			t.Errorf("tables should contain %q:\n%s", want, tables)
		}
	}
	if strings.Contains(tables, "STRICT_HOST_KEY_CHECKING` | `false` | pkg/sshutil") {
		t.Error("library settings must not appear in the reference")
	}
}
