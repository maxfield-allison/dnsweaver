package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestExplainOfflineRouting(t *testing.T) {
	const fixture = `providers:
  - name: internal
    domains: ["*.example.test"]
    exclude_domains: ["blocked.example.test"]
  - name: external
    domains: ["*.example.test"]
    require_selection: true
    config:
      token: "never-show-this"
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_CONFIG", path)
	t.Setenv("DNSWEAVER_INSTANCES", "")
	t.Setenv("DNSWEAVER_PROVIDERS", "")
	t.Setenv("DNSWEAVER_SOURCES", "traefik")
	t.Setenv("DNSWEAVER_EXTERNAL_TOKEN_FILE", path+".never-show-this")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE", path+".never-show-this")
	t.Setenv("DNSWEAVER_EXTERNAL_ENTRYPOINTS", "public")
	t.Setenv("DNSWEAVER_SOURCE_TRAEFIK_DEFAULT_ENTRYPOINTS", "private,public")
	for _, tt := range []struct {
		name, args, metadata string
		status               int
		reasons              []string
	}{
		{"srv", "--srv _sip._tcp.example.test", "unspecified", 0, []string{"eligible", "selection_required"}},
		{"implicit", "app.example.test", "unspecified", 0, []string{"eligible", "selection_required"}},
		{"both", "--label internal,external APP.EXAMPLE.TEST.", "unspecified", 0, []string{"eligible", "eligible"}},
		{"filter", "--annotation external --entrypoint private app.example.test", "supplied", 1, []string{"not_selected", "metadata_mismatch"}},
		{"record", "--label internal --provider external --entrypoint public app.example.test", "supplied", 0, []string{"not_selected", "eligible"}},
		{"defaults", "--traefik-defaults --label internal,external app.example.test", "traefik_defaults_first", 0, []string{"eligible", "metadata_mismatch"}},
		{"excluded", "--label internal blocked.example.test", "unspecified", 1, []string{"excluded_domain", "not_selected"}},
		{"outside", "elsewhere.invalid", "unspecified", 1, []string{"outside_domain", "outside_domain"}},
		{"unknown", "--label never-show-this --provider external app.example.test", "", 2, nil},
		{"conflict", "--annotation internal --label external app.example.test", "", 2, nil},
		{"empty", "--annotation= app.example.test", "", 2, nil},
		{"duplicate", "--label internal --label external app.example.test", "", 2, nil},
		{"invalid", "bad..example.test", "", 2, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			args := append([]string{"--json", "--config", "missing"}, strings.Fields(tt.args)...)
			code := runExplain(args, &out, &stderr)
			if code != tt.status || strings.Contains(out.String()+stderr.String(), "never-show-this") {
				t.Fatalf("unexpected exit %d or unsanitized output", code)
			}
			if code == 2 {
				if out.Len() != 0 || stderr.Len() == 0 {
					t.Fatal("expected diagnostic alone")
				}
				return
			}
			var got routeExplanation
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Version != 1 || got.Metadata != tt.metadata || stderr.Len() != 0 || len(got.Providers) != 2 || !slices.Contains(got.Unknown, "writes") {
				t.Fatalf("unexpected report: %+v", got)
			}
			for i, name := range []string{"internal", "external"} {
				p := got.Providers[i]
				if p.Name != name || string(p.Reason) != tt.reasons[i] || p.Eligible != (tt.reasons[i] == "eligible") {
					t.Fatalf("unexpected route: %+v", p)
				}
			}
			if got.Providers[1].MissingEntrypoint != (tt.name == "both") {
				t.Fatalf("entrypoint assumption: %+v", got.Providers[1])
			}
		})
	}
}

func TestExplainReplacesFileInstancesAndReportsMissingContext(t *testing.T) {
	t.Setenv("DNSWEAVER_CONFIG", "")
	t.Setenv("DNSWEAVER_INSTANCES", "edge")
	t.Setenv("DNSWEAVER_EDGE_DOMAINS", "*.example.test")
	t.Setenv("DNSWEAVER_EDGE_ENTRYPOINTS", "web")
	var out, stderr bytes.Buffer
	code := runExplain([]string{"app.example.test"}, &out, &stderr)
	if code != 0 || !strings.Contains(out.String(), "edge  eligible (missing entrypoint matches any value)") || !strings.Contains(out.String(), "writes are unknown") || stderr.Len() != 0 {
		t.Fatalf("explain status %d, output %q, stderr %q", code, out.String(), stderr.String())
	}
}

func TestExplainNamesMixedPatternStyles(t *testing.T) {
	t.Setenv("DNSWEAVER_CONFIG", "")
	t.Setenv("DNSWEAVER_INSTANCES", "edge")
	t.Setenv("DNSWEAVER_EDGE_DOMAINS", "*.example.test")
	t.Setenv("DNSWEAVER_EDGE_EXCLUDE_DOMAINS_REGEX", "^never-show-this")
	var out, stderr bytes.Buffer

	code := runExplain([]string{"app.example.test"}, &out, &stderr)

	if code != exitUsage || out.Len() != 0 || !strings.Contains(stderr.String(), `provider "edge": DOMAINS and EXCLUDE_DOMAINS_REGEX`) ||
		strings.Contains(stderr.String(), "never-show-this") {
		t.Fatalf("explain status %d, output %q, stderr %q", code, out.String(), stderr.String())
	}
}
