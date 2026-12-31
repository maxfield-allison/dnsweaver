package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

func TestUpgradeCLIProducersReportsBuildBinding(t *testing.T) {
	originalVersion, originalProducers := Version, UpgradeEvidenceProducers
	t.Cleanup(func() {
		Version, UpgradeEvidenceProducers = originalVersion, originalProducers
	})
	Version = "dev-fixture"
	t.Setenv("DNSWEAVER_VALIDATE_ONLY", "invalid")
	for _, tc := range []struct {
		name, binding, want string
	}{
		{"unbound", "", `{"version":"dev-fixture","warning_producers":[],"reviewed_import_producer":"reviewed-import/v1"}`},
		{"bound", "v3.7.99,sha-0123456789ab", `{"version":"dev-fixture","warning_producers":["v3.7.99","sha-0123456789ab"],"reviewed_import_producer":"reviewed-import/v1"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			UpgradeEvidenceProducers = tc.binding
			var stdout, stderr bytes.Buffer
			code := runUpgradeCommand(context.Background(), []string{"producers"}, &stdout, &stderr)
			if code != 0 || stderr.Len() != 0 {
				t.Fatalf("upgrade producers exited %d: %s", code, stderr.String())
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, stdout.Bytes()); err != nil {
				t.Fatalf("invalid diagnostic JSON: %v", err)
			}
			if compact.String() != tc.want {
				t.Fatalf("diagnostic = %s, want %s", compact.String(), tc.want)
			}
		})
	}
}

func TestUpgradeCLIProducersRejectsProviderFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runUpgradeCommand(context.Background(), []string{"producers", "--provider", "local"}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "Usage: dnsweaver upgrade producers") {
		t.Fatalf("upgrade producers exited %d with stdout %q and stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestUpgradeCLIInspectReviewImportAndPreserveProgress(t *testing.T) {
	t.Run("named", func(t *testing.T) {
		testUpgradeCLIInspectReviewImport(t, "instance_id: upgrade-fixture\n", "upgrade-fixture", "", `set DNSWEAVER_INSTANCE_ID to "upgrade-fixture"`)
	})
	t.Run("default", func(t *testing.T) {
		testUpgradeCLIInspectReviewImport(t, "", ownedfile.DefaultOwner, "upgrade-fixture", "leave DNSWEAVER_INSTANCE_ID unset")
	})
}

func testUpgradeCLIInspectReviewImport(t *testing.T, configID, wantOwner, otherID, remedy string) {
	t.Helper()
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "DNSWEAVER_") {
			t.Setenv(name, "")
		}
	}
	var changed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture","validity":300}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
			row := "192.0.2.10 app.example.test"
			if changed.Load() {
				row = "192.0.2.11 app.example.test"
			}
			_, _ = fmt.Fprintf(w, `{"config":{"dns":{"hosts":[%q],"cnameRecords":[]}}}`, row)
		default:
			t.Errorf("unexpected provider operation %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected operation", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	state := filepath.Join(dir, "state ")
	configPath := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("platform: none\n%sproviders:\n  - name: dns\n    type: pihole\n    record_type: A\n    ttl: 42\n    target: 192.0.2.10\n    domains: ['*.example.test']\n    config:\n      url: %q\n      password: fixture-only\n      api_version: v6\n      state_dir: %q\n", configID, server.URL, state)
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(mode string, extra ...string) (int, string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		args := append([]string{mode, "--config", configPath, "--provider", "dns"}, extra...)
		code := runUpgradeCommand(t.Context(), args, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	code, inventory, stderr := run("inspect")
	if code != 0 || !strings.Contains(inventory, "192.0.2.10 app.example.test") {
		t.Fatalf("inspect failed: %d %s %s", code, inventory, stderr)
	}
	if !strings.Contains(inventory, `"ttl": 42`) {
		t.Fatalf("inspect did not preserve configured TTL: %s", inventory)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("inspect created state: %v", err)
	}
	input := filepath.Join(dir, "selection.json")
	var selected map[string][]map[string]any
	if err := json.Unmarshal([]byte(inventory), &selected); err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []any{float64(43), nil} {
		selected["candidates"][0]["ttl"] = ttl
		if ttl == nil {
			delete(selected["candidates"][0], "ttl")
		}
		modified, err := json.Marshal(selected)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(input, modified, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := run("preview", "--input", input); code == 0 {
			t.Fatalf("preview accepted changed or missing TTL: %v", ttl)
		}
	}
	if err := os.WriteFile(input, []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	code, report, stderr := run("preview", "--input", input)
	if code != 0 {
		t.Fatalf("preview failed: %d %s", code, stderr)
	}
	var preview struct {
		Selection string `json:"selection"`
		Instance  string `json:"instance_id"`
	}
	if err := json.Unmarshal([]byte(report), &preview); err != nil || preview.Selection == "" || preview.Instance != wantOwner {
		t.Fatalf("preview missing selection or owner %q: %s", wantOwner, report)
	}
	changed.Store(true)
	if code, _, _ := run("import", "--input", input, "--selection", preview.Selection); code == 0 {
		t.Fatal("import accepted provider drift")
	}
	changed.Store(false)
	t.Setenv("DNSWEAVER_DRY_RUN", "true")
	if code, _, _ := run("import", "--input", input, "--selection", preview.Selection); code == 0 {
		t.Fatal("dry run imported evidence")
	}
	t.Setenv("DNSWEAVER_DRY_RUN", "false")
	if code, _, stderr := run("import", "--input", input, "--selection", preview.Selection); code != 0 {
		t.Fatalf("import failed: %d %s", code, stderr)
	}
	path := filepath.Join(state, upgradeevidence.Filename)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(before, fmt.Appendf(nil, `"instance_id": %q`, wantOwner)) {
		t.Fatalf("saved evidence missing owner %q: %s", wantOwner, before)
	}
	t.Run("refuse different owner", func(t *testing.T) {
		t.Setenv("DNSWEAVER_INSTANCE_ID", otherID)
		if otherID == "" {
			if err := os.WriteFile(configPath, []byte(strings.Replace(body, configID, "", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
					t.Error(err)
				}
			})
		}
		checkRefusal := func(mode string, extra ...string) {
			t.Helper()
			code, _, stderr := run(mode, extra...)
			if code == 0 || !strings.Contains(stderr, fmt.Sprintf("saved for instance %q", wantOwner)) ||
				!strings.Contains(stderr, remedy) || !strings.Contains(stderr, "keep this file") {
				t.Errorf("%s did not explain the refused owner: %d %s", mode, code, stderr)
			}
		}
		checkRefusal("status")
		code, report, stderr := run("preview", "--input", input)
		var otherPreview struct {
			Selection string `json:"selection"`
		}
		if err := json.Unmarshal([]byte(report), &otherPreview); code != 0 || err != nil || otherPreview.Selection == "" {
			t.Fatalf("preview failed: %d %s %s", code, report, stderr)
		}
		checkRefusal("import", "--input", input, "--selection", otherPreview.Selection)
	})
	if code, _, _ := run("import", "--input", input, "--selection", preview.Selection); code == 0 {
		t.Fatal("repeated import replaced existing evidence")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rejected import changed saved evidence")
	}
	if code, report, stderr := run("status"); code != 0 || !strings.Contains(report, `"verified": 0`) ||
		!strings.Contains(report, `"pending": 1`) || !strings.Contains(report, `"skipped": 0`) ||
		!strings.Contains(report, `"hostname": "app.example.test"`) {
		t.Fatalf("status failed: %d %s %s", code, report, stderr)
	}
	// A ledger records a skip without contacting the provider.
	skipped := strings.Replace(string(before), `"verified": [],
  "finished": false`, `"verified": [],
  "skipped": [
    0
  ],
  "finished": true`, 1)
	if err = os.WriteFile(path, []byte(skipped), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, report, stderr := run("status"); code != 0 || !strings.Contains(report, `"skipped": 1`) ||
		!strings.Contains(report, `"finished": true`) || !strings.Contains(report, `"unfinished": []`) {
		t.Fatalf("status did not report a skipped candidate: %d %s %s", code, report, stderr)
	}
	t.Setenv("DNSWEAVER_INSTANCE_ID", "after-upgrade")
	if code, report, stderr := run("status"); code != 0 || !strings.Contains(report, `"finished": true`) ||
		!strings.Contains(report, fmt.Sprintf(`"instance_id": %q`, wantOwner)) {
		t.Errorf("status did not report the finished evidence and saved owner: %d %s %s", code, report, stderr)
	}
	code, report, stderr = run("preview", "--input", input)
	if err := json.Unmarshal([]byte(report), &preview); code != 0 || err != nil {
		t.Fatalf("preview under new owner failed: %d %s %s", code, report, stderr)
	}
	if code, _, _ := run("import", "--input", input, "--selection", preview.Selection); code == 0 {
		t.Fatal("import replaced finished evidence from another instance")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != skipped {
		t.Fatalf("status or import changed finished evidence: %v", err)
	}
}

func TestUpgradeSelectionRejectsAmbiguousJSON(t *testing.T) {
	for _, input := range []string{
		`{"candidates":[],"candidates":[]}`,
		`{"Candidates":[]}`,
		`{"candidates":null}`,
		`{"candidates":[]}{"candidates":[]}`,
		`{"candidates":[{"section":"dns.hosts","raw":"first","raw":"second"}]}`,
		`{"candidates":[{"ttl":null}]}`,
	} {
		if _, err := decodeUpgradeSelection([]byte(input)); err == nil {
			t.Errorf("accepted ambiguous selection %s", input)
		}
	}
}
