package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdGuardUpgradeCLIRejectsEditedTTL(t *testing.T) {
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "DNSWEAVER_") {
			t.Setenv(name, "")
		}
	}
	const raw = `{"answer":"192.0.2.10", "domain":"app.example.test","enabled":true}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/control/rewrite/list" {
			t.Errorf("unexpected AdGuard operation %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected operation", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "[%s]", raw)
	}))
	defer server.Close()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	state := filepath.Join(dir, "state")
	body := fmt.Sprintf("platform: none\ninstance_id: upgrade-fixture\nproviders:\n  - name: dns\n    type: adguard\n    record_type: A\n    ttl: 42\n    target: 192.0.2.10\n    domains: ['*.example.test']\n    config:\n      url: %q\n      username: fixture-only\n      password: fixture-only\n      filter_dir: %q\n      state_dir: %q\n", server.URL, dir, state)
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(mode string, extra ...string) (int, string, string) {
		var output, report bytes.Buffer
		args := append([]string{mode, "--config", configPath, "--provider", "dns"}, extra...)
		code := runUpgradeCommand(t.Context(), args, &output, &report)
		return code, output.String(), report.String()
	}
	code, inventory, stderr := run("inspect")
	if code != 0 {
		t.Fatalf("inspect failed: %d %s", code, stderr)
	}
	var selection struct {
		Candidates []map[string]any `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(inventory), &selection); err != nil || len(selection.Candidates) != 1 {
		t.Fatalf("inspect did not produce one candidate: %v", err)
	}
	row := selection.Candidates[0]
	if row["ttl"] != float64(42) || row["raw"] != raw {
		t.Fatalf("inspect altered the configured TTL or exact rewrite row: %v", row)
	}
	input := filepath.Join(dir, "selection.json")
	if err := os.WriteFile(input, []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("preview", "--input", input); code != 0 {
		t.Fatalf("preview rejected the unmodified selection: %d %s", code, stderr)
	}
	for _, ttl := range []any{float64(43), nil} {
		row["ttl"] = ttl
		if ttl == nil {
			delete(row, "ttl")
		}
		edited, err := json.Marshal(selection)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(input, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := run("preview", "--input", input); code == 0 || !strings.Contains(stderr, "complete live inventory") {
			t.Errorf("preview did not reject TTL %v against live inventory: %d %s", ttl, code, stderr)
		}
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("inspect or preview created state: %v", err)
	}
}
