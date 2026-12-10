package pihole

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const v5DeprecationNotice = "Pi-hole v5 API mode is deprecated and will be removed in v4.0.0"

func newLoggedProvider(t *testing.T, cfg *Config) string {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := New("pihole", cfg, WithProviderLogger(logger)); err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return logs.String()
}

func TestNew_WarnsWhenV5APIModeIsConfigured(t *testing.T) {
	logs := newLoggedProvider(t, &Config{
		Mode: ModeAPI, URL: "http://pihole.example.com", Password: "secret", APIVersion: "v5",
	})

	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, v5DeprecationNotice) {
		t.Errorf("logs = %q, want a WARN carrying %q", logs, v5DeprecationNotice)
	}
	if !strings.Contains(logs, "provider=pihole") {
		t.Errorf("logs = %q, want the provider name", logs)
	}
	if strings.Contains(logs, "secret") {
		t.Errorf("logs = %q, must not contain the password", logs)
	}
}

func TestNew_WarnsWhenV5APIModeIsDetected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/api.php" {
			_ = json.NewEncoder(w).Encode(map[string]int{"version": 5})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	logs := newLoggedProvider(t, &Config{Mode: ModeAPI, URL: server.URL, Password: "secret", APIVersion: "auto"})

	if !strings.Contains(logs, v5DeprecationNotice) {
		t.Errorf("logs = %q, want the deprecation WARN for a detected v5 server", logs)
	}
}

func TestNew_DoesNotWarnForV6APIMode(t *testing.T) {
	logs := newLoggedProvider(t, &Config{
		Mode: ModeAPI, URL: "http://pihole.example.com", Password: "secret", APIVersion: "v6",
	})

	if strings.Contains(logs, "deprecated") {
		t.Errorf("logs = %q, want no deprecation warning for v6", logs)
	}
}

func TestNew_DoesNotWarnForFileMode(t *testing.T) {
	logs := newLoggedProvider(t, &Config{
		Mode: ModeFile, ConfigDir: t.TempDir(), ConfigFile: "custom.list", ReloadCommand: "true",
	})

	if strings.Contains(logs, "deprecated") {
		t.Errorf("logs = %q, want no deprecation warning for file mode", logs)
	}
}
