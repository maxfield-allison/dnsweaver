package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
)

func runConformanceCommand(t *testing.T, environ []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runWebhookCommand(t.Context(), append([]string{"conformance"}, args...), environ, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestWebhookConformancePassesTheReferenceReceiver(t *testing.T) {
	url := webhookReceiver(t, example.NewHandlerV2("", ""))
	code, out, errOut := runConformanceCommand(t, nil, "--url", url)
	if code != exitClean {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	for _, line := range []string{
		"PASS  handshake", "PASS  create", "PASS  replay", "PASS  conflict", "PASS  owned-list",
		"PASS  delete", "PASS  owner-isolation", "PASS  concurrent-writers", "PASS  protocol-1-writes", "9 of 9 checks passed",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
}

func TestWebhookConformanceReportsEachFailure(t *testing.T) {
	t.Run("a protocol 1 receiver", func(t *testing.T) {
		url := webhookReceiver(t, example.NewHandler("", ""))
		code, out, _ := runConformanceCommand(t, nil, "--url", url)
		if code != exitFindings {
			t.Fatalf("exit %d, want 1", code)
		}
		for _, line := range []string{"FAIL  handshake:", "/capabilities", "SKIP  create", "SKIP  concurrent-writers", "SKIP  protocol-1-writes", "0 of 9 checks passed"} {
			if !strings.Contains(out, line) {
				t.Errorf("output lacks %q:\n%s", line, out)
			}
		}
	})

	t.Run("a receiver that does not honor a repeated key", func(t *testing.T) {
		reference := example.NewHandlerV2("", "")
		forgetful := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			reference.ServeHTTP(rec, r)
			status := rec.Code
			if r.URL.Path == "/create" && status == http.StatusOK {
				status = http.StatusCreated
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			_, _ = w.Write(rec.Body.Bytes())
		})
		code, out, _ := runConformanceCommand(t, nil, "--url", webhookReceiver(t, forgetful))
		if code != exitFindings {
			t.Fatalf("exit %d, want 1", code)
		}
		for _, line := range []string{"PASS  handshake", "PASS  create", "FAIL  replay: answered 201, want 200", "SKIP  conflict"} {
			if !strings.Contains(out, line) {
				t.Errorf("output lacks %q:\n%s", line, out)
			}
		}
	})
}

func TestWebhookConformanceSendsTheCredentialFromAFile(t *testing.T) {
	const value = "Bearer reference-token"
	url := webhookReceiver(t, example.NewHandlerV2("Authorization", value))
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, out, errOut := runConformanceCommand(t, nil, "--url", url, "--auth-header", "Authorization", "--auth-token-file", file); code != exitClean {
		t.Fatalf("with the credential: exit %d\n%s\n%s", code, out, errOut)
	}
	if code, out, errOut := runConformanceCommand(t, []string{authValueEnvName + "=" + value}, "--url", url, "--auth-header", "Authorization"); code != exitClean {
		t.Fatalf("with the credential in the environment: exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ := runConformanceCommand(t, nil, "--url", url)
	if code != exitFindings || !strings.Contains(out, "FAIL  handshake") {
		t.Fatalf("without the credential: exit %d\n%s", code, out)
	}
}

func TestWebhookConformanceUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no url", nil, "--url is required"},
		{"a url with no scheme", []string{"--url", "receiver.example.test"}, "http://"},
		{"one writer cannot race", []string{"--url", "http://x.example.test", "--writers", "1"}, "--writers"},
		{"a header with no credential", []string{"--url", "http://x.example.test", "--auth-header", "X-Key"}, "--auth-token-file"},
		{"a credential file with no header", []string{"--url", "http://x.example.test", "--auth-token-file", "/nonexistent"}, "--auth-header"},
		{"an unreadable credential file", []string{"--url", "http://x.example.test", "--auth-header", "X-Key", "--auth-token-file", "/nonexistent/token"}, "cannot read"},
		{"a stray argument", []string{"--url", "http://x.example.test", "extra"}, "no other arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := runConformanceCommand(t, nil, tt.args...)
			if code != exitUsage || out != "" || !strings.Contains(errOut, tt.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, out, errOut, tt.want)
			}
		})
	}
	var out, errOut bytes.Buffer
	if code := runWebhookCommand(t.Context(), []string{"other"}, nil, &out, &errOut); code != exitUsage {
		t.Errorf("an unknown subcommand exited %d, want 2", code)
	}
}

func TestWebhookConformanceRejectsReadOnlyModesBeforeContactingReceiver(t *testing.T) {
	for _, variable := range []string{"DNSWEAVER_VALIDATE_ONLY", "DNSWEAVER_DRY_RUN"} {
		for _, value := range []string{"true", "invalid-fixture-value"} {
			t.Run(variable+"="+value, func(t *testing.T) {
				var requests atomic.Int32
				receiver := example.NewHandlerV2("", "")
				url := webhookReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					receiver.ServeHTTP(w, r)
				}))
				code, out, errOut := runConformanceCommand(t, []string{variable + "=" + value}, "--url", url)
				if code != exitUsage || out != "" || !strings.Contains(errOut, variable) || strings.Contains(errOut, "invalid-fixture-value") {
					t.Errorf("exit %d, stdout %q, stderr %q; want a usage error naming %s", code, out, errOut, variable)
				}
				if got := requests.Load(); got != 0 {
					t.Errorf("receiver got %d requests, want 0", got)
				}
			})
		}
	}
}
