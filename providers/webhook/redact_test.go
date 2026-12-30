package webhook_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// echoing answers every request with a 500 whose error text is message.
func echoing(message string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(webhook.ErrorResponse{Error: message})
	})
}

func clientCalls(ctx context.Context, c *webhook.Client) map[string]error {
	_, listErr := c.List(ctx)
	_, capsErr := c.Capabilities(ctx)
	_, ownedErr := c.ListOwned(ctx, "a")
	return map[string]error{
		"list":         listErr,
		"capabilities": capsErr,
		"list owned":   ownedErr,
		"create":       c.Create(ctx, "app.example.com", "A", "192.0.2.10", 300),
		"delete":       c.Delete(ctx, "app.example.com", "A", "192.0.2.10", nil),
		"update":       c.Update(ctx, "app.example.com", "A", "192.0.2.10", "192.0.2.11", 300),
		"update SRV":   c.UpdateSRV(ctx, "_s._tcp.example.com", 1, 1, 1, "a.example.com", 1, 1, 2, "a.example.com", 300),
	}
}

func assertSafe(t *testing.T, operation, text string, secrets []string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Errorf("%s: %q holds the credential %q", operation, text, secret)
		}
	}
	if strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		t.Errorf("%s: %q holds a control character", operation, text)
	}
	if len(text) > 1024 {
		t.Errorf("%s: error is %d bytes, want at most 1024", operation, len(text))
	}
}

func TestReceiverErrorTextCarriesNoCredential(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("writer:hunter2-pass"))
	for _, tc := range []struct {
		name, header, value string
		secrets             []string
	}{
		{"custom header", "X-Receiver", "key-0123456789", []string{"key-0123456789"}},
		{"bearer", "Authorization", "Bearer tok-0123456789", []string{"tok-0123456789"}},
		{"basic", "Authorization", "Basic " + basic, []string{basic, "hunter2-pass"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A control character inside an echoed value must not hide it from redaction.
			split := tc.secrets[0][:4] + "\x00\xe2\x80\x8b" + tc.secrets[0][4:]
			message := "rejected " + tc.value + "; " + strings.Join(tc.secrets, " ") + "; " + split +
				"\r\nlevel=ERROR forged " + strings.Repeat("x", 4096)
			server := serve(t, echoing(message))
			c := webhook.NewClient(server.URL, 2*time.Second, tc.header, tc.value, webhook.WithRetries(0))
			for operation, err := range clientCalls(t.Context(), c) {
				if err == nil {
					t.Errorf("%s succeeded, want an error", operation)
					continue
				}
				assertSafe(t, operation, err.Error(), tc.secrets)
				if !strings.Contains(err.Error(), "rejected") {
					t.Errorf("%s: %q lost the receiver's message", operation, err)
				}
			}
		})
	}
}

func TestDeclaredCapabilityTextCarriesNoCredential(t *testing.T) {
	server := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"protocol":2,"capabilities":["tok-0123456789"]}`)
	}))
	c := webhook.NewClient(server.URL, 2*time.Second, "Authorization", "Bearer tok-0123456789", webhook.WithRetries(0))

	results := c.Conformance(t.Context(), webhook.ConformanceOptions{Owner: "a", ProbeName: webhook.DefaultProbeName})

	assertSafe(t, "handshake", results[0].Err.Error(), []string{"tok-0123456789"})
}

func TestTransportErrorsAndRequestLogsCarryNoCredential(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("url-user:url-pass"))
	secrets := []string{"url-pass", "tok-0123456789", basic}
	cause := errors.New("proxy said: url-pass " + basic + " Bearer tok-0123456789\n")
	var logs bytes.Buffer
	c := webhook.NewClient("http://url-user:url-pass@hook.example.com/records", time.Second,
		"Authorization", "Bearer tok-0123456789",
		webhook.WithRetries(0),
		webhook.WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
		webhook.WithHTTPClient(&http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return nil, cause
		})}))

	err := c.Ping(t.Context())

	if !errors.Is(err, cause) {
		t.Fatalf("Ping error = %v, want it to unwrap to the transport error", err)
	}
	assertSafe(t, "ping", err.Error(), secrets)
	for _, secret := range append(secrets, "url-user") {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("request log %q holds %q", logs.String(), secret)
		}
	}
}

func TestMalformedBaseURLErrorCarriesNoCredential(t *testing.T) {
	c := webhook.NewClient("http://url-user:url%zzpass@hook.example.com", time.Second, "", "", webhook.WithRetries(0))

	err := c.Ping(t.Context())

	if err == nil {
		t.Fatal("Ping succeeded with a malformed URL")
	}
	assertSafe(t, "ping", err.Error(), []string{"url-user", "url%zzpass"})
}
