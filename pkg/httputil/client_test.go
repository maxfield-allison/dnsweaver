package httputil

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewClient_Defaults(t *testing.T) {
	client := NewClient(nil)

	if client == nil {
		t.Fatal("NewClient returned nil")
	}

	if client.Timeout != DefaultTimeout {
		t.Errorf("expected timeout %v, got %v", DefaultTimeout, client.Timeout)
	}

	// Transport should be userAgentTransport wrapping default transport
	if client.Transport == nil {
		t.Fatal("expected non-nil transport")
	}

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	if uaTransport.userAgent != DefaultUserAgent {
		t.Errorf("expected userAgent %q, got %q", DefaultUserAgent, uaTransport.userAgent)
	}
}

func TestNewClient_CustomTimeout(t *testing.T) {
	cfg := &ClientConfig{
		Timeout: 60 * time.Second,
	}

	client := NewClient(cfg)

	if client.Timeout != 60*time.Second {
		t.Errorf("expected timeout 60s, got %v", client.Timeout)
	}
}

func TestNewClient_ZeroTimeout_UsesDefault(t *testing.T) {
	cfg := &ClientConfig{
		Timeout: 0,
	}

	client := NewClient(cfg)

	if client.Timeout != DefaultTimeout {
		t.Errorf("expected default timeout %v for zero value, got %v", DefaultTimeout, client.Timeout)
	}
}

func TestNewClient_NegativeTimeout_UsesDefault(t *testing.T) {
	cfg := &ClientConfig{
		Timeout: -1 * time.Second,
	}

	client := NewClient(cfg)

	if client.Timeout != DefaultTimeout {
		t.Errorf("expected default timeout %v for negative value, got %v", DefaultTimeout, client.Timeout)
	}
}

func TestNewClient_TLSSkipVerify(t *testing.T) {
	cfg := &ClientConfig{
		TLSSkipVerify: true,
	}

	client := NewClient(cfg)

	if client.Transport == nil {
		t.Fatal("expected non-nil transport when TLSSkipVerify is true")
	}

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	// The base transport should be *http.Transport with InsecureSkipVerify
	transport, ok := uaTransport.base.(*http.Transport)
	if !ok {
		t.Fatal("expected base transport to be *http.Transport")
	}

	if transport.TLSClientConfig == nil {
		t.Fatal("expected non-nil TLSClientConfig")
	}

	if !transport.TLSClientConfig.InsecureSkipVerify {
		t.Error("expected InsecureSkipVerify to be true")
	}
}

func TestNewClient_TLSSkipVerifyFalse(t *testing.T) {
	cfg := &ClientConfig{
		TLSSkipVerify: false,
	}

	client := NewClient(cfg)

	// Transport should be userAgentTransport wrapping default transport
	if client.Transport == nil {
		t.Fatal("expected non-nil transport")
	}

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	// Base should be http.DefaultTransport (not a custom *http.Transport)
	if uaTransport.base != http.DefaultTransport {
		t.Error("expected base transport to be http.DefaultTransport when TLSSkipVerify is false")
	}
}

func TestNewClient_InvalidTLSConfigurationFailsClosed(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := NewClient(&ClientConfig{TLS: &TLSConfig{
		CAFile: filepath.Join(t.TempDir(), "missing-ca.pem"),
	}})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "invalid TLS configuration") {
		t.Fatalf("Do() error = %v, want TLS configuration error", err)
	}
	if requests != 0 {
		t.Fatalf("server received %d requests under invalid TLS policy, want 0", requests)
	}
}

func TestNewClient_AllOptions(t *testing.T) {
	cfg := &ClientConfig{
		Timeout:       45 * time.Second,
		TLSSkipVerify: true,
		UserAgent:     "test-agent/1.0",
	}

	client := NewClient(cfg)

	if client.Timeout != 45*time.Second {
		t.Errorf("expected timeout 45s, got %v", client.Timeout)
	}

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	if uaTransport.userAgent != "test-agent/1.0" {
		t.Errorf("expected userAgent %q, got %q", "test-agent/1.0", uaTransport.userAgent)
	}

	transport, ok := uaTransport.base.(*http.Transport)
	if !ok {
		t.Fatal("expected base transport to be *http.Transport")
	}

	if !transport.TLSClientConfig.InsecureSkipVerify {
		t.Error("expected InsecureSkipVerify to be true")
	}
}

func TestNewClient_CustomUserAgent(t *testing.T) {
	cfg := &ClientConfig{
		UserAgent: "custom-agent/2.0",
	}

	client := NewClient(cfg)

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	if uaTransport.userAgent != "custom-agent/2.0" {
		t.Errorf("expected userAgent %q, got %q", "custom-agent/2.0", uaTransport.userAgent)
	}
}

func TestNewClient_UserAgentAppliedToRequests(t *testing.T) {
	// Create a test server that echoes back the User-Agent header
	var receivedUserAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUserAgent = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &ClientConfig{
		UserAgent: "test-dnsweaver/1.2.3",
	}
	client := NewClient(cfg)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("creating request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if receivedUserAgent != "test-dnsweaver/1.2.3" {
		t.Errorf("expected User-Agent %q, got %q", "test-dnsweaver/1.2.3", receivedUserAgent)
	}
}

func TestNewClient_RedirectPolicy(t *testing.T) {
	t.Run("same-origin redirect preserves legitimate credential header", func(t *testing.T) {
		const credential = "local-fixture-value"
		var got string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/finish", http.StatusFound)
				return
			}
			got = r.Header.Get("X-API-Key")
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/start", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-Key", credential)
		resp, err := NewClient(nil).Do(req)
		if err != nil {
			t.Fatalf("same-origin redirect failed: %v", err)
		}
		defer resp.Body.Close()
		if got != credential {
			t.Fatalf("redirected credential = %q, want fixture value", got)
		}
	})

	for _, header := range []string{
		"Authorization",
		"X-API-Key",
		"X-FTL-SID",
		"X-Ovh-Application",
		"X-Ovh-Consumer",
		"X-Webhook-Token",
	} {
		t.Run("cross-origin denies "+header, func(t *testing.T) {
			var sinkRequests int
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				sinkRequests++
				w.WriteHeader(http.StatusNoContent)
			}))
			defer sink.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, sink.URL+"/capture", http.StatusFound)
			}))
			defer source.Close()

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, source.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(header, "local-fixture-value")
			resp, err := NewClient(nil).Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "refusing cross-origin redirect") {
				t.Fatalf("Do() error = %v, want cross-origin refusal", err)
			}
			if sinkRequests != 0 {
				t.Fatalf("credential sink received %d requests, want 0", sinkRequests)
			}
		})
	}
}

func TestNewClient_WithLogger(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cfg := &ClientConfig{
		Logger: logger,
	}

	client := NewClient(cfg)

	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	if uaTransport.logger != logger {
		t.Error("expected logger to be set on transport")
	}
}

func TestDefaultClient(t *testing.T) {
	client := DefaultClient()

	if client == nil {
		t.Fatal("DefaultClient returned nil")
	}

	if client.Timeout != DefaultTimeout {
		t.Errorf("expected timeout %v, got %v", DefaultTimeout, client.Timeout)
	}

	// DefaultClient should have userAgentTransport with default user agent
	uaTransport, ok := client.Transport.(*userAgentTransport)
	if !ok {
		t.Fatal("expected transport to be *userAgentTransport")
	}

	if uaTransport.userAgent != DefaultUserAgent {
		t.Errorf("expected userAgent %q, got %q", DefaultUserAgent, uaTransport.userAgent)
	}
}

func TestNewClientWithTransport(t *testing.T) {
	customTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	client := NewClientWithTransport(15*time.Second, customTransport)

	if client.Timeout != 15*time.Second {
		t.Errorf("expected timeout 15s, got %v", client.Timeout)
	}

	if client.Transport != customTransport {
		t.Error("expected custom transport to be used")
	}
}

func TestNewClientWithTransport_ZeroTimeout(t *testing.T) {
	customTransport := &http.Transport{}

	client := NewClientWithTransport(0, customTransport)

	if client.Timeout != DefaultTimeout {
		t.Errorf("expected default timeout %v, got %v", DefaultTimeout, client.Timeout)
	}
}

func TestSanitizeURL_RedactsToken(t *testing.T) {
	u, _ := url.Parse("http://dns:5380/api/records?token=secret123&zone=example.com")
	result := sanitizeURL(u)

	if strings.Contains(result, "secret123") {
		t.Error("sanitized URL should not contain the token value")
	}
	if !strings.Contains(result, "token=REDACTED") {
		t.Error("sanitized URL should contain token=REDACTED")
	}
	if !strings.Contains(result, "zone=example.com") {
		t.Error("sanitized URL should preserve non-sensitive params")
	}
}

func TestSanitizeURL_RedactsMultipleParams(t *testing.T) {
	u, _ := url.Parse("http://pihole/admin/api.php?auth=abc123&password=hunter2&action=get")
	result := sanitizeURL(u)

	if strings.Contains(result, "abc123") || strings.Contains(result, "hunter2") {
		t.Error("sanitized URL should not contain auth or password values")
	}
	if !strings.Contains(result, "auth=REDACTED") {
		t.Error("expected auth=REDACTED")
	}
	if !strings.Contains(result, "password=REDACTED") {
		t.Error("expected password=REDACTED")
	}
	if !strings.Contains(result, "action=get") {
		t.Error("non-sensitive params should be preserved")
	}
}

func TestSanitizeURL_NoSensitiveParams(t *testing.T) {
	u, _ := url.Parse("http://example.com/api?zone=test&type=A")
	original := u.String()
	result := sanitizeURL(u)

	if result != original {
		t.Errorf("URL without sensitive params should be unchanged: got %s, want %s", result, original)
	}
}

func TestSanitizeURL_DropsUserInformation(t *testing.T) {
	u, _ := url.Parse("https://admin:hunter2@dns.example.com/list?zone=test")
	if result := sanitizeURL(u); result != "https://dns.example.com/list?zone=test" {
		t.Errorf("sanitized URL = %q, want no user information", result)
	}
	if u.User == nil {
		t.Error("the request's own URL lost its credentials")
	}
}

func TestSanitizeURL_NilURL(t *testing.T) {
	result := sanitizeURL(nil)
	if result != "" {
		t.Errorf("nil URL should return empty string, got %q", result)
	}
}

func TestSanitizeURL_StripsControlChars(t *testing.T) {
	// A URL carrying CR/LF (and other control chars) must not be able to forge
	// or split a log line once written out.
	u, _ := url.Parse("http://example.com/api?zone=te%0d%0aFORGED+LOG+ENTRY%00st")
	result := sanitizeURL(u)

	for _, r := range result {
		if r < 0x20 || r == 0x7f {
			t.Errorf("sanitized URL should not contain control characters, got %q", result)
			break
		}
	}

	// Explicitly assert the CR/LF log-forging vectors are gone (CWE-117).
	if strings.ContainsAny(result, "\r\n") {
		t.Errorf("sanitized URL must not contain CR or LF, got %q", result)
	}
}

func TestTLSConfig_PinnedSHA256(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sum := sha256.Sum256(srv.Certificate().Raw)
	goodPin := hex.EncodeToString(sum[:])

	get := func(cfg *tls.Config) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}

	// Correct pin: connection succeeds against the self-signed server with no
	// CA and no InsecureSkip.
	okCfg, err := TLSConfig{PinnedSHA256: goodPin}.Build()
	if err != nil {
		t.Fatalf("Build with pin: %v", err)
	}
	if err := get(okCfg); err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}

	// Colon-separated, uppercase pin normalizes to the same result.
	mixedCfg, err := TLSConfig{PinnedSHA256: strings.ToUpper(goodPin)}.Build()
	if err != nil {
		t.Fatalf("Build with upper pin: %v", err)
	}
	if err := get(mixedCfg); err != nil {
		t.Fatalf("uppercase pin request failed: %v", err)
	}

	// Wrong pin: connection is rejected.
	badCfg, err := TLSConfig{PinnedSHA256: "00" + goodPin[2:]}.Build()
	if err != nil {
		t.Fatalf("Build with bad pin: %v", err)
	}
	if err := get(badCfg); err == nil {
		t.Fatal("expected wrong pin to reject the connection")
	}

	// Explicit InsecureSkip takes precedence over the pin.
	skipCfg, err := TLSConfig{InsecureSkip: true, PinnedSHA256: "00" + goodPin[2:]}.Build()
	if err != nil {
		t.Fatalf("Build skip+pin: %v", err)
	}
	if skipCfg.VerifyConnection != nil {
		t.Error("explicit InsecureSkip should bypass pin (no VerifyConnection)")
	}
}
