package caddyapi

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"
)

// newSocketAdminServer serves handler on a Unix socket and returns the socket
// path. The file name is short because sun_path holds about 100 bytes.
func newSocketAdminServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatalf("listening on %s: %v", path, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return path
}

func TestParseURL_UnixSocket(t *testing.T) {
	valid := map[string]string{
		"unix:///run/caddy/admin.sock":      "/run/caddy/admin.sock",
		" unix:///run/caddy/admin.sock ":    "/run/caddy/admin.sock", //nolint:gocritic // surrounding whitespace is under test
		"unix//run/caddy/admin.sock":        "/run/caddy/admin.sock", // Caddy's own admin address form
		"unix:///a.sock":                    "/a.sock",
		"unix//run/caddy/admin.sock|0660":   "/run/caddy/admin.sock", // copied from Caddy's admin directive
		"unix:///run/caddy/admin.sock|660":  "/run/caddy/admin.sock",
		" unix//run/caddy/admin.sock|0666 ": "/run/caddy/admin.sock", //nolint:gocritic // surrounding whitespace is under test
	}
	for in, wantPath := range valid {
		u, err := ParseURL(in)
		if err != nil {
			t.Errorf("ParseURL(%q) error = %v", in, err)
			continue
		}
		if u.Scheme != "unix" || u.Path != wantPath {
			t.Errorf("ParseURL(%q) = scheme %q path %q, want unix %q", in, u.Scheme, u.Path, wantPath)
		}
	}
}

func TestParseURL_UnixSocketRejectsBadModeSuffix(t *testing.T) {
	for _, in := range []string{
		"unix//run/caddy/admin.sock|rw",
		"unix//run/caddy/admin.sock|0690",
		"unix//run/caddy/admin.sock|",
		"unix//run/caddy/admin.sock|0660|0600",
		"unix://|0660",
	} {
		if _, err := ParseURL(in); err == nil {
			t.Errorf("ParseURL(%q) error = nil, want error", in)
		}
	}
}

func TestCaddyAPI_Discover_OverUnixSocket(t *testing.T) {
	var gotHost, gotPath, gotAgent string
	sock := newSocketAdminServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotPath, gotAgent = r.Host, r.URL.Path, r.UserAgent()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(adaptedCaddyfile))
	}))

	hs, err := newAdminSource(t, "unix://"+sock).Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}

	var names []string
	for _, h := range hs {
		names = append(names, h.Name)
	}
	want := []string{"app.example.com", "www.example.com", "git.example.com", "api.example.org"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("Discover() hostnames = %v, want %v", names, want)
	}
	if gotPath != "/config/" {
		t.Errorf("request path = %q, want /config/", gotPath)
	}
	if gotHost != "localhost" {
		t.Errorf("request Host = %q, want localhost", gotHost)
	}
	if gotAgent != "dnsweaver/1.0" {
		t.Errorf("User-Agent = %q, want dnsweaver/1.0", gotAgent)
	}
}

func TestCaddyAPI_Discover_UnixSocketIgnoresProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	sock := newSocketAdminServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))

	if _, err := newAdminSource(t, "unix://"+sock).Discover(context.Background()); err != nil {
		t.Fatalf("Discover() error = %v, want the proxy variables ignored", err)
	}
}

// A missing socket must be an error, never an empty result, so the reconciler
// marks the cycle incomplete and deletes nothing.
func TestCaddyAPI_Discover_MissingUnixSocketIsError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.sock")

	hs, err := newAdminSource(t, "unix://"+missing).Discover(context.Background())
	if err == nil {
		t.Fatalf("Discover() = %v, nil; want connection error", hs)
	}
}

func TestCaddyAPI_Discover_UnixSocketNon200IsError(t *testing.T) {
	sock := newSocketAdminServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"host not allowed"}`, http.StatusForbidden)
	}))

	if _, err := newAdminSource(t, "unix://"+sock).Discover(context.Background()); err == nil {
		t.Fatal("Discover() error = nil, want error for 403")
	}
}
