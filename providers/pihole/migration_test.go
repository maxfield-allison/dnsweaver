package pihole

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProvider_ExplicitV5AvoidsAnyRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}))
	defer server.Close()

	t.Setenv("DNSWEAVER_LEGACY_URL", server.URL)
	t.Setenv("DNSWEAVER_LEGACY_ACCESS_MODE", "api")
	t.Setenv("DNSWEAVER_LEGACY_PASSWORD", "fixture-password")
	t.Setenv("DNSWEAVER_LEGACY_API_VERSION", " V5 ")
	p, err := NewFromEnv("legacy", WithProviderHTTPClient(server.Client()))
	if p != nil || !errors.Is(err, ErrV5APIRemoved) {
		t.Fatalf("NewFromEnv() = (%v, %v), want v5 removal error", p, err)
	}

	_, err = NewFromMap("legacy", map[string]string{
		"URL": server.URL, "PASSWORD": "fixture-password", "API_VERSION": "v5",
	})
	if !errors.Is(err, ErrV5APIRemoved) {
		t.Fatalf("NewFromMap() error = %v, want v5 removal error", err)
	}
}

func TestProvider_AutoVersionFailurePaths(t *testing.T) {
	for _, tt := range []struct {
		name, legacyBody, message string
		v6Status                  int
		wantLegacyCalls           int32
		wantErr                   error
	}{
		{name: "v5 identified", v6Status: 404, legacyBody: `{"version":3}`, wantLegacyCalls: 1, wantErr: ErrV5APIRemoved},
		{name: "HTML is not v5", v6Status: 404, legacyBody: "<html>Proxy</html>", wantLegacyCalls: 1, wantErr: ErrAPIVersionUndetermined},
		{name: "legacy redirect is not followed", v6Status: 404, wantLegacyCalls: 1, wantErr: ErrAPIVersionUndetermined},
		{name: "v6 auth failure", v6Status: 401, message: "probing Pi-hole v6 API: unexpected HTTP status 401"},
		{name: "v6 server failure", v6Status: 503, message: "probing Pi-hole v6 API: unexpected HTTP status 503"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var legacyCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/info/login" && r.URL.RawQuery == "":
					w.WriteHeader(tt.v6Status)
				case r.Method == http.MethodGet && r.URL.Path == "/admin/api.php" && r.URL.RawQuery == "version":
					legacyCalls.Add(1)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Body != http.NoBody {
						t.Error("version probe sent credentials or a request body")
					}
					if tt.legacyBody == "" {
						http.Redirect(w, r, "/legacy-operation", http.StatusFound)
						return
					}
					_, _ = fmt.Fprint(w, tt.legacyBody)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			p, err := New("auto", &Config{URL: server.URL, Password: "fixture-password"}, WithProviderHTTPClient(server.Client()))
			if p != nil || err == nil {
				t.Fatalf("New() = (%v, %v), want failure before constructing a provider", p, err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("New() error = %v, want %v", err, tt.wantErr)
			}
			if tt.message != "" && (!strings.Contains(err.Error(), tt.message) || errors.Is(err, ErrV5APIRemoved) || errors.Is(err, ErrAPIVersionUndetermined)) {
				t.Errorf("New() error = %v, want concrete v6 probe failure", err)
			}
			if got := legacyCalls.Load(); got != tt.wantLegacyCalls {
				t.Errorf("legacy version requests = %d, want %d", got, tt.wantLegacyCalls)
			}
		})
	}
}

func TestProvider_V6ModesUseOnlyTheV6API(t *testing.T) {
	for _, mode := range []string{"auto", "v6"} {
		for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
			t.Run(fmt.Sprintf("%s/auth-%d", mode, status), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/info/login" && mode == "auto":
						_, _ = fmt.Fprint(w, `{"dns":true,"https_port":443}`)
					case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
						w.WriteHeader(status)
						_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
					case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns" && r.Header.Get("X-FTL-SID") == "fixture-session" && status == http.StatusOK:
						_, _ = fmt.Fprint(w, `{"config":{"dns":{"hosts":["192.0.2.2 app.example.test"],"cnameRecords":[]}}}`)
					default:
						t.Errorf("unexpected request %s %s", r.Method, r.URL)
						http.NotFound(w, r)
					}
				}))
				defer server.Close()

				p, err := New("v6", &Config{URL: server.URL, Password: "fixture-password", APIVersion: mode}, WithProviderHTTPClient(server.Client()))
				if err != nil || p.APIVersion() != APIVersionV6 {
					t.Fatalf("New() = (%v, %v), want a v6 provider", p, err)
				}
				records, err := p.List(t.Context())
				if status == http.StatusUnauthorized {
					if err == nil || !strings.Contains(err.Error(), "auth failed with status 401") || errors.Is(err, ErrV5APIRemoved) || errors.Is(err, ErrAPIVersionUndetermined) {
						t.Fatalf("List() error = %v, want a v6 authentication failure", err)
					}
					return
				}
				if err != nil || len(records) != 1 || records[0].Hostname != "app.example.test" || records[0].Target != "192.0.2.2" {
					t.Fatalf("List() = (%v, %v), want the v6 fixture record", records, err)
				}
			})
		}
	}
}

func TestProvider_FileModeDoesNotProbe(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("file mode made an HTTP request to %s", r.URL)
		http.NotFound(w, r)
	}))
	defer server.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "records.conf"), []byte("address=/fixture.example.test/192.0.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New("file", &Config{
		Mode: ModeFile, URL: server.URL, APIVersion: "v5",
		ConfigDir: dir, ConfigFile: "records.conf", ReloadCommand: "true",
	}, WithProviderHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	records, err := p.List(t.Context())
	if err != nil || len(records) != 1 || records[0].Hostname != "fixture.example.test" {
		t.Fatalf("List() = (%v, %v), want the file fixture record", records, err)
	}
}
