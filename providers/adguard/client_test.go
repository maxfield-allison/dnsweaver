package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestClient_Ping(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		response   serverStatus
		wantErr    bool
		wantErrIs  error
	}{
		{
			name:       "success",
			statusCode: http.StatusOK,
			response:   serverStatus{Version: "v0.107.55", Running: true, ProtectionEnabled: true},
			wantErr:    false,
		},
		{
			name:       "not running",
			statusCode: http.StatusOK,
			response:   serverStatus{Version: "v0.107.55", Running: false},
			wantErr:    true,
			wantErrIs:  provider.ErrProviderUnavailable,
		},
		{
			name:       "unauthorized",
			statusCode: http.StatusUnauthorized,
			wantErr:    true,
			wantErrIs:  provider.ErrUnauthorized,
		},
		{
			name:       "forbidden",
			statusCode: http.StatusForbidden,
			wantErr:    true,
			wantErrIs:  provider.ErrUnauthorized,
		},
		{
			name:       "server error",
			statusCode: http.StatusInternalServerError,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/control/status" {
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if r.Method != http.MethodGet {
					t.Errorf("unexpected method: %s", r.Method)
				}

				// Verify basic auth
				user, pass, ok := r.BasicAuth()
				if !ok || user != "admin" || pass != "secret" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				w.WriteHeader(tt.statusCode)
				if tt.statusCode == http.StatusOK {
					_ = json.NewEncoder(w).Encode(tt.response)
				}
			}))
			defer server.Close()

			client := NewClient(server.URL, "admin", "secret",
				WithHTTPClient(server.Client()),
			)

			err := client.Ping(context.Background())
			if (err != nil) != tt.wantErr {
				t.Errorf("Ping() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErrIs != nil && err != nil {
				if !errorIs(err, tt.wantErrIs) {
					t.Errorf("Ping() error = %v, want %v", err, tt.wantErrIs)
				}
			}
		})
	}
}

func TestClient_List(t *testing.T) {
	enabled := true
	disabled := false

	tests := []struct {
		name       string
		statusCode int
		response   []rewriteEntry
		wantCount  int
		wantErr    bool
	}{
		{
			name:       "success with entries",
			statusCode: http.StatusOK,
			response: []rewriteEntry{
				{Domain: "server.home.local", Answer: "192.168.1.100", Enabled: &enabled},
				{Domain: "nas.home.local", Answer: "192.168.1.200", Enabled: &enabled},
				{Domain: "alias.home.local", Answer: "server.home.local", Enabled: &enabled},
			},
			wantCount: 3,
			wantErr:   false,
		},
		{
			name:       "empty list",
			statusCode: http.StatusOK,
			response:   []rewriteEntry{},
			wantCount:  0,
			wantErr:    false,
		},
		{
			name:       "includes disabled entries",
			statusCode: http.StatusOK,
			response: []rewriteEntry{
				{Domain: "active.local", Answer: "1.2.3.4", Enabled: &enabled},
				{Domain: "disabled.local", Answer: "5.6.7.8", Enabled: &disabled},
			},
			wantCount: 2, // Client returns all; provider filters disabled
			wantErr:   false,
		},
		{
			name:       "unauthorized",
			statusCode: http.StatusUnauthorized,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/control/rewrite/list" {
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}

				w.WriteHeader(tt.statusCode)
				if tt.statusCode == http.StatusOK {
					_ = json.NewEncoder(w).Encode(tt.response)
				}
			}))
			defer server.Close()

			client := NewClient(server.URL, "admin", "secret",
				WithHTTPClient(server.Client()),
			)

			entries, err := client.List(context.Background())
			if (err != nil) != tt.wantErr {
				t.Errorf("List() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && len(entries) != tt.wantCount {
				t.Errorf("List() returned %d entries, want %d", len(entries), tt.wantCount)
			}
		})
	}
}

func TestClient_BasicAuth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			t.Error("no basic auth header sent")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if user != "testuser" || pass != "testpass" {
			t.Errorf("wrong credentials: user=%q, pass=%q", user, pass)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(serverStatus{Version: "v0.107.55", Running: true})
	}))
	defer server.Close()

	client := NewClient(server.URL, "testuser", "testpass",
		WithHTTPClient(server.Client()),
	)

	err := client.Ping(context.Background())
	if err != nil {
		t.Errorf("Ping() with correct auth failed: %v", err)
	}
}

// errorIs checks if an error is or wraps a target error.
func errorIs(err, target error) bool {
	return errors.Is(err, target)
}

func TestClient_FilterCalls(t *testing.T) {
	type call struct {
		method, path string
		body         map[string]any
	}
	var calls []call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := call{method: r.Method, path: r.URL.Path}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&c.body)
		}
		calls = append(calls, c)
		if r.URL.Path == "/control/filtering/status" {
			_, _ = w.Write([]byte(`{"filters":[{"url":"/lists/a.txt","name":"a","enabled":false,"id":7}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	client := NewClient(server.URL, "u", "p", WithHTTPClient(server.Client()))
	ctx := context.Background()

	filters, err := client.Filters(ctx)
	if err != nil || len(filters) != 1 || filters[0].URL != "/lists/a.txt" || filters[0].Enabled {
		t.Fatalf("Filters() = %+v, %v", filters, err)
	}
	if err := client.AddFilter(ctx, "mine", "/lists/mine.txt"); err != nil {
		t.Fatal(err)
	}
	if err := client.EnableFilter(ctx, "mine", "/lists/mine.txt"); err != nil {
		t.Fatal(err)
	}
	if err := client.RefreshFilters(ctx); err != nil {
		t.Fatal(err)
	}

	add, enable, refresh := calls[1], calls[2], calls[3]
	if add.path != "/control/filtering/add_url" || add.body["url"] != "/lists/mine.txt" || add.body["name"] != "mine" || add.body["whitelist"] != false {
		t.Errorf("add_url call = %+v", add)
	}
	data, _ := enable.body["data"].(map[string]any)
	if enable.path != "/control/filtering/set_url" || enable.body["url"] != "/lists/mine.txt" || data["enabled"] != true || data["url"] != "/lists/mine.txt" {
		t.Errorf("set_url call = %+v", enable)
	}
	if refresh.path != "/control/filtering/refresh" || refresh.method != http.MethodPost || refresh.body["whitelist"] != false {
		t.Errorf("refresh call = %+v", refresh)
	}
}

func TestClient_FilterCallsReportAuthAndFailure(t *testing.T) {
	status := http.StatusUnauthorized
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("no"))
	}))
	defer server.Close()
	client := NewClient(server.URL, "u", "p", WithHTTPClient(server.Client()))
	ctx := context.Background()

	if _, err := client.Filters(ctx); !errorIs(err, provider.ErrUnauthorized) {
		t.Errorf("Filters() on 401 = %v, want ErrUnauthorized", err)
	}
	if err := client.RefreshFilters(ctx); !errorIs(err, provider.ErrUnauthorized) {
		t.Errorf("RefreshFilters() on 401 = %v, want ErrUnauthorized", err)
	}
	status = http.StatusBadRequest
	if err := client.AddFilter(ctx, "x", "/y"); err == nil {
		t.Error("AddFilter() on 400 succeeded, want an error")
	}
}

// One rewrite that dnsweaver would never write must not stop it from reading
// the others. Only the upgrade reader is strict about every row.
func TestClient_ListKeepsRewritesWithUnusualNames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"domain":"my_host.example.test","answer":"192.0.2.7","enabled":true},` +
			`{"domain":"app.example.test","answer":"192.0.2.8","enabled":true}]`))
	}))
	defer server.Close()

	entries, err := NewClient(server.URL, "admin", "password").List(t.Context())
	if err != nil {
		t.Fatalf("List() = %v", err)
	}
	if len(entries) != 2 || entries[0].Domain != "my_host.example.test" || entries[1].Domain != "app.example.test" {
		t.Fatalf("List() = %v, want both rewrites", entries)
	}
}
