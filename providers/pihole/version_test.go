package pihole

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestVersionDetector_DetectV6(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/info/login" {
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"dns":        true,
				"https_port": 0,
				"took":       0.001,
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	detector := NewVersionDetector(server.URL, nil, nil)
	version, versionStr, err := detector.Detect(context.Background())

	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if version != APIVersionV6 {
		t.Errorf("Detect() version = %v, want %v", version, APIVersionV6)
	}
	if versionStr != "v6" {
		t.Errorf("Detect() versionStr = %v, want v6", versionStr)
	}
}

func TestVersionDetector_DetectV5(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// V6 endpoint fails
		if r.URL.Path == "/api/info/login" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/admin/api.php" && r.URL.RawQuery == "version" &&
			r.Header.Get("Cookie") == "" && r.Header.Get("Authorization") == "" {
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]int{"version": 5}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}))
	defer server.Close()

	detector := NewVersionDetector(server.URL, nil, nil)
	version, versionStr, err := detector.Detect(context.Background())

	if !errors.Is(err, ErrV5APIRemoved) {
		t.Fatalf("Detect() error = %v, want v5 removal diagnosis", err)
	}
	if version != APIVersionV5 {
		t.Errorf("Detect() version = %v, want %v", version, APIVersionV5)
	}
	if versionStr != "5" {
		t.Errorf("Detect() versionStr = %v, want 5", versionStr)
	}
}

func TestVersionDetector_DetectFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	detector := NewVersionDetector(server.URL, nil, nil)
	version, _, err := detector.Detect(context.Background())

	if !errors.Is(err, ErrAPIVersionUndetermined) {
		t.Fatalf("Detect() error = %v, want undetermined version", err)
	}
	if version != APIVersionUnknown {
		t.Errorf("Detect() version = %v, want %v", version, APIVersionUnknown)
	}
}

func TestAPIVersion_String(t *testing.T) {
	tests := []struct {
		version APIVersion
		want    string
	}{
		{APIVersionUnknown, "unknown"},
		{APIVersionV5, "v5"},
		{APIVersionV6, "v6"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.version.String(); got != tt.want {
				t.Errorf("String() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Stopping dnsweaver must not wait for a server that does not answer.
func TestFactoryStopsTheVersionCheckWithItsContext(t *testing.T) {
	asked, stop := make(chan struct{}, 8), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer server.Close()
	defer close(stop)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		<-asked
		cancel()
	}()
	started := time.Now()
	_, err := Factory()(provider.FactoryConfig{Context: ctx, Name: "dns", ProviderConfig: map[string]string{"URL": server.URL, "PASSWORD": "x"}})
	if !errors.Is(err, context.Canceled) || time.Since(started) > versionProbeTimeout/2 {
		t.Fatalf("the version check returned %v after %s", err, time.Since(started))
	}
}
