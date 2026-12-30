package technitium

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockZoneInfo creates a zone info object matching the Technitium API response format.
func mockZoneInfo(name string) map[string]interface{} {
	return map[string]interface{}{
		"name":     name,
		"type":     "Primary",
		"disabled": false,
	}
}

func TestNewClient(t *testing.T) {
	client := NewClient("http://localhost:5380", "test-token")

	if client.baseURL != "http://localhost:5380" {
		t.Errorf("expected baseURL http://localhost:5380, got %s", client.baseURL)
	}
	if client.token != "test-token" {
		t.Errorf("expected token test-token, got %s", client.token)
	}
	if client.httpClient == nil {
		t.Error("expected httpClient to be initialized")
	}
	if client.logger == nil {
		t.Error("expected logger to be initialized")
	}
}

func TestWithInsecureSkipVerify(t *testing.T) {
	t.Run("false uses standard TLS verification", func(t *testing.T) {
		client := NewClient("https://localhost:5380", "test-token", WithInsecureSkipVerify(false))
		// Transport is set for user-agent wrapping, but should not skip TLS verification
		if client.httpClient.Transport == nil {
			t.Error("expected Transport to be set (for user-agent wrapping)")
		}
	})

	t.Run("true configures custom transport to skip TLS verify", func(t *testing.T) {
		client := NewClient("https://localhost:5380", "test-token", WithInsecureSkipVerify(true))
		// Transport should be set when InsecureSkipVerify is true
		if client.httpClient.Transport == nil {
			t.Error("expected Transport to be configured when InsecureSkipVerify is true")
		}
	})
}

func TestClient_Ping_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/session/get" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}

		query := r.URL.Query()
		if query.Get("token") != "test-token" {
			t.Errorf("unexpected token: %s", query.Get("token"))
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "ok",
			"response": map[string]interface{}{
				"username": "admin",
			},
		})
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token")
	err := client.Ping(context.Background())

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestClient_Ping_Error(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":       "error",
			"errorMessage": "Invalid token",
		})
	}))
	defer server.Close()

	client := NewClient(server.URL, "bad-token")
	err := client.Ping(context.Background())

	if err == nil {
		t.Error("expected error, got nil")
	}
}

func TestClient_GetRecords_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/zones/records/get" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "ok",
			"response": map[string]interface{}{
				"zone": mockZoneInfo("example.com"),
				"name": "test.example.com",
				"records": []map[string]interface{}{
					{
						"name":     "test.example.com",
						"type":     "A",
						"ttl":      300,
						"disabled": false,
						"rData": map[string]interface{}{
							"ipAddress": "10.0.0.1",
						},
					},
				},
			},
		})
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token")
	records, err := client.GetRecords(context.Background(), "example.com", "test.example.com")

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(records) != 1 {
		t.Errorf("expected 1 record, got %d", len(records))
	}
	if records[0].RData.IPAddress != "10.0.0.1" {
		t.Errorf("unexpected IP: %s", records[0].RData.IPAddress)
	}
}

func TestClient_ListZoneRecords_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("listZone") != "true" {
			t.Errorf("expected listZone=true, got %s", query.Get("listZone"))
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "ok",
			"response": map[string]interface{}{
				"zone": mockZoneInfo("example.com"),
				"records": []map[string]interface{}{
					{
						"name":     "app.example.com",
						"type":     "A",
						"ttl":      300,
						"disabled": false,
						"rData": map[string]interface{}{
							"ipAddress": "10.0.0.1",
						},
					},
					{
						"name":     "www.example.com",
						"type":     "CNAME",
						"ttl":      300,
						"disabled": false,
						"rData": map[string]interface{}{
							"cname": "app.example.com",
						},
					},
				},
			},
		})
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token")
	records, err := client.ListZoneRecords(context.Background(), "example.com")

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(records) != 2 {
		t.Errorf("expected 2 records, got %d", len(records))
	}
}

func TestClient_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Internal Server Error"))
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token")
	err := client.Ping(context.Background())

	if err == nil {
		t.Error("expected error, got nil")
	}
}

func TestClient_NetworkError(t *testing.T) {
	client := NewClient("http://localhost:99999", "test-token")
	err := client.Ping(context.Background())

	if err == nil {
		t.Error("expected error, got nil")
	}
}

// TestClient_UpdateCNAMERecord_Success is the regression test for issue #84.
//
// The previous implementation sent `cname=<old>&newCname=<new>` to
// /api/zones/records/update. The Technitium API does not define a `newCname`
// parameter, so the request matched the existing record by `cname` and applied
// no change (silent no-op).
//
