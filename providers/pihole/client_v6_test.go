package pihole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestV6APIClient_Authentication(t *testing.T) {
	authCalled := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" && r.Method == http.MethodPost {
			authCalled = true
			var req struct {
				Password string `json:"password"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)

			if req.Password != "correctpassword" {
				w.WriteHeader(http.StatusUnauthorized)
				resp := map[string]any{
					"session": map[string]any{
						"valid":   false,
						"message": "Invalid password",
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
				return
			}

			resp := map[string]any{
				"session": map[string]any{
					"valid":    true,
					"sid":      "test-session-id",
					"validity": 300,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		// Check for SID in request
		sid := r.Header.Get("X-FTL-SID")
		if sid != "test-session-id" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if r.URL.Path == "/api/config/dns" {
			resp := map[string]any{
				"config": map[string]any{
					"dns": map[string]any{"hosts": []string{}, "cnameRecords": []string{}},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewV6APIClient(server.URL, "correctpassword", "")
	records, err := client.List(context.Background())

	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if !authCalled {
		t.Error("Authentication was not called")
	}
	if len(records) != 0 {
		t.Errorf("List() returned %d records, want 0", len(records))
	}
}

func TestV6APIClient_AuthenticationFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			w.WriteHeader(http.StatusOK)
			resp := map[string]any{
				"session": map[string]any{
					"valid":   false,
					"message": "Invalid password",
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewV6APIClient(server.URL, "wrongpassword", "")
	_, err := client.List(context.Background())

	if err == nil {
		t.Fatal("List() expected error for invalid password, got nil")
	}
}

func TestV6APIClient_List(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			resp := map[string]any{
				"session": map[string]any{
					"valid":    true,
					"sid":      "test-sid",
					"validity": 300,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		if r.URL.Path == "/api/config/dns" {
			// Pi-hole v6 returns: { "config": { "dns": { "hosts": [...], "cnameRecords": [...] } } }
			resp := map[string]any{
				"config": map[string]any{
					"dns": map[string]any{
						"hosts": []string{
							"192.168.1.100 server.local",
							"192.168.1.101 db.local cache.local",
							"2001:db8::1 ipv6host.local",
						},
						"cnameRecords": []string{
							"www.local,server.local",
							"api.local,server.local,3600",
							"first.local,second.local,server.local",
							"third.local, fourth.local, server.local, 0 # local aliases",
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewV6APIClient(server.URL, "password", "")
	p := &Provider{mode: ModeAPI, dnsClient: client, ttl: 300, logger: client.logger}
	records, err := p.List(t.Context())

	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	// Expected records:
	// - server.local -> 192.168.1.100 (A)
	// - db.local -> 192.168.1.101 (A)
	// - cache.local -> 192.168.1.101 (A)
	// - ipv6host.local -> 2001:db8::1 (AAAA)
	// - www.local -> server.local (CNAME)
	// - api.local -> server.local (CNAME)
	expectedCount := 10
	if len(records) != expectedCount {
		t.Errorf("List() returned %d records, want %d", len(records), expectedCount)
		for i, r := range records {
			t.Logf("  [%d] %s %s -> %s", i, r.Type, r.Hostname, r.Target)
		}
	}

	// Verify specific records exist
	hasRecord := func(hostname string, recordType provider.RecordType, target string) bool {
		for _, r := range records {
			if r.Hostname == hostname && r.Type == recordType && r.Target == target {
				return true
			}
		}
		return false
	}

	if !hasRecord("server.local", provider.RecordTypeA, "192.168.1.100") {
		t.Error("Missing A record: server.local -> 192.168.1.100")
	}
	if !hasRecord("ipv6host.local", provider.RecordTypeAAAA, "2001:db8::1") {
		t.Error("Missing AAAA record: ipv6host.local -> 2001:db8::1")
	}
	for alias, wantTTL := range map[string]int{
		"www.local": 300, "api.local": 3600,
		"first.local": 300, "second.local": 300,
		"third.local": 0, "fourth.local": 0,
	} {
		if !hasRecord(alias, provider.RecordTypeCNAME, "server.local") {
			t.Errorf("Missing CNAME record: %s -> server.local", alias)
		}
		for _, record := range records {
			if record.Hostname == alias && record.TTL != wantTTL {
				t.Errorf("TTL for %s = %d, want %d", alias, record.TTL, wantTTL)
			}
		}
	}
}

func TestV6APIClient_Create(t *testing.T) {
	var createdPaths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			resp := map[string]any{
				"session": map[string]any{
					"valid":    true,
					"sid":      "test-sid",
					"validity": 300,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		if r.Method == http.MethodPut {
			createdPaths = append(createdPaths, r.URL.Path)
			w.WriteHeader(http.StatusCreated)
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewV6APIClient(server.URL, "password", "")

	// Create A record
	err := client.Create(context.Background(), piholeRecord{
		Hostname: "test.local",
		Target:   "192.168.1.200",
		Type:     provider.RecordTypeA,
	})
	if err != nil {
		t.Fatalf("Create(A) error = %v", err)
	}

	// Create CNAME record
	err = client.Create(context.Background(), piholeRecord{
		Hostname: "alias.local",
		Target:   "test.local",
		Type:     provider.RecordTypeCNAME,
	})
	if err != nil {
		t.Fatalf("Create(CNAME) error = %v", err)
	}

	if len(createdPaths) != 2 {
		t.Errorf("Expected 2 PUT requests, got %d", len(createdPaths))
	}
}

func TestV6APIClient_Delete(t *testing.T) {
	var deletedPaths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			resp := map[string]any{
				"session": map[string]any{
					"valid":    true,
					"sid":      "test-sid",
					"validity": 300,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/api/config/dns" {
			_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{
				"dns": map[string]any{"hosts": []string{"192.168.1.200 test.local"}, "cnameRecords": []string{}},
			}})
			return
		}

		if r.Method == http.MethodDelete {
			deletedPaths = append(deletedPaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewV6APIClient(server.URL, "password", "")

	// Delete A record, given no row: the client reads the config and deletes the row it finds
	err := client.Delete(context.Background(), piholeRecord{
		Hostname: "test.local",
		Target:   "192.168.1.200",
		Type:     provider.RecordTypeA,
	})
	if err != nil {
		t.Fatalf("Delete(A) error = %v", err)
	}

	if len(deletedPaths) != 1 || deletedPaths[0] != "/api/config/dns/hosts/192.168.1.200 test.local" {
		t.Errorf("DELETE requests = %v, want one for the exact row", deletedPaths)
	}
}

func TestV6APIClient_DeleteHostRequiresConfirmation(t *testing.T) {
	const row = "192.0.2.10 app.example.com"
	const path = "/api/config/dns/hosts/" + row
	for _, tt := range []struct {
		name  string
		steps []legacyExchange
		want  string
	}{
		{"already absent", []legacyExchange{legacyInventory("[]", "[]")}, ""},
		{"confirmed", []legacyExchange{{http.MethodDelete, path, http.StatusNoContent, ""}}, ""},
		{"404", []legacyExchange{{http.MethodDelete, path, http.StatusNotFound, ""}}, "deleting host entry"},
		{"server error", []legacyExchange{{http.MethodDelete, path, http.StatusInternalServerError, "does not exist"}}, "deleting host entry"},
		{"unconfirmed success", []legacyExchange{{http.MethodDelete, path, http.StatusOK, ""}}, "cannot confirm host deletion: HTTP 200"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := legacyFixture(t, tt.steps...)
			record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
			if tt.steps[0].method == http.MethodDelete {
				record.ProviderID = row
			}
			err := p.Delete(t.Context(), record)
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("Delete error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestV6APIClient_ListRequiresCNAMEInventory(t *testing.T) {
	for _, tt := range []struct {
		name      string
		config    string
		wantError bool
	}{
		{name: "omitted CNAME inventory", config: `{"hosts":[]}`, wantError: true},
		{name: "null CNAME inventory", config: `{"hosts":[],"cnameRecords":null}`, wantError: true},
		{name: "explicit empty CNAME inventory", config: `{"hosts":[],"cnameRecords":[]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
					_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"test-sid","validity":300}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
					_, _ = w.Write([]byte(`{"config":{"dns":` + tt.config + `}}`))
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			client := NewV6APIClient(server.URL, "password", "")
			records, err := client.List(t.Context())
			if (err != nil) != tt.wantError || len(records) != 0 {
				t.Errorf("List() returned %d records, error %v, want zero records and error %t", len(records), err, tt.wantError)
			}
		})
	}
}

func TestV6APIClient_DeleteCNAMEUsesDiscoveryRowIdentity(t *testing.T) {
	const rawSingle = "alias.local, test.local, 0 # configured alias"
	const rawPair = "alias.local,test.local"
	const rawShared = "manual.local,ALIAS.local.,test.local,60"
	tests := []struct {
		name         string
		initial      string
		rows         []string
		loseIdentity bool
		wantDelete   string
		status       int
		wantError    bool
	}{
		{name: "single alias", initial: rawSingle, rows: []string{rawSingle}, wantDelete: rawSingle, status: http.StatusNoContent},
		{name: "changed TTL", initial: rawSingle, rows: []string{"alias.local, test.local, 60 # configured alias"}, wantError: true},
		{name: "changed comment", initial: rawSingle, rows: []string{"alias.local, test.local, 0 # changed alias"}, wantError: true},
		{name: "shared row", initial: rawShared, rows: []string{rawShared}, wantError: true},
		{name: "shared row replaced by single", initial: rawShared, rows: []string{rawSingle}, wantError: true},
		{name: "overlapping alias rows", initial: rawSingle, rows: []string{rawSingle, rawShared}, wantError: true},
		{name: "target changed", initial: rawSingle, rows: []string{"alias.local,other.local"}, wantError: true},
		{name: "malformed inventory", initial: rawSingle, rows: []string{rawSingle, "sibling.local,,test.local"}, wantError: true},
		{name: "disappeared alias", initial: rawSingle, rows: []string{"other.local,test.local"}, wantError: true},
		{name: "missing inventory", initial: rawSingle, wantError: true},
		{name: "missing identity", initial: rawSingle, rows: []string{rawSingle}, loseIdentity: true, wantError: true},
		{name: "404 leaves cleanup unconfirmed", initial: rawPair, rows: []string{rawPair}, wantDelete: rawPair, status: http.StatusNotFound, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reads, mutations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
					_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"test-sid","validity":300}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
					rows := tt.rows
					if reads.Add(1) == 1 {
						rows = []string{tt.initial}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{
						"dns": map[string]any{"hosts": []string{}, "cnameRecords": rows},
					}})
				case r.Method == http.MethodDelete:
					mutations.Add(1)
					if tt.wantDelete == "" || r.URL.Path != "/api/config/dns/cnameRecords/"+tt.wantDelete {
						t.Errorf("unexpected DELETE path %q", r.URL.Path)
						http.NotFound(w, r)
						return
					}
					w.WriteHeader(tt.status)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			client := NewV6APIClient(server.URL, "password", "")
			p := &Provider{mode: ModeAPI, dnsClient: client, ttl: 300, logger: client.logger}
			records, err := p.List(t.Context())
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			var record provider.Record
			for _, candidate := range records {
				if candidate.Hostname == "alias.local" || candidate.Hostname == "ALIAS.local." {
					record = candidate
				}
			}
			if record.Hostname == "" {
				t.Fatal("List() did not provide the alias for cleanup")
			}
			if tt.loseIdentity {
				record.ProviderID = ""
			}
			err = p.Delete(t.Context(), record)
			if (err != nil) != tt.wantError {
				t.Errorf("Delete() error = %v, want error %t", err, tt.wantError)
			}
			var wantMutations int32
			if tt.wantDelete != "" {
				wantMutations = 1
			}
			if got := mutations.Load(); got != wantMutations {
				t.Errorf("DELETE requests = %d, want %d", got, wantMutations)
			}
		})
	}
}
