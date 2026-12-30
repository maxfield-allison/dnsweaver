package adguard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestProvider_Name(t *testing.T) {
	p := &Provider{name: "my-adguard"}
	if got := p.Name(); got != "my-adguard" {
		t.Errorf("Name() = %q, want %q", got, "my-adguard")
	}
}

func TestProvider_Type(t *testing.T) {
	p := &Provider{}
	if got := p.Type(); got != "adguard" {
		t.Errorf("Type() = %q, want %q", got, "adguard")
	}
}

func TestProvider_Capabilities(t *testing.T) {
	p := &Provider{}
	caps := p.Capabilities()

	if caps.SupportsOwnershipTXT {
		t.Error("SupportsOwnershipTXT should be false")
	}
	if !caps.SupportsNativeUpdate {
		t.Error("SupportsNativeUpdate should be true")
	}

	supported := map[provider.RecordType]bool{
		provider.RecordTypeA:     false,
		provider.RecordTypeAAAA:  false,
		provider.RecordTypeCNAME: false,
	}
	for _, rt := range caps.SupportedRecordTypes {
		supported[rt] = true
	}
	for rt, found := range supported {
		if !found {
			t.Errorf("missing supported record type: %s", rt)
		}
	}
}

func TestProvider_List(t *testing.T) {
	enabled := true
	disabled := false

	tests := []struct {
		name      string
		zone      string
		entries   []rewriteEntry
		wantCount int
		wantErr   bool
	}{
		{
			name: "all records no zone filter",
			zone: "",
			entries: []rewriteEntry{
				{Domain: "server.home.local", Answer: "192.168.1.100", Enabled: &enabled},
				{Domain: "nas.home.local", Answer: "2001:db8::1", Enabled: &enabled},
				{Domain: "alias.home.local", Answer: "server.home.local", Enabled: &enabled},
			},
			wantCount: 3,
		},
		{
			name: "zone filtering",
			zone: "home.local",
			entries: []rewriteEntry{
				{Domain: "server.home.local", Answer: "192.168.1.100", Enabled: &enabled},
				{Domain: "other.example.com", Answer: "10.0.0.1", Enabled: &enabled},
			},
			wantCount: 1,
		},
		{
			name: "zone in another case",
			zone: "Home.local",
			entries: []rewriteEntry{
				{Domain: "server.home.local", Answer: "192.168.1.100", Enabled: &enabled},
				{Domain: "other.example.com", Answer: "10.0.0.1", Enabled: &enabled},
			},
			wantCount: 1,
		},
		{
			name: "skip disabled entries",
			zone: "",
			entries: []rewriteEntry{
				{Domain: "active.local", Answer: "1.2.3.4", Enabled: &enabled},
				{Domain: "disabled.local", Answer: "5.6.7.8", Enabled: &disabled},
			},
			wantCount: 1,
		},
		{
			name: "skip empty answer entries",
			zone: "",
			entries: []rewriteEntry{
				{Domain: "server.local", Answer: "1.2.3.4", Enabled: &enabled},
				{Domain: "blocked.local", Answer: "", Enabled: &enabled},
			},
			wantCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(tt.entries)
			}))
			defer server.Close()

			cfg := &Config{
				URL:      server.URL,
				Username: "admin",
				Password: "secret",
				Zone:     tt.zone,
				TTL:      300,

				FilterDir: t.TempDir(),
			}

			p, err := New("test", cfg, WithProviderHTTPClient(server.Client()))
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}

			records, err := p.List(context.Background())
			if (err != nil) != tt.wantErr {
				t.Errorf("List() error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(records) != tt.wantCount {
				t.Errorf("List() returned %d records, want %d", len(records), tt.wantCount)
			}
		})
	}
}

func TestProvider_List_RecordTypes(t *testing.T) {
	enabled := true

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entries := []rewriteEntry{
			{Domain: "ipv4.local", Answer: "192.168.1.1", Enabled: &enabled},
			{Domain: "ipv6.local", Answer: "2001:db8::1", Enabled: &enabled},
			{Domain: "cname.local", Answer: "target.example.com", Enabled: &enabled},
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(entries)
	}))
	defer server.Close()

	cfg := &Config{
		URL:      server.URL,
		Username: "admin",
		Password: "secret",
		TTL:      300,

		FilterDir: t.TempDir(),
	}

	p, err := New("test", cfg, WithProviderHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	records, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}

	if len(records) != 3 {
		t.Fatalf("List() returned %d records, want 3", len(records))
	}

	hasRecord := func(hostname string, recordType provider.RecordType, target string) bool {
		for _, r := range records {
			if r.Hostname == hostname && r.Type == recordType && r.Target == target {
				return true
			}
		}
		return false
	}

	if !hasRecord("ipv4.local", provider.RecordTypeA, "192.168.1.1") {
		t.Error("missing A record: ipv4.local -> 192.168.1.1")
	}
	if !hasRecord("ipv6.local", provider.RecordTypeAAAA, "2001:db8::1") {
		t.Error("missing AAAA record: ipv6.local -> 2001:db8::1")
	}
	if !hasRecord("cname.local", provider.RecordTypeCNAME, "target.example.com") {
		t.Error("missing CNAME record: cname.local -> target.example.com")
	}
}

func TestClassifyAnswer(t *testing.T) {
	tests := []struct {
		answer string
		want   provider.RecordType
	}{
		{"192.168.1.1", provider.RecordTypeA},
		{"10.0.0.1", provider.RecordTypeA},
		{"2001:db8::1", provider.RecordTypeAAAA},
		{"::1", provider.RecordTypeAAAA},
		{"server.local", provider.RecordTypeCNAME},
		{"example.com", provider.RecordTypeCNAME},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.answer, func(t *testing.T) {
			got := classifyAnswer(tt.answer)
			if got != tt.want {
				t.Errorf("classifyAnswer(%q) = %q, want %q", tt.answer, got, tt.want)
			}
		})
	}
}

func TestNew_NilConfig(t *testing.T) {
	_, err := New("test", nil)
	if err == nil {
		t.Error("New() with nil config should return error")
	}
}

func TestNew_InvalidConfig(t *testing.T) {
	_, err := New("test", &Config{})
	if err == nil {
		t.Error("New() with empty config should return error")
	}
}
