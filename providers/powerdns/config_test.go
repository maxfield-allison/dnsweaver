package powerdns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"valid", Config{URL: "http://ns1:8081", APIKey: "k", Zone: "example.com", TTL: 300}, false},
		{"missing URL", Config{APIKey: "k", Zone: "example.com"}, true},
		{"missing API key", Config{URL: "http://ns1:8081", Zone: "example.com"}, true},
		{"missing zone", Config{URL: "http://ns1:8081", APIKey: "k"}, true},
		{"negative TTL", Config{URL: "http://ns1:8081", APIKey: "k", Zone: "example.com", TTL: -1}, true},
		{"zero TTL ok", Config{URL: "http://ns1:8081", APIKey: "k", Zone: "example.com", TTL: 0}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadConfigFromMap_Defaults(t *testing.T) {
	cfg, err := LoadConfigFromMap("my-pdns", map[string]string{
		"URL":     "http://ns1:8081/",
		"API_KEY": "secret",
		"ZONE":    "example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ServerID != DefaultServerID {
		t.Errorf("ServerID = %q, want %q", cfg.ServerID, DefaultServerID)
	}
	if cfg.TTL != DefaultTTL {
		t.Errorf("TTL = %d, want %d", cfg.TTL, DefaultTTL)
	}
	if cfg.URL != "http://ns1:8081" {
		t.Errorf("URL = %q, want trailing slash trimmed", cfg.URL)
	}
}

func TestLoadConfigFromMap_Overrides(t *testing.T) {
	cfg, err := LoadConfigFromMap("my-pdns", map[string]string{
		"URL":       "http://ns1:8081",
		"API_KEY":   "secret",
		"ZONE":      "example.com",
		"SERVER_ID": "ns1",
		"TTL":       "600",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ServerID != "ns1" {
		t.Errorf("ServerID = %q, want ns1", cfg.ServerID)
	}
	if cfg.TTL != 600 {
		t.Errorf("TTL = %d, want 600", cfg.TTL)
	}
}

func TestLoadConfigFromMap_InvalidTTL(t *testing.T) {
	_, err := LoadConfigFromMap("my-pdns", map[string]string{
		"URL": "http://ns1:8081", "API_KEY": "secret", "ZONE": "example.com", "TTL": "abc",
	})
	if err == nil {
		t.Error("expected error for invalid TTL, got nil")
	}
}

func TestLoadConfigFromMap_MissingRequired(t *testing.T) {
	_, err := LoadConfigFromMap("my-pdns", map[string]string{"URL": "http://ns1:8081"})
	if err == nil {
		t.Error("expected error for missing API_KEY/ZONE, got nil")
	}
}

func TestLoadConfig_FromEnv(t *testing.T) {
	t.Setenv("DNSWEAVER_MY_PDNS_URL", "http://ns1:8081/")
	t.Setenv("DNSWEAVER_MY_PDNS_API_KEY", "secret")
	t.Setenv("DNSWEAVER_MY_PDNS_ZONE", "example.com")
	cfg, err := LoadConfig("my-pdns")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.URL != "http://ns1:8081" || cfg.APIKey != "secret" || cfg.Zone != "example.com" {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.ServerID != DefaultServerID || cfg.TTL != DefaultTTL {
		t.Errorf("defaults not applied: %+v", cfg)
	}
}

func TestLoadConfig_APIKeyFromFile(t *testing.T) {
	dir := t.TempDir()
	keyFile := dir + "/key"
	if err := os.WriteFile(keyFile, []byte("  filesecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_MY_PDNS_URL", "http://ns1:8081")
	t.Setenv("DNSWEAVER_MY_PDNS_ZONE", "example.com")
	t.Setenv("DNSWEAVER_MY_PDNS_API_KEY_FILE", keyFile)
	cfg, err := LoadConfig("my-pdns")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.APIKey != "filesecret" {
		t.Errorf("API key from file = %q, want trimmed 'filesecret'", cfg.APIKey)
	}
}

func TestLoadConfig_MissingRequired(t *testing.T) {
	t.Setenv("DNSWEAVER_MY_PDNS_URL", "http://ns1:8081")
	if _, err := LoadConfig("my-pdns"); err == nil {
		t.Error("expected error for missing API_KEY/ZONE, got nil")
	}
}

func TestLoadConfigFromMap_DNSUpdateSettings(t *testing.T) {
	base := map[string]string{"URL": "http://ns1.example.net:8081", "API_KEY": "k", "ZONE": "example.com"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	t.Run("defaults leave auto-provisioning on", func(t *testing.T) {
		cfg, err := LoadConfigFromMap("my-pdns", with(nil))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DisableAutoProvision {
			t.Error("auto-provisioning should default to on")
		}
		addr, err := cfg.dnsUpdateAddress()
		if err != nil || addr != "ns1.example.net:53" {
			t.Errorf("dnsUpdateAddress = %q, %v; want the API host on port 53", addr, err)
		}
	})
	t.Run("false turns auto-provisioning off", func(t *testing.T) {
		cfg, err := LoadConfigFromMap("my-pdns", with(map[string]string{"DNSUPDATE_AUTOPROVISION": "false"}))
		if err != nil || !cfg.DisableAutoProvision {
			t.Fatalf("cfg = %+v, err = %v; want auto-provisioning off", cfg, err)
		}
	})
	t.Run("a value that is not a boolean is refused", func(t *testing.T) {
		_, err := LoadConfigFromMap("my-pdns", with(map[string]string{"DNSUPDATE_AUTOPROVISION": "maybe"}))
		if err == nil || !strings.Contains(err.Error(), "DNSWEAVER_MY_PDNS_DNSUPDATE_AUTOPROVISION") {
			t.Fatalf("err = %v, want one naming the setting", err)
		}
	})
	t.Run("server, key and algorithm are read", func(t *testing.T) {
		cfg, err := LoadConfigFromMap("my-pdns", with(map[string]string{
			"DNSUPDATE_SERVER": "10.0.0.5:5300", "DNSUPDATE_TSIG_KEY_NAME": "Weaver-Key", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0",
			"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if addr, _ := cfg.dnsUpdateAddress(); addr != "10.0.0.5:5300" {
			t.Errorf("address = %q", addr)
		}
		if got := cfg.tsigKeyName("my-pdns"); got != "weaver-key." {
			t.Errorf("key name = %q, want weaver-key.", got)
		}
		if cfg.TSIGAlgorithm != "hmac-sha512" || cfg.TSIGSecret != "c2VjcmV0" {
			t.Errorf("algorithm/secret not read: %q", cfg.TSIGAlgorithm)
		}
	})
	t.Run("a secret needs a key name", func(t *testing.T) {
		_, err := LoadConfigFromMap("my-pdns", with(map[string]string{"DNSUPDATE_TSIG_SECRET": "c2VjcmV0"}))
		if err == nil || !strings.Contains(err.Error(), "DNSUPDATE_TSIG_KEY_NAME") {
			t.Fatalf("err = %v, want one naming the missing key name", err)
		}
	})
}

func TestTSIGKeyNameFromInstance(t *testing.T) {
	cases := map[string]string{
		"my-pdns":               "dnsweaver-my-pdns.",
		"My_PDNS.Primary":       "dnsweaver-my-pdns-primary.",
		"___":                   "dnsweaver-instance.",
		strings.Repeat("a", 80): "dnsweaver-" + strings.Repeat("a", 53) + ".",
	}
	for instance, want := range cases {
		cfg := Config{}
		if got := cfg.tsigKeyName(instance); got != want {
			t.Errorf("tsigKeyName(%q) = %q, want %q", instance, got, want)
		}
	}
}

func TestDNSUpdateAddress(t *testing.T) {
	cases := []struct{ url, server, want string }{
		{"http://ns1:8081", "", "ns1:53"},
		{"https://[2001:db8::1]:8081", "", "[2001:db8::1]:53"},
		{"http://ns1:8081", "dns.example.net", "dns.example.net:53"},
		{"http://ns1:8081", "[2001:db8::2]", "[2001:db8::2]:53"},
		{"http://ns1:8081", "dns.example.net:5353", "dns.example.net:5353"},
	}
	for _, tc := range cases {
		cfg := Config{URL: tc.url, DNSUpdateServer: tc.server}
		if got, err := cfg.dnsUpdateAddress(); err != nil || got != tc.want {
			t.Errorf("url=%q server=%q: got %q, %v; want %q", tc.url, tc.server, got, err, tc.want)
		}
	}
}

func TestLoadConfig_TSIGSecretFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsig")
	if err := os.WriteFile(path, []byte("c2VjcmV0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_FILE_PDNS_URL", "http://ns1:8081")
	t.Setenv("DNSWEAVER_FILE_PDNS_API_KEY", "k")
	t.Setenv("DNSWEAVER_FILE_PDNS_ZONE", "example.com")
	t.Setenv("DNSWEAVER_FILE_PDNS_DNSUPDATE_TSIG_KEY_NAME", "weaver")
	t.Setenv("DNSWEAVER_FILE_PDNS_DNSUPDATE_TSIG_SECRET_FILE", path)
	t.Setenv("DNSWEAVER_FILE_PDNS_DNSUPDATE_AUTOPROVISION", "false")
	cfg, err := LoadConfig("file-pdns")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TSIGSecret != "c2VjcmV0" || !cfg.DisableAutoProvision {
		t.Errorf("secret from file or auto-provision flag wrong: auto off = %v", cfg.DisableAutoProvision)
	}
}
