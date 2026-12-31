package technitium

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigFromMap_DNSUpdateSettings(t *testing.T) {
	base := map[string]string{"URL": "http://ns1.example.net:5380", "TOKEN": "t", "ZONE": "example.com"}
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
		cfg, err := LoadConfigFromMap("my-tech", with(nil))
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
		cfg, err := LoadConfigFromMap("my-tech", with(map[string]string{"DNSUPDATE_AUTOPROVISION": "false"}))
		if err != nil || !cfg.DisableAutoProvision {
			t.Fatalf("cfg = %+v, err = %v; want auto-provisioning off", cfg, err)
		}
	})
	t.Run("a value that is not a boolean is refused", func(t *testing.T) {
		_, err := LoadConfigFromMap("my-tech", with(map[string]string{"DNSUPDATE_AUTOPROVISION": "maybe"}))
		if err == nil || !strings.Contains(err.Error(), "DNSWEAVER_MY_TECH_DNSUPDATE_AUTOPROVISION") {
			t.Fatalf("err = %v, want one naming the setting", err)
		}
	})
	t.Run("server, key and algorithm are read", func(t *testing.T) {
		cfg, err := LoadConfigFromMap("my-tech", with(map[string]string{
			"DNSUPDATE_SERVER": "10.0.0.5:5300", "DNSUPDATE_TSIG_KEY_NAME": "Weaver-Key.", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0",
			"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if addr, _ := cfg.dnsUpdateAddress(); addr != "10.0.0.5:5300" {
			t.Errorf("address = %q", addr)
		}
		if got := cfg.tsigKeyName("my-tech"); got != "weaver-key" {
			t.Errorf("key name = %q, want weaver-key, as Technitium lists it", got)
		}
		if cfg.TSIGAlgorithm != "hmac-sha512" || cfg.TSIGSecret != "c2VjcmV0" {
			t.Errorf("algorithm/secret not read: %q", cfg.TSIGAlgorithm)
		}
	})
	t.Run("a secret needs a key name", func(t *testing.T) {
		_, err := LoadConfigFromMap("my-tech", with(map[string]string{"DNSUPDATE_TSIG_SECRET": "c2VjcmV0"}))
		if err == nil || !strings.Contains(err.Error(), "DNSUPDATE_TSIG_KEY_NAME") {
			t.Fatalf("err = %v, want one naming the missing key name", err)
		}
	})
}

func TestTSIGKeyNameFromInstance(t *testing.T) {
	cases := map[string]string{
		"my-tech":               "dnsweaver-my-tech",
		"My_Tech.Primary":       "dnsweaver-my-tech-primary",
		"___":                   "dnsweaver-instance",
		strings.Repeat("a", 80): "dnsweaver-" + strings.Repeat("a", 53),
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
		{"http://ns1:5380", "", "ns1:53"},
		{"https://[2001:db8::1]:53443", "", "[2001:db8::1]:53"},
		{"http://ns1:5380", "dns.example.net", "dns.example.net:53"},
		{"http://ns1:5380", "[2001:db8::2]", "[2001:db8::2]:53"},
		{"http://ns1:5380", "dns.example.net:5353", "dns.example.net:5353"},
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
	t.Setenv("DNSWEAVER_FILE_TECH_URL", "http://ns1:5380")
	t.Setenv("DNSWEAVER_FILE_TECH_TOKEN", "t")
	t.Setenv("DNSWEAVER_FILE_TECH_ZONE", "example.com")
	t.Setenv("DNSWEAVER_FILE_TECH_DNSUPDATE_TSIG_KEY_NAME", "weaver")
	t.Setenv("DNSWEAVER_FILE_TECH_DNSUPDATE_TSIG_SECRET_FILE", path)
	t.Setenv("DNSWEAVER_FILE_TECH_DNSUPDATE_AUTOPROVISION", "false")
	cfg, err := LoadConfig("file-tech")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TSIGSecret != "c2VjcmV0" || !cfg.DisableAutoProvision {
		t.Errorf("secret from file or auto-provision flag wrong: auto off = %v", cfg.DisableAutoProvision)
	}
}
