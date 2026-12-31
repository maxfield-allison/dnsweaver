package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRFC2136TransportValidationAtLoad(t *testing.T) {
	for _, tc := range []struct{ key, value, want string }{
		{"TRANSPORT", "tls", ""},
		{"TRANSPORT", "invalid-private-value", "TRANSPORT"},
		{"USE_TCP", "false", "USE_TCP"},
		{"USE_TLS", "true", "USE_TLS"},
		{"TLS_SERVER_NAME", "ns.example.test:853", "TLS_SERVER_NAME"},
		{"TLS_SKIP_VERIFY", "true", "TLS_SKIP_VERIFY"},
		{"TLS_MIN_VERSION", "1.0", "TLS_MIN_VERSION"},
		{"TLS_CA_FILE", "/no-such-ca.test", "TLS_CA_FILE"},
		{"SERVER", "ns.example.test:0053", "port 53"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			providerEnv(t, "rfc2136")
			t.Setenv("DNSWEAVER_DNS_ZONE", "example.test.")
			t.Setenv("DNSWEAVER_DNS_SERVER", "ns.example.test")
			t.Setenv("DNSWEAVER_DNS_TRANSPORT", "tls")
			t.Setenv("DNSWEAVER_DNS_"+tc.key, tc.value)
			cfg, err := Load()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "invalid-private-value") {
					t.Fatalf("want redacted %s error, got %v", tc.want, err)
				}
				return
			}
			if err != nil || cfg.ProviderInstances[0].ProviderConfig["TRANSPORT"] != "tls" {
				t.Fatalf("TLS configuration lost: %v", err)
			}
		})
	}
}

func TestRFC2136TransportAfterFileOverrides(t *testing.T) {
	clearAllEnv(t)
	t.Cleanup(func() { clearAllEnv(t) })
	path := filepath.Join(t.TempDir(), "config.yaml")
	const body = "platform: none\nproviders:\n  - name: dns\n    type: rfc2136\n    target: 192.0.2.53\n    domains: ['example.test']\n    config:\n      server: 192.0.2.1\n      zone: example.test.\n      transport: tls\n      tls_server_name: ns.example.test\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_CONFIG", path)
	cfg, err := Load()
	if err != nil || cfg.ProviderInstances[0].ProviderConfig["TRANSPORT"] != "tls" {
		t.Fatalf("file TLS configuration lost: %v", err)
	}
	t.Setenv("DNSWEAVER_DNS_TRANSPORT", "tcp")
	if _, err = Load(); err == nil || !strings.Contains(err.Error(), "TRANSPORT=tls") {
		t.Fatalf("TLS was silently disabled: %v", err)
	}
}

// Interpolation runs before provider selection. Losing a missing value here
// would choose the legacy transport with no indication that TLS was requested.
func TestRFC2136SelectorsCannotDisappear(t *testing.T) {
	for _, settings := range []string{"transport: ${DNSWEAVER_MISSING_MODE}", "use_tls: ${DNSWEAVER_MISSING_MODE}", "transport: tls\n      TRANSPORT: udp", "transport: null", "use_tls:"} {
		t.Run(settings, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "settings.yaml")
			body := "platform: none\nproviders:\n  - name: dns\n    type: rfc2136\n    target: 192.0.2.53\n    domains: ['example.test']\n    config:\n      server: ns.example.test\n      zone: example.test.\n      " + settings + "\n"
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			if _, err := Load(); err == nil || (!strings.Contains(err.Error(), "TRANSPORT") && !strings.Contains(err.Error(), "USE_TLS")) {
				t.Fatalf("expected a transport error, got %v", err)
			}
		})
	}
}

func TestRFC2136RejectsConflictingTSIGKeysWithoutValues(t *testing.T) {
	for _, key := range []string{"tsig_algorithm", "tsig_key_name", "tsig_secret"} {
		t.Run(key, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "settings.yaml")
			body := "platform: none\nproviders:\n  - name: dns\n    type: rfc2136\n    target: 192.0.2.53\n    domains: ['example.test']\n    config:\n      server: 127.0.0.1\n      zone: example.test.\n      " +
				key + ": first-fixture\n      " + strings.ToUpper(key) + ": second-fixture\n"
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), strings.ToUpper(key)) ||
				!strings.Contains(err.Error(), "duplicate provider setting") || strings.Contains(err.Error(), "fixture") {
				t.Fatal("expected duplicate TSIG setting error without either value")
			}
		})
	}
}

func TestRFC2136RejectsEmptyEnvironmentSelector(t *testing.T) {
	for _, name := range []string{"USE_TLS", "TRANSPORT"} {
		providerEnv(t, "rfc2136")
		t.Setenv("DNSWEAVER_DNS_SERVER", "ns.example.test")
		t.Setenv("DNSWEAVER_DNS_"+name, "")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("expected %s error, got %v", name, err)
		}
	}
}

func TestDuplicateTSIGKeysOnlyAffectActiveRFC2136Providers(t *testing.T) {
	for _, tc := range []struct {
		name, fileType, override, instances string
		wantDuplicate                       bool
	}{
		{"replaced provider list", "rfc2136", "", "other", false},
		{"changed away from RFC 2136", "rfc2136", "technitium", "", false},
		{"changed to RFC 2136", "technitium", "rfc2136", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "providers.yaml")
			body := "platform: none\nproviders:\n  - name: dns\n    type: " + tc.fileType + "\n    target: 192.0.2.53\n    domains: ['example.test']\n    config:\n      server: 127.0.0.1\n      zone: example.test.\n      tsig_algorithm: sha256\n      TSIG_ALGORITHM: invalid-method\n"
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			t.Setenv("DNSWEAVER_DNS_TYPE", tc.override)
			t.Setenv("DNSWEAVER_INSTANCES", tc.instances)
			t.Setenv("DNSWEAVER_OTHER_TYPE", "technitium")
			t.Setenv("DNSWEAVER_OTHER_TARGET", "192.0.2.53")
			t.Setenv("DNSWEAVER_OTHER_DOMAINS", "example.test")
			_, err := Load()
			if tc.wantDuplicate {
				if err == nil || !strings.Contains(err.Error(), "duplicate provider setting") {
					t.Fatalf("expected duplicate TSIG setting, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("unrelated provider must ignore unused TSIG keys: %v", err)
			}
		})
	}
}
