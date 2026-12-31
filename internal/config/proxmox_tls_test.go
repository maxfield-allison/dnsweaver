package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/proxmox"
)

// proxmoxEnvKeys lists every env var the Proxmox TLS plumbing reads. Tests
// that exercise these must clear them up-front to prevent leakage from the
// host environment or sibling tests.
var proxmoxEnvKeys = []string{
	"DNSWEAVER_PROXMOX_URL",
	"DNSWEAVER_PROXMOX_TOKEN_ID",
	"DNSWEAVER_PROXMOX_TOKEN_SECRET",
	"DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE",
	"DNSWEAVER_PROXMOX_VERIFY_TLS",
	"DNSWEAVER_PROXMOX_TLS_CA_FILE",
	"DNSWEAVER_PROXMOX_TLS_CERT_FILE",
	"DNSWEAVER_PROXMOX_TLS_KEY_FILE",
	"DNSWEAVER_PROXMOX_TLS_SERVER_NAME",
	"DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY",
	"DNSWEAVER_PROXMOX_TLS_MIN_VERSION",
}

func clearProxmoxEnv(t *testing.T) {
	t.Helper()
	for _, k := range proxmoxEnvKeys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProxmoxTLSVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":[]}`)
	}))
	t.Cleanup(server.Close)

	for _, tt := range []struct {
		name       string
		skip       string
		skipSet    bool
		legacy     string
		wantTrust  bool
		invalidKey string
	}{
		{name: "unset_rejects_untrusted_certificate"},
		{name: "skip_true_accepts_untrusted_certificate", skip: "true", wantTrust: true},
		{name: "legacy_false_accepts_untrusted_certificate", legacy: "false", wantTrust: true},
		{name: "legacy_true_rejects_untrusted_certificate", legacy: "true"},
		{name: "skip_false_overrides_legacy_false", skip: "false", legacy: "false"},
		{name: "empty_canonical_value_keeps_verification_and_masks_legacy", skipSet: true, legacy: "false"},
		{name: "valid_canonical_value_masks_invalid_legacy", skip: " ON ", legacy: "invalid", wantTrust: true},
		{name: "invalid_canonical_value_fails_configuration", skip: "invalid", legacy: "true", invalidKey: "DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY"},
		{name: "invalid_legacy_value_fails_configuration", legacy: "invalid", invalidKey: "DNSWEAVER_PROXMOX_VERIFY_TLS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearProxmoxEnv(t)
			t.Setenv("DNSWEAVER_PROXMOX_URL", server.URL)
			t.Setenv("DNSWEAVER_PROXMOX_TOKEN_ID", "u@pam!test")
			t.Setenv("DNSWEAVER_PROXMOX_TOKEN_SECRET", "test-token")
			if tt.skipSet || tt.skip != "" {
				t.Setenv("DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY", tt.skip)
			}
			if tt.legacy != "" {
				t.Setenv("DNSWEAVER_PROXMOX_VERIFY_TLS", tt.legacy)
			}

			global, errs := loadGlobalConfig()
			if tt.invalidKey != "" {
				if len(errs) != 1 || errs[0].Field != tt.invalidKey {
					t.Fatalf("loadGlobalConfig errors = %v, want an error for %s", errs, tt.invalidKey)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("loadGlobalConfig: %v", errs)
			}
			cfg := &Config{Global: global}
			client, err := proxmox.NewClient(proxmox.ClientConfig{
				BaseURL:     cfg.ProxmoxURL(),
				TokenID:     cfg.ProxmoxTokenID(),
				TokenSecret: cfg.ProxmoxTokenSecret(),
				TLS:         cfg.ProxmoxTLS(),
			})
			if err != nil {
				t.Fatalf("proxmox.NewClient: %v", err)
			}

			_, err = client.ListClusterResources(t.Context())
			if tt.wantTrust {
				if err != nil {
					t.Fatalf("expected an opt-out to allow the TLS request, got %v", err)
				}
				return
			}
			var certErr x509.UnknownAuthorityError
			if !errors.As(err, &certErr) {
				t.Fatalf("expected an untrusted certificate error, got %v", err)
			}
		})
	}
}

func TestProxmoxTLS_NewCanonicalEnv(t *testing.T) {
	clearProxmoxEnv(t)

	t.Setenv("DNSWEAVER_PROXMOX_TLS_CA_FILE", "/etc/ssl/internal-ca.pem")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_CERT_FILE", "/etc/ssl/client.crt")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_KEY_FILE", "/etc/ssl/client.key")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_SERVER_NAME", "pve.internal")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY", "false")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_MIN_VERSION", "1.3")

	cfg := &Config{Global: &GlobalConfig{
		ProxmoxTLSCAFile:     os.Getenv("DNSWEAVER_PROXMOX_TLS_CA_FILE"),
		ProxmoxTLSCertFile:   os.Getenv("DNSWEAVER_PROXMOX_TLS_CERT_FILE"),
		ProxmoxTLSKeyFile:    os.Getenv("DNSWEAVER_PROXMOX_TLS_KEY_FILE"),
		ProxmoxTLSServerName: os.Getenv("DNSWEAVER_PROXMOX_TLS_SERVER_NAME"),
		ProxmoxTLSMinVersion: os.Getenv("DNSWEAVER_PROXMOX_TLS_MIN_VERSION"),
	}}

	got := cfg.ProxmoxTLS()
	if got == nil {
		t.Fatal("ProxmoxTLS() returned nil despite populated config")
	}
	if got.CAFile != "/etc/ssl/internal-ca.pem" {
		t.Errorf("CAFile = %q, want /etc/ssl/internal-ca.pem", got.CAFile)
	}
	if got.CertFile != "/etc/ssl/client.crt" || got.KeyFile != "/etc/ssl/client.key" {
		t.Errorf("client keypair lost: cert=%q key=%q", got.CertFile, got.KeyFile)
	}
	if got.ServerName != "pve.internal" {
		t.Errorf("ServerName = %q", got.ServerName)
	}
	if got.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %#x, want %#x", got.MinVersion, tls.VersionTLS13)
	}
}

func TestProxmoxTLS_EmptyReturnsNil(t *testing.T) {
	clearProxmoxEnv(t)

	cfg := &Config{Global: &GlobalConfig{}}
	if got := cfg.ProxmoxTLS(); got != nil {
		t.Errorf("expected nil for empty config, got %+v", got)
	}
}

func TestProxmoxTLS_InvalidMinVersionIgnored(t *testing.T) {
	clearProxmoxEnv(t)

	cfg := &Config{Global: &GlobalConfig{
		ProxmoxTLSCAFile:     "/x",
		ProxmoxTLSMinVersion: "1.1", // invalid: TLS 1.1 floor not supported
	}}
	got := cfg.ProxmoxTLS()
	if got == nil {
		t.Fatal("expected non-nil since CAFile is set")
	}
	if got.MinVersion != 0 {
		t.Errorf("invalid MinVersion should fall through to default (0), got %#x", got.MinVersion)
	}
}

func TestProxmoxTLS_LegacyVerifyTLSMigration(t *testing.T) {
	// An explicit legacy VERIFY_TLS=false maps to InsecureSkip=true.
	clearProxmoxEnv(t)
	t.Setenv("DNSWEAVER_PROXMOX_URL", "https://pve.example:8006")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_ID", "u@pam!t")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_SECRET", "secret")
	t.Setenv("DNSWEAVER_PROXMOX_VERIFY_TLS", "false")

	g, errs := loadGlobalConfig()
	if len(errs) > 0 {
		t.Fatalf("loadGlobalConfig errs: %v", errs)
	}
	cfg := &Config{Global: g}

	tlsCfg := cfg.ProxmoxTLS()
	if tlsCfg == nil || !tlsCfg.InsecureSkip {
		t.Errorf("legacy VERIFY_TLS=false should migrate to TLSConfig{InsecureSkip: true}, got %+v", tlsCfg)
	}
}

func TestProxmoxTLS_LegacyVerifyTLSTrueLeavesTLSNil(t *testing.T) {
	// VERIFY_TLS=true (operator already wanted verification) → no TLSConfig needed.
	clearProxmoxEnv(t)
	t.Setenv("DNSWEAVER_PROXMOX_URL", "https://pve.example:8006")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_ID", "u@pam!t")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_SECRET", "secret")
	t.Setenv("DNSWEAVER_PROXMOX_VERIFY_TLS", "true")

	g, errs := loadGlobalConfig()
	if len(errs) > 0 {
		t.Fatalf("loadGlobalConfig errs: %v", errs)
	}
	cfg := &Config{Global: g}

	if tlsCfg := cfg.ProxmoxTLS(); tlsCfg != nil {
		t.Errorf("legacy VERIFY_TLS=true should not synthesize a TLSConfig, got %+v", tlsCfg)
	}
}

func TestProxmoxTLS_NewWinsOverLegacy(t *testing.T) {
	// When both new TLS_SKIP_VERIFY and legacy VERIFY_TLS are set the new
	// canonical value must win.
	clearProxmoxEnv(t)
	t.Setenv("DNSWEAVER_PROXMOX_URL", "https://pve.example:8006")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_ID", "u@pam!t")
	t.Setenv("DNSWEAVER_PROXMOX_TOKEN_SECRET", "secret")
	t.Setenv("DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY", "true")
	t.Setenv("DNSWEAVER_PROXMOX_VERIFY_TLS", "true") // conflicting legacy hint

	g, errs := loadGlobalConfig()
	if len(errs) > 0 {
		t.Fatalf("loadGlobalConfig errs: %v", errs)
	}
	cfg := &Config{Global: g}

	tlsCfg := cfg.ProxmoxTLS()
	if tlsCfg == nil || !tlsCfg.InsecureSkip {
		t.Errorf("new TLS_SKIP_VERIFY=true must win, got %+v", tlsCfg)
	}
}
