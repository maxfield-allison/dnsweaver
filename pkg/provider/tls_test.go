package provider

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestExtractTLSConfig_Empty(t *testing.T) {
	if got, err := extractTLSConfig(nil, "i"); err != nil || got != nil {
		t.Errorf("nil map: got %+v, want nil", got)
	}
	if got, err := extractTLSConfig(map[string]string{}, "i"); err != nil || got != nil {
		t.Errorf("empty map: got %+v, want nil", got)
	}
	if got, err := extractTLSConfig(map[string]string{"URL": "x"}, "i"); err != nil || got != nil {
		t.Errorf("unrelated keys: got %+v, want nil", got)
	}
}

func TestExtractTLSConfig_Populated(t *testing.T) {
	cfg, err := extractTLSConfig(map[string]string{
		"TLS_CA_FILE":     "/etc/ssl/ca.pem",
		"TLS_CERT_FILE":   "/etc/ssl/c.crt",
		"TLS_KEY_FILE":    "/etc/ssl/c.key",
		"TLS_SERVER_NAME": "internal.example.com",
		"TLS_SKIP_VERIFY": "true",
		"TLS_MIN_VERSION": "1.3",
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil TLSConfig")
	}
	if cfg.CAFile != "/etc/ssl/ca.pem" {
		t.Errorf("CAFile = %q", cfg.CAFile)
	}
	if cfg.CertFile != "/etc/ssl/c.crt" || cfg.KeyFile != "/etc/ssl/c.key" {
		t.Errorf("client keypair not parsed: %+v", cfg)
	}
	if cfg.ServerName != "internal.example.com" {
		t.Errorf("ServerName = %q", cfg.ServerName)
	}
	if !cfg.InsecureSkip {
		t.Error("InsecureSkip should be true")
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want %x", cfg.MinVersion, tls.VersionTLS13)
	}
}

func TestExtractTLSConfig_InvalidMinVersionRejected(t *testing.T) {
	cfg, err := extractTLSConfig(map[string]string{
		"TLS_SKIP_VERIFY": "true",
		"TLS_MIN_VERSION": "1.1",
	}, "test")
	if err == nil || cfg != nil {
		t.Fatalf("extractTLSConfig() = (%+v, %v), want error", cfg, err)
	}
}

func TestExtractTLSConfig_SkipVerifySpellings(t *testing.T) {
	for _, v := range []string{"true", "TRUE", "True", "1", "yes", "YES", "on", "ON"} {
		cfg, err := extractTLSConfig(map[string]string{"TLS_SKIP_VERIFY": v}, "test")
		if err != nil || cfg == nil || !cfg.InsecureSkip {
			t.Errorf("TLS_SKIP_VERIFY=%q: got (%+v, %v), want InsecureSkip", v, cfg, err)
		}
	}
	for _, v := range []string{"false", "FALSE", "0", "no", "off"} {
		cfg, err := extractTLSConfig(map[string]string{"TLS_SKIP_VERIFY": v}, "test")
		if err != nil || cfg != nil {
			t.Errorf("TLS_SKIP_VERIFY=%q: got (%+v, %v), want no TLS config", v, cfg, err)
		}
	}
	for _, v := range []string{"random", "ture"} {
		if _, err := extractTLSConfig(map[string]string{"TLS_SKIP_VERIFY": v}, "test"); err == nil {
			t.Errorf("TLS_SKIP_VERIFY=%q: want an error for an unrecognized value", v)
		}
	}
}

func TestExtractTLSConfig_EffectiveSkipVerifyAlias(t *testing.T) {
	const invalid = "misplaced-sensitive-value"
	for _, tt := range []struct {
		name           string
		config         map[string]string
		wantSkip       bool
		wantErrorField string
	}{
		{name: "legacy applies when canonical is absent", config: map[string]string{TLSLegacyKeySkipVerify: " On "}, wantSkip: true},
		{name: "empty canonical masks legacy", config: map[string]string{tlsKeySkipVerify: "", TLSLegacyKeySkipVerify: "on"}},
		{name: "invalid legacy is ignored when canonical is present", config: map[string]string{tlsKeySkipVerify: "off", TLSLegacyKeySkipVerify: invalid}},
		{name: "invalid legacy names the alias", config: map[string]string{TLSLegacyKeySkipVerify: invalid}, wantErrorField: TLSLegacyKeySkipVerify},
		{name: "invalid canonical cannot fall back to legacy", config: map[string]string{tlsKeySkipVerify: invalid, TLSLegacyKeySkipVerify: "off"}, wantErrorField: tlsKeySkipVerify},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := extractTLSConfig(tt.config, "fixture")
			if tt.wantErrorField != "" {
				if cfg != nil || err == nil || !strings.Contains(err.Error(), tt.wantErrorField+": invalid boolean") ||
					!strings.Contains(err.Error(), `instance "fixture"`) || strings.Contains(err.Error(), invalid) {
					t.Fatalf("expected a redacted error naming instance fixture and %s", tt.wantErrorField)
				}
				return
			}
			if err != nil || (cfg != nil && cfg.InsecureSkip) != tt.wantSkip {
				t.Errorf("extractTLSConfig() = (%+v, %v), want skipVerify=%v", cfg, err, tt.wantSkip)
			}
		})
	}
}
