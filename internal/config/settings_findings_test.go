package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// providerEnv sets the smallest valid provider of the given type so Load
// reaches the boolean settings under test.
func providerEnv(t *testing.T, providerType string) {
	t.Helper()
	clearAllEnv(t)
	t.Cleanup(func() { clearAllEnv(t) })
	t.Setenv("DNSWEAVER_INSTANCES", "dns")
	t.Setenv("DNSWEAVER_DNS_TYPE", providerType)
	t.Setenv("DNSWEAVER_DNS_TARGET", "192.0.2.10")
	t.Setenv("DNSWEAVER_DNS_DOMAINS", "*.example.com")
}

func findingFor(findings []settings.Finding, variable string) *settings.Finding {
	for i := range findings {
		if findings[i].Variable == variable {
			return &findings[i]
		}
	}
	return nil
}

func TestLoad_GlobalTypoKeepsTheDefaultAndWarns(t *testing.T) {
	providerEnv(t, "technitium")
	t.Setenv("DNSWEAVER_DRY_RUN", "ture")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v, want 3.x to start with a typo in a boolean", err)
	}
	if cfg.DryRun() {
		t.Error("DryRun() = true, want the default false for an unrecognized value")
	}
	f := findingFor(cfg.SettingFindings(), "DNSWEAVER_DRY_RUN")
	if f == nil || !f.Unrecognized || f.Replacement != "false" || f.Value != "ture" {
		t.Fatalf("finding = %+v, want an unrecognized-value finding that replaces it with false", f)
	}
}

func TestLoad_EveryGlobalBooleanTypoWarnsAndStarts(t *testing.T) {
	for _, spec := range settings.All() {
		if spec.Scope != settings.ScopeGlobal || spec == settings.ValidateOnly || spec == settings.HealthAllowNetwork {
			continue
		}
		t.Run(spec.Name, func(t *testing.T) {
			providerEnv(t, "technitium")
			t.Setenv(spec.Name, "ture")

			cfg, err := Load()

			if err != nil {
				t.Fatalf("Load() error = %v with %s=ture", err, spec.Name)
			}
			if findingFor(cfg.SettingFindings(), spec.Name) == nil {
				t.Errorf("no finding for %s=ture; findings = %+v", spec.Name, cfg.SettingFindings())
			}
		})
	}
}

func TestLoad_HealthAllowNetworkTypoIsStillAnError(t *testing.T) {
	providerEnv(t, "technitium")
	t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "ture")

	_, err := Load()

	if err == nil || !strings.Contains(err.Error(), "DNSWEAVER_HEALTH_ALLOW_NETWORK") {
		t.Fatalf("Load() error = %v, want the 3.x error naming DNSWEAVER_HEALTH_ALLOW_NETWORK", err)
	}
}

func TestLoad_GlobalSpellingsThatAgreeProduceNoFinding(t *testing.T) {
	providerEnv(t, "technitium")
	t.Setenv("DNSWEAVER_DRY_RUN", "yes")
	t.Setenv("DNSWEAVER_CLEANUP_ORPHANS", "off")
	t.Setenv("DNSWEAVER_LOG_COMPRESS", "")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DryRun() || cfg.CleanupOrphans() {
		t.Errorf("DryRun() = %v, CleanupOrphans() = %v, want true and false", cfg.DryRun(), cfg.CleanupOrphans())
	}
	if got := cfg.SettingFindings(); len(got) != 0 {
		t.Errorf("findings = %+v, want none", got)
	}
}

func TestLoad_ProviderValuesThatChangeMeaningAreReadAsBeforeAndWarn(t *testing.T) {
	tests := []struct {
		name         string
		providerType string
		key          string
		value        string
		wantReplace  string
		wantRead     string
	}{
		{"technitium yes", "technitium", "AUTO_HTTPS_RECORDS", "yes", "false", "yes"},
		{"technitium on", "technitium", "AUTO_HTTPS_RECORDS", "on", "false", "on"},
		{"rfc2136 yes", "rfc2136", "USE_TCP", "yes", "false", "yes"},
		{"dnsmasq no", "dnsmasq", "SSH_STRICT_HOST_KEY_CHECKING", "no", "true", "no"},
		{"dnsmasq off", "dnsmasq", "SSH_STRICT_HOST_KEY_CHECKING", "off", "true", "off"},
		{"dnsmasq 0", "dnsmasq", "SSH_STRICT_HOST_KEY_CHECKING", "0", "true", "0"},
		{"cloudflare typo", "cloudflare", "PROXIED", "ture", "false", "ture"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			providerEnv(t, tt.providerType)
			variable := "DNSWEAVER_DNS_" + tt.key
			t.Setenv(variable, tt.value)

			cfg, err := Load()

			if err != nil {
				t.Fatalf("Load() error = %v, want 3.x to start", err)
			}
			if got := cfg.ProviderInstances[0].ProviderConfig[tt.key]; got != tt.wantRead {
				t.Errorf("provider receives %s=%q, want the value unchanged", tt.key, got)
			}
			f := findingFor(cfg.SettingFindings(), variable)
			if f == nil {
				t.Fatalf("no finding for %s=%s; findings = %+v", variable, tt.value, cfg.SettingFindings())
			}
			if f.Replacement != tt.wantReplace {
				t.Errorf("Replacement = %q, want %q", f.Replacement, tt.wantReplace)
			}
		})
	}
}

func TestLoad_ProviderSettingForAnotherTypeWarnsOnlyForTypos(t *testing.T) {
	providerEnv(t, "cloudflare")
	t.Setenv("DNSWEAVER_DNS_USE_TCP", "yes")
	t.Setenv("DNSWEAVER_DNS_AUTO_HTTPS_RECORDS", "ture")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if findingFor(cfg.SettingFindings(), "DNSWEAVER_DNS_USE_TCP") != nil {
		t.Error("USE_TCP=yes on a Cloudflare instance should not warn: 4.0 reads it differently but no provider uses it")
	}
	if findingFor(cfg.SettingFindings(), "DNSWEAVER_DNS_AUTO_HTTPS_RECORDS") == nil {
		t.Error("a typo warns whatever the provider type, because 4.0 will refuse it")
	}
}

func TestLoad_FileProviderValueWarnsWithItsConfigKey(t *testing.T) {
	clearAllEnv(t)
	t.Cleanup(func() { clearAllEnv(t) })
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "platform: none\nproviders:\n  - name: ns\n    type: rfc2136\n    target: 192.0.2.53\n    domains: ['*.example.com']\n    config:\n      use_tcp: \"yes\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_CONFIG", path)

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	f := findingFor(cfg.SettingFindings(), "providers[ns].config.use_tcp")
	if f == nil || f.Replacement != "false" {
		t.Fatalf("finding = %+v, want one for providers[ns].config.use_tcp replacing yes with false", f)
	}
}

func TestLoad_FindingsAreNilWhenNothingChanges(t *testing.T) {
	providerEnv(t, "technitium")
	t.Setenv("DNSWEAVER_DNS_AUTO_HTTPS_RECORDS", "true")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := cfg.SettingFindings(); len(got) != 0 {
		t.Errorf("findings = %+v, want none", got)
	}
}

func TestInvalidBooleanErrorsNameOnlyTheSetting(t *testing.T) {
	for _, name := range []string{"DNSWEAVER_HEALTH_ALLOW_NETWORK", "DNSWEAVER_DNS_ADOPT_EXISTING", "DNSWEAVER_DNS_ADOPT_EXISTING_ALLOW_OVERRIDES"} {
		t.Run(name, func(t *testing.T) {
			providerEnv(t, "technitium")
			const raw = "unexpected-test-input"
			t.Setenv(name, raw)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), raw) {
				t.Fatalf("expected a correction for %s without the invalid input", name)
			}
		})
	}
}
