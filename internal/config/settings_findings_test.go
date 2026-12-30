package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/providers/powerdns"
	"github.com/maxfield-allison/dnsweaver/providers/technitium"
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

func TestLoad_EveryGlobalBooleanTypoIsAnError(t *testing.T) {
	const invalid = "misplaced-sensitive-value"
	for _, spec := range settings.All() {
		if spec.Scope != settings.ScopeGlobal || spec == settings.ValidateOnly {
			continue
		}
		t.Run(spec.Name, func(t *testing.T) {
			providerEnv(t, "technitium")
			t.Setenv(spec.Name, invalid)

			cfg, err := Load()

			if cfg != nil || err == nil || !strings.Contains(err.Error(), spec.Name) ||
				!strings.Contains(err.Error(), "true, false, 1, 0, yes, no, on, off") {
				t.Fatalf("Load() error = %v, want an error naming %s and accepted spellings", err, spec.Name)
			}
			if strings.Contains(err.Error(), invalid) {
				t.Error("error exposed the rejected environment value")
			}
		})
	}
}

func TestLoad_GlobalBooleanSpellings(t *testing.T) {
	providerEnv(t, "technitium")
	t.Setenv("DNSWEAVER_DRY_RUN", "\tYeS ")
	t.Setenv("DNSWEAVER_CLEANUP_ORPHANS", " OfF ")
	t.Setenv("DNSWEAVER_LOG_COMPRESS", "")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DryRun() || cfg.CleanupOrphans() {
		t.Errorf("DryRun() = %v, CleanupOrphans() = %v, want true and false", cfg.DryRun(), cfg.CleanupOrphans())
	}
}

func TestLoad_GlobalBooleanEnvironmentOverridesYAML(t *testing.T) {
	const yaml = `platform: none
reconciler:
  dry_run: true
`
	for _, tt := range []struct {
		name, raw string
		want      bool
		wantErr   bool
	}{
		{name: "empty keeps YAML", want: true},
		{name: "valid replaces YAML", raw: " oFF "},
		{name: "typo fails even with valid YAML", raw: "ture", wantErr: true},
		{name: "only whitespace is invalid", raw: " \t ", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			providerEnv(t, "technitium")
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			t.Setenv("DNSWEAVER_DRY_RUN", tt.raw)

			cfg, err := Load()

			if tt.wantErr {
				if cfg != nil || err == nil || !strings.Contains(err.Error(), "DNSWEAVER_DRY_RUN: invalid boolean") {
					t.Fatalf("Load() error = %v, want an error naming DNSWEAVER_DRY_RUN", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DryRun() != tt.want {
				t.Errorf("DryRun() = %v, want %v", cfg.DryRun(), tt.want)
			}
		})
	}
}

func TestLoad_RejectsInvalidEffectiveProviderBooleans(t *testing.T) {
	for _, tt := range []struct{ provider, key string }{
		{"cloudflare", "PROXIED"},
		{"technitium", "AUTO_HTTPS_RECORDS"},
		{"rfc2136", "USE_TCP"},
		{"dnsmasq", "SSH_STRICT_HOST_KEY_CHECKING"},
		{"technitium", "TLS_SKIP_VERIFY"},
		{"technitium", "INSECURE_SKIP_VERIFY"},
		{"technitium", "ADOPT_EXISTING"},
		{"technitium", "ADOPT_EXISTING_ALLOW_OVERRIDES"},
	} {
		t.Run(tt.key, func(t *testing.T) {
			providerEnv(t, tt.provider)
			const invalid = "misplaced-sensitive-value"
			variable := "DNSWEAVER_DNS_" + tt.key
			t.Setenv(variable, invalid)

			cfg, err := Load()

			if cfg != nil || err == nil || !strings.Contains(err.Error(), variable+": invalid boolean") {
				t.Fatalf("Load() must fail with an error naming %s", variable)
			}
			if strings.Contains(err.Error(), invalid) {
				t.Error("error exposed the rejected value")
			}
		})
	}
}

func TestLoad_ReportsProviderBooleanErrorsOnce(t *testing.T) {
	const invalid = "misplaced-sensitive-value"
	const yaml = `platform: none
providers:
  - name: dns
    type: %s
    record_type: A
    target: invalid-target
    domains: ['example.test']
    config:
      server: 192.0.2.1
      %s: %s
  - name: other
    type: rfc2136
    target: 192.0.2.1
    domains: ['example.test']
    config:
      server: 192.0.2.1
      transport: invalid-transport
`
	for _, tt := range []struct{ provider, key string }{
		{"rfc2136", "USE_TLS"},
		{"rfc2136", "TLS_SKIP_VERIFY"},
		{"rfc2136", "INSECURE_SKIP_VERIFY"},
		{"pihole", "UPGRADE_WRITERS_PAUSED"},
		{"adguard", "UPGRADE_WRITERS_PAUSED"},
	} {
		for _, fromEnv := range []bool{false, true} {
			channel := "YAML"
			if fromEnv {
				channel = "environment"
			}
			t.Run(tt.provider+"/"+tt.key+"/"+channel, func(t *testing.T) {
				clearAllEnv(t)
				t.Cleanup(func() { clearAllEnv(t) })
				key := strings.ToLower(tt.key)
				value := invalid
				wantField := "providers[dns].config." + key
				if fromEnv {
					value = "false"
					wantField = "DNSWEAVER_DNS_" + tt.key
					t.Setenv(wantField, invalid)
				}
				path := filepath.Join(t.TempDir(), "config.yaml")
				if err := os.WriteFile(path, fmt.Appendf(nil, yaml, tt.provider, key, value), 0o600); err != nil {
					t.Fatal(err)
				}

				cfg, err := LoadAtPath(path)

				var validationErr *ValidationError
				if cfg != nil || !errors.As(err, &validationErr) {
					t.Fatal("expected configuration to fail validation")
				}
				if strings.Contains(err.Error(), invalid) {
					t.Fatal("error exposed the rejected boolean value")
				}
				want := map[string]string{
					wantField:                 "invalid boolean",
					"DNSWEAVER_DNS_TARGET":    "A records must point to an IP address",
					"providers[other].config": "TRANSPORT must be udp, tcp or tls",
				}
				for _, diagnostic := range validationErr.Errors {
					if message, ok := want[diagnostic.Field]; !ok || !strings.Contains(diagnostic.Message, message) {
						t.Errorf("unexpected diagnostic for %s", diagnostic.Field)
					}
					delete(want, diagnostic.Field)
				}
				for field := range want {
					t.Errorf("missing diagnostic for %s", field)
				}
			})
		}
	}
}

func TestLoad_PreservesInapplicableProviderKeys(t *testing.T) {
	providerEnv(t, "cloudflare")
	t.Setenv("DNSWEAVER_DNS_USE_TCP", "yes")
	t.Setenv("DNSWEAVER_DNS_AUTO_HTTPS_RECORDS", "ignored-value")
	t.Setenv("DNSWEAVER_DNS_DNSUPDATE_AUTOPROVISION", "ignored-value")

	cfg, err := Load()

	if err != nil {
		t.Fatal(err)
	}
	got := cfg.ProviderInstances[0].ProviderConfig
	if got["USE_TCP"] != "yes" || got["AUTO_HTTPS_RECORDS"] != "ignored-value" ||
		got["DNSUPDATE_AUTOPROVISION"] != "ignored-value" {
		t.Error("settings for another provider type changed during the merge")
	}
}

func TestLoad_ProviderBooleanFileAndEnvironmentPrecedence(t *testing.T) {
	const invalid = "misplaced-sensitive-value"
	const yaml = `platform: none
providers:
  - name: ns
    type: rfc2136
    target: 192.0.2.53
    domains: ['example.test']
    adopt_existing: %s
    adopt_existing_allow_overrides: on
    config:
      use_tcp: %s
      tls_skip_verify: false
      insecure_skip_verify: misplaced-sensitive-value
`
	for _, tt := range []struct {
		name, fileTCP, envTCP, fileAdopt, envAdopt, wantError string
		wantTCP                                               string
		wantAdopt                                             bool
	}{
		{name: "YAML reads native and legacy scalar booleans", fileTCP: "yes", fileAdopt: "off", wantTCP: "yes"},
		{name: "empty environment keeps YAML", fileTCP: "true", fileAdopt: "true", wantTCP: "true", wantAdopt: true},
		{name: "valid environment masks malformed YAML", fileTCP: invalid, envTCP: " On ", fileAdopt: invalid, envAdopt: " 1 ", wantTCP: " On ", wantAdopt: true},
		{name: "invalid environment overrides valid YAML", fileTCP: "true", envTCP: invalid, fileAdopt: "true", wantError: "DNSWEAVER_NS_USE_TCP"},
		{name: "invalid file map value names its YAML key", fileTCP: invalid, fileAdopt: "true", wantError: "providers[ns].config.use_tcp"},
		{name: "invalid file adoption scalar names its YAML key", fileTCP: "true", fileAdopt: invalid, wantError: "providers[ns].adopt_existing"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, fmt.Appendf(nil, yaml, tt.fileAdopt, tt.fileTCP), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			t.Setenv("DNSWEAVER_NS_USE_TCP", tt.envTCP)
			t.Setenv("DNSWEAVER_NS_ADOPT_EXISTING", tt.envAdopt)

			cfg, err := Load()

			if tt.wantError != "" {
				if cfg != nil || err == nil || !strings.Contains(err.Error(), tt.wantError+": invalid boolean") {
					t.Fatalf("Load() must fail with an error naming %s", tt.wantError)
				}
				if strings.Contains(err.Error(), invalid) {
					t.Error("error exposed the rejected value")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			inst := cfg.ProviderInstances[0]
			if inst.AdoptExisting == nil || *inst.AdoptExisting != tt.wantAdopt || !inst.AdoptExistingAllowOverrides {
				t.Fatal("effective adoption policy did not match the merged settings")
			}
			if inst.ProviderConfig["USE_TCP"] != tt.wantTCP || inst.ProviderConfig["TLS_SKIP_VERIFY"] != "false" {
				t.Error("effective provider map did not retain the selected raw values")
			}
			if _, ok := inst.ProviderConfig["INSECURE_SKIP_VERIFY"]; ok {
				t.Error("shadowed TLS alias remained in the provider map")
			}
		})
	}
}

func TestLoad_ProviderBooleansInUnusedYAMLDoNotBlockStartup(t *testing.T) {
	providerEnv(t, "technitium")
	path := filepath.Join(t.TempDir(), "config.yaml")
	const body = `platform: none
providers:
  - name: unused
    type: rfc2136
    target: 192.0.2.53
    domains: ['example.test']
    adopt_existing: misplaced-sensitive-value
    config:
      use_tcp: misplaced-sensitive-value
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_CONFIG", path)

	cfg, err := Load()

	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ProviderNames) != 1 || cfg.ProviderNames[0] != "dns" {
		t.Errorf("selected providers = %v, want the environment instance", cfg.ProviderNames)
	}
}

func TestLoad_DNSUpdateAutoProvision(t *testing.T) {
	const variable = "DNSWEAVER_DNS_DNSUPDATE_AUTOPROVISION"
	const invalid = "misplaced-sensitive-value"
	const yamlPath = "providers[dns].config.dnsupdate_autoprovision"
	tests := []struct {
		name, file, env string
		wantField       string
		wantDisabled    bool
	}{
		{name: "default"},
		{name: "true", env: "true"},
		{name: "one", env: "1"},
		{name: "yes", env: " YeS "},
		{name: "on", env: "on"},
		{name: "false", env: "false", wantDisabled: true},
		{name: "zero", env: "0", wantDisabled: true},
		{name: "no", env: "no", wantDisabled: true},
		{name: "off", env: " OfF ", wantDisabled: true},
		{name: "invalid environment", env: invalid, wantField: variable},
		{name: "invalid file", file: invalid, wantField: yamlPath},
		{name: "empty environment keeps YAML", file: "false", wantDisabled: true},
		{name: "valid environment masks invalid YAML", file: invalid, env: "false", wantDisabled: true},
		{name: "invalid environment replaces valid YAML", file: "true", env: invalid, wantField: variable},
	}
	for _, kind := range []string{"powerdns", "technitium"} {
		t.Run(kind, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					setAutoProvisionConfig(t, kind, tt.file)
					t.Setenv(variable, tt.env)
					cfg, err := Load()
					if tt.wantField != "" {
						if cfg != nil || err == nil || !strings.Contains(err.Error(), tt.wantField+": invalid boolean") {
							t.Fatalf("Load() must fail with an error naming %s", tt.wantField)
						}
						if strings.Contains(err.Error(), invalid) {
							t.Error("error exposed the rejected value")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if got := autoProvisionDisabled(t, cfg.ProviderInstances[0]); got != tt.wantDisabled {
						t.Errorf("DisableAutoProvision = %t, want %t", got, tt.wantDisabled)
					}
				})
			}
		})
	}
}

func setAutoProvisionConfig(t *testing.T, kind, fileValue string) {
	t.Helper()
	if fileValue == "" {
		providerEnv(t, kind)
		t.Setenv("DNSWEAVER_DNS_URL", "https://dns.example.test")
		t.Setenv("DNSWEAVER_DNS_ZONE", "example.test")
		t.Setenv("DNSWEAVER_DNS_API_KEY", "fixture")
		t.Setenv("DNSWEAVER_DNS_TOKEN", "fixture")
		return
	}
	clearAllEnv(t)
	t.Cleanup(func() { clearAllEnv(t) })
	const contents = `platform: none
providers:
  - name: dns
    type: %s
    target: 192.0.2.10
    domains: ['example.test']
    config:
      url: https://dns.example.test
      zone: example.test
      api_key: fixture
      token: fixture
      dnsupdate_autoprovision: %s
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, fmt.Appendf(nil, contents, kind, fileValue), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSWEAVER_CONFIG", path)
}

func autoProvisionDisabled(t *testing.T, inst *ProviderInstanceConfig) bool {
	t.Helper()
	if inst.TypeName == "powerdns" {
		cfg, err := powerdns.LoadConfigFromMap(inst.Name, inst.ProviderConfig)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.DisableAutoProvision
	}
	cfg, err := technitium.LoadConfigFromMap(inst.Name, inst.ProviderConfig)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.DisableAutoProvision
}
