package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestValidateTargetRecordType(t *testing.T) {
	tests := []struct {
		name       string
		recordType provider.RecordType
		target     string
		wantErr    bool
		errMatch   string
	}{
		{
			name:       "A record with IP is valid",
			recordType: provider.RecordTypeA,
			target:     "10.0.0.100",
			wantErr:    false,
		},
		{
			name:       "A record with IPv6 is invalid",
			recordType: provider.RecordTypeA,
			target:     "2001:db8::1",
			wantErr:    true,
			errMatch:   "A records must point to an IPv4 address",
		},
		{
			name:       "A record with hostname is invalid",
			recordType: provider.RecordTypeA,
			target:     "example.com",
			wantErr:    true,
			errMatch:   "A records must point to an IP",
		},
		{
			name:       "CNAME record with hostname is valid",
			recordType: provider.RecordTypeCNAME,
			target:     "example.com",
			wantErr:    false,
		},
		{
			name:       "CNAME record with subdomain is valid",
			recordType: provider.RecordTypeCNAME,
			target:     "app.example.com",
			wantErr:    false,
		},
		{
			name:       "CNAME record with IP is invalid",
			recordType: provider.RecordTypeCNAME,
			target:     "10.0.0.100",
			wantErr:    true,
			errMatch:   "CNAME records cannot point to IP",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inst := &ProviderInstanceConfig{
				Name:       "test",
				RecordType: tc.recordType,
				Target:     tc.target,
			}

			errs := validateTargetRecordType(inst)

			if tc.wantErr {
				if len(errs) == 0 {
					t.Error("expected validation error, got none")
					return
				}
				found := false
				for _, err := range errs {
					if containsSubstring(err.Error(), tc.errMatch) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected error containing %q, got %v", tc.errMatch, errs)
				}
			} else {
				if len(errs) > 0 {
					t.Errorf("unexpected errors: %v", errs)
				}
			}
		})
	}
}

func TestValidateConfig_DuplicateProviderNames(t *testing.T) {
	cfg := &Config{
		Global: &GlobalConfig{
			LogLevel:  "info",
			LogFormat: "text",
		},
		ProviderNames: []string{"dns1", "dns1"},
		ProviderInstances: []*ProviderInstanceConfig{
			{Name: "dns1", TypeName: "technitium", RecordType: "A", Target: "10.0.0.1"},
			{Name: "dns1", TypeName: "cloudflare", RecordType: "A", Target: "10.0.0.2"},
		},
	}

	errs := validateConfig(cfg)

	if len(errs) == 0 {
		t.Error("expected duplicate name error, got none")
		return
	}

	found := false
	for _, err := range errs {
		if containsSubstring(err.Error(), "duplicate") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected error about duplicate names, got %v", errs)
	}
}

func TestValidateConfig_ReportsProviderBooleanErrorsWithoutLoad(t *testing.T) {
	for _, tt := range []struct{ provider, key string }{
		{"rfc2136", "USE_TLS"},
		{"pihole", "UPGRADE_WRITERS_PAUSED"},
		{"adguard", "UPGRADE_WRITERS_PAUSED"},
	} {
		t.Run(tt.provider, func(t *testing.T) {
			const invalid = "misplaced-sensitive-value"
			cfg := &Config{
				Global: &GlobalConfig{LogLevel: "info", LogFormat: "text"},
				ProviderInstances: []*ProviderInstanceConfig{{
					Name: "dns", TypeName: tt.provider, RecordType: "A", Target: "192.0.2.1",
					ProviderConfig: map[string]string{tt.key: invalid},
				}},
			}

			errs := validateConfig(cfg)

			if len(errs) != 1 || errs[0].Field != "providers[dns].config" ||
				!strings.Contains(errs[0].Message, tt.key+": invalid boolean") {
				t.Fatalf("expected one validation error for %s", tt.key)
			}
			if strings.Contains(errs[0].Message, invalid) {
				t.Fatal("error exposed the rejected boolean value")
			}
		})
	}
}

func TestValidationError_SingleError(t *testing.T) {
	err := &ValidationError{Errors: []*ConfigError{configErr("test_field", "single error message")}}
	got := err.Error()
	want := "configuration error:\n  test_field: single error message"

	if got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestValidationError_MultipleErrors(t *testing.T) {
	err := &ValidationError{Errors: []*ConfigError{
		configErr("field1", "error 1"),
		configErr("field2", "error 2"),
		configErr("field3", "error 3"),
	}}
	got := err.Error()

	// Should contain count and all errors
	if !containsSubstring(got, "3 configuration errors") {
		t.Errorf("Error() should contain '3 configuration errors', got %q", got)
	}
	if !containsSubstring(got, "error 1") {
		t.Errorf("Error() should contain 'error 1', got %q", got)
	}
	if !containsSubstring(got, "error 2") {
		t.Errorf("Error() should contain 'error 2', got %q", got)
	}
	if !containsSubstring(got, "error 3") {
		t.Errorf("Error() should contain 'error 3', got %q", got)
	}
}

func TestLoad_RejectsMixedDomainPatternStyles(t *testing.T) {
	const (
		globInclude  = "domains: ['*.example.test']"
		globExclude  = "exclude_domains: ['private.example.test']"
		regexInclude = `domains_regex: ['^.*\.example\.test$']`
		regexExclude = `exclude_domains_regex: ['^private\.']`
	)
	for _, tt := range []struct {
		name  string
		yaml  []string
		env   map[string]string
		wants []string
	}{
		{name: "matching globs", yaml: []string{globInclude, globExclude}},
		{name: "matching regexes", yaml: []string{regexInclude, regexExclude}},
		{name: "glob include with regex exclusion", yaml: []string{globInclude, regexExclude},
			wants: []string{"DOMAINS and EXCLUDE_DOMAINS_REGEX"}},
		{name: "regex include with glob exclusion", yaml: []string{regexInclude, globExclude},
			wants: []string{"DOMAINS_REGEX and EXCLUDE_DOMAINS "}},
		{name: "environment replaces the include style alone", yaml: []string{globInclude, globExclude},
			env:   map[string]string{"DNSWEAVER_DNS_DOMAINS_REGEX": `^.*\.example\.test$`},
			wants: []string{"DOMAINS_REGEX and EXCLUDE_DOMAINS "}},
		{name: "environment replaces both styles", yaml: []string{globInclude, globExclude},
			env: map[string]string{
				"DNSWEAVER_DNS_DOMAINS_REGEX":         `^.*\.example\.test$`,
				"DNSWEAVER_DNS_EXCLUDE_DOMAINS_REGEX": `^private\.`,
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			content := "platform: none\nproviders:\n  - name: dns\n    type: webhook\n    target: 192.0.2.1\n    config: {url: 'http://192.0.2.2'}\n    " +
				strings.Join(tt.yaml, "\n    ") + "\n"
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}

			_, loadErr := LoadAtPath(path)
			_, routingErr := LoadRouting(path)

			if len(tt.wants) == 0 {
				if loadErr != nil || routingErr != nil {
					t.Fatalf("matching styles rejected: load %v, routing %v", loadErr, routingErr)
				}
				return
			}
			var styleErr *DomainPatternStyleError
			if !errors.As(routingErr, &styleErr) {
				t.Fatalf("LoadRouting() error = %v, want a pattern style error", routingErr)
			}
			for _, err := range []error{loadErr, routingErr} {
				if err == nil {
					t.Fatal("mixed pattern styles were accepted")
				}
				for _, want := range append(tt.wants, `provider "dns"`) {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not name %q", err, want)
					}
				}
				if strings.Contains(err.Error(), "private") {
					t.Errorf("error %q repeats a configured pattern", err)
				}
			}
		})
	}
}

func TestLoad_RejectsMalformedTraefikFilePattern(t *testing.T) {
	const setting = "DNSWEAVER_SOURCE_TRAEFIK_FILE_PATTERN"
	for _, tt := range []struct {
		name, paths, yamlPattern, envPattern string
		wantErr                              bool
	}{
		{name: "valid list", paths: "[/rules]", yamlPattern: "*.yml, *.toml"},
		{name: "malformed only pattern", paths: "[/rules]", yamlPattern: "[broken", wantErr: true},
		{name: "malformed after a valid pattern", paths: "[/rules]", yamlPattern: "*.yml,[broken", wantErr: true},
		{name: "malformed environment override", paths: "[/rules]", yamlPattern: "*.yml", envPattern: "[broken", wantErr: true},
		{name: "environment repairs the file", paths: "[/rules]", yamlPattern: "[broken", envPattern: "*.yml"},
		{name: "file discovery off", paths: "[]", yamlPattern: "[broken"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			providerEnv(t, "webhook")
			t.Setenv("DNSWEAVER_DNS_URL", "http://192.0.2.2")
			if tt.envPattern != "" {
				t.Setenv(setting, tt.envPattern)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			content := fmt.Sprintf("platform: none\nsources:\n  - name: traefik\n    file_discovery:\n      paths: %s\n      pattern: %q\n", tt.paths, tt.yamlPattern)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadAtPath(path)

			if !tt.wantErr {
				if err != nil {
					t.Fatalf("LoadAtPath() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), setting) {
				t.Fatalf("LoadAtPath() error = %v, want an error naming %s", err, setting)
			}
		})
	}
}
