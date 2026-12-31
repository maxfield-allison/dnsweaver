package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoute53ValidatesEffectiveEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, key, value, wantError string
	}{
		{name: "valid hosted zone and owner"},
		{"missing hosted zone ID", "DNSWEAVER_DNS_ZONE_ID", "", "DNSWEAVER_DNS_ZONE_ID"},
		{"malformed hosted zone ID", "DNSWEAVER_DNS_ZONE_ID", "/hostedzone/z123", "DNSWEAVER_DNS_ZONE_ID"},
		{"prefixed hosted zone ID", "DNSWEAVER_DNS_ZONE_ID", "/hostedzone/Z123", ""},
		{"missing zone apex", "DNSWEAVER_DNS_ZONE", "", "DNSWEAVER_DNS_ZONE"},
		{"wildcard is not a zone apex", "DNSWEAVER_DNS_ZONE", "*.example.test", "DNSWEAVER_DNS_ZONE"},
		{"empty DNS label", "DNSWEAVER_DNS_ZONE", "example..test", "DNSWEAVER_DNS_ZONE"},
		{"oversized DNS label", "DNSWEAVER_DNS_ZONE", strings.Repeat("a", 64) + ".test", "DNSWEAVER_DNS_ZONE"},
		{"missing owner", "DNSWEAVER_INSTANCE_ID", "", "DNSWEAVER_INSTANCE_ID"},
		{"tracking disabled", "DNSWEAVER_OWNERSHIP_TRACKING", "false", "DNSWEAVER_OWNERSHIP_TRACKING"},
		{"compact storage", "DNSWEAVER_OWNERSHIP_STORAGE", "compact", "DNSWEAVER_OWNERSHIP_STORAGE"},
		{"authoritative mode", "DNSWEAVER_DNS_MODE", "authoritative", "DNSWEAVER_DNS_MODE"},
		{"instance adoption enabled", "DNSWEAVER_DNS_ADOPT_EXISTING", "true", "DNSWEAVER_DNS_ADOPT_EXISTING"},
		{"workload adoption enabled", "DNSWEAVER_DNS_ADOPT_EXISTING_ALLOW_OVERRIDES", "true", "DNSWEAVER_DNS_ADOPT_EXISTING_ALLOW_OVERRIDES"},
		{"TLS server name override", "DNSWEAVER_DNS_TLS_SERVER_NAME", "override.example.test", "DNSWEAVER_DNS_TLS_SERVER_NAME"},
		{"TLS CA override", "DNSWEAVER_DNS_TLS_CA_FILE", "unused.pem", "DNSWEAVER_DNS_TLS_CA_FILE"},
		{"TLS minimum version override", "DNSWEAVER_DNS_TLS_MIN_VERSION", "1.2", "DNSWEAVER_DNS_TLS_MIN_VERSION"},
		{"TLS verification disabled", "DNSWEAVER_DNS_TLS_SKIP_VERIFY", "on", "DNSWEAVER_DNS_TLS_SKIP_VERIFY"},
		{"legacy TLS verification disabled", "DNSWEAVER_DNS_INSECURE_SKIP_VERIFY", "true", "DNSWEAVER_DNS_TLS_SKIP_VERIFY"},
		{"TLS verification retained", "DNSWEAVER_DNS_TLS_SKIP_VERIFY", "false", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			providerEnv(t, "route53")
			t.Setenv("DNSWEAVER_DNS_ZONE_ID", "Z123")
			t.Setenv("DNSWEAVER_DNS_ZONE", "Example.test.")
			t.Setenv("DNSWEAVER_INSTANCE_ID", "writer-1")
			if tc.key != "" {
				t.Setenv(tc.key, tc.value)
			}

			_, err := Load()

			assertRoute53ConfigError(t, err, tc.wantError)
		})
	}
}

func TestRoute53ResolvesFileAndEnvironmentBeforeValidation(t *testing.T) {
	for _, tc := range []struct {
		name, instanceID, fileAdopt, zoneID, wantError string
		env                                            map[string]string
	}{
		{name: "rejects inherited global adoption", instanceID: "writer", zoneID: "Z123", wantError: "DNSWEAVER_DNS_ADOPT_EXISTING"},
		{name: "explicit YAML false overrides global adoption", instanceID: "writer", zoneID: "Z123", fileAdopt: "    adopt_existing: false\n"},
		{name: "explicit environment false overrides global and YAML adoption", instanceID: "writer", zoneID: "Z123", fileAdopt: "    adopt_existing: true\n",
			env: map[string]string{"DNSWEAVER_DNS_ADOPT_EXISTING": "false"}},
		{name: "malformed YAML owner is rejected", instanceID: "-writer", zoneID: "Z123", fileAdopt: "    adopt_existing: false\n", wantError: "DNSWEAVER_INSTANCE_ID"},
		{name: "environment repairs malformed YAML zone and owner", instanceID: "-writer", zoneID: "bad-id",
			env: map[string]string{"DNSWEAVER_DNS_ZONE_ID": "/hostedzone/Z123", "DNSWEAVER_INSTANCE_ID": "writer", "DNSWEAVER_ADOPT_EXISTING": "false"}},
		{name: "invalid environment zone overrides valid YAML", instanceID: "writer", zoneID: "Z123", fileAdopt: "    adopt_existing: false\n", wantError: "DNSWEAVER_DNS_ZONE_ID",
			env: map[string]string{"DNSWEAVER_DNS_ZONE_ID": "bad-id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAllEnv(t)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			path := filepath.Join(t.TempDir(), "route53.yaml")
			body := "platform: none\ninstance_id: " + tc.instanceID + "\nreconciler:\n  adopt_existing: true\n" +
				"providers:\n  - name: dns\n    type: route53\n    target: 192.0.2.53\n    domains: ['example.test']\n" +
				tc.fileAdopt + "    config:\n      zone: example.test.\n      zone_id: " + tc.zoneID + "\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadAtPath(path)

			assertRoute53ConfigError(t, err, tc.wantError)
		})
	}
}

func TestRoute53ChecksYAMLProviderSettings(t *testing.T) {
	for _, tc := range []struct {
		name, fileType, envType, extra, wantField string
	}{
		{"duplicate zone ID", "route53", "", "ZONE_ID: ZPRIVATE", "DNSWEAVER_DNS_ZONE_ID"},
		{"duplicate apex", "route53", "", "ZONE: other.example.test.", "DNSWEAVER_DNS_ZONE"},
		{"environment selects Route 53", "technitium", "route53", "ZoNe_Id: ZPRIVATE", "DNSWEAVER_DNS_ZONE_ID"},
		{"other provider", "technitium", "", "ZONE: other.example.test.", ""},
		{"blank TLS minimum version retains SDK defaults", "route53", "", `tls_min_version: " "`, ""},
		{"invalid TLS minimum version", "route53", "", `tls_min_version: "invalid"`, "DNSWEAVER_DNS_TLS_MIN_VERSION"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Setenv("DNSWEAVER_DNS_TYPE", tc.envType)
			path := filepath.Join(t.TempDir(), "route53.yaml")
			body := "platform: none\ninstance_id: writer\nproviders:\n  - name: dns\n    type: " + tc.fileType +
				"\n    target: 192.0.2.53\n    domains: ['example.test']\n    config:\n      zone: example.test.\n" +
				"      zone_id: ZPUBLIC\n      " + tc.extra + "\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadAtPath(path)

			assertRoute53ConfigError(t, err, tc.wantField)
		})
	}
}

func TestLoadIgnoresDuplicateRoute53SelectorsWhenEnvironmentSelectsProviders(t *testing.T) {
	providerEnv(t, "technitium")
	path := filepath.Join(t.TempDir(), "route53.yaml")
	const body = `platform: none
providers:
  - name: public
    type: route53
    target: 192.0.2.53
    domains: ['example.test']
    config:
      zone: example.test.
      ZONE: other.example.test.
      zone_id: ZPUBLIC
      ZONE_ID: ZPRIVATE
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadAtPath(path)

	if err != nil {
		t.Fatalf("configuration rejected: %v", err)
	}
	if len(cfg.ProviderInstances) != 1 || cfg.ProviderInstances[0].TypeName != "technitium" {
		t.Fatal("expected only the environment-selected Technitium instance")
	}
}

func assertRoute53ConfigError(t *testing.T, err error, wantField string) {
	t.Helper()
	if wantField == "" {
		if err != nil {
			t.Fatalf("configuration rejected: %v", err)
		}
		return
	}
	var validationErr *ValidationError
	if !errors.As(err, &validationErr) || len(validationErr.Errors) != 1 || validationErr.Errors[0].Field != wantField {
		t.Fatalf("got error %v, want one error for %s", err, wantField)
	}
}
