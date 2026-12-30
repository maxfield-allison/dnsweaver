package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestLoadRequireSelection(t *testing.T) {
	const instance = "public-test"
	const envKey = "DNSWEAVER_PUBLIC_TEST_REQUIRE_SELECTION"
	const yamlField = "providers[public-test].require_selection"
	const invalid = "invalid-fixture-value"
	const contents = `providers:
  - name: public-test
    type: webhook
    target: 192.0.2.1
    domains: ["*.example.test"]
    config:
      url: https://webhook.example.test
`

	t.Setenv("DNSWEAVER_CONFIG", "")
	t.Setenv("DNSWEAVER_INSTANCES", "")
	t.Setenv("DNSWEAVER_PROVIDERS", "")
	t.Setenv("REQUIRE_SELECTION_TEST_VALUE", "off")
	t.Setenv(envKey, "")
	if err := os.Unsetenv(envKey); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name    string
		envOnly bool
		env     *string
		yaml    string
		want    bool
		field   string
	}{
		{name: "default in environment", envOnly: true},
		{name: "enabled in environment", envOnly: true, env: new(" YES "), want: true},
		{name: "explicit false in environment", envOnly: true, env: new("0")},
		{name: "empty in environment", envOnly: true, env: new(""), field: envKey},
		{name: "malformed in environment", envOnly: true, env: new(invalid), field: envKey},
		{name: "default in file"},
		{name: "enabled in file", yaml: "    require_selection: true\n", want: true},
		{name: "enabled with an alias", yaml: "    require_selection: *gate\n", want: true},
		{name: "interpolated false in file", yaml: "    require_selection: ${REQUIRE_SELECTION_TEST_VALUE}\n"},
		{name: "empty string in file", yaml: "    require_selection: ''\n", field: yamlField},
		{name: "empty YAML value", yaml: "    require_selection:\n", field: yamlField},
		{name: "explicit null in file", yaml: "    require_selection: null\n", field: yamlField},
		{name: "sequence in file", yaml: "    require_selection: [true]\n", field: yamlField},
		{name: "mapping in file", yaml: "    require_selection: {value: true}\n", field: yamlField},
		{name: "malformed in file", yaml: "    require_selection: " + invalid + "\n", field: yamlField},
		{name: "misplaced in file", yaml: "      require_selection: true\n", field: "providers[public-test].config.require_selection"},
		{name: "environment disables file gate", yaml: "    require_selection: true\n", env: new("false")},
		{name: "environment enables file gate", yaml: "    require_selection: false\n", env: new("true"), want: true},
		{name: "valid override replaces malformed file value", yaml: "    require_selection: " + invalid + "\n", env: new("true"), want: true},
		{name: "empty override rejects valid file value", yaml: "    require_selection: true\n", env: new(""), field: envKey},
		{name: "bad override rejects valid file value", yaml: "    require_selection: true\n", env: new(invalid), field: envKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envOnly {
				t.Setenv("DNSWEAVER_INSTANCES", instance)
				t.Setenv("DNSWEAVER_PUBLIC_TEST_TYPE", "webhook")
				t.Setenv("DNSWEAVER_PUBLIC_TEST_TARGET", "192.0.2.1")
				t.Setenv("DNSWEAVER_PUBLIC_TEST_DOMAINS", "*.example.test")
				t.Setenv("DNSWEAVER_PUBLIC_TEST_URL", "https://webhook.example.test")
			} else {
				path := filepath.Join(t.TempDir(), "dnsweaver.yml")
				if err := os.WriteFile(path, []byte("fixture_gate: &gate true\n"+contents+tt.yaml), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("DNSWEAVER_CONFIG", path)
			}
			if tt.env != nil {
				t.Setenv(envKey, *tt.env)
			}

			cfg, err := Load()
			if tt.field != "" {
				if cfg != nil {
					t.Fatal("configuration loaded with invalid require_selection")
				}
				var invalidConfig *ValidationError
				if !errors.As(err, &invalidConfig) || len(invalidConfig.Errors) != 1 || invalidConfig.Errors[0].Field != tt.field {
					t.Fatalf("Load() error = %v, want failure naming %s", err, tt.field)
				}
				if strings.Contains(err.Error(), invalid) {
					t.Fatal("error disclosed the raw invalid value")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			registry := provider.NewRegistry(nil)
			registry.RegisterFactory("webhook", webhook.Factory())
			if err := registry.CreateInstance(cfg.ProviderInstances[0].ToProviderConfig()); err != nil {
				t.Fatal(err)
			}
			got, ok := registry.Get(instance)
			if !ok || got.RequireSelection != tt.want {
				t.Errorf("provider %q missing or RequireSelection differs from %t", instance, tt.want)
			}
		})
	}
}
