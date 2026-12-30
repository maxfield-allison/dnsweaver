package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/config"
)

func TestCheckProvidersValidatesEffectiveTTL(t *testing.T) {
	t.Setenv("DNSWEAVER_PLATFORM", "none")
	t.Setenv("DNSWEAVER_PROVIDERS", "")
	for key, value := range map[string]string{
		"ZONE": "example.test", "ZONE_ID": "fixture-zone", "TOKEN": "fixture-token",
		"APPLICATION_KEY": "fixture-app", "APPLICATION_SECRET": "fixture-secret", "CONSUMER_KEY": "fixture-consumer",
		"TARGET": "192.0.2.1", "DOMAINS": "example.test",
	} {
		t.Setenv("DNSWEAVER_TTLTEST_"+key, value)
	}

	for _, tt := range []struct {
		name, kind, envTTL, defaultTTL, proxied string
		fileTTL, wantTTL                        int
		file, wantError                         bool
	}{
		{name: "OVH rejects explicit 59", kind: "ovh", envTTL: "59", wantError: true},
		{name: "OVH rejects inherited 1", kind: "ovh", defaultTTL: "1", wantError: true},
		{name: "OVH accepts explicit 60", kind: "ovh", envTTL: "60", wantTTL: 60},
		{name: "OVH accepts default without explicit TTL", kind: "ovh", wantTTL: 300},
		{name: "OVH file zero inherits with backend zone default allowed", kind: "ovh", file: true, defaultTTL: "120", wantTTL: 120},
		{name: "Cloudflare rejects proxied 2", kind: "cloudflare", envTTL: "2", proxied: "true", wantError: true},
		{name: "Cloudflare rejects unproxied YAML 59", kind: "cloudflare", file: true, fileTTL: 59, proxied: "false", wantError: true},
		{name: "Cloudflare rejects inherited 59", kind: "cloudflare", defaultTTL: "59", wantError: true},
		{name: "Cloudflare accepts automatic 1 from YAML", kind: "cloudflare", file: true, fileTTL: 1, wantTTL: 1},
		{name: "Cloudflare accepts inherited automatic 1", kind: "cloudflare", defaultTTL: "1", wantTTL: 1},
		{name: "Cloudflare accepts 60 overriding YAML 59", kind: "cloudflare", file: true, fileTTL: 59, envTTL: "60", wantTTL: 60},
		{name: "Cloudflare accepts default without explicit TTL", kind: "cloudflare", wantTTL: 300},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DNSWEAVER_TTLTEST_TTL", tt.envTTL)
			t.Setenv("DNSWEAVER_DEFAULT_TTL", tt.defaultTTL)
			t.Setenv("DNSWEAVER_TTLTEST_PROXIED", tt.proxied)
			t.Setenv("DNSWEAVER_INSTANCES", "ttltest")
			t.Setenv("DNSWEAVER_TTLTEST_TYPE", tt.kind)
			var configPath string
			if tt.file {
				t.Setenv("DNSWEAVER_INSTANCES", "")
				t.Setenv("DNSWEAVER_TTLTEST_TYPE", "")
				configPath = filepath.Join(t.TempDir(), "dnsweaver.yaml")
				contents := fmt.Sprintf("providers:\n  - name: ttltest\n    type: %s\n    ttl: %d\n    config:\n      ttl: '0'\n", tt.kind, tt.fileTTL)
				if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			cfg, err := config.LoadAtPath(configPath)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			err = checkProviders(cfg)
			if tt.wantError {
				if err == nil || !strings.Contains(err.Error(), "TTL must be at least 60 seconds") || !strings.Contains(err.Error(), "providers[ttltest]") {
					t.Fatalf("checkProviders returned %v, want instance TTL minimum error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("checkProviders rejected valid TTL: %v", err)
			}
			if got := cfg.ProviderInstances[0].TTL; got != tt.wantTTL {
				t.Fatalf("effective TTL = %d, want %d", got, tt.wantTTL)
			}
		})
	}
}
