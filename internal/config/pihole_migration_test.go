package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_PiHoleAPISelectionFromYAMLAndEnvironment(t *testing.T) {
	const yaml = `platform: none
providers:
  - name: healthy
    type: technitium
    target: 192.0.2.1
    domains: ['healthy.example.test']
  - name: old-pihole
    type: pihole
    target: 192.0.2.2
    domains: ['pihole.example.test']
    config:
      access_mode: %s
      mode: %s
      api_version: v5
`
	for _, tt := range []struct {
		name, accessMode, legacyMode, envVersion, envMode, wantField string
	}{
		{name: "explicit v5 blocks config with a healthy provider", accessMode: "api", legacyMode: "file", wantField: "providers[old-pihole].config.api_version"},
		{name: "environment forces legacy selection", accessMode: "api", envVersion: " V5 ", wantField: "DNSWEAVER_OLD_PIHOLE_API_VERSION"},
		{name: "environment v6 overrides v5", accessMode: "api", envVersion: "v6"},
		{name: "environment auto overrides v5", accessMode: "api", envVersion: "auto"},
		{name: "file mode ignores API version", accessMode: "file", legacyMode: "api"},
		{name: "legacy file mode ignores API version", legacyMode: "file"},
		{name: "environment API mode overrides file mode", accessMode: "file", envMode: "api", wantField: "providers[old-pihole].config.api_version"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, fmt.Appendf(nil, yaml, tt.accessMode, tt.legacyMode), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			t.Setenv("DNSWEAVER_OLD_PIHOLE_API_VERSION", tt.envVersion)
			t.Setenv("DNSWEAVER_OLD_PIHOLE_ACCESS_MODE", tt.envMode)

			cfg, err := Load()

			if tt.wantField != "" {
				if cfg != nil || err == nil || !strings.Contains(err.Error(), tt.wantField+": dnsweaver 4.0 removed Pi-hole v5 API mode") {
					t.Fatalf("Load() error = %v, want v5 removal error naming %s", err, tt.wantField)
				}
				return
			}
			if err != nil || len(cfg.ProviderInstances) != 2 {
				t.Fatalf("Load() error = %v, want both configured providers", err)
			}
		})
	}
}

func TestLoad_PiHoleUpgradeSettingsYAMLAndEnvironment(t *testing.T) {
	const yaml = `platform: none
providers:
  - name: migration
    type: pihole
    target: 192.0.2.1
    domains: ['*.example.com']
    config:
      api_version: v6
      state_dir: /yaml-state
      upgrade_dns_address: '127.0.0.1:5353'
      upgrade_writers_paused: true
`
	for _, tt := range []struct {
		name, paused, stateDir, address, wantErr string
	}{
		{name: "YAML", paused: "true", stateDir: "/yaml-state", address: "127.0.0.1:5353"},
		{name: "environment overrides YAML", paused: "false", stateDir: "/env-state", address: "[::1]:5354"},
		{name: "numeric boolean accepted", paused: "1", stateDir: "/yaml-state", address: "127.0.0.1:5353"},
		{name: "invalid boolean rejected", paused: "broken", wantErr: "UPGRADE_WRITERS_PAUSED: invalid boolean"},
		{name: "resolver port required", paused: "true", address: "127.0.0.1", wantErr: "UPGRADE_DNS_ADDRESS must be a serving resolver host:port"},
		{name: "resolver host must be valid", paused: "true", address: "pihole/path:53", wantErr: "UPGRADE_DNS_ADDRESS must be a serving resolver host:port"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearAllEnv(t)
			t.Cleanup(func() { clearAllEnv(t) })
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DNSWEAVER_CONFIG", path)
			if tt.name != "YAML" {
				t.Setenv("DNSWEAVER_MIGRATION_UPGRADE_WRITERS_PAUSED", tt.paused)
				if tt.stateDir != "" {
					t.Setenv("DNSWEAVER_MIGRATION_STATE_DIR", tt.stateDir)
				}
				if tt.address != "" {
					t.Setenv("DNSWEAVER_MIGRATION_UPGRADE_DNS_ADDRESS", tt.address)
				}
			}

			cfg, err := Load()

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || len(cfg.ProviderInstances) != 1 {
				t.Fatalf("Load() = %v, want one configured provider", err)
			}
			fields := cfg.ProviderInstances[0].ProviderConfig
			if fields["STATE_DIR"] != tt.stateDir || fields["UPGRADE_DNS_ADDRESS"] != tt.address || fields["UPGRADE_WRITERS_PAUSED"] != tt.paused {
				t.Fatalf("upgrade config = %v", fields)
			}
		})
	}
}
