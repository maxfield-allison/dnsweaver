package cloudflare

import (
	"strings"
	"testing"
)

func TestConfig_ProxiedStrictReading(t *testing.T) {
	const variable = "DNSWEAVER_CF_PROXIED"
	const invalid = "misplaced-sensitive-value"
	t.Setenv("DNSWEAVER_CF_TOKEN", "fixture-token")
	t.Setenv("DNSWEAVER_CF_ZONE_ID", "fixture-zone")
	for _, tt := range []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{"", true, false},
		{"true", true, false},
		{"  TrUE ", true, false},
		{"1", true, false},
		{"yes", true, false},
		{" On ", true, false},
		{"false", false, false},
		{"0", false, false},
		{"no", false, false},
		{" Off ", false, false},
		{invalid, false, true},
	} {
		t.Run(tt.raw, func(t *testing.T) {
			t.Setenv(variable, tt.raw)
			mapped := map[string]string{
				"TOKEN":   "fixture-token",
				"ZONE_ID": "fixture-zone",
				"PROXIED": tt.raw,
			}
			envCfg, envErr := LoadConfig("cf")
			mapCfg, mapErr := LoadConfigFromMap("cf", mapped)

			if tt.wantErr {
				for _, result := range []struct {
					err error
					key string
				}{{envErr, variable}, {mapErr, "PROXIED"}} {
					if result.err == nil || !strings.Contains(result.err.Error(), result.key+": invalid boolean") ||
						strings.Contains(result.err.Error(), invalid) {
						t.Errorf("expected redacted boolean error for %s", result.key)
					}
				}
				return
			}
			if envErr != nil || mapErr != nil {
				t.Fatalf("loader errors: environment = %v, map = %v", envErr, mapErr)
			}
			if envCfg.Proxied != tt.want || mapCfg.Proxied != tt.want {
				t.Errorf("Proxied: environment = %v, map = %v, want %v", envCfg.Proxied, mapCfg.Proxied, tt.want)
			}
		})
	}
}

func TestNewFromMap_RedactsInvalidProxiedValue(t *testing.T) {
	const invalid = "misplaced-sensitive-value"
	_, err := NewFromMap("fixture", map[string]string{"TOKEN": "fixture-token", "ZONE_ID": "fixture-zone", "PROXIED": invalid})
	if err == nil || !strings.Contains(err.Error(), "PROXIED: invalid boolean") || strings.Contains(err.Error(), invalid) {
		t.Fatal("expected a redacted invalid PROXIED error")
	}
}
