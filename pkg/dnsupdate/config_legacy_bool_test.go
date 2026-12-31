package dnsupdate

import (
	"strings"
	"testing"
)

func TestConfig_UseTCPStrictReading(t *testing.T) {
	const variable = "DNSWEAVER_DU_USE_TCP"
	const invalid = "misplaced-sensitive-value"
	t.Setenv("DNSWEAVER_DU_SERVER", "192.0.2.53:53")
	t.Setenv("DNSWEAVER_DU_ZONE", "example.test.")
	for _, tt := range []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{"", false, false},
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
				"SERVER":  "192.0.2.53:53",
				"ZONE":    "example.test.",
				"USE_TCP": tt.raw,
			}
			envCfg, envErr := LoadConfig("DNSWEAVER_DU_")
			mapCfg, mapErr := LoadConfigFromMap(mapped)

			if tt.wantErr {
				for _, result := range []struct {
					err error
					key string
				}{{envErr, variable}, {mapErr, "USE_TCP"}} {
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
			if envCfg.UseTCP != tt.want || mapCfg.UseTCP != tt.want {
				t.Errorf("UseTCP: environment = %v, map = %v, want %v", envCfg.UseTCP, mapCfg.UseTCP, tt.want)
			}
		})
	}
}
