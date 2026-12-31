package technitium

import (
	"strings"
	"testing"
)

func TestConfig_AutoHTTPSRecordsStrictReading(t *testing.T) {
	const variable = "DNSWEAVER_TECH_AUTO_HTTPS_RECORDS"
	const invalid = "misplaced-sensitive-value"
	t.Setenv("DNSWEAVER_TECH_URL", "http://127.0.0.1:1")
	t.Setenv("DNSWEAVER_TECH_TOKEN", "fixture-token")
	t.Setenv("DNSWEAVER_TECH_ZONE", "example.test")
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
				"URL":                "http://127.0.0.1:1",
				"TOKEN":              "fixture-token",
				"ZONE":               "example.test",
				"AUTO_HTTPS_RECORDS": tt.raw,
			}
			envCfg, envErr := LoadConfig("tech")
			mapCfg, mapErr := LoadConfigFromMap("tech", mapped)

			if tt.wantErr {
				for _, result := range []struct {
					err error
					key string
				}{{envErr, variable}, {mapErr, "AUTO_HTTPS_RECORDS"}} {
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
			if envCfg.AutoHTTPSRecords != tt.want || mapCfg.AutoHTTPSRecords != tt.want {
				t.Errorf("AutoHTTPSRecords: environment = %v, map = %v, want %v", envCfg.AutoHTTPSRecords, mapCfg.AutoHTTPSRecords, tt.want)
			}
		})
	}
}
