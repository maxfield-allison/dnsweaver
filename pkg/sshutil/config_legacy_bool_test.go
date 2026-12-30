package sshutil

import (
	"strings"
	"testing"
)

func TestConfig_StrictHostKeyCheckingStrictReading(t *testing.T) {
	const variable = "DNSWEAVER_SSH_STRICT_HOST_KEY_CHECKING"
	const invalid = "misplaced-sensitive-value"
	t.Setenv("DNSWEAVER_SSH_HOST", "192.0.2.10")
	t.Setenv("DNSWEAVER_SSH_USER", "fixture-user")
	t.Setenv("DNSWEAVER_SSH_PASSWORD", "fixture-password")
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
				"HOST":                     "192.0.2.10",
				"USER":                     "fixture-user",
				"PASSWORD":                 "fixture-password",
				"STRICT_HOST_KEY_CHECKING": tt.raw,
			}
			envCfg, envErr := LoadConfig("DNSWEAVER_SSH_")
			mapCfg, mapErr := LoadConfigFromMap(mapped)

			if tt.wantErr {
				for _, result := range []struct {
					err error
					key string
				}{{envErr, variable}, {mapErr, "STRICT_HOST_KEY_CHECKING"}} {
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
			if envCfg.StrictHostKeyChecking != tt.want || mapCfg.StrictHostKeyChecking != tt.want {
				t.Errorf("StrictHostKeyChecking: environment = %v, map = %v, want %v", envCfg.StrictHostKeyChecking, mapCfg.StrictHostKeyChecking, tt.want)
			}
		})
	}
}
