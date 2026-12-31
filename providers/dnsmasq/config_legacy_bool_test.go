package dnsmasq

import (
	"strings"
	"testing"
)

func TestConfig_SSHStrictHostKeyStrictReading(t *testing.T) {
	const variable = "DNSWEAVER_DM_SSH_STRICT_HOST_KEY_CHECKING"
	const invalid = "misplaced-sensitive-value"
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
				"SSH_STRICT_HOST_KEY_CHECKING": tt.raw,
			}
			envCfg, envErr := LoadConfig("dm")
			mapCfg, mapErr := LoadConfigFromMap("dm", mapped)

			if tt.wantErr {
				for _, result := range []struct {
					err error
					key string
				}{{envErr, variable}, {mapErr, "SSH_STRICT_HOST_KEY_CHECKING"}} {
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
			if envCfg.SSHStrictHostKey != tt.want || mapCfg.SSHStrictHostKey != tt.want {
				t.Errorf("SSHStrictHostKey: environment = %v, map = %v, want %v", envCfg.SSHStrictHostKey, mapCfg.SSHStrictHostKey, tt.want)
			}
		})
	}
}
