package dnsmasq

import "testing"

// These cases pin how dnsweaver 3.x reads SSH_STRICT_HOST_KEY_CHECKING: only
// "true" and "false" are recognized, and anything else keeps verification on.
func TestLoadConfigFromMap_StrictHostKeyThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", true},
		{"true", true},
		{"false", false},
		{" False ", false},
		{"no", true},
		{"off", true},
		{"0", true},
		{"flase", true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap("dm", map[string]string{"SSH_STRICT_HOST_KEY_CHECKING": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.SSHStrictHostKey != tt.want {
				t.Errorf("SSHStrictHostKey = %v for %q, want %v", cfg.SSHStrictHostKey, tt.value, tt.want)
			}
		})
	}
}

func TestLoadConfig_StrictHostKeyReadsTheEnvironmentLikeTheMap(t *testing.T) {
	t.Setenv("DNSWEAVER_DM_SSH_STRICT_HOST_KEY_CHECKING", "no")

	cfg, err := LoadConfig("dm")

	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if !cfg.SSHStrictHostKey {
		t.Error("SSHStrictHostKey = false for \"no\", want true (the 3.x reading keeps verification on)")
	}
}
