package sshutil

import "testing"

// These cases pin how dnsweaver 3.x reads STRICT_HOST_KEY_CHECKING: only "true"
// enables it; yes, on and 1 leave verification off.
func TestLoadConfigFromMap_StrictHostKeyCheckingThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"true", true},
		{"True", true},
		{"1", false},
		{"yes", false},
		{"on", false},
		{"ture", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap(map[string]string{"HOST": "h", "USER": "u", "PASSWORD": "p", "STRICT_HOST_KEY_CHECKING": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.StrictHostKeyChecking != tt.want {
				t.Errorf("StrictHostKeyChecking = %v for %q, want %v", cfg.StrictHostKeyChecking, tt.value, tt.want)
			}
		})
	}
}

func TestLoadConfig_StrictHostKeyCheckingReadsTheEnvironmentLikeTheMap(t *testing.T) {
	t.Setenv("DNSWEAVER_SSH_HOST", "h")
	t.Setenv("DNSWEAVER_SSH_USER", "u")
	t.Setenv("DNSWEAVER_SSH_PASSWORD", "p")
	t.Setenv("DNSWEAVER_SSH_STRICT_HOST_KEY_CHECKING", "yes")

	cfg, err := LoadConfig("DNSWEAVER_SSH_")

	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.StrictHostKeyChecking {
		t.Error("StrictHostKeyChecking = true for \"yes\", want false (the 3.x reading)")
	}
}
