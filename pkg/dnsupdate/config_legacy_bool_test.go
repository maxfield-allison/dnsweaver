package dnsupdate

import "testing"

// These cases pin how dnsweaver 3.x reads USE_TCP: only "true" and "1" select
// TCP; yes and on stay on UDP.
func TestLoadConfigFromMap_UseTCPThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"true", true},
		{"1", true},
		{"yes", false},
		{"ture", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap(map[string]string{"SERVER": "ns.example.com:53", "ZONE": "example.com.", "USE_TCP": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.UseTCP != tt.want {
				t.Errorf("UseTCP = %v for %q, want %v", cfg.UseTCP, tt.value, tt.want)
			}
		})
	}
}

func TestLoadConfig_UseTCPReadsTheEnvironmentLikeTheMap(t *testing.T) {
	t.Setenv("DNSWEAVER_DU_SERVER", "ns.example.com:53")
	t.Setenv("DNSWEAVER_DU_ZONE", "example.com.")
	t.Setenv("DNSWEAVER_DU_USE_TCP", "yes")

	cfg, err := LoadConfig("DNSWEAVER_DU_")

	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.UseTCP {
		t.Error("UseTCP = true for \"yes\", want false (the 3.x reading)")
	}
}
