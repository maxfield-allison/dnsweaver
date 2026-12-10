package cloudflare

import "testing"

// These cases pin how dnsweaver 3.x reads PROXIED: true, 1, yes and on are
// true, and everything else, including a typo, is false.
func TestLoadConfigFromMap_ProxiedThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", true},
		{"true", true},
		{"yes", true},
		{"ON", true},
		{"1", true},
		{"false", false},
		{"NO", false},
		{"off", false},
		{"ture", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap("cf", map[string]string{"TOKEN": "t", "ZONE_ID": "z", "PROXIED": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.Proxied != tt.want {
				t.Errorf("Proxied = %v for %q, want %v", cfg.Proxied, tt.value, tt.want)
			}
		})
	}
}

func TestLoadConfig_ProxiedReadsTheEnvironmentLikeTheMap(t *testing.T) {
	t.Setenv("DNSWEAVER_CF_TOKEN", "t")
	t.Setenv("DNSWEAVER_CF_ZONE_ID", "z")
	t.Setenv("DNSWEAVER_CF_PROXIED", "fasle")

	cfg, err := LoadConfig("cf")

	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.Proxied {
		t.Error("Proxied = true for a typo, want false (the 3.x reading)")
	}
}
