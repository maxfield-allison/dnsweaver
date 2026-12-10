package rfc2136

import "testing"

// These cases pin how dnsweaver 3.x reads USE_TCP: only "true" and "1" select
// TCP, and every other spelling, including yes and on, stays on UDP.
func TestLoadConfigFromMap_UseTCPThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"true", true},
		{"TRUE", true},
		{"1", true},
		{"yes", false},
		{"On", false},
		{"false", false},
		{"ture", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap("rfc", map[string]string{"SERVER": "ns.example.com:53", "ZONE": "example.com.", "USE_TCP": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.UseTCP != tt.want {
				t.Errorf("UseTCP = %v for %q, want %v", cfg.UseTCP, tt.value, tt.want)
			}
		})
	}
}
