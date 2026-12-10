package technitium

import "testing"

// These cases pin how dnsweaver 3.x reads AUTO_HTTPS_RECORDS: only "true" and
// "1" are true, and every other spelling reads as false. 4.0 will read yes and
// on as true; the startup warning tells operators before that happens.
func TestLoadConfigFromMap_AutoHTTPSRecordsThreeXReading(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", true},
		{"true", true},
		{"TRUE", true},
		{"1", true},
		{"yes", false},
		{"on", false},
		{"false", false},
		{"0", false},
		{"ture", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := LoadConfigFromMap("tech", map[string]string{"URL": "http://dns.example.com:5380", "TOKEN": "t", "ZONE": "example.com", "AUTO_HTTPS_RECORDS": tt.value})
			if err != nil {
				t.Fatalf("LoadConfigFromMap() error = %v", err)
			}
			if cfg.AutoHTTPSRecords != tt.want {
				t.Errorf("AutoHTTPSRecords = %v for %q, want %v", cfg.AutoHTTPSRecords, tt.value, tt.want)
			}
		})
	}
}

func TestLoadConfig_AutoHTTPSRecordsReadsTheEnvironmentLikeTheMap(t *testing.T) {
	t.Setenv("DNSWEAVER_TECH_URL", "http://dns.example.com:5380")
	t.Setenv("DNSWEAVER_TECH_TOKEN", "t")
	t.Setenv("DNSWEAVER_TECH_ZONE", "example.com")
	t.Setenv("DNSWEAVER_TECH_AUTO_HTTPS_RECORDS", "yes")

	cfg, err := LoadConfig("tech")

	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.AutoHTTPSRecords {
		t.Error("AutoHTTPSRecords = true for \"yes\", want false (the 3.x reading)")
	}
}
