package main

import "testing"

// These cases pin how dnsweaver 3.x reads DNSWEAVER_VALIDATE_ONLY: 1, true and
// yes validate and exit; everything else, including on, runs normally.
func TestValidateOnlyFromEnv(t *testing.T) {
	tests := []struct {
		value        string
		want         bool
		wantFindings int
	}{
		{"", false, 0},
		{"1", true, 0},
		{"true", true, 0},
		{"YES", true, 0},
		{"false", false, 0},
		{"on", false, 1},
		{"ture", false, 1},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv("DNSWEAVER_VALIDATE_ONLY", tt.value)

			got, findings := validateOnlyFromEnv()

			if got != tt.want {
				t.Errorf("validateOnlyFromEnv() = %v for %q, want %v", got, tt.value, tt.want)
			}
			if len(findings) != tt.wantFindings {
				t.Errorf("findings = %+v for %q, want %d", findings, tt.value, tt.wantFindings)
			}
		})
	}
}
