package envbool

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantValue bool
		wantOK    bool
	}{
		{"true", "true", true, true},
		{"upper case true", "TRUE", true, true},
		{"one", "1", true, true},
		{"yes", "yes", true, true},
		{"mixed case on", "On", true, true},
		{"padded true", "  true\n", true, true},
		{"false", "false", false, true},
		{"upper case false", "FALSE", false, true},
		{"zero", "0", false, true},
		{"no", "no", false, true},
		{"off", "off", false, true},
		{"empty is not recognized", "", false, false},
		{"whitespace is not recognized", "  ", false, false},
		{"transposed letters", "ture", false, false},
		{"truncated word", "fals", false, false},
		{"number other than 0 or 1", "2", false, false},
		{"y alone", "y", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, ok := Parse(tt.input)
			if value != tt.wantValue || ok != tt.wantOK {
				t.Errorf("Parse(%q) = (%v, %v), want (%v, %v)", tt.input, value, ok, tt.wantValue, tt.wantOK)
			}
		})
	}
}

func TestSetting(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		def     bool
		want    bool
		wantErr bool
	}{
		{"empty keeps a true default", "", true, true, false},
		{"empty keeps a false default", "", false, false, false},
		{"explicit false overrides a true default", "false", true, false, false},
		{"explicit true overrides a false default", "TRUE", false, true, false},
		{"typo is an error and keeps the default", "ture", false, false, true},
		{"typo keeps a true default", "fasle", true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Setting("DNSWEAVER_X", tt.value, tt.def)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Setting(%q) error = %v, wantErr %v", tt.value, err, tt.wantErr)
			}
			if tt.wantErr && !errors.Is(err, ErrInvalid) {
				t.Errorf("Setting(%q) error = %v, want it to wrap ErrInvalid", tt.value, err)
			}
			if got != tt.want {
				t.Errorf("Setting(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}
