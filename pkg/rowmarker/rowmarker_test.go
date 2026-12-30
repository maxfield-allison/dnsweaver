package rowmarker

import "testing"

func TestDescription(t *testing.T) {
	if got, want := Description("edge-1", "opns-fw"), "dnsweaver:v2|edge-1|opns-fw"; got != want {
		t.Errorf("Description = %q, want %q", got, want)
	}
	if got, want := Legacy("opns-fw"), "dnsweaver:opns-fw"; got != want {
		t.Errorf("Legacy = %q, want %q", got, want)
	}
}

func TestIsDnsweaver(t *testing.T) {
	cases := map[string]bool{
		"dnsweaver:foo":              true,
		"  dnsweaver:foo":            true,
		"dnsweaver:foo | edited":     true,
		"dnsweaver:v2|edge|foo":      true,
		"manual entry":               false,
		"":                           false,
		"legacy dnsweaver placement": false,
	}
	for input, want := range cases {
		if got := IsDnsweaver(input); got != want {
			t.Errorf("IsDnsweaver(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestOwned(t *testing.T) {
	const nbsp = "\xc2\xa0" // U+00A0 as UTF-8: Unicode white space that is not ASCII
	cases := []struct {
		desc, owner, name string
		want              bool
	}{
		{"dnsweaver:v2|edge|opns", "edge", "opns", true},
		{"dnsweaver:opns", "edge", "opns", true},
		{"dnsweaver:v2|other|opns", "edge", "opns", false},
		{"dnsweaver:v2|edge|other", "edge", "opns", false},
		{"dnsweaver:v2|edge|opns | note", "edge", "opns", false},
		{"dnsweaver:opns | manual note", "edge", "opns", false},
		{"dnsweaver:opns\ncomment", "edge", "opns", false},
		{"dnsweaver:opns\tcomment", "edge", "opns", false},
		{"dnsweaver:opns west", "edge", "opns", false},
		{"dnsweaver:opns|west", "edge", "opns", false},
		{"dnsweaver:opns west", "edge", "opns west", false},
		{"dnsweaver:opns|west", "edge", "opns|west", false},
		{"dnsweaver:opns" + nbsp + "west", "edge", "opns" + nbsp + "west", false},
		{"dnsweaver:opns ", "edge", "opns", false},
		{"dnsweaver:", "edge", "", false},
		{"dnsweaver:opns-other", "edge", "opns", false},
		{"dnsweaver:other", "edge", "opns", false},
		{"manual", "edge", "opns", false},
		{"", "edge", "opns", false},
	}
	for _, tc := range cases {
		if got := Owned(tc.desc, tc.owner, tc.name); got != tc.want {
			t.Errorf("Owned(%q, %q, %q) = %v, want %v", tc.desc, tc.owner, tc.name, got, tc.want)
		}
	}
}

// A 4 marker never reads as a 3.x marker for any name a provider can have,
// because such a name has no '|'.
func TestV2MarkerIsNeverALegacyMarker(t *testing.T) {
	for _, name := range []string{"v2", "v2-edge", "edge"} {
		if IsLegacy(Description("edge", "x"), name) {
			t.Errorf("a 4 marker read as the 3.x marker for %q", name)
		}
	}
	if !IsLegacy("dnsweaver:opns", "opns") || IsLegacy(Description("edge", "opns"), "opns") {
		t.Error("IsLegacy must accept only the exact 3.x marker")
	}
}
