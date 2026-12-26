package ownedfile

import (
	"errors"
	"strings"
	"testing"
)

func TestOwnerNamesTheInstanceOrTheDefault(t *testing.T) {
	for _, tc := range []struct{ id, want string }{
		{"prod-01", "prod-01"},
		{"  prod-01 ", "prod-01"},
		{"", DefaultOwner},
		{"   ", DefaultOwner},
	} {
		if got := Owner(tc.id); got != tc.want {
			t.Errorf("Owner(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestInspectDecidesOwnershipFromTheFirstLineOnly(t *testing.T) {
	for _, tc := range []struct {
		name      string
		content   string
		prefix    string
		want      Status
		wantOwner string
	}{
		{"an empty file is absent", "", "#", Absent, ""},
		{"blank lines are absent", "\n\n", "#", Absent, ""},
		{"our header", "# dnsweaver-owner=v1 instance=prod-01\naddress=/a.test/192.0.2.1\n", "#", Ours, "prod-01"},
		{"our header with CRLF endings", "# dnsweaver-owner=v1 instance=prod-01\r\naddress=/a.test/192.0.2.1\r\n", "#", Ours, "prod-01"},
		{"another instance's header", "# dnsweaver-owner=v1 instance=other\n", "#", Foreign, "other"},
		{"a 3.x header names no instance", "# Managed by dnsweaver - DO NOT EDIT MANUALLY\n# more\n", "#", Unmarked, ""},
		{"no header at all", "address=/a.test/192.0.2.1\n", "#", Unmarked, ""},
		{"the header is not on the first line", "# note\n# dnsweaver-owner=v1 instance=prod-01\n", "#", Unmarked, ""},
		{"the instance name was removed", "# dnsweaver-owner=v1 instance=\n", "#", Unmarked, ""},
		{"extra words after the name are an edit", "# dnsweaver-owner=v1 instance=prod-01 and more\n", "#", Unmarked, ""},
		{"another version is an edit", "# dnsweaver-owner=v2 instance=prod-01\n", "#", Unmarked, ""},
		{"a different comment marker is not ours", "! dnsweaver-owner=v1 instance=prod-01\n", "#", Unmarked, ""},
		{"filter list marker", "! dnsweaver-owner=v1 instance=prod-01\n", "!", Ours, "prod-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Inspect([]byte(tc.content), tc.prefix, "prod-01")
			if got.Status != tc.want || got.Owner != tc.wantOwner {
				t.Errorf("Inspect = %+v, want status %d owner %q", got, tc.want, tc.wantOwner)
			}
		})
	}
}

func TestHeaderLineIsWhatInspectRecognizes(t *testing.T) {
	line := HeaderLine("#", "prod-01")
	if line != "# dnsweaver-owner=v1 instance=prod-01" {
		t.Errorf("HeaderLine = %q", line)
	}
	if got := Inspect([]byte(line+"\n"), "#", "prod-01"); got.Status != Ours {
		t.Errorf("Inspect(HeaderLine) = %+v, want ours", got)
	}
}

func TestCheckRefusesEveryFileThatIsNotOursAndSaysWhy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		inspection Inspection
		wantErr    bool
		wantText   string
	}{
		{"absent", Inspection{Status: Absent}, false, ""},
		{"ours", Inspection{Status: Ours, Owner: "prod-01"}, false, ""},
		{"foreign", Inspection{Status: Foreign, Owner: "other"}, true, `names instance "other"`},
		{"unmarked", Inspection{Status: Unmarked}, true, "not a dnsweaver owner header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.inspection.Check("/etc/dnsmasq.d/x.conf", "prod-01")
			if (err != nil) != tc.wantErr {
				t.Fatalf("Check error = %v, want error %t", err, tc.wantErr)
			}
			if err == nil {
				return
			}
			if !errors.Is(err, ErrNotOwned) || !strings.Contains(err.Error(), tc.wantText) || !strings.Contains(err.Error(), "/etc/dnsmasq.d/x.conf") {
				t.Errorf("error = %v, want ErrNotOwned naming the file and %q", err, tc.wantText)
			}
		})
	}
}

func TestOwnerFromLine(t *testing.T) {
	for _, tc := range []struct {
		line  string
		owner string
		ok    bool
	}{
		{"# dnsweaver-owner=v1 instance=prod-01", "prod-01", true},
		{"  # dnsweaver-owner=v1 instance=prod-01  ", "prod-01", true},
		{"# dnsweaver-owner=v1 instance=a b", "", false},
		{"# dnsweaver-owner=v1 instance=", "", false},
		{"# dnsweaver-owner=v2 instance=prod-01", "", false},
		{"! dnsweaver-owner=v1 instance=prod-01", "", false},
		{"# some other comment", "", false},
	} {
		owner, ok := OwnerFromLine(tc.line, "#")
		if owner != tc.owner || ok != tc.ok {
			t.Errorf("OwnerFromLine(%q) = (%q, %t), want (%q, %t)", tc.line, owner, ok, tc.owner, tc.ok)
		}
	}
}
