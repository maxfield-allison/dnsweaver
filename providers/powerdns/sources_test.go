package powerdns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

func TestAutoProvisionOpensTheZoneOnlyWhenTheServerListIsLoopback(t *testing.T) {
	const (
		widened     = ""
		leftWider   = "is not limited to loopback"
		leftUnknown = "cannot be read"
	)
	tests := []struct {
		name       string
		serverList string
		// unreadable hides the whole config endpoint; absent hides the setting.
		unreadable bool
		absent     bool
		// left is the reason logged for leaving the zone alone; widened: none.
		left string
	}{
		{name: "the default", serverList: "127.0.0.0/8,::1", left: widened},
		{name: "loopback addresses separated by spaces", serverList: "127.0.0.1 ::1/128", left: widened},
		{name: "a loopback range with a loopback exclusion", serverList: "127.0.0.0/8, !127.0.0.2", left: widened},
		{name: "one network", serverList: "192.0.2.0/24", left: leftWider},
		{name: "loopback and a network", serverList: "127.0.0.0/8,::1,192.0.2.0/24", left: leftWider},
		{name: "any address", serverList: "0.0.0.0/0,::/0", left: leftWider},
		{name: "a range wider than loopback", serverList: "127.0.0.0/4", left: leftWider},
		{name: "a network excluded", serverList: "127.0.0.0/8,!192.0.2.0/24", left: leftWider},
		{name: "only an exclusion", serverList: "!127.0.0.1", left: leftWider},
		{name: "empty", serverList: "", left: leftWider},
		{name: "unparsable", serverList: "127.0.0.0/8,localhost", left: leftWider},
		{name: "unreadable", unreadable: true, left: leftUnknown},
		{name: "not listed by the API", absent: true, left: leftUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			f.allowFrom, f.allowFromHidden = tc.serverList, tc.absent
			if tc.unreadable {
				f.dnsupdateSetting = ""
			}
			var log bytes.Buffer
			p, err := New("test-pdns", f.config(), WithProviderLogger(slog.New(slog.NewTextHandler(&log, nil))))
			if err != nil {
				t.Fatal(err)
			}

			pingErr := p.Ping(context.Background())

			if tc.left == widened {
				if pingErr != nil || !slices.Equal(f.meta[metaAllowUpdateFrom], anySource) {
					t.Fatalf("Ping = %v, zone list = %v; want the zone opened and verified", pingErr, f.meta[metaAllowUpdateFrom])
				}
				return
			}
			if len(f.meta[metaAllowUpdateFrom]) != 0 {
				t.Errorf("zone list = %v, want it left unset", f.meta[metaAllowUpdateFrom])
			}
			if !strings.Contains(log.String(), "level=INFO") || !strings.Contains(log.String(), tc.left) {
				t.Errorf("log does not say at info level why the zone was left alone (%q):\n%s", tc.left, log.String())
			}
			var check *StartupCheckError
			if !errors.As(pingErr, &check) {
				t.Fatalf("Ping = %v, want the refused probe", pingErr)
			}
			for _, want := range []string{metaAllowUpdateFrom, serverAllowUpdateFrom} {
				if !strings.Contains(check.Problem, want) {
					t.Errorf("problem = %q, want it to name %s", check.Problem, want)
				}
			}
			if want := "pdnsutil set-meta example.com ALLOW-DNSUPDATE-FROM <"; !strings.Contains(check.Fix, want) {
				t.Errorf("fix = %q, want the command %q", check.Fix, want)
			}
		})
	}
}

func TestAutoProvisionPassesWhenTheServerListAdmitsThisHost(t *testing.T) {
	f := newFakePDNS(t)
	f.allowFrom, f.serverAdmits = "192.0.2.0/24", true
	p := f.provider(t, f.config())

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if len(f.meta[metaAllowUpdateFrom]) != 0 {
		t.Errorf("zone list = %v, want it left unset", f.meta[metaAllowUpdateFrom])
	}
}

func TestAutoProvisionLeavesAnExistingSourceList(t *testing.T) {
	for _, serverList := range []string{"127.0.0.0/8,::1", "192.0.2.0/24"} {
		t.Run(serverList, func(t *testing.T) {
			f := newFakePDNS(t)
			f.allowFrom = serverList
			f.meta[metaAllowUpdateFrom] = []string{"198.51.100.0/24"}
			p := f.provider(t, f.config())

			if err := p.Ping(context.Background()); err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if want := []string{"198.51.100.0/24"}; !slices.Equal(f.meta[metaAllowUpdateFrom], want) {
				t.Errorf("zone list = %v, want %v", f.meta[metaAllowUpdateFrom], want)
			}
		})
	}
}

// With auto-provisioning off, a zone without a source list never stops the
// instance on its own: the signed probe shows whether the server admits it.
func TestManualKeyWithoutAZoneSourceList(t *testing.T) {
	tests := []struct {
		name        string
		serverList  string
		absent      bool
		admits      bool
		wantProblem string // empty: the check passes
	}{
		{name: "server list admits this host", serverList: "192.0.2.0/24", admits: true},
		{name: "setting hidden and server list admits this host", absent: true, admits: true},
		{name: "server list is loopback only and dnsweaver sends from loopback", serverList: "127.0.0.0/8,::1", admits: true},
		{name: "server list is loopback only", serverList: "127.0.0.0/8,::1", wantProblem: "ALLOW-DNSUPDATE-FROM is not set"},
		{name: "server list does not admit this host", serverList: "192.0.2.0/24", wantProblem: "PowerDNS refused the update signed with key"},
		{name: "setting hidden and update refused", absent: true, wantProblem: "PowerDNS refused the update signed with key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			f.allowFrom, f.allowFromHidden, f.serverAdmits = tc.serverList, tc.absent, tc.admits
			cfg := f.config()
			cfg.DisableAutoProvision = true
			cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.newSecret()
			f.keys[testKeyName] = cfg.TSIGSecret
			f.meta[metaTSIGAllowUpdate] = []string{testKeyName}
			p := f.provider(t, cfg)

			err := p.Ping(context.Background())

			if tc.wantProblem == "" {
				if err != nil {
					t.Fatalf("Ping: %v", err)
				}
				return
			}
			var check *StartupCheckError
			if !errors.As(err, &check) || !strings.Contains(check.Problem, tc.wantProblem) {
				t.Fatalf("Ping = %v, want a problem containing %q", err, tc.wantProblem)
			}
			if !strings.Contains(check.Error(), serverAllowUpdateFrom) {
				t.Errorf("error %q does not name the server-wide setting", check.Error())
			}
		})
	}
}

// A command that admits every address must not be offered where the server-wide
// list already limits the sources.
func TestMissingKeyCommandsKeepAServerWideLimit(t *testing.T) {
	f := newFakePDNS(t)
	f.allowFrom = "192.0.2.0/24"
	cfg := f.config()
	cfg.DisableAutoProvision = true
	cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, f.newSecret()
	p := f.provider(t, cfg)

	err := p.Ping(context.Background())

	var check *StartupCheckError
	if !errors.As(err, &check) || !strings.Contains(check.Fix, metaTSIGAllowUpdate) {
		t.Fatalf("Ping = %v, want the missing key", err)
	}
	if strings.Contains(check.Fix, "0.0.0.0/0") {
		t.Errorf("fix %q would lift the server-wide limit", check.Fix)
	}
}
