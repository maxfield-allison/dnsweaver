package settings

import (
	"errors"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/envbool"
)

func TestRead_ThreeXReadingPerSetting(t *testing.T) {
	// Expected values are what dnsweaver 3.6 does with each spelling; they are
	// written out by hand, not computed from the catalog.
	tests := []struct {
		name    string
		spec    *Spec
		raw     string
		current bool
		want    bool
		wantErr bool
	}{
		{"global yes", DryRun, "yes", false, true, false},
		{"global ON", DryRun, "ON", false, true, false},
		{"global typo keeps default", DryRun, "ture", false, false, false},
		{"global typo keeps file value", DryRun, "ture", true, true, false},
		{"global padded", DryRun, " true ", false, true, false},
		{"global empty keeps current", CleanupOrphans, "", true, true, false},

		{"technitium true", AutoHTTPSRecords, "true", false, true, false},
		{"technitium TRUE", AutoHTTPSRecords, "TRUE", false, true, false},
		{"technitium 1", AutoHTTPSRecords, "1", false, true, false},
		{"technitium yes reads false", AutoHTTPSRecords, "yes", true, false, false},
		{"technitium on reads false", AutoHTTPSRecords, "on", true, false, false},
		{"technitium padded true reads false", AutoHTTPSRecords, "true ", true, false, false},

		{"rfc2136 yes reads false", UseTCP, "yes", false, false, false},
		{"rfc2136 1", UseTCP, "1", false, true, false},

		{"dnsmasq false", SSHStrictHostKeyChecking, "false", true, false, false},
		{"dnsmasq no keeps default", SSHStrictHostKeyChecking, "no", true, true, false},
		{"dnsmasq off keeps default", SSHStrictHostKeyChecking, "off", true, true, false},
		{"dnsmasq 0 keeps default", SSHStrictHostKeyChecking, "0", true, true, false},
		{"dnsmasq padded false", SSHStrictHostKeyChecking, " False ", true, false, false},

		{"cloudflare yes", Proxied, "yes", false, true, false},
		{"cloudflare no", Proxied, "no", true, false, false},
		{"cloudflare typo reads false", Proxied, "ture", true, false, false},

		{"validate only on reads false", ValidateOnly, "on", false, false, false},
		{"validate only yes", ValidateOnly, "yes", false, true, false},
		{"validate only padded reads false", ValidateOnly, " true", false, false, false},

		{"library ssh yes reads false", LibrarySSHStrictHostKeyChecking, "yes", false, false, false},
		{"library ssh true", LibrarySSHStrictHostKeyChecking, "True", false, true, false},

		{"tls skip verify on", TLSSkipVerify, "on", false, true, false},
		{"tls skip verify typo is an error", TLSSkipVerify, "ture", false, false, true},
		{"health network typo is an error", HealthAllowNetwork, "ture", false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.spec.Read(tt.spec.Name, tt.raw, tt.current)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Read(%q) error = %v, wantErr %v", tt.raw, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Read(%q, current=%v) = %v, want %v", tt.raw, tt.current, got, tt.want)
			}
			if err != nil && !errors.Is(err, envbool.ErrInvalid) {
				t.Errorf("error %v should wrap envbool.ErrInvalid", err)
			}
		})
	}
}

func TestAudit(t *testing.T) {
	tests := []struct {
		name         string
		spec         *Spec
		raw          string
		current      bool
		wantFinding  bool
		wantRepl     string
		wantUnrecog  bool
		wantContains []string
	}{
		{"technitium yes", AutoHTTPSRecords, "yes", true, true, "false", false,
			[]string{"does not recognize it and uses false", "will read it as true"}},
		{"rfc2136 on", UseTCP, "on", false, true, "false", false, nil},
		{"dnsmasq no", SSHStrictHostKeyChecking, "no", true, true, "true", false,
			[]string{"keeps true", "will read it as false"}},
		{"dnsmasq 0", SSHStrictHostKeyChecking, "0", true, true, "true", false, nil},
		{"validate only on", ValidateOnly, "on", false, true, "false", false, nil},
		{"global typo", DryRun, "ture", false, true, "false", true,
			[]string{"does not recognize it", "will refuse to start"}},
		{"global typo keeps file value", DryRun, "ture", true, true, "true", true, nil},
		{"cloudflare typo", Proxied, "ture", true, true, "false", true,
			[]string{"uses false"}},
		{"technitium true is unchanged", AutoHTTPSRecords, "true", true, false, "", false, nil},
		{"technitium 1 is unchanged", AutoHTTPSRecords, "1", true, false, "", false, nil},
		{"global yes is unchanged", DryRun, "yes", false, false, "", false, nil},
		{"dnsmasq false is unchanged", SSHStrictHostKeyChecking, "false", true, false, "", false, nil},
		{"empty is unchanged", UseTCP, "", false, false, "", false, nil},
		{"3.x already rejects a typo", TLSSkipVerify, "ture", false, true, "", true,
			[]string{"already refuses to start on it", "Replace it with true or false."}},
		{"technitium trailing space", AutoHTTPSRecords, "true ", true, true, "false", false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.spec.Audit("DNSWEAVER_X_"+tt.spec.Name, tt.raw, tt.current)
			if (f != nil) != tt.wantFinding {
				t.Fatalf("Audit(%q) = %+v, want finding %v", tt.raw, f, tt.wantFinding)
			}
			if f == nil {
				return
			}
			if f.Replacement != tt.wantRepl {
				t.Errorf("Replacement = %q, want %q", f.Replacement, tt.wantRepl)
			}
			if f.Unrecognized != tt.wantUnrecog {
				t.Errorf("Unrecognized = %v, want %v", f.Unrecognized, tt.wantUnrecog)
			}
			msg := f.Message()
			for _, want := range append(tt.wantContains, f.Variable, GuidePath) {
				if !strings.Contains(msg+" "+f.Today+" "+f.Next, want) {
					t.Errorf("message %q should contain %q", msg, want)
				}
			}
		})
	}
}

// The replacement must keep today's behavior under the 4.0 reading.
func TestAudit_ReplacementKeepsTodaysValueUnderFour0(t *testing.T) {
	spellings := []string{"true", "false", "1", "0", "yes", "no", "on", "off", "ture", " true", "true ", "2", "y"}
	for _, spec := range All() {
		if spec.Scope == ScopeLibrary || spec.NewInFourZero {
			continue
		}
		for _, current := range []bool{true, false} {
			for _, raw := range spellings {
				today, err := spec.Read(spec.Name, raw, current)
				if err != nil {
					continue
				}
				f := spec.Audit(spec.Name, raw, current)
				replacement := raw
				if f != nil {
					replacement = f.Replacement
				}
				next, err := spec.ReadStrict(spec.Name, replacement, current)
				if err != nil || next != today {
					t.Errorf("%s=%q (current %v): 3.x reads %v, replacement %q reads %v under 4.0 (err %v)",
						spec.Name, raw, current, today, replacement, next, err)
				}
			}
		}
	}
}

func TestMatch(t *testing.T) {
	tests := []struct {
		variable   string
		want       *Spec
		wantPrefix string
	}{
		{"DNSWEAVER_DRY_RUN", DryRun, ""},
		{"DNSWEAVER_INCUS_TLS_SKIP_VERIFY", IncusTLSSkipVerify, ""},
		{"DNSWEAVER_ADOPT_EXISTING", AdoptExisting, ""},
		{"DNSWEAVER_INTERNAL_DNS_USE_TCP", UseTCP, "DNSWEAVER_INTERNAL_DNS_"},
		{"DNSWEAVER_DNS_SSH_STRICT_HOST_KEY_CHECKING", SSHStrictHostKeyChecking, "DNSWEAVER_DNS_"},
		{"DNSWEAVER_CF_ADOPT_EXISTING", InstanceAdoptExisting, "DNSWEAVER_CF_"},
		{"DNSWEAVER_CF_ADOPT_EXISTING_ALLOW_OVERRIDES", AdoptExistingAllowOverrides, "DNSWEAVER_CF_"},
		{"DNSWEAVER_USE_TCP", nil, ""},
		{"OTHER_X_USE_TCP", nil, ""},
		{"DNSWEAVER_X_STRICT_HOST_KEY_CHECKING", nil, ""},
		{"DNSWEAVER_X_TOKEN", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.variable, func(t *testing.T) {
			got, prefix, ok := Match(tt.variable)
			if got != tt.want || ok != (tt.want != nil) {
				t.Fatalf("Match(%q) = %v, %v; want %v", tt.variable, got, ok, tt.want)
			}
			if prefix != tt.wantPrefix {
				t.Errorf("prefix = %q, want %q", prefix, tt.wantPrefix)
			}
		})
	}
}

func TestCatalogEntriesAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range All() {
		key := s.Pattern()
		if seen[key] {
			t.Errorf("duplicate catalog entry %s", key)
		}
		seen[key] = true
		if s.Description == "" {
			t.Errorf("%s has no description", key)
		}
		if s.Kind != KindBool {
			t.Errorf("%s has an unsupported kind", key)
		}
		if s.Scope == ScopeGlobal && !strings.HasPrefix(s.Name, "DNSWEAVER_") {
			t.Errorf("global setting %s must start with DNSWEAVER_", s.Name)
		}
		if s.Scope != ScopeGlobal && strings.HasPrefix(s.Name, "DNSWEAVER_") {
			t.Errorf("per-instance setting %s must be the key only", s.Name)
		}
		if !s.NewInFourZero && len(s.Legacy.True) == 0 {
			t.Errorf("%s lists no spelling that reads as true", key)
		}
	}
}

func TestUpgradeWritersPausedCatalog(t *testing.T) {
	variable := "DNSWEAVER_LOCAL_UPGRADE_WRITERS_PAUSED"
	spec, _, ok := Match(variable)
	if !ok || spec != UpgradeWritersPaused || spec.Default || !spec.AppliesToType("adguard") ||
		!spec.AppliesToType("pihole") || spec.AppliesToType("powerdns") {
		t.Fatal("writer-pause setting has the wrong scope or default")
	}
	if got, err := spec.ReadStrict(variable, " YES ", false); err != nil || !got {
		t.Fatalf("4.0 writer-pause setting = %t, %v", got, err)
	}
	if finding := spec.Audit(variable, "YES", false); finding != nil {
		t.Fatal("a valid new setting generated a legacy migration warning")
	}
	if finding := spec.Audit(variable, "wrong", false); finding == nil || !finding.Unrecognized {
		t.Fatal("invalid new setting did not generate a configuration finding")
	}
}

func TestDNSUpdateAutoProvisionAudit(t *testing.T) {
	const variable = "DNSWEAVER_DNS_DNSUPDATE_AUTOPROVISION"
	spec, _, ok := Match(variable)
	if !ok || spec != DNSUpdateAutoProvision {
		t.Fatal("autoprovision setting is missing from the catalog")
	}
	if finding := spec.AuditStandalone(variable, "false"); finding != nil {
		t.Error("valid false generated a 3.x migration finding")
	}
	finding := spec.AuditStandalone(variable, "misplaced-sensitive-value")
	if finding == nil || !finding.Unrecognized || finding.Replacement != "" || finding.Today != "ignored by stock 3.x" {
		t.Fatal("invalid autoprovision value must generate a finding without a 3.x rewrite")
	}
}

func TestEnvNameAndPattern(t *testing.T) {
	if got := UseTCP.EnvName("DNSWEAVER_DNS_"); got != "DNSWEAVER_DNS_USE_TCP" {
		t.Errorf("EnvName = %q", got)
	}
	if got := DryRun.EnvName("DNSWEAVER_DNS_"); got != "DNSWEAVER_DRY_RUN" {
		t.Errorf("global EnvName = %q", got)
	}
	if got := UseTCP.Pattern(); got != "DNSWEAVER_{NAME}_USE_TCP" {
		t.Errorf("Pattern = %q", got)
	}
}

func TestReadingDescribe(t *testing.T) {
	tests := []struct {
		reading Reading
		want    string
	}{
		{readingTrueOrOne(), "True for `true`, `1`; any other value is false"},
		{readingKeepDefault(), "True for `true`, `1`, `yes`, `on`; false for `false`, `0`, `no`, `off`; any other value is ignored and the default stays"},
		{readingLikeFour0(), "True for `true`, `1`, `yes`, `on`; false for `false`, `0`, `no`, `off`; any other value is a startup error"},
	}
	for _, tt := range tests {
		if got := tt.reading.Describe(); got != tt.want {
			t.Errorf("Describe() = %q, want %q", got, tt.want)
		}
	}
}

func TestAuditStandalone(t *testing.T) {
	tests := []struct {
		name     string
		spec     *Spec
		raw      string
		wantRepl string
		wantNone bool
	}{
		{"global typo has no replacement", DryRun, "ture", "", false},
		{"global typo with a true default", CleanupOrphans, "ture", "", false},
		{"deprecated inverted global", ProxmoxVerifyTLS, "ture", "", false},
		{"instance typo keeps the default", SSHStrictHostKeyChecking, "flase", "true", false},
		{"typo that 3.x reads as false", Proxied, "ture", "false", false},
		{"changed meaning still has a replacement", UseTCP, "yes", "false", false},
		{"3.x already refuses it", TLSSkipVerify, "ture", "", false},
		{"agreeing value", DryRun, "yes", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.spec.AuditStandalone(tt.spec.Name, tt.raw)
			if (f == nil) != tt.wantNone {
				t.Fatalf("AuditStandalone(%q) = %+v", tt.raw, f)
			}
			if f != nil && f.Replacement != tt.wantRepl {
				t.Errorf("Replacement = %q, want %q", f.Replacement, tt.wantRepl)
			}
		})
	}

	f := DryRun.AuditStandalone("DNSWEAVER_DRY_RUN", "ture")
	want := "does not recognize it and keeps the value from the config file, or the default (false) if the file sets none"
	if f.Today != want {
		t.Errorf("Today = %q, want %q", f.Today, want)
	}
	if !strings.Contains(f.Message(), "Replace it with true or false.") {
		t.Errorf("Message() = %q, want it to ask for a manual choice", f.Message())
	}
}

func TestInvalidValuesStayOutOfMigrationOutput(t *testing.T) {
	const raw = "misplaced-setting-value"
	for _, spec := range []*Spec{DryRun, TLSSkipVerify, UseTCP} {
		t.Run(spec.Name, func(t *testing.T) {
			for _, finding := range []*Finding{
				spec.Audit(spec.Name, raw, false),
				spec.AuditStandalone(spec.Name, raw),
			} {
				if finding == nil || !finding.Unrecognized {
					t.Fatal("missing invalid-value finding")
				}
				if got := finding.DisplayValue(); got != "[invalid]" {
					t.Error("display value must be [invalid]")
				}
				if output := finding.Message(); strings.Contains(output, raw) || !strings.Contains(output, "[invalid]") || !strings.Contains(output, spec.Name) {
					t.Error("unsafe or incomplete diagnostic")
				}
			}
			if _, err := spec.ReadStrict(spec.Name, raw, false); err == nil || strings.Contains(err.Error(), raw) || !strings.Contains(err.Error(), spec.Name) {
				t.Error("expected a setting-specific strict error without the supplied value")
			}
		})
	}
	if _, err := TLSSkipVerify.Read("TLS_SKIP_VERIFY", raw, false); err == nil || strings.Contains(err.Error(), raw) || !strings.Contains(err.Error(), "TLS_SKIP_VERIFY") {
		t.Error("expected a setting-specific legacy error without the supplied value")
	}
}
