package configcheck

import (
	"strings"
	"testing"
)

const envFileBefore = `# dnsweaver settings
DNSWEAVER_INSTANCES=dns
DNSWEAVER_DNS_TYPE=rfc2136
DNSWEAVER_DNS_USE_TCP=yes   # was meant to force TCP
export DNSWEAVER_DRY_RUN="ture"
DNSWEAVER_CLEANUP_ORPHANS='off'
DNSWEAVER_DNS_TIMEOUT=5
UNRELATED_FLAG=yes
`

const envFileAfter = `# dnsweaver settings
DNSWEAVER_INSTANCES=dns
DNSWEAVER_DNS_TYPE=rfc2136
DNSWEAVER_DNS_USE_TCP=false   # was meant to force TCP
export DNSWEAVER_DRY_RUN="ture"
DNSWEAVER_CLEANUP_ORPHANS='off'
DNSWEAVER_DNS_TIMEOUT=5
UNRELATED_FLAG=yes
`

func TestEnvFile_FindsAndRewritesOnlyTheChangingValues(t *testing.T) {
	block := ParseEnvFile(".env", []byte(envFileBefore))

	results, skipped := Check([]Block{block})

	if len(results) != 2 || len(skipped) != 0 {
		t.Fatalf("Check() = %d results, %d skipped; want 2 and 0: %+v", len(results), len(skipped), results)
	}
	if results[0].Finding.Variable != "DNSWEAVER_DNS_USE_TCP" || results[0].Var.Line != 4 || results[0].Finding.Replacement != "false" {
		t.Errorf("first result = %+v, want USE_TCP on line 4 replaced by false", results[0])
	}
	// A typo in a global setting keeps the value from the config file, or the
	// default, which this command cannot see. It is reported, with no
	// replacement, and left in the file.
	if results[1].Finding.Variable != "DNSWEAVER_DRY_RUN" || results[1].Var.Line != 5 || !results[1].Finding.Unrecognized || results[1].Rewritable() {
		t.Errorf("second result = %+v, want DRY_RUN on line 5 as an unrecognized value that is not rewritable", results[1])
	}
	if !strings.Contains(results[1].Finding.Today, "keeps the value from the config file, or the default (false)") {
		t.Errorf("Today = %q, want it to name the config file", results[1].Finding.Today)
	}

	got, changed, err := Rewrite([]byte(envFileBefore), ".env", results)

	if err != nil || changed != 1 {
		t.Fatalf("Rewrite() = (_, %d, %v), want 1 change", changed, err)
	}
	if string(got) != envFileAfter {
		t.Errorf("Rewrite() =\n%s\nwant\n%s", got, envFileAfter)
	}
}

func TestEnvFile_CleanFileIsLeftAlone(t *testing.T) {
	clean := "DNSWEAVER_DRY_RUN=true\nDNSWEAVER_DNS_USE_TCP=1\nDNSWEAVER_DNS_AUTO_HTTPS_RECORDS=false\n# DNSWEAVER_DNS_USE_TCP=yes\n"

	results, _ := Check([]Block{ParseEnvFile(".env", []byte(clean))})
	got, changed, err := Rewrite([]byte(clean), ".env", results)

	if len(results) != 0 || changed != 0 || err != nil || string(got) != clean {
		t.Fatalf("clean file: results=%v changed=%d err=%v content changed=%v", results, changed, err, string(got) != clean)
	}
}

func TestEnvFile_KeepsWindowsLineEndings(t *testing.T) {
	before := "DNSWEAVER_DNS_USE_TCP=on\r\nDNSWEAVER_DRY_RUN=true\r\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(before))})

	got, _, err := Rewrite([]byte(before), ".env", results)

	if err != nil || string(got) != "DNSWEAVER_DNS_USE_TCP=false\r\nDNSWEAVER_DRY_RUN=true\r\n" {
		t.Fatalf("Rewrite() = %q, %v", got, err)
	}
}

func TestEnvFile_SubstitutionIsReportedNotJudged(t *testing.T) {
	block := ParseEnvFile(".env", []byte("DNSWEAVER_DNS_USE_TCP=${USE_TCP:-yes}\n"))

	results, skipped := Check([]Block{block})

	if len(results) != 0 || len(skipped) != 1 || skipped[0].Variable != "DNSWEAVER_DNS_USE_TCP" {
		t.Fatalf("Check() = %+v, %+v; want one skipped variable", results, skipped)
	}
}

func TestEnvFile_ValueRewrittenWithoutTouchingTheNameWhenValueRepeatsIt(t *testing.T) {
	before := "DNSWEAVER_DNS_USE_TCP=DNSWEAVER_DNS_USE_TCP\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(before))})

	got, _, err := Rewrite([]byte(before), ".env", results)

	if err != nil || string(got) != "DNSWEAVER_DNS_USE_TCP=false\n" {
		t.Fatalf("Rewrite() = %q, %v", got, err)
	}
}

const composeBefore = `# stack
x-shared: &shared
  environment:
    DNSWEAVER_DRY_RUN: "ture"   # typo
services:
  dnsweaver:
    image: ghcr.io/maxfield-allison/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=dns
      - DNSWEAVER_DNS_TYPE=technitium
      - DNSWEAVER_DNS_AUTO_HTTPS_RECORDS=yes # keep
      - "DNSWEAVER_CLEANUP_ORPHANS=no"
      - DNSWEAVER_DNS_ZONE=example.com
  other:
    environment:
      DNSWEAVER_INSTANCES: ns
      DNSWEAVER_NS_TYPE: rfc2136
      DNSWEAVER_NS_USE_TCP: on
      DNSWEAVER_NS_SSH_STRICT_HOST_KEY_CHECKING: 'no'
      DNSWEAVER_VALIDATE_ONLY: "true"
  third:
    environment:
      DNSWEAVER_X_TYPE: cloudflare
      DNSWEAVER_X_USE_TCP: yes
`

const composeAfter = `# stack
x-shared: &shared
  environment:
    DNSWEAVER_DRY_RUN: "ture"   # typo
services:
  dnsweaver:
    image: ghcr.io/maxfield-allison/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=dns
      - DNSWEAVER_DNS_TYPE=technitium
      - DNSWEAVER_DNS_AUTO_HTTPS_RECORDS=false # keep
      - "DNSWEAVER_CLEANUP_ORPHANS=no"
      - DNSWEAVER_DNS_ZONE=example.com
  other:
    environment:
      DNSWEAVER_INSTANCES: ns
      DNSWEAVER_NS_TYPE: rfc2136
      DNSWEAVER_NS_USE_TCP: false
      DNSWEAVER_NS_SSH_STRICT_HOST_KEY_CHECKING: 'no'
      DNSWEAVER_VALIDATE_ONLY: "true"
  third:
    environment:
      DNSWEAVER_X_TYPE: cloudflare
      DNSWEAVER_X_USE_TCP: yes
`

func TestCompose_BothFormsAreFoundAndRewritten(t *testing.T) {
	blocks, err := ParseCompose("compose.yaml", []byte(composeBefore))
	if err != nil {
		t.Fatal(err)
	}

	results, _ := Check(blocks)

	// The DRY_RUN typo (reported, not rewritable), AUTO_HTTPS_RECORDS=yes and
	// USE_TCP=on. Two values are
	// not reported: USE_TCP=yes on a Cloudflare instance, which no provider
	// reads, and SSH_STRICT_HOST_KEY_CHECKING=no on an RFC 2136 instance,
	// because that setting belongs to dnsmasq.
	var names []string
	for _, r := range results {
		names = append(names, r.Finding.Variable)
	}
	want := "DNSWEAVER_DRY_RUN DNSWEAVER_DNS_AUTO_HTTPS_RECORDS DNSWEAVER_NS_USE_TCP"
	if strings.Join(names, " ") != want {
		t.Fatalf("findings = %v, want %s", names, want)
	}

	got, changed, err := Rewrite([]byte(composeBefore), "compose.yaml", results)
	if err != nil {
		t.Fatal(err)
	}
	if changed != 2 || string(got) != composeAfter {
		t.Errorf("Rewrite() changed %d values:\n%s\nwant\n%s", changed, got, composeAfter)
	}
}

func TestCompose_CleanFileIsLeftAlone(t *testing.T) {
	clean := "services:\n  a:\n    environment:\n      - DNSWEAVER_DRY_RUN=true\n      - DNSWEAVER_X_USE_TCP=1\n    labels:\n      DNSWEAVER_DRY_RUN: ture\n  b:\n    environment:\n      DNSWEAVER_DRY_RUN: false\n      DNSWEAVER_VALIDATE_ONLY: \"1\"\n"
	blocks, err := ParseCompose("compose.yaml", []byte(clean))
	if err != nil {
		t.Fatal(err)
	}

	results, skipped := Check(blocks)
	got, changed, err := Rewrite([]byte(clean), "compose.yaml", results)

	if len(results) != 0 || len(skipped) != 0 || changed != 0 || err != nil || string(got) != clean {
		t.Fatalf("clean compose: results=%v skipped=%v changed=%d err=%v", results, skipped, changed, err)
	}
}

func TestCompose_ValueNotEditableInPlaceIsReportedButNotRewritten(t *testing.T) {
	src := "services:\n  a:\n    environment:\n      DNSWEAVER_X_USE_TCP: \"y\\x65s\"\n"
	blocks, err := ParseCompose("compose.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}

	results, _ := Check(blocks)
	got, changed, _ := Rewrite([]byte(src), "compose.yaml", results)

	if len(results) != 1 || results[0].Rewritable() {
		t.Fatalf("results = %+v, want one finding that cannot be rewritten in place", results)
	}
	if changed != 0 || string(got) != src {
		t.Errorf("file changed although the value could not be located: %q", got)
	}
}

func TestCompose_InvalidYAMLIsAnError(t *testing.T) {
	if _, err := ParseCompose("compose.yaml", []byte("services: [unclosed\n")); err == nil {
		t.Fatal("ParseCompose() accepted invalid YAML")
	}
}

func TestCompose_NonASCIIBeforeTheValueDoesNotShiftTheEdit(t *testing.T) {
	src := "services:\n  a:\n    environment:\n      - DNSWEAVER_DNS_USE_TCP=yes # héllo ünï\n"
	blocks, err := ParseCompose("compose.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	results, _ := Check(blocks)

	got, _, err := Rewrite([]byte(src), "compose.yaml", results)

	if err != nil || string(got) != "services:\n  a:\n    environment:\n      - DNSWEAVER_DNS_USE_TCP=false # héllo ünï\n" {
		t.Fatalf("Rewrite() = %q, %v", got, err)
	}
}

func TestProcessEnvironmentFindingsCannotBeRewritten(t *testing.T) {
	block := Block{Source: "environment", Vars: []Var{{Name: "DNSWEAVER_DNS_USE_TCP", Value: "yes"}}}

	results, _ := Check([]Block{block})

	if len(results) != 1 || results[0].Rewritable() {
		t.Fatalf("results = %+v, want one finding that is not rewritable", results)
	}
}

func TestFormat(t *testing.T) {
	block := ParseEnvFile(".env", []byte("DNSWEAVER_DNS_USE_TCP=yes\n"))
	results, _ := Check([]Block{block})

	got := Format(results[0])

	want := ".env:1  DNSWEAVER_DNS_USE_TCP=yes\n" +
		"    dnsweaver 3.x does not recognize it and uses false; dnsweaver 4.0 will read it as true.\n" +
		"    To keep today's behavior: DNSWEAVER_DNS_USE_TCP=false\n"
	if got != want {
		t.Errorf("Format() =\n%s\nwant\n%s", got, want)
	}
}

func TestGlobalTypoIsNeverRewrittenToTheDefault(t *testing.T) {
	// The config file may set dry_run: true. dnsweaver keeps that value when the
	// variable is a typo, so writing "false" would turn dry run off.
	for _, name := range []string{"DNSWEAVER_DRY_RUN", "DNSWEAVER_CLEANUP_ORPHANS", "DNSWEAVER_K8S_WATCH_SERVICES", "DNSWEAVER_PROXMOX_VERIFY_TLS"} {
		src := name + "=ture\n"
		results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

		got, changed, err := Rewrite([]byte(src), ".env", results)

		if len(results) != 1 || results[0].Rewritable() || changed != 0 || err != nil || string(got) != src {
			t.Errorf("%s: results=%+v changed=%d err=%v content=%q", name, results, changed, err, got)
		}
	}
}

func TestInstanceTypoStillGetsAReplacement(t *testing.T) {
	// A provider reads its setting from the merged map, where the variable
	// replaces any file value, so the default is what 3.x keeps.
	src := "DNSWEAVER_DNS_TYPE=dnsmasq\nDNSWEAVER_DNS_SSH_STRICT_HOST_KEY_CHECKING=flase\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	if len(results) != 1 || !results[0].Rewritable() || results[0].Finding.Replacement != "true" {
		t.Fatalf("results = %+v, want one rewritable finding replacing the typo with true", results)
	}
}

const anchorCompose = `x-env: &env
  DNSWEAVER_DNS_TYPE: rfc2136
  DNSWEAVER_DNS_USE_TCP: "yes"
services:
  viaAlias:
    environment: *env
  viaMerge:
    environment:
      <<: *env
      OTHER: "1"
`

func TestCompose_AnchoredEnvironmentIsFoundThroughAliasAndMerge(t *testing.T) {
	for name, src := range map[string]string{
		"alias only": strings.Replace(anchorCompose, "  viaMerge:\n    environment:\n      <<: *env\n      OTHER: \"1\"\n", "", 1),
		"merge only": strings.Replace(anchorCompose, "  viaAlias:\n    environment: *env\n", "", 1),
		"both":       anchorCompose,
	} {
		t.Run(name, func(t *testing.T) {
			blocks, err := ParseCompose("compose.yml", []byte(src))
			if err != nil {
				t.Fatal(err)
			}

			results, _ := Check(blocks)

			if len(results) != 1 || results[0].Finding.Variable != "DNSWEAVER_DNS_USE_TCP" || results[0].Var.Line != 3 || !results[0].Rewritable() {
				t.Fatalf("results = %+v, want one rewritable finding on the anchor's line 3", results)
			}
			got, changed, err := Rewrite([]byte(src), "compose.yml", results)
			want := strings.Replace(src, `"yes"`, `"false"`, 1)
			if err != nil || changed != 1 || string(got) != want {
				t.Errorf("Rewrite() = (%q, %d, %v), want %q with 1 change", got, changed, err, want)
			}
		})
	}
}

func TestCompose_LocalKeyOverridesMergedOne(t *testing.T) {
	src := `x-env: &env
  DNSWEAVER_DNS_TYPE: rfc2136
  DNSWEAVER_DNS_USE_TCP: "yes"
services:
  a:
    environment:
      <<: *env
      DNSWEAVER_DNS_USE_TCP: "true"
`
	blocks, err := ParseCompose("compose.yml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}

	results, _ := Check(blocks)

	if len(results) != 0 {
		t.Errorf("results = %+v, want none: the service's own value hides the anchor's", results)
	}
}

func TestRewrite_AnEditListedTwiceIsAppliedOnce(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})
	results = append(results, results...)

	got, changed, err := Rewrite([]byte(src), ".env", results)

	want := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=false\n"
	if err != nil || changed != 1 || string(got) != want {
		t.Errorf("Rewrite() = (%q, %d, %v), want %q", got, changed, err, want)
	}
}

func TestEnvFile_ValueReadByAnotherAssignmentIsHeldForReview(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\nDNSWEAVER_DRY_RUN=${DNSWEAVER_DNS_USE_TCP}\nOTHER=$DNSWEAVER_DNS_USE_TCP\n"
	results, skipped := Check([]Block{ParseEnvFile(".env", []byte(src))})

	got, changed, err := Rewrite([]byte(src), ".env", results)

	if len(results) != 1 || results[0].Rewritable() || results[0].Review == "" {
		t.Fatalf("results = %+v, want one finding held for review", results)
	}
	if err != nil || changed != 0 || string(got) != src {
		t.Errorf("Rewrite() changed = %d, err = %v, content changed = %v; want the file untouched", changed, err, string(got) != src)
	}
	reasons := map[string]string{}
	for _, s := range skipped {
		reasons[s.Variable] = s.Reason
	}
	if reasons["DNSWEAVER_DRY_RUN"] == "" || reasons["OTHER"] == "" {
		t.Errorf("skipped = %+v, want both readers listed with a reason", skipped)
	}
	if !strings.Contains(Format(results[0]), "manual review") {
		t.Errorf("Format() = %q, want it to say the value needs a manual review", Format(results[0]))
	}
}

func TestEnvFile_ReferenceFromAnotherSuppliedFileHoldsTheValue(t *testing.T) {
	env := ParseEnvFile(".env", []byte("DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\n"))
	compose, err := ParseCompose("compose.yaml", []byte("services:\n  a:\n    environment:\n      - DNSWEAVER_DRY_RUN=${DNSWEAVER_DNS_USE_TCP}\n"))
	if err != nil {
		t.Fatal(err)
	}

	results, skipped := Check(append([]Block{env}, compose...))

	if len(results) != 1 || results[0].Rewritable() {
		t.Fatalf("results = %+v, want the .env value held for review", results)
	}
	if len(skipped) != 1 || skipped[0].Source != "compose.yaml" || skipped[0].Reason == "" {
		t.Errorf("skipped = %+v, want the compose reader listed with a reason", skipped)
	}
}

func TestEnvFile_EscapedDollarIsNotAReference(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\nOTHER=$$DNSWEAVER_DNS_USE_TCP\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	if len(results) != 1 || !results[0].Rewritable() {
		t.Fatalf("results = %+v, want a rewritable finding", results)
	}
}

func TestEnvFile_ComposeEscapesAreDecodedBeforeJudging(t *testing.T) {
	// Compose decodes \t to a tab, which the 3.x Cloudflare reader trims, so the
	// value is true. Reading the backslash literally would rewrite it to false.
	src := "DNSWEAVER_CF_TYPE=cloudflare\nDNSWEAVER_CF_PROXIED=\"true\\t\"\n"

	block := ParseEnvFile(".env", []byte(src))
	results, _ := Check([]Block{block})

	if block.Vars[1].Value != "true\t" {
		t.Errorf("decoded value = %q, want true and a tab", block.Vars[1].Value)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want no finding for a value that decodes to true", results)
	}
}

func TestEnvFile_UndecodedEscapeIsReportedNotRewritten(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"ye\\x73\"\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	got, changed, err := Rewrite([]byte(src), ".env", results)

	if len(results) != 1 || results[0].Var.Editable {
		t.Fatalf("results = %+v, want one finding that is not editable", results)
	}
	if err != nil || changed != 0 || string(got) != src {
		t.Fatalf("Rewrite() changed = %d, err = %v, content = %q; want the file untouched", changed, err, got)
	}
}

func TestEnvFile_DecodedEscapeValueIsReplacedWhole(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"y\\tes\"\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	got, changed, err := Rewrite([]byte(src), ".env", results)

	if err != nil || changed != 1 || string(got) != "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"false\"\n" {
		t.Fatalf("Rewrite() = %q, %d, %v", got, changed, err)
	}
}

func TestEnvFile_AssignmentInsideAMultilineQuotedValueIsNotRewritten(t *testing.T) {
	src := "NOTE=\"keep this\nDNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\n\"\nDNSWEAVER_DRY_RUN=ture\n"
	block := ParseEnvFile(".env", []byte(src))

	results, _ := Check([]Block{block})
	got, changed, err := Rewrite([]byte(src), ".env", results)

	for _, v := range block.Vars {
		if v.Name == "DNSWEAVER_DNS_USE_TCP" {
			t.Errorf("the line inside the quoted value was read as an assignment: %+v", v)
		}
	}
	if err != nil || changed != 0 || string(got) != src {
		t.Fatalf("Rewrite() changed = %d, err = %v, content = %q; want the file untouched", changed, err, got)
	}
	if len(results) != 1 || results[0].Finding.Variable != "DNSWEAVER_DRY_RUN" || results[0].Var.Line != 5 {
		t.Errorf("results = %+v, want only the real DRY_RUN assignment on line 5", results)
	}
}

func TestEnvFile_MultilineValueOfASettingIsReportedNotRewritten(t *testing.T) {
	src := "DNSWEAVER_DRY_RUN=\"ture\nmore\"\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	got, changed, _ := Rewrite([]byte(src), ".env", results)

	if len(results) != 1 || results[0].Rewritable() || changed != 0 || string(got) != src {
		t.Fatalf("results = %+v, changed = %d; want one finding that is not rewritten", results, changed)
	}
}

func TestEnvFile_UnterminatedQuoteLeavesLaterLinesUneditable(t *testing.T) {
	src := "NOTE=\"never closed\nDNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\n"

	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})
	got, changed, _ := Rewrite([]byte(src), ".env", results)

	if changed != 0 || string(got) != src {
		t.Fatalf("Rewrite() changed = %d, content = %q; want nothing rewritten after an unterminated quote", changed, got)
	}
}

func TestEnvFile_TextAfterTheClosingQuoteMakesTheValueUneditable(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"yes\" junk\n"

	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	if len(results) != 1 || results[0].Rewritable() {
		t.Fatalf("results = %+v, want one finding that is not rewritable", results)
	}
}

func TestEnvFile_QuotedValueWithACommentIsStillRewritten(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"yes\"  # why\n"
	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	got, changed, err := Rewrite([]byte(src), ".env", results)

	if err != nil || changed != 1 || string(got) != "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=\"false\"  # why\n" {
		t.Fatalf("Rewrite() = %q, %d, %v", got, changed, err)
	}
}

func TestEnvFile_SubstitutedTypeMakesTheFindingConditional(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=${DRIVER:-rfc2136}\nDNSWEAVER_DNS_USE_TCP=yes\n"
	block := ParseEnvFile(".env", []byte(src))

	results, _ := Check([]Block{block})
	got, changed, _ := Rewrite([]byte(src), ".env", results)

	if len(results) != 1 || results[0].Finding.Variable != "DNSWEAVER_DNS_USE_TCP" || results[0].Rewritable() {
		t.Fatalf("results = %+v, want a conditional finding for USE_TCP that is not rewritable", results)
	}
	if !strings.Contains(results[0].Review, "DNSWEAVER_DNS_TYPE") || !strings.Contains(results[0].Review, "rfc2136") {
		t.Errorf("Review = %q, want it to name the substituted type and the provider type that matters", results[0].Review)
	}
	if changed != 0 || string(got) != src {
		t.Errorf("the conditional value was rewritten: %q", got)
	}
}

func TestCompose_SubstitutedTypeMakesTheFindingConditional(t *testing.T) {
	src := "services:\n  dnsweaver:\n    environment:\n      - DNSWEAVER_DNS_TYPE=${DRIVER:-rfc2136}\n      - DNSWEAVER_DNS_USE_TCP=yes\n"
	blocks, err := ParseCompose("compose.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}

	results, _ := Check(blocks)

	if len(results) != 1 || results[0].Rewritable() || results[0].Review == "" {
		t.Fatalf("results = %+v, want one conditional finding", results)
	}
}

func TestEnvFile_ResolvedTypeThatDoesNotApplyStillHidesTheSetting(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=cloudflare\nDNSWEAVER_DNS_USE_TCP=yes\n"

	results, _ := Check([]Block{ParseEnvFile(".env", []byte(src))})

	if len(results) != 0 {
		t.Fatalf("results = %+v, want none: USE_TCP is not read by the cloudflare type", results)
	}
}

func TestEnvFile_ApplicabilityDoesNotDiscardUncertainValues(t *testing.T) {
	const key = "DNSWEAVER_DNS_DNSUPDATE_AUTOPROVISION"
	for _, tt := range []struct {
		name, provider, value string
		findings, skipped     int
		conditional           bool
	}{
		{name: "missing type", value: "invalid", findings: 1},
		{name: "substituted type", provider: "${DRIVER:-powerdns}", value: "invalid", findings: 1, conditional: true},
		{name: "ambiguous type", provider: "\u2003powerdns", value: "invalid", findings: 1, conditional: true},
		{name: "unresolved value", provider: "cloudflare", value: "${AUTO_PROVISION}", skipped: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := key + "=" + tt.value + "\n"
			if tt.provider != "" {
				src = "DNSWEAVER_DNS_TYPE=" + tt.provider + "\n" + src
			}
			results, skipped := Check([]Block{ParseEnvFile(".env", []byte(src))})
			if len(results) != tt.findings || len(skipped) != tt.skipped {
				t.Fatalf("Check() returned %d findings and %d skipped, want %d and %d", len(results), len(skipped), tt.findings, tt.skipped)
			}
			if tt.findings > 0 && (results[0].Rewritable() || (results[0].Review != "") != tt.conditional) {
				t.Error("invalid setting must stay unrewritable and keep any conditional review")
			}
			if tt.skipped > 0 && skipped[0].Variable != key {
				t.Error("unresolved setting must be identified for review")
			}
			got, changed, err := Rewrite([]byte(src), ".env", results)
			if err != nil || changed != 0 || string(got) != src {
				t.Errorf("Rewrite() changed %d values, error = %v, want byte-identical content", changed, err)
			}
		})
	}
}

func TestProcessEnvironment_DollarIsPartOfTheValue(t *testing.T) {
	block := Block{Source: "environment", Resolved: true, Vars: []Var{{Name: "DNSWEAVER_DRY_RUN", Value: "$oops"}}}

	results, skipped := Check([]Block{block})

	if len(results) != 1 || !results[0].Finding.Unrecognized || len(skipped) != 0 {
		t.Fatalf("results = %+v, skipped = %+v; want a finding for the literal value", results, skipped)
	}
}

func TestProcessEnvironment_DollarInTheTypeIsALiteralType(t *testing.T) {
	block := Block{Source: "environment", Resolved: true, Vars: []Var{
		{Name: "DNSWEAVER_DNS_TYPE", Value: "$x"},
		{Name: "DNSWEAVER_DNS_USE_TCP", Value: "yes"},
	}}

	results, _ := Check([]Block{block})

	if len(results) != 0 {
		t.Fatalf("results = %+v, want none: the literal type $x is a known mismatch, not a substitution", results)
	}
}
