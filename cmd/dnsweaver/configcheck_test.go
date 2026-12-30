package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/configcheck"
)

func runCheck(t *testing.T, environ []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runConfigCommand(append([]string{"check"}, args...), environ, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readTemp(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const (
	dirtyEnv   = "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\nDNSWEAVER_DRY_RUN=true\n"
	cleanedEnv = "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=false\nDNSWEAVER_DRY_RUN=true\n"
)

func TestConfigCheck_CleanFilesExitZero(t *testing.T) {
	path := writeTemp(t, ".env", "DNSWEAVER_DRY_RUN=true\n")

	code, stdout, _ := runCheck(t, nil, "--env-file", path)

	if code != exitClean || !strings.Contains(stdout, "No setting reads differently") {
		t.Fatalf("code = %d, stdout = %q; want a clean exit", code, stdout)
	}
}

func TestConfigCheck_FindingsExitOneAndTouchNothing(t *testing.T) {
	path := writeTemp(t, ".env", dirtyEnv)

	code, stdout, _ := runCheck(t, nil, "--env-file", path)

	if code != exitFindings {
		t.Fatalf("code = %d, want %d", code, exitFindings)
	}
	for _, want := range []string{"DNSWEAVER_DNS_USE_TCP=yes", "will read it as true", "DNSWEAVER_DNS_USE_TCP=false", "--write"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout should contain %q:\n%s", want, stdout)
		}
	}
	if got := readTemp(t, path); got != dirtyEnv {
		t.Errorf("file changed without --write: %q", got)
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was written without --write")
	}
}

func TestConfigCheck_WriteRewritesAndKeepsABackup(t *testing.T) {
	path := writeTemp(t, ".env", dirtyEnv)

	code, stdout, stderr := runCheck(t, nil, "--env-file", path, "--write")

	if code != exitClean {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	if got := readTemp(t, path); got != cleanedEnv {
		t.Errorf("file = %q, want %q", got, cleanedEnv)
	}
	if got := readTemp(t, path+".bak"); got != dirtyEnv {
		t.Errorf("backup = %q, want the original", got)
	}

	code, _, _ = runCheck(t, nil, "--env-file", path)
	if code != exitClean {
		t.Errorf("second check exit code = %d, want %d after the rewrite", code, exitClean)
	}
}

func TestConfigCheck_DotenvWhitespacePreservesValidationOnly(t *testing.T) {
	for _, tc := range []struct {
		name, input string
	}{
		{"trailing nonbreaking space", "DNSWEAVER_VALIDATE_ONLY=true\u00a0\n"},
		{"leading and trailing Unicode spaces", "\u00a0DNSWEAVER_VALIDATE_ONLY=\u0085true\u2003 # validate\r\n"},
		{"space before a quote", "DNSWEAVER_VALIDATE_ONLY=\u00a0'true'\n"},
		{"vertical tab", "DNSWEAVER_VALIDATE_ONLY=true\v\n"},
		{"multiline value", "BANNER=\u00a0'first\nDNSWEAVER_VALIDATE_ONLY=on\nlast'\nDNSWEAVER_VALIDATE_ONLY=true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, ".env", tc.input)

			code, stdout, stderr := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

			if code != exitClean || !strings.Contains(stdout, "No setting reads differently") {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want a clean exit", code, stdout, stderr)
			}
			if got := readTemp(t, path); got != tc.input {
				t.Errorf("file = %q, want %q", got, tc.input)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("backup stat error = %v, want no backup", err)
			}
		})
	}
}

func TestConfigCheck_WritePreservesDotenvUnicodePadding(t *testing.T) {
	const before = "\u00a0DNSWEAVER_VALIDATE_ONLY=\u0085on\u2003 # validate\r\n"
	const after = "\u00a0DNSWEAVER_VALIDATE_ONLY=\u0085false\u2003 # validate\r\n"
	path := writeTemp(t, ".env", before)

	code, stdout, stderr := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

	if code != exitClean || !strings.Contains(stdout, "rewrote 1 value(s)") {
		t.Errorf("code = %d, stdout = %q, stderr = %q; want one rewrite", code, stdout, stderr)
	}
	if got := readTemp(t, path); got != after {
		t.Errorf("file = %q, want %q", got, after)
	}
	if got := readTemp(t, path+".bak"); got != before {
		t.Errorf("backup = %q, want %q", got, before)
	}
}

func TestConfigCheck_LeavesAmbiguousDotenvLeadingWhitespaceForReview(t *testing.T) {
	for _, tc := range []struct {
		name, input, finding string
	}{
		{
			"ambiguous value",
			"DNSWEAVER_VALIDATE_ONLY=\u2003true\n",
			"has leading whitespace that dotenv loaders can read differently",
		},
		{
			"ambiguous quote boundary",
			"BANNER=\u2003'first\nDNSWEAVER_VALIDATE_ONLY=on\nlast'\n",
			"a dotenv quote boundary could not be established",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, ".env", tc.input)

			code, stdout, stderr := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

			if code != exitFindings || !strings.Contains(stdout, tc.finding) {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want manual review", code, stdout, stderr)
			}
			if got := readTemp(t, path); got != tc.input {
				t.Errorf("file = %q, want %q", got, tc.input)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("backup stat error = %v, want no backup", err)
			}
		})
	}
}

func TestConfigCheck_WriteRewritesComposeFiles(t *testing.T) {
	before := "services:\n  dnsweaver:\n    environment:\n      - DNSWEAVER_DNS_TYPE=technitium\n      - DNSWEAVER_DNS_AUTO_HTTPS_RECORDS=on # companion records\n  second:\n    environment:\n      DNSWEAVER_NS_TYPE: rfc2136\n      DNSWEAVER_NS_USE_TCP: \"yes\"\n"
	after := "services:\n  dnsweaver:\n    environment:\n      - DNSWEAVER_DNS_TYPE=technitium\n      - DNSWEAVER_DNS_AUTO_HTTPS_RECORDS=false # companion records\n  second:\n    environment:\n      DNSWEAVER_NS_TYPE: rfc2136\n      DNSWEAVER_NS_USE_TCP: \"false\"\n"
	path := writeTemp(t, "compose.yaml", before)

	code, stdout, stderr := runCheck(t, nil, "--compose", path, "--write")

	if code != exitClean {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	if got := readTemp(t, path); got != after {
		t.Errorf("compose file =\n%s\nwant\n%s", got, after)
	}
	if got := readTemp(t, path+".bak"); got != before {
		t.Errorf("backup does not hold the original compose file")
	}
}

func TestConfigCheck_ReadsTheProcessEnvironment(t *testing.T) {
	environ := []string{"PATH=/usr/bin", "DNSWEAVER_DRY_RUN=ture"}

	code, stdout, stderr := runCheck(t, environ)

	if code != exitFindings || !strings.Contains(stdout, "environment  DNSWEAVER_DRY_RUN=[invalid]") || strings.Contains(stdout+stderr, "ture") {
		t.Fatalf("exit %d, expected a redacted DNSWEAVER_DRY_RUN finding", code)
	}
}

func TestConfigCheck_ComposeTypedMapValuesNeedReview(t *testing.T) {
	for _, value := range []string{"01", "1", "1.0", "0x1", "TRUE"} {
		t.Run(value, func(t *testing.T) {
			src := "services:\n  a:\n    environment:\n      DNSWEAVER_VALIDATE_ONLY: " + value + "\n"
			path := writeTemp(t, "compose.yaml", src)

			code, stdout, stderr := runCheck(t, nil, "--no-env", "--compose", path, "--write")

			if code != exitFindings || !strings.Contains(stdout, "DNSWEAVER_VALIDATE_ONLY is a non-string YAML value") {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want a manual review", code, stdout, stderr)
			}
			if got := readTemp(t, path); got != src {
				t.Errorf("file = %q, want it untouched", got)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("backup stat error = %v, want no backup", err)
			}
		})
	}
}

func TestConfigCheck_ComposePassThroughNeedsReview(t *testing.T) {
	const name = "DNSWEAVER_VALIDATE_ONLY"
	for _, entry := range []string{"- " + name, name + ":", name + ": null"} {
		t.Run(entry, func(t *testing.T) {
			src := "services:\n  a:\n    environment:\n      " + entry + "\n"
			path := writeTemp(t, "compose.yaml", src)
			// The service can inherit this value, but --no-env keeps it out
			// of the audit. The declaration itself must still be reported.
			environ := []string{name + "=on"}

			code, stdout, stderr := runCheck(t, environ, "--no-env", "--compose", path, "--write")

			if code != exitFindings || !strings.Contains(stdout, "review: "+path+":4  "+name+" inherits its value") {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want a manual review at the declaration", code, stdout, stderr)
			}
			if got := readTemp(t, path); got != src {
				t.Errorf("file = %q, want it untouched", got)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("backup stat error = %v, want no backup", err)
			}
		})
	}
}

func TestConfigCheck_NoEnvSkipsTheProcessEnvironment(t *testing.T) {
	path := writeTemp(t, ".env", "DNSWEAVER_DRY_RUN=true\n")

	code, _, _ := runCheck(t, []string{"DNSWEAVER_DRY_RUN=ture"}, "--no-env", "--env-file", path)

	if code != exitClean {
		t.Errorf("code = %d, want a clean exit when only the file is read", code)
	}
}

func TestConfigCheck_WriteLeavesProcessEnvironmentFindingsOpen(t *testing.T) {
	path := writeTemp(t, ".env", "DNSWEAVER_DRY_RUN=true\n")

	code, stdout, _ := runCheck(t, []string{"DNSWEAVER_DNS_USE_TCP=yes"}, "--env-file", path, "--write")

	if code != exitFindings || !strings.Contains(stdout, "still need a manual change") {
		t.Fatalf("code = %d, stdout = %q; want the environment finding reported as open", code, stdout)
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was written although nothing in the file changed")
	}
}

func TestConfigCheck_UsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"write without a file", []string{"--write"}},
		{"missing file", []string{"--env-file", filepath.Join(t.TempDir(), "absent.env")}},
		{"stray argument", []string{"extra"}},
		{"unknown flag", []string{"--nope"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, _ := runCheck(t, nil, tt.args...); code != exitUsage {
				t.Errorf("code = %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestConfigCommand_UnknownSubcommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runConfigCommand([]string{"frobnicate"}, nil, &out, &errOut); code != exitUsage {
		t.Errorf("code = %d, want %d", code, exitUsage)
	}
}

func TestConfigCheck_InvalidComposeFileIsAUsageError(t *testing.T) {
	path := writeTemp(t, "compose.yaml", "services: [unclosed\n")

	if code, _, stderr := runCheck(t, nil, "--compose", path); code != exitUsage || !strings.Contains(stderr, "YAML") {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
}

func TestConfigCheck_GlobalTypoIsReportedButNeverRewritten(t *testing.T) {
	// The config file may already set dry_run: true; 3.x keeps that value when
	// the variable is a typo, so no replacement can be chosen from here.
	src := "DNSWEAVER_DRY_RUN=ture\n"
	path := writeTemp(t, ".env", src)

	code, stdout, stderr := runCheck(t, nil, "--env-file", path, "--write")

	if code != exitFindings {
		t.Fatalf("code = %d, stdout = %q, stderr = %q; want %d", code, stdout, stderr, exitFindings)
	}
	for _, want := range []string{"keeps the value from the config file, or the default (false)", "Choose true or false for DNSWEAVER_DRY_RUN"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout should contain %q:\n%s", want, stdout)
		}
	}
	if got := readTemp(t, path); got != src {
		t.Errorf("file changed: %q", got)
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was written although nothing was rewritten")
	}
}

func TestConfigCheck_DNSUpdateAutoProvisionApplicability(t *testing.T) {
	const key = "DNSWEAVER_DNS_DNSUPDATE_AUTOPROVISION"
	const raw = "ignored-value"
	for _, tt := range []struct {
		kind string
		code int
	}{
		{kind: "cloudflare", code: exitClean},
		{kind: "powerdns", code: exitFindings},
		{kind: "technitium", code: exitFindings},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			env := []string{"DNSWEAVER_DNS_TYPE=" + tt.kind, key + "=" + raw}
			code, stdout, _ := runCheck(t, env)
			assertAutoProvisionFinding(t, code, tt.code, stdout, key, raw)

			const sibling = "DNSWEAVER_DNS_USE_TCP"
			src := strings.Join(env, "\n") + "\n" + sibling + "=" + raw + "\n"
			path := writeTemp(t, ".env", src)
			code, stdout, _ = runCheck(t, nil, "--no-env", "--env-file", path, "--write")
			assertAutoProvisionFinding(t, code, tt.code, stdout, key, raw)
			if strings.Contains(stdout, sibling) {
				t.Error("reported an invalid legacy setting unused by this provider")
			}
			if got := readTemp(t, path); got != src {
				t.Error("--write changed the dotenv file")
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("expected no dotenv backup, stat returned %v", err)
			}
		})
	}
}

func assertAutoProvisionFinding(t *testing.T, code, wantCode int, stdout, key, raw string) {
	t.Helper()
	if code != wantCode {
		t.Errorf("config check exited %d, want %d", code, wantCode)
	}
	if strings.Contains(stdout, raw) || strings.Contains(stdout, "To keep today's behavior") {
		t.Error("config check disclosed or proposed a rewrite for the value")
	}
	if wantCode == exitFindings {
		if !strings.Contains(stdout, key+"=[invalid]") || !strings.Contains(stdout, "Choose true or false") {
			t.Error("config check omitted the invalid setting or its manual review guidance")
		}
	} else if strings.Contains(stdout, key) {
		t.Error("config check reported an invalid setting unused by this provider")
	}
}

func TestConfigCheck_AFileNamedTwiceIsRewrittenOnce(t *testing.T) {
	path := writeTemp(t, ".env", dirtyEnv)
	// The same file spelled two ways.
	other := filepath.Join(filepath.Dir(path), ".", "sub", "..", ".env")

	code, stdout, stderr := runCheck(t, nil, "--env-file", path, "--env-file", other, "--env-file", path, "--write")

	if code != exitClean {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	if got := readTemp(t, path); got != cleanedEnv {
		t.Errorf("file = %q, want %q", got, cleanedEnv)
	}
	if strings.Count(stdout, "rewrote") != 1 {
		t.Errorf("want one rewrite line:\n%s", stdout)
	}
}

func TestConfigCheck_AFileCannotBeBothKinds(t *testing.T) {
	path := writeTemp(t, "stack.yml", "services: {}\n")

	code, _, stderr := runCheck(t, nil, "--env-file", path, "--compose", path)

	if code != exitUsage || !strings.Contains(stderr, "both --env-file and --compose") {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
}

func TestConfigCheck_HelpExplainsEnvFileQuoting(t *testing.T) {
	_, _, stderr := runCheck(t, nil, "--help")

	for _, want := range []string{"Docker Compose", "docker run --env-file"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("help should contain %q:\n%s", want, stderr)
		}
	}
}

func TestConfigCheck_SharedComposeAnchorIsReportedAndRewrittenOnce(t *testing.T) {
	src := `x-env: &env
  DNSWEAVER_DNS_TYPE: rfc2136
  DNSWEAVER_DNS_USE_TCP: "yes"
services:
  a:
    environment: *env
  b:
    environment:
      <<: *env
      OTHER: "1"
`
	path := writeTemp(t, "compose.yml", src)

	code, stdout, stderr := runCheck(t, nil, "--no-env", "--compose", path, "--write")

	if code != exitClean {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	want := strings.Replace(src, `"yes"`, `"false"`, 1)
	if got := readTemp(t, path); got != want {
		t.Errorf("file = %q, want %q", got, want)
	}
	if !strings.Contains(stdout, "rewrote 1 value(s)") {
		t.Errorf("want exactly one value rewritten:\n%s", stdout)
	}
}

func TestConfigCheck_WriteLeavesAValueAnotherSettingReadsForReview(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\nDNSWEAVER_DRY_RUN=${DNSWEAVER_DNS_USE_TCP}\n"
	path := writeTemp(t, ".env", src)

	code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

	if code != exitFindings {
		t.Fatalf("code = %d, want %d while manual review remains; stdout = %q", code, exitFindings, stdout)
	}
	if got := readTemp(t, path); got != src {
		t.Errorf("file = %q, want it untouched", got)
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was written although nothing changed")
	}
	for _, want := range []string{"DNSWEAVER_DNS_USE_TCP=yes", "DNSWEAVER_DRY_RUN", "still need a manual change"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout should contain %q:\n%s", want, stdout)
		}
	}
}

func TestConfigCheck_WriteLeavesAConditionalSettingForReview(t *testing.T) {
	src := "DNSWEAVER_DNS_TYPE=${DRIVER:-rfc2136}\nDNSWEAVER_DNS_USE_TCP=yes\n"
	path := writeTemp(t, ".env", src)

	code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

	if code != exitFindings {
		t.Fatalf("code = %d, want %d; stdout = %q", code, exitFindings, stdout)
	}
	if got := readTemp(t, path); got != src {
		t.Errorf("file = %q, want it untouched", got)
	}
}

func TestConfigCheck_TabDoesNotIntroduceADotenvComment(t *testing.T) {
	for _, tc := range []struct {
		name, src, finding string
	}{
		{
			name:    "reference after hash",
			src:     "DNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\nBANNER=mode\t#${DNSWEAVER_DNS_USE_TCP}\n",
			finding: "DNSWEAVER_DNS_USE_TCP=yes",
		},
		{
			name:    "malformed boolean",
			src:     "DNSWEAVER_DRY_RUN=true\t# audit\n",
			finding: "DNSWEAVER_DRY_RUN",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, ".env", tc.src)
			code, stdout, stderr := runCheck(t, nil, "--no-env", "--env-file", path, "--write")
			if code != exitFindings || !strings.Contains(stdout, tc.finding) {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want a finding for %s", code, stdout, stderr, tc.finding)
			}
			if got := readTemp(t, path); got != tc.src {
				t.Errorf("file = %q, want it untouched", got)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Errorf("backup stat error = %v, want no backup", err)
			}
		})
	}
}

func TestConfigCheck_WriteNeverEditsInsideAMultilineValue(t *testing.T) {
	src := "NOTE=\"a\nDNSWEAVER_DNS_TYPE=rfc2136\nDNSWEAVER_DNS_USE_TCP=yes\n\"\nDNSWEAVER_DRY_RUN=true\n"
	path := writeTemp(t, ".env", src)

	code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--write")

	if code != exitClean || readTemp(t, path) != src {
		t.Fatalf("code = %d, file = %q, stdout = %q; want a clean exit and the file untouched", code, readTemp(t, path), stdout)
	}
}

func TestConfigCheck_ProcessEnvironmentDollarIsAFinding(t *testing.T) {
	code, stdout, _ := runCheck(t, []string{"DNSWEAVER_DRY_RUN=$oops"})

	if code != exitFindings || strings.Contains(stdout, "substitution") || strings.Contains(stdout, "$oops") || !strings.Contains(stdout, "DNSWEAVER_DRY_RUN=[invalid]") {
		t.Fatalf("exit %d, expected a redacted finding for a literal dollar value", code)
	}
}

func TestConfigCheck_WriteRefusesAFileEditedAfterTheScan(t *testing.T) {
	scanned := dirtyEnv
	edited := dirtyEnv + "MY_NEW_SETTING=1\n"
	path := writeTemp(t, ".env", edited)
	results, _ := configcheck.Check([]configcheck.Block{configcheck.ParseEnvFile(path, []byte(scanned))})
	var stdout, stderr bytes.Buffer

	code := writeCheckFixes(&stdout, &stderr, []string{path}, map[string][]byte{path: []byte(scanned)}, results)

	if code != exitUsage {
		t.Fatalf("code = %d, want %d; stderr = %q", code, exitUsage, stderr.String())
	}
	if got := readTemp(t, path); got != edited {
		t.Errorf("file = %q, want the edit kept", got)
	}
	if !strings.Contains(stderr.String(), "changed after it was checked") {
		t.Errorf("stderr = %q, want the refusal reported", stderr.String())
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was written although nothing was replaced")
	}
}

func TestConfigCheck_ComposeReferencesOutsideEnvironmentHoldDotenv(t *testing.T) {
	src := "DNSWEAVER_DNS_USE_TCP=yes\n"
	for field, value := range map[string]string{
		"env_file": "runtime-${DNSWEAVER_DNS_USE_TCP}.env",
		"image":    "weaver:$DNSWEAVER_DNS_USE_TCP",
		"command":  "[\"run\", \"${OPTION:-${DNSWEAVER_DNS_USE_TCP}}\"]",
		"labels":   "[\"example.flag=${DNSWEAVER_DNS_USE_TCP}\"]",
	} {
		t.Run(field, func(t *testing.T) {
			path := writeTemp(t, ".env", src)
			compose := writeTemp(t, "compose.yaml", "services:\n  dns:\n    "+field+": "+value+"\n")
			code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--compose", compose, "--write")
			if code != exitFindings || readTemp(t, path) != src || !strings.Contains(stdout, field) {
				t.Fatalf("code = %d, file = %q, stdout = %q; want the reference held for review", code, readTemp(t, path), stdout)
			}
		})
	}
}

func TestConfigCheck_DotenvQuoteBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		code        int
	}{
		{"colon delimiter", "export APP.banner: 'first\nDNSWEAVER_DNS_USE_TCP=yes\nlast'\n", exitClean},
		{"unterminated quote", "DNSWEAVER_DNS_USE_TCP=yes\nBANNER: 'first\nDNSWEAVER_DRY_RUN=yes\n", exitFindings},
		{"text after quote", "DNSWEAVER_DNS_USE_TCP=yes\nBANNER=\"first\" unexpected\n", exitFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, ".env", tc.input)
			code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--write")
			if code != tc.code || readTemp(t, path) != tc.input {
				t.Fatalf("code = %d, file = %q, stdout = %q; want code %d and unchanged file", code, readTemp(t, path), stdout, tc.code)
			}
		})
	}
}

func TestConfigCheck_DotenvDistinguishesLiteralAndUnresolvedDollar(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"DNSWEAVER_DRY_RUN='$oops'\n", "DNSWEAVER_DRY_RUN=[invalid]"},
		{"DNSWEAVER_DRY_RUN=\"${OPTION:-true}\"\n", "uses a variable substitution"},
		{"DNSWEAVER_DRY_RUN=$OPTION\nDNSWEAVER_DNS_USE_TCP=yes\n", "uses a variable substitution"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			path := writeTemp(t, ".env", tc.input)
			code, stdout, _ := runCheck(t, nil, "--no-env", "--env-file", path, "--write")
			if code != exitFindings || strings.Contains(stdout, "$oops") || !strings.Contains(stdout, tc.want) {
				t.Fatalf("exit %d, expected a redacted finding containing %q", code, tc.want)
			}
		})
	}
}
