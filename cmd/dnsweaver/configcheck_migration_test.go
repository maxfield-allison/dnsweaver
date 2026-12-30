package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Exercise the upgrade guide's migration with both file formats and a typo
// that requires the operator to choose a value after the safe edits.
func TestConfigCheck_ThreeSevenMigration(t *testing.T) {
	const beforeEnv = `# Keep the 3.x behavior
DNSWEAVER_LOCAL_TYPE=technitium
export DNSWEAVER_LOCAL_AUTO_HTTPS_RECORDS='yes' # companion records
DNSWEAVER_VALIDATE_ONLY="on"
DNSWEAVER_DRY_RUN=ture
DNSWEAVER_CLEANUP_ORPHANS=false
`
	const afterEnv = `# Keep the 3.x behavior
DNSWEAVER_LOCAL_TYPE=technitium
export DNSWEAVER_LOCAL_AUTO_HTTPS_RECORDS='false' # companion records
DNSWEAVER_VALIDATE_ONLY="false"
DNSWEAVER_DRY_RUN=ture
DNSWEAVER_CLEANUP_ORPHANS=false
`
	const beforeCompose = `services:
  dynamic:
    environment:
      DNSWEAVER_DNS_TYPE: rfc2136
      DNSWEAVER_DNS_USE_TCP: "on" # transport
  file:
    environment:
      - DNSWEAVER_EDGE_TYPE=dnsmasq
      - DNSWEAVER_EDGE_SSH_STRICT_HOST_KEY_CHECKING=off # host verification
`
	const afterCompose = `services:
  dynamic:
    environment:
      DNSWEAVER_DNS_TYPE: rfc2136
      DNSWEAVER_DNS_USE_TCP: "false" # transport
  file:
    environment:
      - DNSWEAVER_EDGE_TYPE=dnsmasq
      - DNSWEAVER_EDGE_SSH_STRICT_HOST_KEY_CHECKING=true # host verification
`
	envPath := writeTemp(t, ".env", beforeEnv)
	composePath := writeTemp(t, "compose.yaml", beforeCompose)
	args := []string{"--no-env", "--env-file", envPath, "--compose", composePath}
	const typoExplanation = "dnsweaver 3.x does not recognize it and keeps the value from the config file, or the default (false) if the file sets none; dnsweaver 4.0 will refuse to start."
	const chooseDryRun = "Choose true or false for DNSWEAVER_DRY_RUN."
	const readsTrue = "dnsweaver 3.x does not recognize it and uses false; dnsweaver 4.0 will read it as true."

	code, stdout, stderr := runCheck(t, nil, args...)
	if code != 1 || stderr != "" {
		t.Fatalf("read-only check: code = %d, stdout = %q, stderr = %q; want findings", code, stdout, stderr)
	}
	for _, finding := range []struct {
		path, input, explanation, advice string
		line                             int
	}{
		{envPath, "DNSWEAVER_LOCAL_AUTO_HTTPS_RECORDS=yes", readsTrue, "To keep today's behavior: DNSWEAVER_LOCAL_AUTO_HTTPS_RECORDS=false", 3},
		{envPath, "DNSWEAVER_VALIDATE_ONLY=on", readsTrue, "To keep today's behavior: DNSWEAVER_VALIDATE_ONLY=false", 4},
		{envPath, "DNSWEAVER_DRY_RUN=[invalid]", typoExplanation, chooseDryRun, 5},
		{composePath, "DNSWEAVER_DNS_USE_TCP=on", readsTrue, "To keep today's behavior: DNSWEAVER_DNS_USE_TCP=false", 5},
		{composePath, "DNSWEAVER_EDGE_SSH_STRICT_HOST_KEY_CHECKING=off", "dnsweaver 3.x does not recognize it and keeps true; dnsweaver 4.0 will read it as false.", "To keep today's behavior: DNSWEAVER_EDGE_SSH_STRICT_HOST_KEY_CHECKING=true", 9},
	} {
		want := fmt.Sprintf("%s:%d  %s\n    %s\n    %s\n", finding.path, finding.line, finding.input, finding.explanation, finding.advice)
		if !strings.Contains(stdout, want) {
			t.Errorf("read-only output missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stdout, "5 setting(s) read differently") {
		t.Errorf("read-only check should report five findings:\n%s", stdout)
	}
	assertMigrationFile(t, envPath, beforeEnv)
	assertMigrationFile(t, composePath, beforeCompose)
	assertMigrationBackupAbsent(t, envPath+".bak")
	assertMigrationBackupAbsent(t, composePath+".bak")

	args = append(args, "--write")
	code, stdout, stderr = runCheck(t, nil, args...)
	if code != 1 || stderr != "" || !strings.Contains(stdout, "1 setting(s) still need a manual change") {
		t.Fatalf("first write: code = %d, stdout = %q, stderr = %q; want the dry-run typo left for review", code, stdout, stderr)
	}
	for _, path := range []string{envPath, composePath} {
		want := fmt.Sprintf("rewrote 2 value(s) in %s (original saved as %s.bak)", path, path)
		if !strings.Contains(stdout, want) {
			t.Errorf("first write output missing %q:\n%s", want, stdout)
		}
	}
	assertMigrationFile(t, envPath, afterEnv)
	assertMigrationFile(t, composePath, afterCompose)
	assertMigrationFile(t, envPath+".bak", beforeEnv)
	assertMigrationFile(t, composePath+".bak", beforeCompose)

	code, stdout, stderr = runCheck(t, nil, args...)
	if code != 1 || stderr != "" || !strings.Contains(stdout, chooseDryRun) ||
		!strings.Contains(stdout, "1 setting(s) still need a manual change") || strings.Contains(stdout, "rewrote") {
		t.Fatalf("repeated write: code = %d, stdout = %q, stderr = %q; want only the dry-run typo", code, stdout, stderr)
	}
	assertMigrationFile(t, envPath, afterEnv)
	assertMigrationFile(t, composePath, afterCompose)

	resolvedEnv := strings.Replace(afterEnv, "DNSWEAVER_DRY_RUN=ture", "DNSWEAVER_DRY_RUN=true", 1)
	if err := os.WriteFile(envPath, []byte(resolvedEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCheck(t, nil, args...)
	if code != 0 || stderr != "" || stdout != "No setting reads differently in dnsweaver 4.0.\n" {
		t.Fatalf("write after choosing a dry-run value: code = %d, stdout = %q, stderr = %q; want clean", code, stdout, stderr)
	}
	assertMigrationFile(t, envPath, resolvedEnv)
	assertMigrationFile(t, composePath, afterCompose)
	assertMigrationFile(t, envPath+".bak", beforeEnv)
	assertMigrationFile(t, composePath+".bak", beforeCompose)
	assertMigrationBackupAbsent(t, envPath+".bak.1")
	assertMigrationBackupAbsent(t, composePath+".bak.1")
}

func assertMigrationFile(t *testing.T, path, want string) {
	t.Helper()
	if got := readTemp(t, path); got != want {
		t.Errorf("%s =\n%s\nwant\n%s", path, got, want)
	}
}

func assertMigrationBackupAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("stat %s = %v, want file absent", path, err)
	}
}
