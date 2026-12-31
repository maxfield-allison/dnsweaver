package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestValidateOnlyStartupControls(t *testing.T) {
	const helper = "DNSWEAVER_VALIDATE_MODE_TEST_CHILD"
	const invalid = "misplaced-sensitive-value"
	if os.Getenv(helper) == "1" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, value, arg, dryRun, providerBool, algorithm, want string
		wantExit                                                int
	}{
		{name: "unset uses startup mode", dryRun: "ture", want: "loading configuration", wantExit: 1},
		{name: "on selects validation", value: " On ", dryRun: "true", want: "Configuration is valid."},
		{name: "off selects startup", value: " off ", dryRun: "ture", want: "loading configuration", wantExit: 1},
		{name: "typo fails before config load", value: invalid, dryRun: "ture", want: "Configuration error: DNSWEAVER_VALIDATE_ONLY: invalid boolean", wantExit: 1},
		{name: "true flag requests validation with false env", value: "false", arg: "--validate", dryRun: "true", want: "Configuration is valid."},
		{name: "false flag preserves validation requested by env", value: "true", arg: "--validate=false", dryRun: "true", want: "Configuration is valid."},
		{name: "true flag still checks malformed env", value: invalid, arg: "--validate", dryRun: "ture", want: "Configuration error: DNSWEAVER_VALIDATE_ONLY: invalid boolean", wantExit: 1},
		{name: "false flag still checks malformed env", value: invalid, arg: "--validate=false", dryRun: "ture", want: "Configuration error: DNSWEAVER_VALIDATE_ONLY: invalid boolean", wantExit: 1},
		{name: "validation rejects other malformed globals", value: "on", dryRun: "ture", want: "Configuration validation failed:", wantExit: 1},
		{name: "startup rejects malformed provider boolean", dryRun: "true", providerBool: invalid, want: "DNSWEAVER_DNS_AUTO_HTTPS_RECORDS: invalid boolean", wantExit: 1},
		{name: "validation rejects malformed provider boolean", value: "on", dryRun: "true", providerBool: invalid, want: "DNSWEAVER_DNS_AUTO_HTTPS_RECORDS: invalid boolean", wantExit: 1},
		{name: "flag rejects unsupported signing", arg: "--validate", dryRun: "true", algorithm: "gss-tsig", want: "providers[dns].config.TSIG_ALGORITHM: unsupported tsig_algorithm", wantExit: 1},
		{name: "environment hides invalid algorithm", value: "true", dryRun: "true", algorithm: invalid, want: "unsupported tsig_algorithm", wantExit: 1},
		{name: "normalized signing alias", arg: "--validate", dryRun: "true", algorithm: " SHA256 ", want: "Configuration is valid."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"-test.run=^TestValidateOnlyStartupControls$", "--"}
			if tt.arg != "" {
				args = append(args, tt.arg)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, args...)
			// The child can only see synthetic DNS configuration. Even if it
			// reaches a provider by mistake, it can only dial loopback.
			providerType := "technitium"
			if tt.algorithm != "" {
				providerType = "rfc2136"
			}
			cmd.Env = []string{
				helper + "=1",
				"DNSWEAVER_PLATFORM=none",
				"DNSWEAVER_INSTANCES=dns",
				"DNSWEAVER_DNS_TYPE=" + providerType,
				"DNSWEAVER_DNS_URL=http://127.0.0.1:1",
				"DNSWEAVER_DNS_TOKEN=fixture-token",
				"DNSWEAVER_DNS_ZONE=example.test",
				"DNSWEAVER_DNS_TARGET=192.0.2.1",
				"DNSWEAVER_DNS_DOMAINS=example.test",
				"DNSWEAVER_DNS_AUTO_HTTPS_RECORDS=" + tt.providerBool,
				"DNSWEAVER_VALIDATE_ONLY=" + tt.value,
				"DNSWEAVER_DRY_RUN=" + tt.dryRun,
			}
			if tt.algorithm != "" {
				cmd.Env = append(cmd.Env,
					"DNSWEAVER_DNS_SERVER=127.0.0.1:1",
					"DNSWEAVER_DNS_ZONE=example.test.",
					"DNSWEAVER_DNS_TSIG_KEY_NAME=fixture.",
					"DNSWEAVER_DNS_TSIG_SECRET="+base64.StdEncoding.EncodeToString([]byte("fixture-only")),
					"DNSWEAVER_DNS_TSIG_ALGORITHM="+tt.algorithm,
				)
			}
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			exitCode := 0
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			got := string(output)
			if strings.Contains(got, invalid) || strings.Contains(got, "ture") {
				t.Fatal("startup output exposed a rejected environment value")
			}
			if exitCode != tt.wantExit || !strings.Contains(got, tt.want) {
				t.Fatalf("exit = %d, output = %q, want exit %d and output containing %q", exitCode, got, tt.wantExit, tt.want)
			}
		})
	}
}
