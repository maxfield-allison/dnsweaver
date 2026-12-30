package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const piHoleMigrationChild = "DNSWEAVER_PIHOLE_MIGRATION_TEST_CHILD"

func runPiHoleMigrationChild() bool {
	if os.Getenv(piHoleMigrationChild) == "1" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return true
	}
	return false
}

func TestPiHoleMigrationFailsBeforeClientCalls(t *testing.T) {
	if runPiHoleMigrationChild() {
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("an invalid configuration made a request to %s", r.URL)
		http.NotFound(w, r)
	}))
	defer server.Close()

	const invalid = "misplaced-sensitive-boolean"
	for _, tt := range []struct{ name, flag, dryRun string }{
		{name: "startup rejects v5 with another provider present", dryRun: "true"},
		{name: "validate collects v5 and malformed boolean", flag: "--validate", dryRun: invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"-test.run=^TestPiHoleMigrationFailsBeforeClientCalls$", "--"}
			if tt.flag != "" {
				args = append(args, tt.flag)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, args...)
			cmd.Env = []string{
				piHoleMigrationChild + "=1", "DNSWEAVER_PLATFORM=none", "DNSWEAVER_INSTANCES=healthy,legacy",
				"DNSWEAVER_HEALTHY_TYPE=technitium", "DNSWEAVER_HEALTHY_TARGET=192.0.2.1",
				"DNSWEAVER_HEALTHY_DOMAINS=healthy.example.test", "DNSWEAVER_HEALTHY_URL=" + server.URL,
				"DNSWEAVER_HEALTHY_TOKEN=fixture-token", "DNSWEAVER_HEALTHY_ZONE=example.test",
				"DNSWEAVER_LEGACY_TYPE=pihole", "DNSWEAVER_LEGACY_TARGET=192.0.2.2",
				"DNSWEAVER_LEGACY_DOMAINS=legacy.example.test", "DNSWEAVER_LEGACY_URL=" + server.URL,
				"DNSWEAVER_LEGACY_PASSWORD=fixture-password", "DNSWEAVER_LEGACY_API_VERSION=v5",
				"DNSWEAVER_DRY_RUN=" + tt.dryRun,
			}
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("command = %v, want exit 1", err)
			}
			got := string(output)
			if strings.Contains(got, invalid) || strings.Contains(got, "dnsweaver starting") {
				t.Fatal("command exposed rejected input or reached startup")
			}
			if !strings.Contains(got, "DNSWEAVER_LEGACY_API_VERSION: dnsweaver 4.0 removed Pi-hole v5 API mode") {
				t.Fatalf("command output lacks the v5 migration error: %q", got)
			}
			if tt.dryRun == invalid && !strings.Contains(got, "DNSWEAVER_DRY_RUN: invalid boolean") {
				t.Fatalf("command output lacks the boolean validation error: %q", got)
			}
		})
	}
}

func TestPiHoleAutoV5StopsBeforeReconciliation(t *testing.T) {
	if runPiHoleMigrationChild() {
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name             string
		initiallyOffline bool
		order            string
	}{
		{name: "detected on startup", order: "healthy,legacy"},
		{name: "detected first", order: "legacy,healthy"},
		{name: "detected on retry", order: "healthy,legacy", initiallyOffline: true},
		{name: "detected first on retry", order: "legacy,healthy", initiallyOffline: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var v6Probes, healthyChecks, writes atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/healthy/api/auth":
					healthyChecks.Add(1)
					_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
				case r.Method == http.MethodGet && r.URL.Path == "/healthy/api/config/dns":
					healthyChecks.Add(1)
					_, _ = fmt.Fprint(w, `{"config":{"dns":{"hosts":[],"cnameRecords":[]}}}`)
				case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/healthy/api/config/dns/hosts/"):
					writes.Add(1)
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodGet && r.URL.Path == "/legacy/api/info/login":
					if v6Probes.Add(1) == 1 && tt.initiallyOffline {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					http.NotFound(w, r)
				case r.Method == http.MethodGet && r.URL.Path == "/legacy/admin/api.php" && r.URL.RawQuery == "version":
					_, _ = fmt.Fprint(w, `{"version":3}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer backend.Close()

			const router = "http:\n  routers:\n    fixture:\n      rule: Host(`healthy.example.test`)\n      service: fixture\n"
			path := filepath.Join(t.TempDir(), "fixture.yml")
			if err := os.WriteFile(path, []byte(router), 0o600); err != nil {
				t.Fatal(err)
			}
			var listenConfig net.ListenConfig
			listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, err := net.SplitHostPort(listener.Addr().String())
			if closeErr := listener.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPiHoleAutoV5StopsBeforeReconciliation$", "--")
			cmd.Env = []string{
				piHoleMigrationChild + "=1", "DNSWEAVER_PLATFORM=none", "DNSWEAVER_INSTANCES=" + tt.order,
				"DNSWEAVER_HEALTH_ADDRESS=127.0.0.1", "DNSWEAVER_HEALTH_PORT=" + port,
				"DNSWEAVER_SOURCES=traefik", "DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS=" + path,
				"DNSWEAVER_DRY_RUN=false", "DNSWEAVER_OWNERSHIP_TRACKING=false",
				"DNSWEAVER_HEALTHY_TYPE=pihole", "DNSWEAVER_HEALTHY_TARGET=192.0.2.1",
				"DNSWEAVER_HEALTHY_DOMAINS=healthy.example.test", "DNSWEAVER_HEALTHY_URL=" + backend.URL + "/healthy",
				"DNSWEAVER_HEALTHY_PASSWORD=fixture-password", "DNSWEAVER_HEALTHY_API_VERSION=v6",
				"DNSWEAVER_LEGACY_TYPE=pihole", "DNSWEAVER_LEGACY_TARGET=192.0.2.2",
				"DNSWEAVER_LEGACY_DOMAINS=legacy.example.test", "DNSWEAVER_LEGACY_URL=" + backend.URL + "/legacy",
				"DNSWEAVER_LEGACY_PASSWORD=fixture-password", "DNSWEAVER_LEGACY_API_VERSION=auto",
			}
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(output), "dnsweaver 4.0 removed Pi-hole v5 API mode") {
				t.Fatalf("command = %v, output = %q, want fatal v5 error", err, output)
			}
			if got := healthyChecks.Load(); got != 0 {
				t.Errorf("peer readiness ran before rejecting v5: %d checks", got)
			}
			if got := writes.Load(); got != 0 || strings.Contains(string(output), "reconciliation complete") {
				t.Errorf("reconciliation ran before rejecting v5, writes = %d", got)
			}
			if tt.initiallyOffline && (v6Probes.Load() < 2 || !strings.Contains(string(output), "waiting for Pi-hole auto detection before reconciliation")) {
				t.Errorf("retry did not exercise the gate: probes = %d, output = %q", v6Probes.Load(), output)
			}
		})
	}
}
