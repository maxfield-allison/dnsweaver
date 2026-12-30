package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// markedRow is the text Pi-hole stores for the fixture record: the row plus the
// owner comment dnsweaver writes in the same call.
const markedRow = "192.0.2.1 healthy.example.test # dnsweaver-owner=v1 instance=default"

func TestPiHoleAutoV6RetryAndRestart(t *testing.T) {
	if runPiHoleMigrationChild() {
		return
	}
	var probes, writes, reads atomic.Int32
	var mu sync.Mutex
	var rows []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/info/login":
			if probes.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = fmt.Fprint(w, `{"dns":true,"https_port":443}`)
		case r.Method == "POST" && r.URL.Path == "/api/auth":
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
		case r.Method == "GET" && r.URL.Path == "/api/config/dns":
			reads.Add(1)
			mu.Lock()
			stored, _ := json.Marshal(append([]string{}, rows...))
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"config":{"dns":{"hosts":%s,"cnameRecords":[]}}}`, stored)
		case r.Method == "PUT" && r.URL.Path == "/api/config/dns/hosts/"+markedRow:
			if probes.Load() < 2 {
				t.Error("record sent before the server was identified")
			}
			writes.Add(1)
			mu.Lock()
			rows = append(rows, markedRow)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()
	const router = "http:\n  routers:\n    fixture:\n      rule: Host(`healthy.example.test`)\n      service: fixture\n"
	path := filepath.Join(t.TempDir(), "fixture.yml")
	if err := os.WriteFile(path, []byte(router), 0600); err != nil {
		t.Fatal(err)
	}
	// The first run writes the marked row; the restart lists it back as its own
	// and writes nothing more.
	for attempt := range 2 {
		before := reads.Load()
		output := runConfirmedPiHole(t, backend.URL, path)
		if !strings.Contains(output, "reconciliation complete") || writes.Load() != 1 || reads.Load() <= before {
			t.Fatalf("attempt %d: reads since start=%d, writes=%d, output=%s", attempt, reads.Load()-before, writes.Load(), output)
		}
		if attempt == 0 && !strings.Contains(output, "Pi-hole API versions confirmed") {
			t.Fatal("retry did not release the initial scan")
		}
		if strings.Contains(output, "fixture-password") || strings.Contains(output, "fixture-session") {
			t.Fatal("provider credentials reached logs")
		}
	}
}

// The periodic tick is outside the test deadline. Only confirmation can
// start the first scan after the transient version failure.
func runConfirmedPiHole(t *testing.T, baseURL, path string) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var config net.ListenConfig
	socket, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(socket.Addr().String())
	if closeErr := socket.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPiHoleAutoV6RetryAndRestart$", "--")
	cmd.Env = []string{
		piHoleMigrationChild + "=1", "DNSWEAVER_PLATFORM=none", "DNSWEAVER_INSTANCES=healthy",
		"DNSWEAVER_HEALTH_ADDRESS=127.0.0.1", "DNSWEAVER_HEALTH_PORT=" + port,
		"DNSWEAVER_SOURCES=traefik", "DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS=" + path,
		"DNSWEAVER_DRY_RUN=false", "DNSWEAVER_OWNERSHIP_TRACKING=false", "DNSWEAVER_RECONCILE_INTERVAL=1h",
		"DNSWEAVER_HEALTHY_TYPE=pihole", "DNSWEAVER_HEALTHY_TARGET=192.0.2.1",
		"DNSWEAVER_HEALTHY_DOMAINS=healthy.example.test", "DNSWEAVER_HEALTHY_URL=" + baseURL,
		"DNSWEAVER_HEALTHY_PASSWORD=fixture-password", "DNSWEAVER_HEALTHY_API_VERSION=auto",
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(out)
	var b strings.Builder
	stopped := false
	for scanner.Scan() {
		line := scanner.Text()
		b.WriteString(line)
		b.WriteByte('\n')
		if !stopped && strings.Contains(line, "reconciliation complete") {
			stopped = true
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Errorf("stopping child: %v", err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Error(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("process: %v: %s", err, b.String())
	}
	return b.String()
}
