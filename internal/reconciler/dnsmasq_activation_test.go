package reconciler

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"

	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/dnsmasq"
)

func TestDnsmasqActivationRecoversOnCompleteWritableCycle(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "activate")
	attempts := filepath.Join(dir, "attempts")
	okFile := filepath.Join(dir, "ready")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf x >> \"$1\"\ntest -f \"$2\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &dnsmasq.Config{ConfigDir: dir, InstanceID: "test-instance", ReloadCommand: script + " " + attempts + " " + okFile, TTL: 300}
	claim := hintedA("app.example.com", "192.0.2.10")
	src := newTestMockSource("native", *claim)
	r, _, registry := liveSetHarness(t, setTestCapabilities(false, false), src, []workload.Workload{{ID: "one", Platform: workload.PlatformDocker}})
	instance, _ := registry.Get("dns")

	newBackend := func() *dnsmasq.Provider {
		t.Helper()
		backend, err := dnsmasq.New("dns", cfg, dnsmasq.WithProviderLogger(quietLogger()))
		if err != nil {
			t.Fatal(err)
		}
		instance.Provider = backend
		return backend
	}
	assertAttempts := func(want string) {
		t.Helper()
		data, err := os.ReadFile(attempts)
		if err != nil || string(data) != want {
			t.Fatalf("activation attempts = %q, error = %v, want %q", data, err, want)
		}
	}

	backend := newBackend()
	result := safetyReconcile(t, r)
	if result.FailedCount() == 0 || !backend.PublishPending() {
		t.Fatalf("expected failed activation and pending publication, actions = %v", result.Actions)
	}
	assertAttempts("x")
	before, err := os.Stat(cfg.ConfigFilePath())
	if err != nil {
		t.Fatal(err)
	}

	result = safetyReconcile(t, r)
	if result.FailedCount() != 1 || result.Actions[0].Type != ActionPublish {
		t.Fatalf("failed no-change activation was not reported: %v", result.Actions)
	}
	assertAttempts("xx")
	if !backend.PublishPending() {
		t.Fatal("a second failed attempt cleared pending activation")
	}

	backend = newBackend()
	r = New(r.listers, r.sources, registry, WithConfig(r.config), WithLogger(quietLogger()))
	r.SetDryRun(true)
	src.hostnames = append(src.hostnames, *hintedA("preview.example.com", "192.0.2.11"))
	preview := safetyReconcile(t, r)
	if len(preview.Created()) != 1 || preview.Created()[0].Hostname != "preview.example.com" {
		t.Fatalf("preview omitted the planned write: %v", preview.Actions)
	}
	src.hostnames = src.hostnames[:1]
	r.SetDryRun(false)
	src.err = errors.New("partial source")
	safetyReconcile(t, r)
	assertAttempts("xx")
	if !backend.PublishPending() {
		t.Fatal("preview or partial cycle cleared startup activation")
	}

	if err := os.WriteFile(okFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	src.err = nil
	safetyReconcile(t, r)
	if backend.PublishPending() {
		t.Fatal("successful activation still pending")
	}
	safetyReconcile(t, r)
	assertAttempts("xxx")
	after, err := os.Stat(cfg.ConfigFilePath())
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("managed file was replaced during activation retry, stat error = %v", err)
	}
}

func TestDnsmasqStartupActivationFailureCountsWithoutRecordSets(t *testing.T) {
	cfg := &dnsmasq.Config{ConfigDir: t.TempDir(), InstanceID: "test-instance", ReloadCommand: "false"}
	if err := os.WriteFile(cfg.ConfigFilePath(), []byte("# dnsweaver-owner=v1 instance=test-instance\n"), 0600); err != nil {
		t.Fatal(err)
	}
	backend, err := dnsmasq.New("dns", cfg, dnsmasq.WithProviderLogger(quietLogger()))
	if err != nil {
		t.Fatal(err)
	}
	src := newTestMockSource("native")
	r, _, registry := liveSetHarness(t, setTestCapabilities(false, false), src, nil)
	instance, _ := registry.Get("dns")
	instance.Provider = backend
	failures := metrics.ReconciliationsTotal.WithLabelValues(reconciliationStatusError)
	before := testutil.ToFloat64(failures)
	result := safetyReconcile(t, r)
	if len(result.Actions) != 1 || result.FailedCount() != 1 || result.Actions[0].Type != ActionPublish {
		t.Fatalf("startup activation failure with no sets = %v", result.Actions)
	}
	if got := result.Actions[0].String(); !strings.HasPrefix(got, "[failed] publish (dns): managed file activation failed") {
		t.Fatalf("unexpected activation failure description: %q", got)
	}
	if got := testutil.ToFloat64(failures); got != before+1 {
		t.Fatalf("failed reconciliations = %v, want %v", got, before+1)
	}
}
