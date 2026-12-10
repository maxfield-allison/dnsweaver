package reconciler

import (
	"context"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// These tests pin what a restarted process does on a provider that cannot store
// ownership TXT markers (dnsmasq, Pi-hole file mode, AdGuard Home). Matching the
// configured target does not grant authority over a pre-existing record, so such
// a record stays unless adoption is enabled. docs/configuration/multi-instance.md
// and the provider pages describe the same limit.

const restartTarget = "192.0.2.1"

func restartRecord(hostname string) provider.Record {
	return provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: restartTarget, TTL: 300}
}

func restartClaims(names ...string) source.Hostnames {
	claims := make(source.Hostnames, 0, len(names))
	for _, name := range names {
		claims = append(claims, source.Hostname{Name: name, Source: "traefik"})
	}
	return claims
}

// restartedNoTXTHarness builds a reconciler with no memory of earlier cycles over
// a TXT-less provider that already holds records: the state a process finds
// after a restart.
func restartedNoTXTHarness(t *testing.T, adopt bool, existing []provider.Record, desired ...string) (*Reconciler, *testMockProvider, *testMockSource) {
	t.Helper()
	sourceMock := newTestMockSource("traefik", restartClaims(desired...)...)
	workloads := []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	r, mock, _ := liveSetHarness(t, setTestCapabilities(false, false), sourceMock, workloads)
	r.config.AdoptExisting = adopt
	for _, record := range existing {
		mock.AddRecord(record)
	}
	return r, mock, sourceMock
}

func TestReconcile_NoTXTProviderLeavesPreRestartRecordsWithoutAdoption(t *testing.T) {
	existing := []provider.Record{restartRecord("a.example.com"), restartRecord("gone.example.com")}
	r, mock, sourceMock := restartedNoTXTHarness(t, false, existing, "a.example.com")

	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("first Reconcile() error = %v", err)
	}
	// The workload behind a.example.com goes away after the restart.
	sourceMock.hostnames = nil
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("second Reconcile() error = %v", err)
	}

	if deleted := mock.GetDeleted(); len(deleted) != 0 {
		t.Fatalf("deleted = %+v, want pre-restart records left in place without adoption", deleted)
	}
}

func TestReconcile_NoTXTProviderAdoptionCoversRecordsStillDeclaredAtRestart(t *testing.T) {
	existing := []provider.Record{restartRecord("a.example.com")}
	r, mock, sourceMock := restartedNoTXTHarness(t, true, existing, "a.example.com")

	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("first Reconcile() error = %v", err)
	}
	sourceMock.hostnames = nil
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatalf("second Reconcile() error = %v", err)
	}

	deleted := mock.GetDeleted()
	if len(deleted) != 1 || deleted[0].Hostname != "a.example.com" {
		t.Fatalf("deleted = %+v, want the adopted a.example.com record removed once its workload left", deleted)
	}
}

func TestReconcile_NoTXTProviderAdoptionDoesNotReachNamesRemovedWhileDown(t *testing.T) {
	existing := []provider.Record{restartRecord("a.example.com"), restartRecord("gone.example.com")}
	r, mock, _ := restartedNoTXTHarness(t, true, existing, "a.example.com")

	for cycle := 1; cycle <= 2; cycle++ {
		if _, err := r.Reconcile(context.Background()); err != nil {
			t.Fatalf("Reconcile() cycle %d error = %v", cycle, err)
		}
	}

	for _, deleted := range mock.GetDeleted() {
		if deleted.Hostname == "gone.example.com" {
			t.Fatalf("deleted %+v, want a name no source declares after the restart left alone", deleted)
		}
	}
}
