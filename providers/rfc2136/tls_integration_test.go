//go:build integration

package rfc2136

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Run against a TLS-only, update-enabled disposable zone with a TSIG key.
func TestIntegrationTLSLifecycle(t *testing.T) {
	cfg := integrationConfig(t)
	if cfg.Transport != "tls" || cfg.TSIGKeyName == "" {
		t.Skip("requires TLS and TSIG")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	start := func() *Provider {
		t.Helper()
		p, err := New("tls-probe", cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := start()
	if err := p.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	old := provider.Record{Hostname: fmt.Sprintf("verified-%d.%s", time.Now().UnixNano(), strings.TrimSuffix(cfg.Zone, ".")), Type: provider.RecordTypeA, Target: "192.0.2.7", TTL: 60}
	next := old
	next.Target = "192.0.2.8"
	if err := p.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := p.Update(ctx, old, next); err != nil {
		t.Fatal(err)
	}
	current, err := start().List(ctx)
	if err != nil || !containsRecord(current, next) || containsRecord(current, old) {
		t.Fatalf("readback after replacement: %v", err)
	}
	if err := p.Delete(ctx, next); err != nil {
		t.Fatal(err)
	}
	current, err = start().List(ctx)
	if err != nil || containsRecord(current, next) || containsRecord(current, old) {
		t.Fatalf("readback after deletion: %v", err)
	}
}
