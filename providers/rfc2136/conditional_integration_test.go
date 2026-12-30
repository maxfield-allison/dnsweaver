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

// Run only against a disposable authoritative zone. A wildcard CNAME in the
// zone exercises alias synthesis for both data and missing catalog chunks.
func TestIntegrationConditionalMemberLifecycle(t *testing.T) {
	cfg := integrationConfig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := func() *Provider {
		t.Helper()
		p, err := New("integration", cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	name := fmt.Sprintf("dnsweaver-confirm-%d.%s", time.Now().UnixNano(), strings.TrimSuffix(cfg.Zone, "."))
	one := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.30", TTL: 60}
	two := one
	two.Target = "192.0.2.31"
	first, second := start(), start()
	type outcome struct {
		inserted bool
		err      error
	}
	results := make(chan outcome, 2)
	for _, writer := range []*Provider{first, second} {
		go func() {
			inserted, err := writer.CreateWithOutcome(ctx, one)
			results <- outcome{inserted, err}
		}()
	}
	confirmed := 0
	for range 2 {
		result := <-results
		if result.err != nil && !provider.IsConflict(result.err) {
			t.Errorf("conditional insert: %v", result.err)
		}
		if result.inserted {
			confirmed++
		}
	}
	if confirmed != 1 {
		t.Fatalf("got %d confirmed insertions, want one", confirmed)
	}
	if inserted, err := first.CreateWithOutcome(ctx, one); inserted || err != nil {
		t.Fatalf("replay inserted=%t, err=%v", inserted, err)
	}
	if inserted, err := first.CreateWithOutcome(ctx, two); !inserted || err != nil {
		t.Fatalf("sibling inserted=%t, err=%v", inserted, err)
	}
	fresh := start()
	records, err := fresh.List(ctx)
	if err != nil || !containsRecord(records, one) || !containsRecord(records, two) {
		t.Fatalf("both members must survive restart: %v, err=%v", records, err)
	}
	if err := fresh.Delete(ctx, one); err != nil {
		t.Fatal(err)
	}
	final := start()
	records, err = final.List(ctx)
	if err != nil || containsRecord(records, one) || !containsRecord(records, two) {
		t.Fatalf("exact withdrawal: %v, err=%v", records, err)
	}
	if err := final.Delete(ctx, two); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationConditionalCompactRestart(t *testing.T) {
	cfg := integrationConfig(t)
	const owner = "integration-compact"
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	zone := strings.TrimSuffix(cfg.Zone, ".")
	start := func() *provider.CompactOwnershipProvider {
		t.Helper()
		raw, err := New("integration-compact", cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw.EnableCompactOwnership()
		p, err := provider.NewCompactOwnershipProvider(raw, owner, zone, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := start()
	name := fmt.Sprintf("dnsweaver-compact-%d.%s", time.Now().UnixNano(), zone)
	member := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.40", TTL: 60}
	marker := provider.MemberOwnershipRecord(name, 60, owner, member, map[string]string{
		"docker-scope": "v1-0123456789abcdef0123456789abcdef",
		"docker-ids":   "0011223344556677.1122334455667788.2233445566778899",
	})
	if inserted, err := p.CreateWithOutcome(ctx, member); !inserted || err != nil {
		t.Fatalf("compact insertion %t: %v", inserted, err)
	}
	if err := p.Create(ctx, marker); err != nil {
		t.Fatal(err)
	}
	fresh := start()
	records, err := fresh.List(ctx)
	if err != nil || !containsRecord(records, member) || !containsRecord(records, marker) {
		t.Fatalf("compact restart returned %d records, err=%v", len(records), err)
	}
	if err := fresh.Delete(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := fresh.Delete(ctx, marker); err != nil {
		t.Fatal(err)
	}
	records, err = start().List(ctx)
	if err != nil || containsRecord(records, member) || containsRecord(records, marker) {
		t.Fatalf("compact removal returned %d records, err=%v", len(records), err)
	}
}
