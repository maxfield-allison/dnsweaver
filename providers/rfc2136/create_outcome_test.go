package rfc2136

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestConfiguredInsertionCapability(t *testing.T) {
	for _, tc := range []struct {
		name       string
		signed     bool
		tcp        bool
		compact    bool
		wantReport bool
	}{
		{name: "UDP, unsigned"},
		{name: "TCP, unsigned", tcp: true},
		{name: "compact uses TCP, unsigned", compact: true},
		{name: "UDP, signed", signed: true},
		{name: "TCP, signed", signed: true, tcp: true, wantReport: true},
		{name: "compact uses TCP, signed", signed: true, compact: true, wantReport: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Server: "127.0.0.1:53", Zone: "example.com.", UseTCP: tc.tcp}
			if tc.signed {
				cfg.TSIGKeyName = "fixture.example.com."
				cfg.TSIGSecret = base64.StdEncoding.EncodeToString([]byte("loopback-fixture"))
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			p, err := New("conditional", cfg, WithProviderLogger(logger))
			if err != nil {
				t.Fatal(err)
			}
			if p.RetainsOrphans() == (tc.signed && tc.tcp) {
				t.Fatal("initial retention does not match the configured transport")
			}
			if tc.compact {
				p.EnableCompactOwnership()
			}
			if p.RetainsOrphans() == tc.wantReport {
				t.Fatal("retention does not follow effective insertion capability")
			}
			message := logs.String()
			if (!tc.signed || !tc.tcp) && (!strings.Contains(message, "keeps orphaned records") || !strings.Contains(strings.ToLower(message), "old addresses can still answer")) {
				t.Fatalf("missing stale address warning: %s", message)
			}
			if (!tc.signed || !tc.tcp) && !strings.Contains(message, "remove USE_TCP and USE_TLS") {
				t.Fatalf("missing selector conflict guidance: %s", message)
			}
			switch {
			case !tc.signed:
				if !strings.Contains(message, "Reconciliation skips new data records") || !strings.Contains(message, "TSIG_SECRET_FILE") {
					t.Fatalf("missing unsigned instance guidance: %s", message)
				}
			case !tc.tcp:
				if !strings.Contains(message, "Docker auto keeps 3.x discovery") || strings.Contains(message, "skips new data records") {
					t.Fatalf("misleading UDP warning: %s", message)
				}
			case strings.Contains(message, "level=WARN"):
				t.Fatalf("unexpected warning on signed TCP: %s", message)
			}
			if p.CanConfirmConfiguredInsertionFor(provider.RecordTypeA) != (tc.signed && tc.tcp) {
				t.Fatal("ownership transport changed the original Docker discovery decision")
			}
			for _, typ := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeTXT, provider.RecordTypeSRV} {
				if p.CanConfirmInsertionFor(typ) != tc.wantReport {
					t.Errorf("capability for %s should be %t", typ, tc.wantReport)
				}
			}
			if p.CanConfirmInsertionFor(provider.RecordTypeMX) {
				t.Error("unexpected insertion capability for MX")
			}
		})
	}
}

func TestCreateWithOutcomePreservesCatalogAndReportsExistingMember(t *testing.T) {
	for _, mode := range []string{"native", "legacy", "compact"} {
		t.Run(mode, func(t *testing.T) {
			var dataUpdates atomic.Int32
			member := provider.Record{Hostname: "outcome.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
			endpoint := compactDNSServer(t, func(msg *dns.Msg) bool {
				for _, rr := range msg.Ns {
					if rr.Header().Name == dns.Fqdn(member.Hostname) {
						dataUpdates.Add(1)
						if len(msg.Answer) != 2 {
							t.Errorf("expected CNAME and RRset absence prerequisites, got %v", msg.Answer)
						}
					}
				}
				return false
			})
			p, err := New("conditional", &Config{Server: endpoint, Zone: "example.com.", Timeout: 2})
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "compact":
				p.EnableCompactOwnership()
			case "legacy":
				p.EnableLegacyOwnership()
			default:
				p.client.UseTCP()
			}

			inserted, err := p.CreateWithOutcome(t.Context(), member)
			if !inserted || err != nil {
				t.Fatalf("first insertion = %t, error = %v; want confirmed insertion", inserted, err)
			}
			inserted, err = p.CreateWithOutcome(t.Context(), member)
			if inserted || err != nil || dataUpdates.Load() != 1 {
				t.Fatalf("repeat insertion = %t, error = %v, data writes = %d; want an idempotent no-op",
					inserted, err, dataUpdates.Load())
			}
			names, err := p.catalog.Hostnames(t.Context())
			want := []string{member.Hostname}
			if mode == "compact" {
				want = nil
			}
			if err != nil || !slices.Equal(names, want) {
				t.Errorf("catalog = %v, error = %v; want %v", names, err, want)
			}
		})
	}
}

func TestCreateWithOutcomeRetainsDataAfterCatalogRefusal(t *testing.T) {
	var deletes atomic.Int32
	endpoint := compactDNSServer(t, func(msg *dns.Msg) bool {
		for _, rr := range msg.Ns {
			if strings.HasPrefix(rr.Header().Name, dnsupdate.CatalogPrefix) {
				return true
			}
			if rr.Header().Class != dns.ClassINET {
				deletes.Add(1)
			}
		}
		return false
	})
	p, err := New("conditional", &Config{Server: endpoint, Zone: "example.com.", Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	member := provider.Record{Hostname: "outcome.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}

	inserted, err := p.CreateWithOutcome(t.Context(), member)
	if !inserted || err == nil || !strings.Contains(err.Error(), "restoring legacy hostname enumeration") {
		t.Fatalf("insertion = %t, error = %v; want confirmed data and a catalog error", inserted, err)
	}
	got, err := p.client.Query(t.Context(), member.Hostname, dns.TypeA)
	if err != nil || len(got) != 1 || got[0].RData != member.Target || deletes.Load() != 0 {
		t.Fatalf("data after catalog refusal = %v, error = %v, deletes = %d", got, err, deletes.Load())
	}
}
