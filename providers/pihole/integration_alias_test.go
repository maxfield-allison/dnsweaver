//go:build integration

package pihole

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestIntegration_LegacyAliasReplacement uses a disposable Pi-hole with an empty
// CNAME list. The test owns all rows in that list and requires explicit opt-in.
func TestIntegration_LegacyAliasReplacement(t *testing.T) {
	// This destructive fixture runs inside the disposable container and must
	// never accept an arbitrary API destination from the test environment.
	const endpoint = "http://127.0.0.1"
	password := os.Getenv("PIHOLE_TEST_PASSWORD")
	dnsEndpoint := os.Getenv("PIHOLE_TEST_DNS")
	if os.Getenv("PIHOLE_TEST_URL") != endpoint || password == "" || dnsEndpoint == "" || os.Getenv("PIHOLE_TEST_DISPOSABLE") != "yes" {
		t.Skip("requires explicitly disposable Pi-hole")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	p, err := New("migration", &Config{Mode: ModeAPI, URL: endpoint, Password: password, APIVersion: "v6", InstanceID: "migration"})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := p.dnsClient.(*V6APIClient)
	if !ok {
		t.Fatal("expected v6 client")
	}
	cfg, err := c.readDNSConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CnameRecords) != 0 {
		t.Fatal("fixture must start with empty CNAME inventory")
	}
	target := "target.proof.test"
	if err := p.Create(ctx, provider.Record{Hostname: target, Type: provider.RecordTypeA, Target: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	original := []string{"alias.proof.test," + target + ",42", "control.proof.test," + target + ",177"}
	for _, row := range original {
		if _, err := c.doRequest(ctx, c.httpClient, http.MethodPut, "/api/config/dns/cnameRecords/"+url.PathEscape(row)); err != nil {
			t.Fatal(err)
		}
	}
	candidate := provider.Record{Hostname: "alias.proof.test", Type: provider.RecordTypeCNAME, Target: target, TTL: 42, ProviderID: original[0]}
	if _, err := p.MigrateLegacyRecords(ctx, []provider.Record{candidate}); err == nil {
		t.Fatal("ordinary migration unexpectedly replaced alias")
	}
	backups := 0
	backupPath := filepath.Join(t.TempDir(), "backup.json")
	options := LegacyCNAMEMigrationOptions{ExclusiveWindowConfirmed: true,
		SaveBackup: func(_ context.Context, rows []string) error {
			if !slices.Equal(rows, original) {
				t.Fatal("backup differs from original inventory")
			}
			backups++
			data, err := json.Marshal(rows)
			if err != nil {
				return err
			}
			return os.WriteFile(backupPath, data, 0o600)
		},
		LoadBackup: func(_ context.Context) ([]string, error) {
			data, err := os.ReadFile(backupPath)
			if err != nil {
				return nil, err
			}
			var rows []string
			err = json.Unmarshal(data, &rows)
			return rows, err
		},
		VerifyDNS: func(ctx context.Context, records []provider.Record) error {
			if len(records) != 1 || records[0].Hostname != candidate.Hostname {
				t.Fatal("wrong verification records")
			}
			for _, pair := range []struct {
				name string
				ttl  uint32
			}{{candidate.Hostname, 42}, {"control.proof.test", 177}} {
				if err := waitForFixtureCNAME(ctx, dnsEndpoint, pair.name, target, pair.ttl); err != nil {
					return err
				}
			}
			return nil
		},
	}
	for range 2 {
		adopted, err := p.MigrateLegacyCNAMERecords(ctx, []provider.Record{candidate}, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(adopted) != 1 {
			t.Fatal("expected confirmed adoption")
		}
	}
	if backups != 1 {
		t.Fatalf("backups=%d, want one mutation", backups)
	}
	final, err := c.readDNSConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(final.CnameRecords, []string{markedRow(original[0], "migration"), original[1]}) {
		t.Fatal("replacement changed unrelated inventory")
	}
}

// Configuration changes can briefly restart FTL's DNS listener. Retry only
// the read while requiring the exact alias, target and TTL before proceeding.
func waitForFixtureCNAME(ctx context.Context, endpoint, name, target string, ttl uint32) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeCNAME)
		reply, _, err := (&dns.Client{Timeout: time.Second}).ExchangeContext(ctx, m, endpoint)
		if err == nil && reply.Rcode == dns.RcodeSuccess && len(reply.Answer) > 0 {
			if rr, ok := reply.Answer[0].(*dns.CNAME); ok && rr.Target == dns.Fqdn(target) && rr.Hdr.Ttl == ttl {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("expected served CNAME and TTL for %s: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}
