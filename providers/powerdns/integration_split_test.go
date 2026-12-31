//go:build integration

package powerdns

import (
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func unusedClaimName(t *testing.T, p *Provider, zone string) string {
	t.Helper()
	name := "_dnsweaver.split-test-" + strings.ToLower(rand.Text()) + "." + zone
	zoneData, err := p.client.GetZone(t.Context(), zone)
	if err != nil {
		t.Fatalf("checking whether %s is unused: %v", name, err)
	}
	for _, set := range zoneData.RRsets {
		if strings.EqualFold(set.Name, canonicalize(name)) {
			t.Fatalf("test name %s already has a %s record set", name, set.Type)
		}
	}
	return name
}

// seedTXT stores rows through the API exactly as given.
func seedTXT(t *testing.T, zone, name, records string) {
	t.Helper()
	patchZone(t, zone, `{"rrsets":[{"name":"`+name+`.","type":"TXT","ttl":300,"changetype":"REPLACE","records":[`+records+`]}]}`)
}

func patchZone(t *testing.T, zone, body string) {
	t.Helper()
	url := os.Getenv("PDNS_URL") + "/api/v1/servers/localhost/zones/" + zone + "."
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", os.Getenv("PDNS_KEY"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("patching zone %s: HTTP %d", zone, resp.StatusCode)
	}
}

// dropTXT removes every TXT row at name when the test ends.
func dropTXT(t *testing.T, zone, name string) {
	t.Helper()
	t.Cleanup(func() {
		body := `{"rrsets":[{"name":"` + name + `.","type":"TXT","changetype":"DELETE"}]}`
		patchZone(t, zone, body)
	})
}

// A claim that PowerDNS stores as two strings counts as present, and can be removed.
func TestIntegration_SplitOwnershipRecord(t *testing.T) {
	p, zone := itProvider(t)
	ctx := context.Background()
	host := unusedClaimName(t, p, zone)
	claim := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: "heritage=dnsweaver", TTL: 300}
	seedTXT(t, zone, host, `{"content":"\"heritage=\" \"dnsweaver\"","disabled":false}`)
	dropTXT(t, zone, host)
	if err := p.Create(ctx, claim); err != nil {
		t.Fatalf("Create over a split claim: %v", err)
	}
	if n := count(t, p, host, provider.RecordTypeTXT); n != 1 {
		t.Fatalf("stored claims = %d, want 1", n)
	}
	if err := p.Delete(ctx, claim); err != nil {
		t.Fatalf("Delete a split claim: %v", err)
	}
	if n := count(t, p, host, provider.RecordTypeTXT); n != 0 {
		t.Fatalf("stored claims after delete = %d, want 0", n)
	}
	for range 2 {
		if err := p.Create(ctx, claim); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	if n := count(t, p, host, provider.RecordTypeTXT); n != 1 {
		t.Fatalf("stored claims after two creates = %d, want 1", n)
	}
	if err := p.Delete(ctx, claim); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

// Two stored forms of one claim are reported, and neither is changed.
func TestIntegration_AmbiguousOwnershipRecord(t *testing.T) {
	p, zone := itProvider(t)
	host := unusedClaimName(t, p, zone)
	seedTXT(t, zone, host, `{"content":"\"heritage=\" \"dnsweaver\"","disabled":false},{"content":"\"heritage=dnsweaver\"","disabled":false}`)
	dropTXT(t, zone, host)
	claim := provider.Record{Hostname: host, Type: provider.RecordTypeTXT, Target: "heritage=dnsweaver", TTL: 300}
	if err := p.Delete(context.Background(), claim); err == nil {
		t.Error("Delete succeeded although two stored records carry the claim")
	}
	if n := count(t, p, host, provider.RecordTypeTXT); n != 2 {
		t.Errorf("stored claims = %d, want both kept", n)
	}
}
