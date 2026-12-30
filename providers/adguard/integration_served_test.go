//go:build integration

package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestIntegration_ServedAnswers publishes records through the filter list and
// asks AdGuard Home's DNS server what it answers.
//
// To run: set ADGUARD_TEST_DNS to AdGuard Home's DNS address (host:port) as well as the
// variables TestIntegration_FullCRUD needs, then
// go test -tags=integration -run TestIntegration_ServedAnswers ./providers/adguard/ -v
func TestIntegration_ServedAnswers(t *testing.T) {
	dnsAddr := os.Getenv("ADGUARD_TEST_DNS")
	if dnsAddr == "" {
		t.Skip("ADGUARD_TEST_DNS is not set")
	}
	filterDir := os.Getenv("ADGUARD_TEST_FILTER_DIR")
	cfg := &Config{
		URL:        envOr("ADGUARD_TEST_URL", "http://localhost:3000"),
		Username:   envOr("ADGUARD_TEST_USERNAME", "admin"),
		Password:   envOr("ADGUARD_TEST_PASSWORD", "testpass123"),
		TTL:        300,
		InstanceID: "served-test",
		FilterDir:  filterDir,
		AdGuardDir: os.Getenv("ADGUARD_TEST_ADGUARD_DIR"),
	}
	ctx := context.Background()
	p, err := New("served", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// A DNS rewrite that exists before dnsweaver writes anything must survive.
	client := NewClient(cfg.URL, cfg.Username, cfg.Password)
	handMade := rewriteEntry{Domain: "hand.served.test", Answer: "192.0.2.77"}
	postRewrite(t, cfg, "/control/rewrite/add", handMade)
	t.Cleanup(func() { postRewrite(t, cfg, "/control/rewrite/delete", handMade) })

	ask := func(name string, qtype uint16) []string {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		c := &dns.Client{Timeout: 3 * time.Second}
		resp, _, err := c.Exchange(m, dnsAddr)
		if err != nil {
			t.Logf("query %s %s: %v", name, dns.TypeToString[qtype], err)
			return nil
		}
		var got []string
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.A:
				got = append(got, v.A.String())
			case *dns.AAAA:
				got = append(got, v.AAAA.String())
			case *dns.CNAME:
				got = append(got, strings.TrimSuffix(v.Target, "."))
			}
		}
		slices.Sort(got)
		return got
	}

	a1 := provider.Record{Hostname: "app.served.test", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	a2 := provider.Record{Hostname: "app.served.test", Type: provider.RecordTypeA, Target: "192.0.2.11"}
	aaaa := provider.Record{Hostname: "app.served.test", Type: provider.RecordTypeAAAA, Target: "2001:db8::10"}
	cname := provider.Record{Hostname: "alias.served.test", Type: provider.RecordTypeCNAME, Target: "upstream.served.test"}
	all := []provider.Record{a1, a2, aaaa, cname}
	t.Cleanup(func() {
		for _, r := range all {
			_ = p.Delete(ctx, r)
		}
	})
	for _, r := range all {
		if inserted, err := p.CreateWithOutcome(ctx, r); err != nil || !inserted {
			t.Fatalf("create %s %s = %t, %v", r.Hostname, r.Type, inserted, err)
		}
	}

	// The list answers app.served.test, so AdGuard Home could not follow this.
	local := provider.Record{Hostname: "local.served.test", Type: provider.RecordTypeCNAME, Target: "app.served.test"}
	if err := p.Create(ctx, local); !errors.Is(err, ErrTargetAnsweredLocally) {
		t.Errorf("create a CNAME to a locally answered target = %v, want ErrTargetAnsweredLocally", err)
	}
	if got := ask("app.served.test", dns.TypeA); !slices.Equal(got, []string{"192.0.2.10", "192.0.2.11"}) {
		t.Errorf("A answers = %v, want both addresses", got)
	}
	if got := ask("app.served.test", dns.TypeAAAA); !slices.Equal(got, []string{"2001:db8::10"}) {
		t.Errorf("AAAA answers = %v", got)
	}
	// AdGuard Home resolves a CNAME's target through its upstream, which a
	// disposable container without network access cannot do: report what it says.
	t.Logf("CNAME answers = %v", ask("alias.served.test", dns.TypeA))
	if got := ask("hand.served.test", dns.TypeA); !slices.Equal(got, []string{"192.0.2.77"}) {
		t.Errorf("the hand-made rewrite answers %v, want 192.0.2.77", got)
	}

	// A restarted dnsweaver lists the same records back from the file.
	restarted, err := New("served", cfg)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := restarted.ListOwnedMembers(ctx)
	if err != nil || len(owned) != len(all) {
		t.Errorf("ListOwnedMembers() after restart = %d records, %v, want %d", len(owned), err, len(all))
	}

	// A delete takes out its own record and nothing else.
	if err := restarted.Delete(ctx, a2); err != nil {
		t.Fatal(err)
	}
	if got := ask("app.served.test", dns.TypeA); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("A answers after delete = %v, want only 192.0.2.10", got)
	}
	if got := ask("app.served.test", dns.TypeAAAA); !slices.Equal(got, []string{"2001:db8::10"}) {
		t.Errorf("AAAA answers after an unrelated delete = %v", got)
	}

	// A list that is not ours is neither listed nor written.
	path := filepath.Join(filterDir, FilterFileName("served-test"))
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	foreign := strings.Replace(string(good), "instance=served-test", "instance=someone-else", 1)
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	if owned, err := restarted.ListOwnedMembers(ctx); err != nil || len(owned) != 0 {
		t.Errorf("a foreign list listed %d records, %v", len(owned), err)
	}
	if err := restarted.Create(ctx, a2); err == nil {
		t.Error("a create wrote into a foreign list")
	}
	if err := os.WriteFile(path, good, 0o644); err != nil {
		t.Fatal(err)
	}

	// The hand-made rewrite is still there, unchanged.
	rewrites, err := client.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rewrites, func(e rewriteEntry) bool { return e.Domain == handMade.Domain && e.Answer == handMade.Answer }) {
		t.Errorf("the hand-made rewrite is gone: %+v", rewrites)
	}
}

func postRewrite(t *testing.T, cfg *Config, path string, entry rewriteEntry) {
	t.Helper()
	body, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, cfg.URL+path, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(cfg.Username, cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
