package adguard

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

func TestAdGuardUpgradeSettings(t *testing.T) {
	for _, tt := range []struct {
		paused  string
		address string
		valid   bool
		ready   bool
	}{
		{"false", "", true, false},
		{"true", "[::1]:53", true, true},
		{"true", "dns.example.test:53", true, true},
		{"true", "", false, false},
		{"true", "*.example.test:53", false, false},
		{"true", "dns.example.test:0", false, false},
		{"true", "dns.example.test:65536", false, false},
		{"yes", "[::1]:53", true, true},
		{"broken", "[::1]:53", false, false},
	} {
		t.Run(tt.paused+"/"+tt.address, func(t *testing.T) {
			settings := map[string]string{"state_dir": " /persistent/dns/./state ", "upgrade_writers_paused": tt.paused, "upgrade_dns_address": tt.address,
				"url": "http://localhost", "username": "test", "password": "test"}
			config, err := LoadConfigFromMap("upgrade", settings)
			if (err == nil) != tt.valid || (ValidateUpgradeSettings(settings) == nil) != tt.valid {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if !tt.valid {
				return
			}
			p, err := New("upgrade", config)
			if err != nil || p.UpgradeStateDir() != " /persistent/dns/./state " || (p.UpgradeReady() == nil) != tt.ready {
				t.Fatalf("wrong literal state directory or upgrade readiness: %v", err)
			}
		})
	}
}

func TestAdGuardUpgradeWitnessInventory(t *testing.T) {
	id := strings.Repeat("abcd", 16)
	name := "dnsweaver-upgrade-" + id[:32] + ".invalid"
	marker := witnessMarker + id + " 2001:db8::123\n"
	rule := "|" + name + "^$dnsrewrite=NOERROR;AAAA;2001:db8::123\n"
	for _, tt := range []struct {
		name    string
		body    string
		pending bool
		owned   int
	}{
		{"exact marked rule", marker + rule, true, 0},
		{"cleanup tombstone", marker, true, 0},
		{"unmarked lookalike", rule, false, 1},
		{"malformed marker", witnessMarker + "bad 2001:db8::123\n" + rule, true, 1},
		{"detached marker", marker + "! extra line\n" + rule, true, 1},
		{"conflicting marker", marker + marker + rule, true, 1},
		{"duplicate rule", marker + rule + rule, true, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			p := f.provider(t)
			p.list.zone = ""
			f.writeFile(t, p.list.header()+tt.body)
			pending, err := p.PendingUpgrade(t.Context())
			if err != nil || pending != tt.pending {
				t.Fatalf("pending = %t, %v", pending, err)
			}
			owned, err := p.ListOwnedMembers(t.Context())
			if err != nil || len(owned) != tt.owned {
				t.Fatalf("owned = %v, %v", owned, err)
			}
			if tt.pending {
				p.refreshPending.Store(true)
				if _, err := p.List(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
					t.Fatal(err)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.publishes != 0 || !p.refreshPending.Load() {
					t.Fatal("ordinary inventory tried to publish an incomplete upgrade")
				}
			}
		})
	}
}

func TestAdGuardPendingUpgradeRejectsSymlink(t *testing.T) {
	f := newUpgradeFixture(t)
	p := f.provider(t)
	target := filepath.Join(filepath.Dir(f.file), "target.txt")
	if err := os.WriteFile(target, []byte(p.list.header()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, f.file); err != nil {
		t.Fatal(err)
	}
	if _, err := p.PendingUpgrade(t.Context()); err == nil {
		t.Fatal("symlink did not hold the provider")
	}
}

func TestAdGuardRetryUpgradePublication(t *testing.T) {
	const exact = "|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.1\n"
	for _, tt := range []struct {
		name         string
		rules        string
		publishError int
		publishes    int
		success      bool
	}{
		{name: "still desired", rules: exact, publishes: 1, success: true},
		{name: "returning desired name after failed deletion", rules: ""},
		{name: "stale rule", rules: "|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.2\n"},
		{name: "unknown rule", rules: exact + "@@||manual.example.test^\n"},
		{name: "malformed member", rules: exact + "|app.example.test^$dnsrewrite=NOERROR;A;garbage\n"},
		{name: "duplicate member", rules: exact + exact},
		{name: "wildcard rule", rules: exact + "|*.example.test^$dnsrewrite=NOERROR;A;192.0.2.2\n"},
		{name: "upgrade marker", rules: exact + "! dnsweaver-upgrade-witness=v2 unexpected\n"},
		{name: "publication error", rules: exact, publishes: 1, publishError: 500},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.publishStatus = tt.publishError
			p := f.provider(t)
			p.upgradeStateDir = t.TempDir()
			p.upgradeDNSAddress = "127.0.0.1:53"
			p.upgradeWritersPaused = true
			content := p.list.header() + tt.rules
			f.writeFile(t, content)
			p.refreshPending.Store(true)
			err := p.RetryUpgradePublication(t.Context(), []provider.Record{upgradeDesiredA()}, nil)
			if (err == nil) != tt.success || p.PublishPending() == tt.success {
				t.Fatalf("publication error = %v, pending = %t", err, p.PublishPending())
			}
			if err != nil && strings.Contains(err.Error(), upgradeRawErr) {
				t.Fatal("publication error exposed the upstream response body")
			}
			data, err := os.ReadFile(f.file)
			if err != nil || string(data) != content {
				t.Fatal("publication retry changed the filter contents")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.publishes != tt.publishes || f.deletes != 0 {
				t.Fatalf("unexpected publish/delete count = %d/%d", f.publishes, f.deletes)
			}
		})
	}
}

func TestAdGuardRetryUpgradePublicationAcceptsOnlyLiveExactRewriteCoverage(t *testing.T) {
	for _, tt := range []struct {
		name string
		rows []string
		ok   bool
	}{
		{"exact legacy row", []string{upgradeA}, true},
		{"missing legacy row", nil, false},
		{"changed legacy row", []string{upgradeAAAA}, false},
		{"ambiguous legacy row", []string{upgradeA, upgradeA}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t, tt.rows...)
			p := f.provider(t)
			p.upgradeStateDir = t.TempDir()
			p.upgradeDNSAddress = "127.0.0.1:53"
			p.upgradeWritersPaused = true
			f.writeFile(t, p.list.header())
			p.refreshPending.Store(true)
			desired := upgradeDesiredA()
			candidate := upgradeevidence.Candidate{Section: "rewrite/list", Raw: []byte(upgradeA), Member: desired}
			err := p.RetryUpgradePublication(t.Context(), []provider.Record{desired}, []upgradeevidence.Candidate{candidate})
			if (err == nil) != tt.ok || p.PublishPending() == tt.ok {
				t.Fatalf("publication error = %v, pending = %t", err, p.PublishPending())
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if (f.publishes == 1) != tt.ok || f.deletes != 0 || f.reads != 1 {
				t.Fatalf("unexpected publish/delete/read count = %d/%d/%d", f.publishes, f.deletes, f.reads)
			}
		})
	}
}

func TestAdGuardUpgradeDNSProof(t *testing.T) {
	for _, tt := range []struct {
		name    string
		kind    provider.RecordType
		target  string
		rcode   int
		answers []string
		present bool
		valid   bool
	}{
		{"A exact", provider.RecordTypeA, "192.0.2.1", 0, []string{"app.example.test. 19 IN A 192.0.2.1"}, true, true},
		{"AAAA exact", provider.RecordTypeAAAA, "2001:db8::1", 0, []string{"app.example.test. 42 IN AAAA 2001:db8::1"}, true, true},
		{"AAAA stale", provider.RecordTypeAAAA, "2001:db8::1", 0, []string{"app.example.test. 42 IN AAAA 2001:db8::2"}, true, false},
		{"A with sibling", provider.RecordTypeA, "192.0.2.1", 0, []string{"app.example.test. 19 IN A 192.0.2.1", "app.example.test. 19 IN A 192.0.2.2"}, true, false},
		{"CNAME with downstream address", provider.RecordTypeCNAME, "target.example.test", 0, []string{"app.example.test. 77 IN CNAME target.example.test.", "target.example.test. 44 IN A 192.0.2.1"}, true, true},
		{"NXDOMAIN", provider.RecordTypeAAAA, "", dns.RcodeNameError, nil, false, true},
		{"NODATA", provider.RecordTypeAAAA, "", dns.RcodeSuccess, nil, false, true},
		{"SERVFAIL", provider.RecordTypeAAAA, "", dns.RcodeServerFailure, nil, false, false},
		{"absence with CNAME", provider.RecordTypeAAAA, "", dns.RcodeSuccess, []string{"app.example.test. 77 IN CNAME target.example.test."}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			query := new(dns.Msg).SetQuestion("app.example.test.", dns.TypeA)
			if tt.kind == provider.RecordTypeAAAA {
				query.Question[0].Qtype = dns.TypeAAAA
			}
			reply := new(dns.Msg).SetRcode(query, tt.rcode)
			for _, raw := range tt.answers {
				rr, err := dns.NewRR(raw)
				if err != nil {
					t.Fatal(err)
				}
				reply.Answer = append(reply.Answer, rr)
			}
			expected := provider.Record{Hostname: upgradeDomain, Type: tt.kind, Target: tt.target}
			if validAdGuardDNSReply(reply, query.Question[0], expected, tt.present) != tt.valid {
				t.Fatal("DNS proof had the wrong outcome")
			}
		})
	}
}

func TestAdGuardUpgradeDNSQueriesServingResolver(t *testing.T) {
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		reply := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
		if query.Question[0].Qtype == dns.TypeA && query.Question[0].Name == dns.Fqdn(upgradeDomain) {
			reply.Rcode = dns.RcodeSuccess
			reply.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: dns.Fqdn(upgradeDomain), Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "target.example.test."}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown() })
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := verifyAdGuardDNS(ctx, conn.LocalAddr().String(), provider.Record{
		Hostname: upgradeDomain, Type: provider.RecordTypeCNAME, Target: "target.example.test",
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := verifyAdGuardDNS(ctx, conn.LocalAddr().String(), provider.Record{
		Hostname: "witness.invalid", Type: provider.RecordTypeAAAA, Target: "2001:db8::1",
	}, false); err != nil {
		t.Fatal(err)
	}
}

func TestAdGuardAdoptRejectsWrongEvidenceSection(t *testing.T) {
	p := &Provider{upgradeStateDir: t.TempDir(), upgradeDNSAddress: "127.0.0.1:53", upgradeWritersPaused: true}
	err := p.AdoptUpgradeCandidate(t.Context(), upgradeevidence.Candidate{Section: "dns.hosts"}, "capture", UpgradeBackup{
		Save: func(context.Context, [][]byte) error { return errors.New("must not write") },
		Load: func(context.Context) ([][]byte, error) { return nil, errors.New("must not read") },
	})
	if err == nil || !strings.Contains(err.Error(), "bound rewrite evidence") {
		t.Fatalf("wrong evidence was not rejected: %v", err)
	}
}
