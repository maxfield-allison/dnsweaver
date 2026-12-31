package dnsupdate

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestConditionalTXTReplacementGuardsBothRRsetsAndPreservesWireMembers(t *testing.T) {
	const owner = "_dnsweaver.app.catalog.test."
	old := catalogTestTXT(owner, "legacy", " marker")
	manual := catalogTestTXT(owner, "manual", " sibling")
	scoped := catalogTestTXT(owner, "scoped", " marker")
	answer := &dns.A{Hdr: catalogTestHeader("app.catalog.test.", dns.TypeA), A: net.IPv4(192, 0, 2, 10)}
	answerSibling := &dns.A{Hdr: answer.Hdr, A: net.IPv4(192, 0, 2, 11)}
	const anchor = "_dnsweaver-state.catalog.test."
	observed := []ObservedRRset{
		{Name: owner, Type: dns.TypeTXT, Records: []dns.RR{old, manual}},
		{Name: answer.Hdr.Name, Type: dns.TypeA, Records: []dns.RR{answer, answerSibling}},
		{Name: anchor, Type: dns.TypeTXT},
	}
	wire, after, err := conditionalTXTReplacement(catalogTestZone, old, scoped, observed)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := wire.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answer) != 5 || len(msg.Ns) != 2 {
		t.Fatalf("prerequisites = %v, writes = %v", msg.Answer, msg.Ns)
	}
	for i, want := range []dns.RR{old, manual, answer, answerSibling} {
		if msg.Answer[i].Header().Ttl != 0 || !dns.IsDuplicate(msg.Answer[i], want) {
			t.Errorf("prerequisite %d = %v, want complete original member %v with zero TTL", i, msg.Answer[i], want)
		}
	}
	absent := msg.Answer[4].Header()
	if absent.Name != anchor || absent.Rrtype != dns.TypeTXT || absent.Class != dns.ClassNONE || absent.Rdlength != 0 {
		t.Errorf("wrong absence prerequisite: %v", msg.Answer[4])
	}
	deleted, ok := msg.Ns[0].(*dns.TXT)
	if !ok || deleted.Hdr.Class != dns.ClassNONE || deleted.Hdr.Ttl != 0 ||
		len(deleted.Txt) != 2 || deleted.Txt[0] != "legacy" || deleted.Txt[1] != " marker" {
		t.Errorf("delete lost raw marker identity: %v", msg.Ns[0])
	}
	if !dns.IsDuplicate(msg.Ns[1], scoped) || msg.Ns[1].Header().Ttl != 300 ||
		!matchesObservedRRset(after[0].Records, []dns.RR{manual, scoped}) || old.Hdr.Class != dns.ClassINET || old.Hdr.Ttl != 300 {
		t.Fatal("replacement changed unrelated records, TXT TTL or the original observations")
	}
}

func TestReplaceTXTIfCurrentUsesSignedReadbackWithoutReplaying(t *testing.T) {
	const owner = "_dnsweaver.app.catalog.test."
	for _, tc := range []struct {
		name      string
		loseReply bool
		stale     bool
		want      string
	}{
		{name: "confirmed"},
		{name: "applied followed by timeout", loseReply: true, want: "expected post-update DNS state was observed, but the writer is unverified"},
		{name: "stale observation", stale: true, want: "DNS replacement precondition failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := catalogTestTXT(owner, "old", " marker")
			scoped := catalogTestTXT(owner, "scoped marker")
			tsig, err := NewTSIG("test-key.", base64.StdEncoding.EncodeToString([]byte("disposable signed update fixture")), dns.HmacSHA256)
			if err != nil {
				t.Fatal(err)
			}
			fixture, requests := serveCatalogWithTSIG(t, 2, tsig, func(req *dns.Msg, index int) *dns.Msg {
				var response *dns.Msg
				switch {
				case index == 0 && req.Opcode == dns.OpcodeUpdate && tc.stale:
					response = new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
				case index == 0 && req.Opcode == dns.OpcodeUpdate:
					if tc.loseReply {
						return nil
					}
					response = catalogAnswer(req)
				case index == 1 && req.Opcode == dns.OpcodeQuery && !tc.stale:
					response = catalogAnswer(req, scoped)
				default:
					t.Errorf("unexpected request %d with opcode %d", index, req.Opcode)
					response = new(dns.Msg).SetRcode(req, dns.RcodeRefused)
				}
				tsig.ApplyToMessage(response)
				return response
			})
			cfg := *fixture.config
			cfg.UseTCP = true
			cfg.Timeout = 300 * time.Millisecond
			client, err := NewClient(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = client.ReplaceTXTIfCurrent(t.Context(), old, scoped, []ObservedRRset{{Name: owner, Type: dns.TypeTXT, Records: []dns.RR{old}}})
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("binding error = %v, want %q", err, tc.want)
			}
			wantRequests := int32(2)
			if tc.stale {
				wantRequests = 1
				if !errors.Is(err, ErrTXTReplacementPrecondition) {
					t.Errorf("stale update did not return its precondition result: %v", err)
				}
			}
			if requests.Load() != wantRequests {
				t.Errorf("sent %d requests, want %d", requests.Load(), wantRequests)
			}
		})
	}
}

func TestReplaceTXTIfCurrentRequiresSignedVerifiedStream(t *testing.T) {
	const owner = "_dnsweaver.app.catalog.test."
	for _, tc := range []struct {
		name, transport                    string
		invalidPeer, unsigned, unsignedAck bool
		wantRequests                       int32
	}{
		{name: "verified TLS", transport: transportTLS, wantRequests: 2},
		{name: "wrong TLS identity", transport: transportTLS, invalidPeer: true},
		{name: "TLS with unsigned acknowledgement", transport: transportTLS, unsignedAck: true, wantRequests: 2},
		{name: "unsigned TCP", transport: transportTCP, unsigned: true},
		{name: "signed UDP", transport: transportUDP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := catalogTestTXT(owner, "legacy marker")
			scoped := catalogTestTXT(owner, "scoped marker")
			tsig, err := NewTSIG("test-key.", base64.StdEncoding.EncodeToString([]byte("disposable signed update fixture")), dns.HmacSHA256)
			if err != nil {
				t.Fatal(err)
			}
			probe := newTLSProbe(t)
			var listener net.Listener = probe.tcp
			if tc.transport == transportTLS {
				listener = tls.NewListener(listener, probe.config)
			}
			fixture, requests := serveCatalogOnListener(t, listener, catalogTestZone, 2, tsig, func(req *dns.Msg, index int) *dns.Msg {
				switch {
				case index == 0 && req.Opcode == dns.OpcodeUpdate:
					reply := catalogAnswer(req)
					if !tc.unsignedAck {
						tsig.ApplyToMessage(reply)
					}
					return reply
				case index == 1 && req.Opcode == dns.OpcodeQuery:
					reply := catalogAnswer(req, scoped)
					tsig.ApplyToMessage(reply)
					return reply
				default:
					t.Errorf("unexpected request %d with opcode %d", index, req.Opcode)
					return nil
				}
			})
			cfg := *fixture.config
			cfg.Transport = tc.transport
			if tc.transport == transportTLS {
				cfg.TLS.CAFile = probe.caFile
				cfg.TLS.ServerName = tlsProbeName
			}
			if tc.invalidPeer {
				cfg.TLS.ServerName = "wrong.example.test"
			}
			if tc.unsigned {
				cfg.TSIGKeyName, cfg.TSIGSecret, cfg.TSIGAlgorithm = "", "", ""
			}
			client, err := NewClient(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = client.ReplaceTXTIfCurrent(t.Context(), old, scoped, []ObservedRRset{{Name: owner, Type: dns.TypeTXT, Records: []dns.RR{old}}})
			switch {
			case tc.invalidPeer:
				if _, ok := errors.AsType[x509.HostnameError](err); !ok {
					t.Errorf("expected certificate verification error, got %v", err)
				}
			case tc.unsignedAck:
				if !errors.Is(err, ErrAuthenticationFailed) {
					t.Errorf("expected authentication error, got %v", err)
				}
			case tc.unsigned || tc.transport == transportUDP:
				if err == nil || !strings.Contains(err.Error(), "requires TCP or TLS and TSIG") {
					t.Errorf("expected local rejection before sending, got %v", err)
				}
			case err != nil:
				t.Errorf("verified TLS update failed: %v", err)
			}
			if requests.Load() != tc.wantRequests {
				t.Errorf("sent %d requests, want %d", requests.Load(), tc.wantRequests)
			}
			if err := probe.udp.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var packet [1]byte
			if _, _, err := probe.udp.ReadFromUDP(packet[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("expected no UDP datagram, got read error %v", err)
			}
		})
	}
}
