package dnsupdate

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSignedAXFRRequiresVerifiedClosingEnvelope(t *testing.T) {
	const keyName = "transfer-fixture."
	secret := base64.StdEncoding.EncodeToString([]byte("disposable AXFR fixture material"))
	soa := &dns.SOA{Hdr: catalogTestHeader(catalogTestZone, dns.TypeSOA), Ns: "ns.catalog.test.", Mbox: "hostmaster.catalog.test.", Serial: 1}
	address := &dns.A{Hdr: catalogTestHeader(insertHost, dns.TypeA), A: net.IPv4(192, 0, 2, 10)}
	for _, tc := range []struct {
		name      string
		signClose bool
	}{
		{name: "signed end", signClose: true},
		{name: "unsigned end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
				if req.IsTsig() == nil || w.TsigStatus() != nil {
					t.Error("expected an authenticated transfer request")
				}
				initial := catalogAnswer(req, soa, address)
				initial.SetTsig(keyName, dns.HmacSHA256, 300, 0)
				if err := w.WriteMsg(initial); err != nil {
					t.Error(err)
					return
				}
				w.TsigTimersOnly(true)
				closing := catalogAnswer(req, soa)
				if tc.signClose {
					closing.SetTsig(keyName, dns.HmacSHA256, 300, 0)
				}
				if err := w.WriteMsg(closing); err != nil {
					t.Error(err)
				}
			})
			startPingServer(t, &dns.Server{Listener: listener, TsigSecret: map[string]string{keyName: secret}, Handler: handler})
			client, err := NewClient(&Config{
				Server: listener.Addr().String(), Zone: catalogTestZone, Timeout: time.Second,
				TSIGKeyName: keyName, TSIGSecret: secret,
			})
			if err != nil {
				t.Fatal(err)
			}

			records, err := client.ListByAXFR(t.Context())

			if tc.signClose {
				if err != nil || len(records) != 1 || records[0].RData != "192.0.2.10" {
					t.Fatalf("got records=%v error=%v, want the transferred address", records, err)
				}
			} else if !errors.Is(err, ErrAXFRFailed) || !errors.Is(err, dns.ErrNoSig) || records != nil {
				t.Fatalf("got records=%v error=%v, want transfer failure with no records", records, err)
			}
		})
	}
}

func TestAXFRReturnsOnlyCompleteZones(t *testing.T) {
	soa := &dns.SOA{Hdr: catalogTestHeader(catalogTestZone, dns.TypeSOA), Ns: "ns.catalog.test.", Mbox: "hostmaster.catalog.test.", Serial: 1}
	changedSOA := dns.Copy(soa).(*dns.SOA)
	changedSOA.Serial++
	address := &dns.A{Hdr: catalogTestHeader(insertHost, dns.TypeA), A: net.IPv4(192, 0, 2, 10)}
	for _, tc := range []struct {
		name    string
		rcode   int
		closing dns.RR
		wantErr bool
	}{
		{name: "complete", closing: soa},
		{name: "refused", rcode: dns.RcodeRefused, wantErr: true},
		{name: "EOF after records", wantErr: true},
		{name: "mismatched closing SOA", closing: changedSOA, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := answerOnce(t, func(conn net.Conn) {
				dnsConn := &dns.Conn{Conn: conn}
				req, err := dnsConn.ReadMsg()
				if err != nil {
					t.Error(err)
					return
				}
				resp := new(dns.Msg).SetRcode(req, tc.rcode)
				if tc.rcode == dns.RcodeSuccess {
					resp.Answer = []dns.RR{soa, address}
				}
				if err := dnsConn.WriteMsg(resp); err != nil {
					t.Error(err)
					return
				}
				if tc.closing != nil {
					resp.Answer = []dns.RR{tc.closing}
					if err := dnsConn.WriteMsg(resp); err != nil {
						t.Error(err)
					}
				}
			})
			client, err := NewClient(&Config{Server: server, Zone: catalogTestZone, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}

			records, err := client.ListByAXFR(t.Context())

			if tc.wantErr {
				if !errors.Is(err, ErrAXFRFailed) || records != nil {
					t.Fatalf("got records=%v error=%v, want transfer failure with no records", records, err)
				}
			} else if err != nil || len(records) != 1 || records[0].RData != "192.0.2.10" {
				t.Fatalf("got records=%v error=%v, want the transferred address", records, err)
			}
		})
	}
}

func TestAXFRCancelsOutstandingTransfer(t *testing.T) {
	started := make(chan struct{})
	server := answerOnce(t, func(conn net.Conn) {
		dnsConn := &dns.Conn{Conn: conn}
		if _, err := dnsConn.ReadMsg(); err != nil {
			t.Error(err)
			return
		}
		close(started)
		// The client closes the stream on cancellation or read timeout.
		_, _ = dnsConn.ReadMsg()
	})
	client, err := NewClient(&Config{Server: server, Zone: catalogTestZone, Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
		}
	}()

	records, err := client.ListByAXFR(ctx)

	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrAXFRFailed) || records != nil {
		t.Fatalf("got records=%v error=%v, want cancellation with no records", records, err)
	}
}
