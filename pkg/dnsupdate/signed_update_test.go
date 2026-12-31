package dnsupdate

import (
	"context"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestSignedMutationRequiresAuthenticatedReply(t *testing.T) {
	key, err := NewTSIG("updates-fixture.", base64.StdEncoding.EncodeToString([]byte("disposable update fixture key")), dns.HmacSHA256)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name         string
		wantRequests int32
		run          func(context.Context, *Client) error
	}{
		{name: "ordinary", wantRequests: 1, run: func(ctx context.Context, client *Client) error {
			return client.Create(ctx, NewARecord(insertHost, "192.0.2.10", 300))
		}},
		{name: "catalog", wantRequests: 2, run: func(ctx context.Context, client *Client) error {
			return NewCatalog(client, catalogTestZone, nil).Add(ctx, insertHost)
		}},
	} {
		for _, tc := range []struct {
			name        string
			rcode       int
			sign        bool
			truncate    bool
			expired     bool
			wantErr     error
			wantUnknown bool
		}{
			{name: "authenticated success", sign: true},
			{name: "authenticated refusal", sign: true, rcode: dns.RcodeRefused, wantErr: ErrUpdateRefused},
			{name: "unsigned success", wantErr: ErrAuthenticationFailed, wantUnknown: true},
			{name: "unsigned refusal", rcode: dns.RcodeRefused, wantErr: ErrAuthenticationFailed, wantUnknown: true},
			{name: "unsigned prerequisite failure", rcode: dns.RcodeNXRrset, wantErr: ErrAuthenticationFailed, wantUnknown: true},
			{name: "expired signature", sign: true, expired: true, rcode: dns.RcodeRefused, wantErr: ErrAuthenticationFailed, wantUnknown: true},
			{name: "authenticated truncation", sign: true, truncate: true, wantErr: ErrUpdateFailed, wantUnknown: true},
		} {
			t.Run(operation.name+"/"+tc.name, func(t *testing.T) {
				client, requests := serveCatalogWithTSIG(t, 3, key, func(req *dns.Msg, _ int) *dns.Msg {
					if req.Opcode == dns.OpcodeQuery {
						resp := catalogAnswer(req)
						key.ApplyToMessage(resp)
						return resp
					}
					resp := new(dns.Msg).SetRcode(req, tc.rcode)
					resp.Truncated = tc.truncate
					if tc.sign {
						key.ApplyToMessage(resp)
					}
					if tc.expired {
						resp.IsTsig().TimeSigned = uint64(time.Now().Add(-time.Hour).Unix())
					}
					return resp
				})
				client.UseTCP()
				instance := &provider.ProviderInstance{Provider: writeReporter{}}
				err := instance.TrackWrites(t.Context(), func(ctx context.Context) error { return operation.run(ctx, client) })

				if !errors.Is(err, tc.wantErr) {
					t.Errorf("got %v, want %v", err, tc.wantErr)
				}
				if sent, known := provider.WriteSent(err); sent != tc.wantUnknown || known != tc.wantUnknown {
					t.Errorf("write outcome sent=%t known=%t, want uncertainty=%t", sent, known, tc.wantUnknown)
				}
				if count := requests.Load(); count != operation.wantRequests {
					t.Errorf("got %d requests, want %d", count, operation.wantRequests)
				}
			})
		}
	}
}

func TestSignedUDPUpdateDoesNotRetryAfterTruncation(t *testing.T) {
	const keyName = "updates-fixture."
	secret := base64.StdEncoding.EncodeToString([]byte("disposable UDP update fixture key"))
	keys := map[string]string{keyName: secret}
	fixture := newTLSProbe(t)
	var udpUpdates, tcpUpdates atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Opcode != dns.OpcodeUpdate {
			t.Error("expected DNS UPDATE")
		}
		if w.LocalAddr().Network() == transportUDP {
			udpUpdates.Add(1)
		} else {
			tcpUpdates.Add(1)
		}
		if req.IsTsig() == nil || w.TsigStatus() != nil {
			t.Error("expected an authenticated DNS request")
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Truncated = w.LocalAddr().Network() == transportUDP
		resp.SetTsig(keyName, dns.HmacSHA256, 300, 0)
		if err := w.WriteMsg(resp); err != nil {
			t.Errorf("writing update response: %v", err)
		}
	})
	acceptUpdate := func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }
	startPingServer(t, &dns.Server{Listener: fixture.tcp, TsigSecret: keys, Handler: handler, MsgAcceptFunc: acceptUpdate})
	startPingServer(t, &dns.Server{PacketConn: fixture.udp, TsigSecret: keys, Handler: handler, MsgAcceptFunc: acceptUpdate})
	client := fixture.client(t, map[string]string{
		"TRANSPORT": transportUDP, "TLS_CA_FILE": "", "TLS_SERVER_NAME": "",
		"TSIG_KEY_NAME": keyName, "TSIG_SECRET": secret,
	})
	instance := &provider.ProviderInstance{Provider: writeReporter{}}
	err := instance.TrackWrites(t.Context(), func(ctx context.Context) error {
		return client.Create(ctx, NewARecord("host.example.test.", "192.0.2.10", 60))
	})

	if sent, known := provider.WriteSent(err); !errors.Is(err, ErrUpdateFailed) || !sent || !known {
		t.Errorf("got error=%v sent=%t known=%t, want unknown update outcome", err, sent, known)
	}
	if udp, tcp := udpUpdates.Load(), tcpUpdates.Load(); udp != 1 || tcp != 0 {
		t.Errorf("got %d UDP and %d TCP updates, want one UDP update only", udp, tcp)
	}
}

func TestSignedOwnershipPrerequisiteRequiresAuthenticatedReply(t *testing.T) {
	key, err := NewTSIG("prerequisite-fixture.", base64.StdEncoding.EncodeToString([]byte("disposable prerequisite fixture key")), dns.HmacSHA256)
	if err != nil {
		t.Fatal(err)
	}
	for _, sign := range []bool{true, false} {
		name := "signed absence"
		if !sign {
			name = "unsigned absence"
		}
		t.Run(name, func(t *testing.T) {
			client, requests := serveCatalogWithTSIG(t, 2, key, func(req *dns.Msg, _ int) *dns.Msg {
				if req.Opcode == dns.OpcodeQuery {
					resp := catalogAnswer(req)
					resp.Ns = []dns.RR{&dns.SOA{Hdr: catalogTestHeader(catalogTestZone, dns.TypeSOA), Ns: "ns.catalog.test.", Mbox: "hostmaster.catalog.test."}}
					key.ApplyToMessage(resp)
					return resp
				}
				if req.Opcode != dns.OpcodeUpdate || len(req.Ns) != 0 {
					t.Error("expected a prerequisite-only UPDATE")
				}
				resp := new(dns.Msg).SetReply(req)
				if sign {
					key.ApplyToMessage(resp)
				}
				return resp
			})
			records, err := client.ReadPhysicalTXT(t.Context(), insertHost)

			if len(records) != 0 || (sign && err != nil) || (!sign && !errors.Is(err, ErrAuthenticationFailed)) {
				t.Errorf("records=%v error=%v, want confirmed absence only from a signed reply", records, err)
			}
			if _, known := provider.WriteSent(err); known {
				t.Error("prerequisite was marked as a write")
			}
			if count := requests.Load(); count != 2 {
				t.Errorf("got %d requests, want 2", count)
			}
		})
	}
}
