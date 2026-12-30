package dnsupdate

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// answerOnce accepts connections and gives each one to serve.
func answerOnce(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serve(conn)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().String()
}

// readUpdate takes one whole request off the connection.
func readUpdate(conn net.Conn) (*dns.Msg, error) {
	return (&dns.Conn{Conn: conn}).ReadMsg()
}

func TestUpdateErrorsSayWhetherTheyWereSent(t *testing.T) {
	closed := answerOnce(t, func(net.Conn) {})
	for _, tc := range []struct {
		name        string
		server      func(*testing.T) string
		secret      string
		cancel      bool
		sent, known bool
	}{
		{name: "nothing listens", known: true, server: func(t *testing.T) string {
			t.Helper()
			listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_ = listener.Close()
			return listener.Addr().String()
		}},
		{name: "canceled before the connection", known: true, cancel: true, server: func(*testing.T) string { return closed }},
		{name: "cannot be signed", known: true, secret: "%", server: func(*testing.T) string { return closed }},
		{name: "connection closed after the request", sent: true, known: true, server: func(t *testing.T) string {
			t.Helper()
			return answerOnce(t, func(conn net.Conn) { _, _ = readUpdate(conn) })
		}},
		{name: "garbled reply", sent: true, known: true, server: func(t *testing.T) string {
			t.Helper()
			return answerOnce(t, func(conn net.Conn) {
				if _, err := readUpdate(conn); err == nil {
					_, _ = conn.Write([]byte{0, 3, 1, 2, 3})
				}
			})
		}},
		// The server rejects the signature, and so the reply does not verify.
		{name: "unverified signature refusal", sent: true, known: true, secret: base64.StdEncoding.EncodeToString([]byte("test signing material")), server: func(t *testing.T) string {
			t.Helper()
			return answerOnce(t, func(conn net.Conn) {
				req, err := readUpdate(conn)
				if req == nil {
					t.Errorf("reading the update: %v", err)
					return
				}
				resp := new(dns.Msg).SetRcode(req, dns.RcodeNotAuth)
				resp.Extra = append(resp.Extra, &dns.TSIG{
					Hdr:       dns.RR_Header{Name: "fixture.catalog.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
					Algorithm: dns.HmacSHA256, TimeSigned: uint64(time.Now().Unix()), Fudge: 300, OrigId: req.Id, Error: dns.RcodeBadSig,
				})
				wire, err := resp.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = conn.Write(append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...))
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(&Config{Server: tc.server(t), Zone: catalogTestZone, UseTCP: true, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret != "" {
				client.tsig = &TSIG{Name: "fixture.catalog.test.", Secret: tc.secret, Algorithm: dns.HmacSHA256}
				client.dnsClient.TsigSecret = map[string]string{client.tsig.Name: tc.secret}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			old := NewCNAMERecord(insertHost, "old.catalog.test.", 300)

			instance := &provider.ProviderInstance{Provider: writeReporter{}}
			for operation, run := range map[string]func(context.Context) error{
				"Update": func(ctx context.Context) error {
					return client.Update(ctx, old, NewCNAMERecord(insertHost, "new.catalog.test.", 300))
				},
				"Delete": func(ctx context.Context) error { return client.Delete(ctx, old) },
			} {
				failure := instance.TrackWrites(ctx, run)
				sent, known := provider.WriteSent(failure)
				if failure == nil || sent != tc.sent || known != tc.known {
					t.Errorf("%s: %v: sent = %t, known = %t; want %t, %t", operation, failure, sent, known, tc.sent, tc.known)
				}
			}
			if _, known := provider.WriteSent(queryError(ctx, client)); known {
				t.Error("a query was marked like a write")
			}
		})
	}
}

type writeReporter struct{ provider.Provider }

func (writeReporter) ReportsWrites() {}

func TestUnsignedConditionalUpdateRequiresUsableReply(t *testing.T) {
	operations := []struct {
		name         string
		wantRequests int32
		run          func(context.Context, *Client) error
	}{
		{name: "catalog", wantRequests: 2, run: func(ctx context.Context, client *Client) error {
			return NewCatalog(client, catalogTestZone, nil).Add(ctx, insertHost)
		}},
		{name: "insertion", wantRequests: 2, run: func(ctx context.Context, client *Client) error {
			_, err := client.InsertMember(ctx, NewARecord(insertHost, "192.0.2.10", 300))
			return err
		}},
		{name: "CNAME replacement", wantRequests: 1, run: func(ctx context.Context, client *Client) error {
			return client.Update(ctx, NewCNAMERecord(insertHost, "old.catalog.test.", 300),
				NewCNAMERecord(insertHost, "new.catalog.test.", 300))
		}},
	}
	for _, tc := range []struct {
		name        string
		rcode       int
		truncated   bool
		wrongZone   bool
		wrongID     bool
		wantErr     error
		wantUnknown bool
	}{
		{name: "complete refusal", rcode: dns.RcodeRefused, wantErr: ErrUpdateRefused},
		{name: "truncated success", truncated: true, wantErr: ErrUpdateFailed, wantUnknown: true},
		{name: "truncated refusal", rcode: dns.RcodeRefused, truncated: true, wantErr: ErrUpdateFailed, wantUnknown: true},
		{name: "mismatched zone", wrongZone: true, wantErr: ErrUpdateFailed, wantUnknown: true},
		{name: "refusal from another transaction", rcode: dns.RcodeRefused, wrongID: true, wantErr: dns.ErrId, wantUnknown: true},
	} {
		for _, operation := range operations {
			t.Run(operation.name+"/"+tc.name, func(t *testing.T) {
				client, requests := serveCatalog(t, int(operation.wantRequests), func(req *dns.Msg, _ int) *dns.Msg {
					if req.Opcode == dns.OpcodeQuery {
						return catalogAnswer(req)
					}
					resp := new(dns.Msg).SetRcode(req, tc.rcode)
					resp.Truncated = tc.truncated
					if tc.wrongZone {
						resp.Question[0].Name = "other.test."
					}
					if tc.wrongID {
						resp.Id ^= 1
					}
					return resp
				})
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

func TestUnsignedOrdinaryUpdateRequiresUsableReply(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rcode       int
		editReply   func(*dns.Msg)
		wantErr     error
		wantUnknown bool
	}{
		{
			name: "wrong opcode on success", rcode: dns.RcodeSuccess,
			editReply: func(reply *dns.Msg) { reply.Opcode = dns.OpcodeQuery },
			wantErr:   ErrUpdateFailed, wantUnknown: true,
		},
		{
			name: "missing response flag on refusal", rcode: dns.RcodeRefused,
			editReply: func(reply *dns.Msg) { reply.Response = false },
			wantErr:   ErrUpdateFailed, wantUnknown: true,
		},
		{
			name: "mismatched zone on refusal", rcode: dns.RcodeRefused,
			editReply: func(reply *dns.Msg) { reply.Question[0].Name = "other.test." },
			wantErr:   ErrUpdateFailed, wantUnknown: true,
		},
		{name: "usable refusal", rcode: dns.RcodeRefused, wantErr: ErrUpdateRefused},
		{
			name: "success with omitted question", rcode: dns.RcodeSuccess,
			editReply: func(reply *dns.Msg) { reply.Question = nil },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := answerOnce(t, func(conn net.Conn) {
				requests.Add(1)
				req, err := readUpdate(conn)
				if err != nil {
					t.Errorf("reading update request: %v", err)
					return
				}
				reply := new(dns.Msg).SetRcode(req, tc.rcode)
				if tc.editReply != nil {
					tc.editReply(reply)
				}
				if err := (&dns.Conn{Conn: conn}).WriteMsg(reply); err != nil {
					t.Errorf("writing update reply: %v", err)
				}
			})
			client, err := NewClient(&Config{Server: server, Zone: catalogTestZone, UseTCP: true, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}

			instance := &provider.ProviderInstance{Provider: writeReporter{}}
			err = instance.TrackWrites(t.Context(), func(ctx context.Context) error {
				return client.Create(ctx, NewARecord(insertHost, "192.0.2.10", 300))
			})

			if !errors.Is(err, tc.wantErr) || (tc.wantUnknown && errors.Is(err, ErrUpdateRefused)) {
				t.Errorf("got %v, want %v (unknown outcome: %t)", err, tc.wantErr, tc.wantUnknown)
			}
			if sent, known := provider.WriteSent(err); sent != tc.wantUnknown || known != tc.wantUnknown {
				t.Errorf("write outcome sent=%t known=%t, want uncertainty=%t", sent, known, tc.wantUnknown)
			}
			if count := requests.Load(); count != 1 {
				t.Errorf("got %d requests, want one update only", count)
			}
		})
	}
}

func TestUnsignedUDPUpdateDoesNotRetryAfterTruncation(t *testing.T) {
	fixture := newTLSProbe(t)
	var udpUpdates, tcpUpdates atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Opcode != dns.OpcodeUpdate || req.IsTsig() != nil {
			t.Error("expected an unsigned DNS UPDATE")
		}
		udp := w.LocalAddr().Network() == transportUDP
		if udp {
			udpUpdates.Add(1)
		} else {
			tcpUpdates.Add(1)
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Truncated = udp
		if err := w.WriteMsg(resp); err != nil {
			t.Errorf("writing update response: %v", err)
		}
	})
	acceptUpdate := func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }
	startPingServer(t, &dns.Server{Listener: fixture.tcp, Handler: handler, MsgAcceptFunc: acceptUpdate})
	startPingServer(t, &dns.Server{PacketConn: fixture.udp, Handler: handler, MsgAcceptFunc: acceptUpdate})
	client := fixture.client(t, map[string]string{"TRANSPORT": transportUDP, "TLS_CA_FILE": "", "TLS_SERVER_NAME": ""})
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

func queryError(ctx context.Context, client *Client) error {
	_, err := client.Query(ctx, insertHost, dns.TypeA)
	return err
}

// An ownership read sends an update with prerequisites only. It changes nothing,
// so a change that fails to leave after it was not sent.
func TestOwnershipReadIsNotAWrite(t *testing.T) {
	for _, answered := range []bool{true, false} {
		server := answerOnce(t, func(conn net.Conn) {
			if req, err := readUpdate(conn); err == nil && answered {
				_ = (&dns.Conn{Conn: conn}).WriteMsg(new(dns.Msg).SetReply(req))
			}
		})
		client, err := NewClient(&Config{Server: server, Zone: catalogTestZone, UseTCP: true, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		instance := &provider.ProviderInstance{Provider: writeReporter{}}

		err = instance.TrackWrites(t.Context(), func(ctx context.Context) error {
			proof, proofErr := client.physicalTXTPrerequisites(insertHost, nil)
			if proofErr != nil {
				t.Fatal(proofErr)
			}
			if sendErr := client.sendPhysicalTXTUpdate(ctx, proof); (sendErr == nil) != answered {
				t.Fatalf("proof: %v; want an answer: %t", sendErr, answered)
			}
			return context.DeadlineExceeded // from the connection for the change
		})

		if sent, known := provider.WriteSent(err); sent || !known {
			t.Errorf("answered = %t: sent = %t, known = %t; want nothing sent", answered, sent, known)
		}
	}
}
