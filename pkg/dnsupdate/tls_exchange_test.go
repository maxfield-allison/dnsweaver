package dnsupdate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	tlsProbeName   = "ns.example.test"
	tlsProbeBudget = 4 * time.Second
)

func TestTLSExchangeVerifiesPeer(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]string
		checkErr func(error) bool
	}{
		{name: "trusted"},
		{
			name:     "wrong name",
			settings: map[string]string{"TLS_SERVER_NAME": "other.example.test"},
			checkErr: func(err error) bool { _, ok := errors.AsType[x509.HostnameError](err); return ok },
		},
		{
			name:     "untrusted issuer",
			settings: map[string]string{"TLS_CA_FILE": ""},
			checkErr: func(err error) bool { _, ok := errors.AsType[x509.UnknownAuthorityError](err); return ok },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTLSProbe(t)
			ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
			defer cancel()
			result := fixture.serve(t, []int{dns.OpcodeQuery}, false)

			err := fixture.client(t, tc.settings).Ping(ctx)

			serverErr := <-result
			if tc.checkErr == nil {
				if err != nil || serverErr != nil {
					t.Errorf("trusted TLS query failed, client %v, server %v", err, serverErr)
				}
			} else if !tc.checkErr(err) {
				t.Errorf("expected certificate verification error for %s, got %v", tc.name, err)
			}
			fixture.assertNoTraffic(t)
		})
	}
}

func TestTLSExchangeTruncationNeverFallsBack(t *testing.T) {
	fixture := newTLSProbe(t)
	client := fixture.client(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()
	result := fixture.serve(t, []int{dns.OpcodeQuery}, true)

	err := client.Ping(ctx)

	if serverErr := <-result; serverErr != nil {
		t.Errorf("sending truncated reply over TLS: %v", serverErr)
	}
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("expected truncated reply error, got %v", err)
	}
	fixture.assertNoTraffic(t)
}

func TestTLSExchangeReliableTransportPreservesTLS(t *testing.T) {
	fixture := newTLSProbe(t)
	client := fixture.client(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()
	result := fixture.serve(t, []int{dns.OpcodeQuery}, false)

	client.UseTCP()
	err := client.Ping(ctx)

	if serverErr := <-result; err != nil || serverErr != nil {
		t.Errorf("query after selecting reliable transport, client %v, server %v", err, serverErr)
	}
	fixture.assertNoTraffic(t)
}

func TestPingTSIG(t *testing.T) {
	const keyName = "ping-key.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("disposable readiness fixture"))
	wrongSecret := base64.StdEncoding.EncodeToString([]byte("different readiness fixture"))
	tests := []struct {
		name        string
		secret      string
		requireTSIG bool
		signReply   bool
		wantErr     error
	}{
		{name: "valid key", secret: secret, requireTSIG: true, signReply: true},
		{name: "missing key", requireTSIG: true, wantErr: ErrConnectionFailed},
		{name: "invalid key", secret: wrongSecret, requireTSIG: true, wantErr: ErrConnectionFailed},
		{name: "unsigned success", secret: secret, requireTSIG: true, wantErr: ErrAuthenticationFailed},
		{name: "open query without key"},
	}
	for _, transport := range []string{transportUDP, transportTCP, transportTLS} {
		for _, tc := range tests {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				fixture := newTLSProbe(t)
				settings := map[string]string{"TRANSPORT": transport}
				var listener net.Listener = fixture.tcp
				if transport == transportTLS {
					listener = tls.NewListener(listener, fixture.config)
				} else {
					settings["TLS_SERVER_NAME"] = ""
					settings["TLS_CA_FILE"] = ""
				}
				if tc.secret != "" {
					settings["TSIG_KEY_NAME"] = keyName
					settings["TSIG_SECRET"] = tc.secret
				}

				keys := map[string]string{keyName: secret}
				handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					reply := new(dns.Msg).SetReply(req)
					validSOA := req.Opcode == dns.OpcodeQuery && !req.RecursionDesired &&
						len(req.Question) == 1 && req.Question[0].Name == "example.test." &&
						req.Question[0].Qtype == dns.TypeSOA
					authenticated := req.IsTsig() != nil && w.TsigStatus() == nil
					if !validSOA || (tc.requireTSIG && !authenticated) {
						reply.Rcode = dns.RcodeRefused
					} else {
						reply.Truncated = w.LocalAddr().Network() == transportUDP
						if tc.signReply {
							reply.SetTsig(keyName, dns.HmacSHA256, 300, 0)
						}
					}
					if err := w.WriteMsg(reply); err != nil {
						t.Errorf("writing SOA reply: %v", err)
					}
				})
				startPingServer(t, &dns.Server{Listener: listener, TsigSecret: keys, Handler: handler})
				if transport == transportUDP {
					startPingServer(t, &dns.Server{PacketConn: fixture.udp, TsigSecret: keys, Handler: handler})
				}
				ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
				defer cancel()
				err := fixture.client(t, settings).Ping(ctx)
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("Ping error = %v, want %v", err, tc.wantErr)
				} else if errors.Is(tc.wantErr, ErrConnectionFailed) && !strings.Contains(err.Error(), "REFUSED") {
					t.Errorf("Ping error = %v, want server refusal", err)
				}
			})
		}
	}
}

func startPingServer(t *testing.T, server *dns.Server) {
	t.Helper()
	started := make(chan struct{})
	done := make(chan error, 1)
	server.NotifyStartedFunc = func() { close(started) }
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("starting SOA fixture: %v", err)
	case <-time.After(tlsProbeBudget):
		t.Fatal("SOA fixture did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Error(err)
			return
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

func TestTLSExchangeConditionalInsertPreservesTLS(t *testing.T) {
	fixture := newTLSProbe(t)
	client := fixture.client(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()
	result := fixture.serve(t, []int{dns.OpcodeQuery, dns.OpcodeUpdate}, false)

	inserted, err := client.InsertMember(ctx, NewARecord("host.example.test.", "192.0.2.10", 60))

	if serverErr := <-result; !inserted || err != nil || serverErr != nil {
		t.Errorf("conditional insert over TLS, inserted %t, client %v, server %v", inserted, err, serverErr)
	}
	fixture.assertNoTraffic(t)
}

func TestTLSExchangeHandshakeCancellation(t *testing.T) {
	fixture := newTLSProbe(t)
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()
	client := fixture.client(t, map[string]string{"TIMEOUT": "10"})
	result := fixture.stalledHandshake(ctx, t, client)

	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected cancellation during handshake, got %v", err)
		}
	case <-time.After(tlsProbeBudget):
		t.Error("handshake stayed open after cancellation")
	}
	fixture.assertNoTraffic(t)
}

func TestTLSExchangeHandshakeTimeout(t *testing.T) {
	fixture := newTLSProbe(t)
	client := fixture.client(t, map[string]string{"TIMEOUT": "1"})
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()

	result := fixture.stalledHandshake(ctx, t, client)

	err := <-result
	if ctx.Err() != nil {
		t.Fatal("handshake waited for the caller deadline despite the shorter configured timeout")
	}
	timeout, ok := errors.AsType[net.Error](err)
	if !ok || !timeout.Timeout() {
		t.Errorf("expected a TLS handshake timeout, got %v", err)
	}
	fixture.assertNoTraffic(t)
}

func TestTLSExchangeRefusesTransferWithoutDialing(t *testing.T) {
	fixture := newTLSProbe(t)
	client := fixture.client(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), tlsProbeBudget)
	defer cancel()

	_, err := client.ListByAXFR(ctx)

	if !errors.Is(err, ErrAXFRFailed) {
		t.Errorf("expected local zone transfer refusal, got %v", err)
	}
	fixture.assertNoTraffic(t)
}

type tlsProbe struct {
	tcp    *net.TCPListener
	udp    *net.UDPConn
	config *tls.Config
	caFile string
}

func newTLSProbe(t *testing.T) tlsProbe {
	t.Helper()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcp.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{tlsProbeName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	caFile := filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tlsProbe{tcp: tcp, udp: udp, config: &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, caFile: caFile}
}

func (f tlsProbe) client(t *testing.T, overrides map[string]string) *Client {
	t.Helper()
	settings := map[string]string{
		"SERVER":          f.tcp.Addr().String(),
		"ZONE":            "example.test.",
		"TRANSPORT":       "tls",
		"TLS_SERVER_NAME": tlsProbeName,
		"TLS_CA_FILE":     f.caFile,
		"TIMEOUT":         "2",
	}
	for key, value := range overrides {
		settings[key] = value
	}
	cfg, err := LoadConfigFromMap(settings)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f tlsProbe) serve(t *testing.T, opcodes []int, truncated bool) <-chan error {
	t.Helper()
	deadline := time.Now().Add(tlsProbeBudget)
	if err := f.tcp.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		for _, opcode := range opcodes {
			if err := f.respond(deadline, opcode, truncated); err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}()
	return result
}

func (f tlsProbe) respond(deadline time.Time, opcode int, truncated bool) error {
	raw, err := f.tcp.AcceptTCP()
	if err != nil {
		return err
	}
	defer raw.Close()
	if err := raw.SetDeadline(deadline); err != nil {
		return err
	}
	conn := &dns.Conn{Conn: tls.Server(raw, f.config)}
	request, err := conn.ReadMsg()
	if err != nil {
		return err
	}
	if request.Opcode != opcode {
		return fmt.Errorf("DNS operation %d, want %d", request.Opcode, opcode)
	}
	reply := new(dns.Msg).SetReply(request)
	reply.Authoritative = true
	reply.Truncated = truncated
	return conn.WriteMsg(reply)
}

func (f tlsProbe) stalledHandshake(ctx context.Context, t *testing.T, client *Client) <-chan error {
	t.Helper()
	deadline := time.Now().Add(tlsProbeBudget)
	if err := f.tcp.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- client.Ping(ctx) }()
	raw, err := f.tcp.AcceptTCP()
	if err != nil {
		t.Fatalf("waiting for TCP connection during TLS handshake: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var record [1]byte
	if _, err := io.ReadFull(raw, record[:]); err != nil || record[0] != 22 {
		t.Fatalf("expected a TLS handshake record, got %d, error %v", record[0], err)
	}
	return result
}

func (f tlsProbe) assertNoTraffic(t *testing.T) {
	t.Helper()
	// Accept and ReadFromUDP consume anything already queued by the
	// completed client call, including a connection it has closed.
	const observation = 20 * time.Millisecond
	if err := f.tcp.SetDeadline(time.Now().Add(observation)); err != nil {
		t.Fatal(err)
	}
	conn, err := f.tcp.AcceptTCP()
	if err == nil {
		_ = conn.Close()
		t.Error("unexpected TCP connection")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("checking for unexpected TCP connection: %v", err)
	}
	if err := f.udp.SetReadDeadline(time.Now().Add(observation)); err != nil {
		t.Fatal(err)
	}
	var packet [1]byte
	if _, _, err := f.udp.ReadFromUDP(packet[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("expected no UDP datagram, got read error %v", err)
	}
}
