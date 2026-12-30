package dnsupdate

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Only NXDOMAIN says that a name is not in use. A refusal that belongs to
// another prerequisite must not make a real answer look absent.
func TestNameExistsAcceptsOnlyTheAnswerToItsQuestion(t *testing.T) {
	for _, tc := range []struct {
		rcode           int
		exists, wantErr bool
	}{
		{rcode: dns.RcodeSuccess, exists: true},
		{rcode: dns.RcodeNameError},
		{rcode: dns.RcodeYXDomain, wantErr: true},
		{rcode: dns.RcodeYXRrset, wantErr: true},
		{rcode: dns.RcodeNXRrset, wantErr: true},
		{rcode: dns.RcodeRefused, wantErr: true},
	} {
		t.Run(dns.RcodeToString[tc.rcode], func(t *testing.T) {
			listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := &dns.Server{
				Listener:      listener,
				MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					if !asksWhetherNameExists(req) {
						t.Errorf("request = %v; want the question whether the name is in use", req)
					}
					if err := w.WriteMsg(new(dns.Msg).SetRcode(req, tc.rcode)); err != nil {
						t.Error(err)
					}
				}),
			}
			started, done := make(chan struct{}), make(chan error, 1)
			server.NotifyStartedFunc = func() { close(started) }
			go func() { done <- server.ActivateAndServe() }()
			<-started
			t.Cleanup(func() {
				if err := server.Shutdown(); err != nil {
					t.Error(err)
				}
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			client, err := NewClient(&Config{Server: listener.Addr().String(), Zone: catalogTestZone, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}

			exists, err := client.NameExists(t.Context(), "app."+catalogTestZone)
			if exists != tc.exists || (err != nil) != tc.wantErr {
				t.Fatalf("NameExists() = %t, %v; want %t, error %t", exists, err, tc.exists, tc.wantErr)
			}
		})
	}
}
