package technitium

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The HTTP API stops answering before the DNS update that it has to allow. The
// error looks like a lost reply, but no update was sent.
func TestAFailedCheckBeforeAnUpdateIsNotALostReply(t *testing.T) {
	var down atomic.Bool
	f := newFakeTechnitium(t)
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			panic(http.ErrAbortHandler)
		}
		f.serveHTTP(w, r)
	}))
	t.Cleanup(gate.Close)
	cfg := f.config()
	cfg.URL = gate.URL
	p := f.provider(t, cfg)
	if err := p.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, before := f.writes()
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	next := old
	next.Target = "new.example.net"
	f.seed("app.example.com.", "CNAME", 300, "old.example.net.", false)
	down.Store(true)
	instance := &provider.ProviderInstance{Provider: p}

	for operation, err := range map[string]error{
		"Update": instance.UpdateRecord(context.Background(), old, next),
		"Delete": instance.DeleteMember(context.Background(), old),
	} {
		if sent, known := provider.WriteSent(err); err == nil || sent || !known {
			t.Errorf("%s: %v: sent = %t, known = %t; want an update that was not sent", operation, err, sent, known)
		}
	}
	if _, updates := f.writes(); updates != before {
		t.Errorf("the server applied %d updates", updates-before)
	}
}
