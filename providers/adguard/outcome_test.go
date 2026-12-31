package adguard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The list file changes before AdGuard Home is asked to read it, so an
// operation that cannot reach AdGuard Home has still changed something.
func TestAChangedListIsReported(t *testing.T) {
	record := rec("app.example.test", provider.RecordTypeA, "192.0.2.10")
	next := rec("app.example.test", provider.RecordTypeA, "192.0.2.20")
	for name, run := range map[string]func(*provider.ProviderInstance) error{
		"delete": func(i *provider.ProviderInstance) error { return i.DeleteMember(t.Context(), record) },
		"update": func(i *provider.ProviderInstance) error { return i.UpdateRecord(t.Context(), record, next) },
	} {
		t.Run(name, func(t *testing.T) {
			_, server := newFake(t)
			dir := t.TempDir()
			p, _ := newProvider(t, server, dir, "prod")
			if err := p.Create(t.Context(), record); err != nil {
				t.Fatal(err)
			}
			before := readList(t, dir, "dnsweaver-prod.txt")
			server.Close()

			err := run(&provider.ProviderInstance{Provider: p})

			if readList(t, dir, "dnsweaver-prod.txt") == before {
				t.Fatal("the list did not change")
			}
			if sent, known := provider.WriteSent(err); err == nil || known && !sent {
				t.Fatalf("%v: sent = %t, known = %t; want no claim that nothing was sent", err, sent, known)
			}
		})
	}
}

func TestARewriteThatFindsNothingListeningIsNotSent(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	p, _ := newProvider(t, server, t.TempDir(), "prod")
	server.Close()
	instance := &provider.ProviderInstance{Provider: p}
	alias := rec("app.example.test", provider.RecordTypeCNAME, "old.example.test")

	// The check of the new target comes before the list changes.
	err := instance.UpdateRecord(t.Context(), alias, rec("app.example.test", provider.RecordTypeCNAME, "new.example.test"))

	if sent, known := provider.WriteSent(err); err == nil || sent || !known {
		t.Fatalf("%v: sent = %t, known = %t; want nothing sent", err, sent, known)
	}
}
