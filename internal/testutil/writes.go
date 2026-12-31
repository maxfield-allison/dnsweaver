package testutil

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// WriteReporting describes a provider that implements provider.WriteReporter
// over HTTP, for RunWriteReporting.
type WriteReporting struct {
	// Backend starts a fake service and returns its URL.
	Backend func() string
	// IsWrite tells the requests that change a record from the others.
	IsWrite func(*http.Request) bool
	// New returns the provider for a service at url.
	New func(url string) provider.Provider
	// Record is in the service from the start, or created first with Create.
	Record provider.Record
	Create bool
}

// RunWriteReporting deletes a record, and updates it where the provider can.
// Without an answer to a change, the provider must say that the outcome is
// unknown. When nothing listens, it must say that it sent nothing. When the
// service answers a read before the change with "not found", the provider must
// not say so of the record, because nothing removed it.
func RunWriteReporting(t *testing.T, c WriteReporting) {
	t.Helper()
	next := c.Record
	next.Target = "192.0.2.99"
	if c.Record.Type == provider.RecordTypeCNAME {
		next.Target = "next.example.com"
	}
	operations := map[string]func(*provider.ProviderInstance) error{
		"delete": func(i *provider.ProviderInstance) error { return i.DeleteMember(t.Context(), c.Record) },
		"update": func(i *provider.ProviderInstance) error { return i.UpdateRecord(t.Context(), c.Record, next) },
	}
	for name, run := range operations {
		for _, fault := range []string{"no answer", "nothing listens", "reads not found"} {
			listening, missing := fault != "nothing listens", fault == "reads not found"
			t.Run(name+"/"+fault, func(t *testing.T) {
				backend, err := url.Parse(c.Backend())
				if err != nil {
					t.Fatal(err)
				}
				proxy := httputil.NewSingleHostReverseProxy(backend)
				var broken atomic.Bool
				var lost atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if broken.Load() && missing && !c.IsWrite(r) {
						http.NotFound(w, r)
						return
					}
					if broken.Load() && c.IsWrite(r) {
						lost.Add(1)
						panic(http.ErrAbortHandler)
					}
					proxy.ServeHTTP(w, r)
				}))
				t.Cleanup(server.Close)
				p := c.New(server.URL)
				if _, updates := p.(provider.Updater); name == "update" && !updates {
					t.Skip("the provider cannot update a record in place")
				}
				if c.Create {
					if err = p.Create(t.Context(), c.Record); err != nil {
						t.Fatal(err)
					}
				}
				if _, err = p.List(t.Context()); err != nil {
					t.Fatal(err)
				}
				if broken.Store(true); !listening {
					server.Close()
				}

				err = run(&provider.ProviderInstance{Provider: p})

				if missing {
					if err == nil || errors.Is(err, provider.ErrNotFound) {
						t.Fatalf("%v; want an error that does not report the record as gone", err)
					}
					return
				}
				sent, known := provider.WriteSent(err)
				if err == nil || !known || sent != listening {
					t.Fatalf("%v: sent = %t, known = %t; want sent %t", err, sent, known, listening)
				}
				if listening && lost.Load() == 0 {
					t.Fatalf("%v: no change reached the service", err)
				}
			})
		}
	}
}
