package opnsense

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestSearchInventory(t *testing.T) {
	for _, e := range []engine{unboundEngine{}, dnsmasqEngine{}} {
		t.Run(string(e.Name()), func(t *testing.T) {
			for _, tc := range []struct {
				name, body string
			}{
				{"failure", `{"result":"failed"}`},
				{"empty object", `{}`},
				{"null envelope", `null`},
				{"null rows", `{"rows":null}`},
				{"null row", `{"rows":[null],"rowCount":1,"total":1,"current":1}`},
				{"status with rows", `{"rows":[],"rowCount":0,"total":0,"current":1,"status":403,"message":"Forbidden"}`},
				{"result with rows", `{"rows":[],"rowCount":0,"total":0,"current":1,"result":"failed"}`},
				{"fewer than advertised rows", `{"rows":[],"rowCount":1,"total":1,"current":1}`},
				{"partial grid", `{"rows":[],"rowCount":0,"total":1,"current":1}`},
				{"wrong page", `{"rows":[],"rowCount":0,"total":0,"current":2}`},
				{"null total", `{"rows":[],"rowCount":0,"total":null,"current":1}`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if records, err := e.DecodeSearchResponse([]byte(tc.body)); err == nil || records != nil {
						t.Errorf("incomplete search returned %v, %v", records, err)
					}
				})
			}
			for _, body := range []string{`{"rows":[],"rowCount":0,"total":0,"current":1}`, `{"rows":[]}`} {
				if records, err := e.DecodeSearchResponse([]byte(body)); err != nil || len(records) != 0 {
					t.Errorf("valid empty search returned %v, %v", records, err)
				}
			}
		})
	}
}

type searchTransport func(*http.Request) (*http.Response, error)

func (f searchTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestIncompleteInventoryDoesNotMutate(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		for _, tc := range []struct {
			name, body string
			status     int
		}{
			{"API failure", `{"status":403,"message":"Forbidden","rows":[]}`, http.StatusOK},
			{"incomplete grid", `{"rows":[],"rowCount":0,"total":1,"current":1}`, http.StatusOK},
			{"partial HTTP result", `{"rows":[],"rowCount":0,"total":0,"current":1}`, http.StatusPartialContent},
		} {
			t.Run(string(engine)+"/"+tc.name, func(t *testing.T) {
				cfg := &Config{URL: "https://fixture.invalid", APIKey: "test-key", APISecret: "test-secret", Engine: engine, ReconfigureMode: ReconfigureModePerWrite}
				var writes int
				transport := searchTransport(func(req *http.Request) (*http.Response, error) {
					if req.URL.Path != newEngine(engine).SearchPath() || req.Method != http.MethodPost {
						writes++
						return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					}
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				})
				p, err := New("firewall", cfg, WithProviderHTTPClient(&http.Client{Transport: transport}))
				if err != nil {
					t.Fatal(err)
				}
				record := provider.Record{Hostname: "host.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}
				if records, err := p.List(t.Context()); err == nil || records != nil {
					t.Errorf("List returned %v, %v", records, err)
				}
				if created, err := p.CreateWithOutcome(t.Context(), record); err == nil || created {
					t.Errorf("CreateWithOutcome returned %v, %v", created, err)
				}
				if err := p.Delete(t.Context(), record); err == nil || provider.IsNotFound(err) {
					t.Errorf("Delete must report the failed read, got %v", err)
				}
				if writes != 0 {
					t.Errorf("sent %d write requests after incomplete inventory", writes)
				}
			})
		}
	}
}
