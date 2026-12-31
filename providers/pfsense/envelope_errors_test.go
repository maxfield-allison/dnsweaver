package pfsense

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestListInventoryEnvelope(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		for _, tc := range []struct {
			name, body string
			status     int
			want       error
		}{
			{"unauthorized envelope", `{"code":401,"status":"unauthorized","response_id":"ACCESS_DENIED","message":"denied","data":[]}`, http.StatusOK, provider.ErrUnauthorized},
			{"failed envelope", `{"code":503,"status":"service unavailable","response_id":"UNAVAILABLE","message":"failed","data":[]}`, http.StatusOK, provider.ErrProviderUnavailable},
			{"HTTP forbidden", `{"code":403,"status":"forbidden","response_id":"ACCESS_DENIED","message":"denied","data":[]}`, http.StatusForbidden, provider.ErrUnauthorized},
			{"HTTP server error", `{"code":500,"status":"internal server error","response_id":"ENDPOINT_RECEIVED_UNEXPECTED_ERROR","message":"failed","data":[]}`, http.StatusInternalServerError, provider.ErrProviderUnavailable},
			{"mismatched status", `{"code":200,"status":"forbidden","response_id":"SUCCESS","data":[]}`, http.StatusOK, nil},
			{"mismatched response ID", `{"code":200,"status":"ok","response_id":"ACCESS_DENIED","data":[]}`, http.StatusOK, nil},
			{"mismatched code", `{"code":201,"status":"ok","response_id":"SUCCESS","data":[]}`, http.StatusOK, nil},
			{"missing status", `{"code":200,"data":[]}`, http.StatusOK, nil},
			{"partial HTTP result", `{"code":200,"status":"ok","response_id":"SUCCESS","data":[]}`, http.StatusPartialContent, nil},
			{"missing envelope", `{}`, http.StatusOK, nil},
			{"null data", `{"code":200,"status":"ok","response_id":"SUCCESS","data":null}`, http.StatusOK, nil},
			{"missing data", `{"code":200,"status":"ok","response_id":"SUCCESS"}`, http.StatusOK, nil},
			{"null row", `{"code":200,"status":"ok","response_id":"SUCCESS","data":[null]}`, http.StatusOK, nil},
		} {
			t.Run(string(engine)+"/"+tc.name, func(t *testing.T) {
				var writes int
				res := resolverFor(engine)
				transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodGet || req.URL.Path != res.plural {
						writes++
						return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					}
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				})
				cfg := &Config{URL: "https://fixture.invalid", APIKey: "test-key", Engine: engine, ReconfigureMode: ReconfigureModePerWrite}
				p, err := New("firewall", cfg, WithProviderHTTPClient(&http.Client{Transport: transport}))
				if err != nil {
					t.Fatal(err)
				}
				record := provider.Record{Hostname: "host.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}
				records, err := p.List(t.Context())
				if err == nil || records != nil || (tc.want != nil && !errors.Is(err, tc.want)) {
					t.Errorf("List returned %v, %v (want no records and a read failure %v)", records, err, tc.want)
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

func TestListAcceptsEmptyInventory(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			for _, body := range []string{
				`{"code":200,"status":"ok","response_id":"SUCCESS","message":"","data":[]}`,
				`{"code":200,"status":"ok","data":[]}`,
			} {
				transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				})
				c := newClient("https://fixture.invalid", "test-key", resolverFor(engine), withHTTPClient(&http.Client{Transport: transport}))
				rows, err := c.list(t.Context())
				if err != nil || rows == nil || len(rows) != 0 {
					t.Errorf("list returned %v, %v, want successful empty list", rows, err)
				}
			}
		})
	}
}
