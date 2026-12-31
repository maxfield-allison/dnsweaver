package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// toServer sends the requests of a provider to server.
func toServer(server *httptest.Server) ProviderOption {
	return func(p *Provider) {
		p.httpClient = &http.Client{Transport: redirect{server.Listener.Addr().String()}}
	}
}

type redirect struct{ host string }

func (r redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = "http", r.host
	return http.DefaultTransport.RoundTrip(req)
}

// zoneNames answers a lookup by name for two zones, one below the other, after
// failing as many requests as refusals says.
func zoneNames(t *testing.T, refusals int) *httptest.Server {
	t.Helper()
	zones := map[string]string{"example.com": "zone-parent", "lab.example.com": "zone-child"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refusals > 0 {
			refusals--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		found := []map[string]any{}
		if id, ok := zones[r.URL.Query().Get("name")]; ok {
			found = append(found, map[string]any{"id": id, "name": r.URL.Query().Get("name"), "status": "active"})
		}
		_ = json.NewEncoder(w).Encode(successResponse(found))
	}))
	t.Cleanup(server.Close)
	return server
}

// Two instances of one zone are one backend, however each of them names it. Apart
// they would take each other's records for unwanted ones.
func TestAZoneHasOneIdentityByNameAndByID(t *testing.T) {
	registry := provider.NewRegistry(nil)
	registry.RegisterFactory("cloudflare", factoryWith(toServer(zoneNames(t, 0))))
	for name, setting := range map[string]string{"ZONE": "lab.example.com", "ZONE_ID": "zone-child"} {
		if err := registry.CreateInstance(provider.ProviderInstanceConfig{
			Name: name, TypeName: "cloudflare", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
			Domains: []string{"*.example.com"}, ProviderConfig: map[string]string{"TOKEN": "test-token", name: setting},
		}); err != nil {
			t.Fatal(err)
		}
	}
	instances := registry.All()
	if len(instances) != 2 {
		t.Fatalf("got %d instances", len(instances))
	}
	first, second := provider.IdentityOf(instances[0].Provider), provider.IdentityOf(instances[1].Provider)
	if first != second || first.Zone != "zone-child" {
		t.Errorf("identities %v and %v, want one with zone-child", first, second)
	}
}

// A lookup that fails says nothing about the zone. Its parent must not take its
// place, and the next attempt must ask again.
func TestAFailedZoneLookupDoesNotSelectTheParent(t *testing.T) {
	server := zoneNames(t, 1)
	config := provider.FactoryConfig{Name: "dns", ProviderConfig: map[string]string{"TOKEN": "test-token", "ZONE": "lab.example.com"}}
	if p, err := factoryWith(toServer(server))(config); err == nil {
		t.Fatalf("a failed lookup gave %v", provider.IdentityOf(p))
	}

	server = zoneNames(t, 1)
	config.Offline = true
	p, err := factoryWith(toServer(server))(config)
	if err != nil {
		t.Fatalf("an offline check asked Cloudflare: %v", err)
	}
	cf, _ := p.(*Provider)
	if _, err := cf.ZoneID(context.Background()); err == nil {
		t.Fatal("the lookup did not fail")
	}
	if id, err := cf.ZoneID(context.Background()); err != nil || id != "zone-child" {
		t.Errorf("the next lookup gave %q, %v", id, err)
	}
}

// An answer without a usable list does not say that the zone is missing.
func TestAnUnusableZoneAnswerDoesNotSelectTheParent(t *testing.T) {
	for _, result := range []string{`null`, `[{"id":""}]`} {
		t.Run(result, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("name") == "example.com" {
					result = `[{"id":"zone-parent"}]`
				}
				_, _ = w.Write([]byte(`{"success":true,"result":` + result + `}`))
			}))
			defer server.Close()
			if id, err := NewClient("test-token", WithAPIEndpoint(server.URL)).GetZoneID(t.Context(), "lab.example.com"); err == nil {
				t.Errorf("got zone %q", id)
			}
		})
	}
}
