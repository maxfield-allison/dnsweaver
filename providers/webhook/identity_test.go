package webhook_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestIdentityNormalizesWebhookAliases(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"http implicit port", "http://Hook.Example/route/", "http://hook.example/route"},
		{"http explicit port", "http://hook.example:80/route", "http://hook.example/route"},
		{"https implicit port", "https://Hook.Example/route", "https://hook.example/route"},
		{"https explicit port", "https://hook.example:443/route", "https://hook.example/route"},
		{"padded default port", "https://Hook.Example:0443/route", "https://hook.example/route"},
		{"padded non-default port", "https://Hook.Example:08443/route", "https://hook.example:8443/route"},
		{"non-default http port", "http://Hook.Example:443/route", "http://hook.example:443/route"},
		{"non-default https port", "https://Hook.Example:80/route", "https://hook.example:80/route"},
		{"distinct DNS hostname", "https://Other.Example:443/route", "https://other.example/route"},
		{"trailing DNS dot", "https://Hook.Example.:443/route", "https://hook.example./route"},
		{"IPv6 implicit port", "http://[2001:DB8::1]/route", "http://[2001:DB8::1]/route"},
		{"IPv6 default port", "http://[2001:DB8::1]:80/route", "http://[2001:DB8::1]/route"},
		{"IPv6 non-default port", "https://[2001:DB8::1]:8443/route", "https://[2001:DB8::1]:8443/route"},
		{"IPv6 interface name", "https://[fe80::1%25En0]:443/route", "https://[fe80::1%25En0]/route"},
		{"non-ASCII hostname", "https://Éxample.test:443/route", "https://Éxample.test/route"},
		{"empty query", "https://Hook.Example:443/route?", "https://hook.example/route?"},
		{"empty fragment", "https://Hook.Example:443/route#", "https://hook.example/route#"},
		{
			"URL components keep their spelling",
			"https://%55ser@Hook.Example:443/R%6Fute%2Fpart?key=A&key=%42#Section",
			"https://%55ser@hook.example/R%6Fute%2Fpart?key=A&key=%42#Section",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := webhook.New("receiver", &webhook.Config{URL: tc.input})
			if err != nil {
				t.Fatal(err)
			}

			want := provider.ProviderIdentity{Type: "webhook", Endpoint: tc.want}
			if got := p.Identity(); got != want {
				t.Errorf("identity = %#v, want %#v", got, want)
			}
		})
	}
}

func TestIdentityKeepsConfiguredRequestURL(t *testing.T) {
	const baseURL = "https://Hook.Example:443/R%6Fute/"
	const wantURL = "https://Hook.Example:443/R%6Fute/list"
	client := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if got := req.URL.String(); got != wantURL {
			t.Errorf("request URL = %q, want %q", got, wantURL)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("[]")),
		}, nil
	})}
	p, err := webhook.New("receiver", &webhook.Config{URL: baseURL}, webhook.WithProviderHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}

	p.Identity()
	if _, err := p.List(t.Context()); err != nil {
		t.Fatal(err)
	}
}
