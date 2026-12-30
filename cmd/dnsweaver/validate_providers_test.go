package main

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func validateTestConfig(instances ...*config.ProviderInstanceConfig) *config.Config {
	return &config.Config{
		Global:            &config.GlobalConfig{InstanceID: "test", OwnershipTracking: true, OwnershipStorage: "legacy"},
		ProviderInstances: instances,
	}
}

func validateTestInstance(name, typeName string, settings map[string]string) *config.ProviderInstanceConfig {
	return &config.ProviderInstanceConfig{
		Name: name, TypeName: typeName, RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
		Domains: []string{"*.example.test"}, ProviderConfig: settings,
	}
}

func TestCheckProvidersAcceptsEveryTypeWithoutContactingIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the offline check requested %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer server.Close()
	backend := strings.TrimPrefix(server.URL, "http://")
	dir := t.TempDir()

	settings := map[string]map[string]string{
		"adguard":    {"URL": server.URL, "USERNAME": "user", "PASSWORD": "secret", "FILTER_DIR": dir},
		"cloudflare": {"TOKEN": "secret", "ZONE": "example.test"},
		// The key file is absent on purpose: the check must not open SSH.
		"dnsmasq": {"CONFIG_DIR": dir, "SSH_HOST": "127.0.0.1", "SSH_USER": "user", "SSH_KEY_FILE": filepath.Join(dir, "key"),
			"SSH_KNOWN_HOSTS_FILE": filepath.Join(dir, "known_hosts")},
		"opnsense":   {"URL": server.URL, "API_KEY": "key", "API_SECRET": "secret"},
		"ovh":        {"APPLICATION_KEY": "key", "APPLICATION_SECRET": "secret", "CONSUMER_KEY": "consumer", "ZONE": "example.test", "STATE_DIR": dir},
		"pfsense":    {"URL": server.URL, "API_KEY": "key"},
		"pihole":     {"URL": server.URL, "PASSWORD": "secret"},
		"powerdns":   {"URL": server.URL, "API_KEY": "key", "ZONE": "example.test"},
		"rfc2136":    {"SERVER": backend, "ZONE": "example.test."},
		"route53":    {"ZONE": "example.test", "ZONE_ID": "Z0000000000000000000"},
		"technitium": {"URL": server.URL, "TOKEN": "secret", "ZONE": "example.test"},
		"unifi":      {"URL": server.URL, "API_KEY": "key", "STATE_DIR": dir},
		"webhook":    {"URL": server.URL},
	}
	known := newProviderRegistry(validateTestConfig(), nil).FactoryTypes()
	if types := slices.Sorted(maps.Keys(settings)); !slices.Equal(types, known) {
		t.Fatalf("test covers %v, registered types are %v", types, known)
	}

	for typeName, values := range settings {
		t.Run(typeName, func(t *testing.T) {
			if err := checkProviders(validateTestConfig(validateTestInstance("dns", typeName, values))); err != nil {
				t.Errorf("complete configuration rejected: %v", err)
			}
			incomplete := map[string]string{}
			if typeName == "dnsmasq" {
				// Local dnsmasq works with its defaults. SSH needs a user.
				incomplete["SSH_HOST"] = "127.0.0.1"
			}
			err := checkProviders(validateTestConfig(validateTestInstance("dns", typeName, incomplete)))
			if err == nil || !strings.Contains(err.Error(), "providers[dns]") {
				t.Errorf("incomplete provider settings: err = %v, want an error naming the provider", err)
			}
			if entries, readErr := os.ReadDir(dir); readErr != nil || len(entries) != 0 {
				t.Errorf("the offline check left files %v (%v)", entries, readErr)
			}
		})
	}
}

func TestCheckProvidersReportsEveryProblem(t *testing.T) {
	err := checkProviders(validateTestConfig(
		validateTestInstance("typo", "technitum", nil),
		validateTestInstance("good", "webhook", map[string]string{"URL": "http://127.0.0.1:1"}),
		validateTestInstance("bare", "cloudflare", nil),
	))
	if err == nil {
		t.Fatal("two providers that cannot start were accepted")
	}
	got := err.Error()
	for _, want := range []string{`providers[typo]: unknown provider type "technitum"`, "technitium", "providers[bare]"} {
		if !strings.Contains(got, want) {
			t.Errorf("error = %q, want it to contain %q", got, want)
		}
	}
	if strings.Contains(got, "providers[good]") {
		t.Errorf("error = %q, want no complaint about the working provider", got)
	}
}

func TestCheckProvidersNeverRepeatsAPasswordFromAURL(t *testing.T) {
	for _, typeName := range []string{"adguard", "opnsense", "pfsense", "pihole", "powerdns", "technitium", "unifi", "webhook"} {
		for _, address := range []string{"http://admin:hunter2@dns.example.test:port", "http://admin:hunter2/@dns.example.test", "http://admin:hunter2@"} {
			err := checkProviders(validateTestConfig(validateTestInstance("dns", typeName, map[string]string{
				"URL": address, "USERNAME": "user", "PASSWORD": "secret", "API_KEY": "key", "API_SECRET": "secret",
				"TOKEN": "secret", "ZONE": "example.test", "STATE_DIR": t.TempDir(), "FILTER_DIR": t.TempDir(),
			})))
			if err == nil {
				t.Errorf("%s accepted URL %q", typeName, address)
			} else if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s printed the password: %v", typeName, err)
			}
		}
	}
}
