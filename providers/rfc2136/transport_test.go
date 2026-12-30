package rfc2136

import (
	"crypto/tls"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestTLSProviderLoaders(t *testing.T) {
	const prefix = "DNSWEAVER_NS_"
	for _, key := range []string{"TRANSPORT", "USE_TLS"} {
		t.Run(key, func(t *testing.T) {
			raw := map[string]string{"SERVER": "[2001:db8::2]", "ZONE": "example.test.", "TLS_SERVER_NAME": "ns.example.test", "TLS_MIN_VERSION": "1.3", key: "tls"}
			if key == "USE_TLS" {
				raw[key] = " On "
			}
			for k, v := range raw {
				t.Setenv(prefix+k, v)
			}
			cfg, err := LoadConfig("ns")
			if err != nil {
				t.Fatal(err)
			}
			client, err := dnsupdate.LoadConfig(prefix)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TransportConfig != client.TransportConfig || cfg.TLS.MinVersion != tls.VersionTLS13 || cfg.TLS.ServerName != "ns.example.test" {
				t.Fatal("loaders disagree on TLS identity or protocol")
			}
			fromEnv, err := NewFromEnv("ns")
			if err != nil {
				t.Fatal(err)
			}
			fromMap, err := Factory()(provider.FactoryConfig{Name: "ns", ProviderConfig: raw, HTTP: provider.HTTPConfig{TLS: &cfg.TLS}})
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []*Provider{fromEnv, fromMap.(*Provider)} {
				if p.client.Transport() != "tcp-tls" || p.client.Server() != "[2001:db8::2]:853" {
					t.Fatalf("unexpected transport %s %s", p.client.Transport(), p.client.Server())
				}
			}
		})
	}
}

func TestTLSRejectsUnsupportedFactoryOverrides(t *testing.T) {
	for _, policy := range []httputil.TLSConfig{
		{InsecureSkip: true}, {PinnedSHA256: "synthetic"}, {CertFile: "unused"}, {ServerName: "different.test"},
	} {
		_, err := Factory()(provider.FactoryConfig{Name: "ns", ProviderConfig: map[string]string{"SERVER": "ns.example.test", "ZONE": "example.test.", "TRANSPORT": "tls", "TLS_SERVER_NAME": "ns.example.test"}, HTTP: provider.HTTPConfig{TLS: &policy}})
		if err == nil {
			t.Fatal("unapplied TLS override accepted")
		}
	}
}

func TestTLSRejectsUnverifiedDirectPolicy(t *testing.T) {
	cfg := &Config{Server: "ns.example.test", Zone: "example.test."}
	cfg.Transport = "tls"
	cfg.TLS.InsecureSkip = true
	if _, err := New("ns", cfg); err == nil {
		t.Fatal("accepted an insecure direct configuration")
	}
}

func TestIdentityUsesEffectivePort(t *testing.T) {
	identity := func(server, transport string) provider.ProviderIdentity {
		t.Helper()
		cfg := &Config{Server: server, Zone: "example.test."}
		cfg.Transport = transport
		p, err := New("test", cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p.Identity()
	}
	if identity("Ns.Example.Test:0853", "tls") != identity("ns.example.test", "tls") {
		t.Fatal("equivalent host and port spellings split the backend")
	}
	if identity("[2001:0db8:0::1]:0853", "tls") != identity("2001:db8::1", "tls") {
		t.Fatal("equivalent IPv6 addresses split the backend")
	}
	if identity("fe80::1%eth0", "tls") == identity("fe80::1%eth1", "tls") {
		t.Fatal("distinct link-local interfaces collapsed")
	}
	ordinary := identity("ns.example.test", "")
	secure := identity("ns.example.test", "tls")
	if ordinary == secure || secure != identity("ns.example.test:853", "tls") || ordinary != identity("ns.example.test:53", "tcp") {
		t.Fatal("implicit ports do not identify the effective endpoint")
	}
}

func TestCanonicalFalseOverridesLegacyTLSAlias(t *testing.T) {
	values := map[string]string{"SERVER": "ns.example.test", "ZONE": "example.test.", "TRANSPORT": "tls", "TLS_SKIP_VERIFY": "false", "INSECURE_SKIP_VERIFY": "true"}
	for k, v := range values {
		t.Setenv("DNSWEAVER_NS_"+k, v)
	}
	if _, err := NewFromEnv("ns"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromMap("ns", values); err != nil {
		t.Fatal(err)
	}
}
