package dnsupdate

import (
	"strings"
	"testing"
)

func TestTransportSelection(t *testing.T) {
	for _, tc := range []struct{ server, transport, target, network, name string }{
		{"ns.example.test", "", "ns.example.test:53", "udp", ""},
		{"[fe80::1%eth0]:53", "", "[fe80::1%eth0]:53", "udp", ""},
		{"fe80::1%eth0", "tls", "[fe80::1%eth0]:853", "tcp-tls", "fe80::1"},
		{"ns.example.test", "tcp", "ns.example.test:53", "tcp", ""},
		{"ns.example.test", "TLS", "ns.example.test:853", "tcp-tls", "ns.example.test"},
		{"192.0.2.1", "tls", "192.0.2.1:853", "tcp-tls", "192.0.2.1"},
		{"2001:db8::1", "tls", "[2001:db8::1]:853", "tcp-tls", "2001:db8::1"},
		{"[2001:db8::1]", "tls", "[2001:db8::1]:853", "tcp-tls", "2001:db8::1"},
		{"[2001:db8::1]:8853", "tls", "[2001:db8::1]:8853", "tcp-tls", "2001:db8::1"},
	} {
		t.Run(tc.target+tc.network, func(t *testing.T) {
			m := map[string]string{"SERVER": tc.server, "ZONE": "example.test."}
			if tc.transport != "" {
				m["TRANSPORT"] = tc.transport
			}
			cfg, err := LoadConfigFromMap(m)
			if err != nil {
				t.Fatal(err)
			}
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if c.Server() != tc.target || c.dnsClient.Net != tc.network {
				t.Fatalf("got %s over %s, want %s over %s", c.Server(), c.dnsClient.Net, tc.target, tc.network)
			}
			if tc.name != "" {
				c.UseTCP()
				if c.dnsClient.Net != "tcp-tls" || c.dnsClient.TLSConfig == nil || c.dnsClient.TLSConfig.ServerName != tc.name || c.dnsClient.TLSConfig.InsecureSkipVerify {
					t.Fatal("reliable transport lost the verified TLS policy")
				}
			}
		})
	}
}

func TestTransportRejectsUnappliedSettings(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"TRANSPORT", "invalid-secret-value"}, {"TRANSPORT", " "}, {"USE_TCP", "true"}, {"USE_TCP", "false"},
		{"TLS_SKIP_VERIFY", "true"}, {"INSECURE_SKIP_VERIFY", "true"}, {"TLS_CERT_FILE", "client.pem"}, {"TLS_KEY_FILE", "client.key"},
		{"TLS_CA_FILE", "does-not-exist.test"}, {"TLS_MIN_VERSION", "1.0"}, {"TLS_SERVER_NAME", "*.example.test"}, {"TLS_SERVER_NAME", "https://example.test"},
		{"SERVER", "bad name"}, {"SERVER", "127.0.0.1:"}, {"SERVER", "[invalid]:853"}, {"SERVER", "tls://dns.example.test"}, {"SERVER", "x:65536"}, {"SERVER", "x:0"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			m := map[string]string{"SERVER": "localhost", "ZONE": "example.test.", "TRANSPORT": "tls"}
			m[tc.key] = tc.value
			_, err := LoadConfigFromMap(m)
			if err == nil || strings.Contains(err.Error(), "invalid-secret-value") {
				t.Fatalf("expected redacted rejection of %s", tc.key)
			}
		})
	}
}

func TestTransportRejectsSilentFallback(t *testing.T) {
	for _, override := range []map[string]string{
		{"USE_TLS": ""}, {"TRANSPORT": ""}, {"USE_TLS": "ture"}, {"USE_TLS": "on", "USE_TCP": "true"},
		{"TLS_SERVER_NAME": "ns.example.test"}, {"TRANSPORT": "tcp", "TLS_MIN_VERSION": "1.3"},
		{"SERVER": "ns.example.test:853"}, {"TRANSPORT": "udp", "SERVER": "ns.example.test:0853"},
		{"TRANSPORT": "tls", "SERVER": "ns.example.test:53"},
	} {
		cfg := map[string]string{"ZONE": "example.test.", "SERVER": "ns.example.test"}
		for k, v := range override {
			cfg[k] = v
		}
		if _, err := LoadConfigFromMap(cfg); err == nil {
			t.Errorf("unexpected transport accepted for %v", override)
		}
	}
}
