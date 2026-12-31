package powerdns

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"
)

func TestTSIGSecretMustBeBase64(t *testing.T) {
	padded := base64.StdEncoding.EncodeToString([]byte("secret-key"))
	tests := []struct {
		name   string
		secret string
		valid  bool
	}{
		{name: "padded", secret: padded, valid: true},
		{name: "wrapped over lines", secret: padded[:8] + "\r\n" + padded[8:] + "\n", valid: true},
		{name: "unset", secret: "", valid: true},
		{name: "padding missing", secret: strings.TrimRight(padded, "=")},
		{name: "URL alphabet", secret: "c2Vj-mV0_Wtl"},
		{name: "a space inside", secret: padded[:8] + " " + padded[8:]},
		{name: "not base64 at all", secret: "hunter2!"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfigFromMap("pdns", map[string]string{
				"URL": "http://ns1.example.com:8081", "API_KEY": "k", "ZONE": "example.com",
				"DNSUPDATE_TSIG_KEY_NAME": "writer", "DNSUPDATE_TSIG_SECRET": tc.secret,
			})

			if tc.valid {
				if err != nil {
					t.Fatalf("LoadConfigFromMap: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "DNSUPDATE_TSIG_SECRET is not valid base64") {
				t.Fatalf("error = %v, want one naming the setting", err)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Errorf("error repeats the value: %v", err)
			}
		})
	}
}

func TestServerAnswersThatRepeatSecretsAreRedacted(t *testing.T) {
	const apiKey = "api-key"
	// The plus and slash also cover the escaped forms of the value.
	secret := base64.StdEncoding.EncodeToString([]byte{0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff, 's', 'e', 'c', 'r', 'e', 't'})
	tests := []struct {
		name     string
		echoPath string
	}{
		{name: "creating the key", echoPath: "/tsigkeys"},
		{name: "reading the zone", echoPath: "/zones/example.com."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePDNS(t)
			f.echoPath = tc.echoPath
			cfg := f.config()
			cfg.TSIGKeyName, cfg.TSIGSecret = testKeyName, secret
			var log bytes.Buffer
			p, err := New("test-pdns", cfg, WithProviderLogger(slog.New(slog.NewTextHandler(&log, nil))))
			if err != nil {
				t.Fatal(err)
			}

			pingErr := p.Ping(context.Background())

			if pingErr == nil || !strings.Contains(pingErr.Error(), "REDACTED") {
				t.Fatalf("Ping = %v, want the server's answer with secrets redacted", pingErr)
			}
			for _, leak := range []string{secret, apiKey} {
				if strings.Contains(pingErr.Error(), leak) {
					t.Errorf("error holds %q: %v", leak, pingErr)
				}
				if strings.Contains(log.String(), leak) {
					t.Errorf("log holds %q:\n%s", leak, log.String())
				}
			}
		})
	}
}
