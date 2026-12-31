package technitium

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
		{name: "a separator of the key list", secret: "c2Vj|mV0"},
		{name: "not base64 at all", secret: "hunter2!"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfigFromMap("tech", map[string]string{
				"URL": "http://ns1.example.net:5380", "TOKEN": "t", "ZONE": "example.com",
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

func TestKeyWriteAnswersThatRepeatSecretsAreRedacted(t *testing.T) {
	f := newFakeTechnitium(t)
	f.echoKeyWrite = true
	held := f.newSecret()
	f.addKey("operator-key", held)
	cfg := f.config()
	cfg.TSIGKeyName, cfg.TSIGSecret = "writer", f.newSecret()
	var log bytes.Buffer
	p, err := New("test-tech", cfg, WithProviderLogger(slog.New(slog.NewTextHandler(&log, nil))))
	if err != nil {
		t.Fatal(err)
	}

	pingErr := p.Ping(context.Background())

	if pingErr == nil || !strings.Contains(pingErr.Error(), "REDACTED") {
		t.Fatalf("Ping = %v, want the server's answer with secrets redacted", pingErr)
	}
	for name, leak := range map[string]string{"configured secret": cfg.TSIGSecret, "another key's secret": held, "token": fakeToken} {
		if strings.Contains(pingErr.Error(), leak) {
			t.Errorf("error holds the %s: %v", name, pingErr)
		}
		if strings.Contains(log.String(), leak) {
			t.Errorf("log holds the %s:\n%s", name, log.String())
		}
	}
}
