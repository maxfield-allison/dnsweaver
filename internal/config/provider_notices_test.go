package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLoad_ProviderNotices(t *testing.T) {
	const prefix = "DNSWEAVER_DNS_"
	tests := []struct {
		name         string
		providerType string
		env          map[string]string
		want         []string // fragments of the action; empty means no notice
	}{
		{"powerdns needs DNS updates", "powerdns", nil, []string{"dnsupdate=yes", "TCP port 53"}},
		{"technitium needs TCP port 53", "technitium", nil, []string{"TCP port 53", "API token"}},
		{"unsigned rfc2136 over UDP needs both", "rfc2136", nil, []string{"TSIG key", prefix + "USE_TCP=true"}},
		{"unsigned rfc2136 over TCP needs a key", "rfc2136", map[string]string{"USE_TCP": "true"}, []string{"Set a TSIG key. "}},
		{"signed rfc2136 over UDP needs TCP", "rfc2136", map[string]string{"TSIG_KEY_NAME": "key."}, []string{"Set " + prefix + "USE_TCP=true. "}},
		{"signed rfc2136 over TCP is ready", "rfc2136", map[string]string{"TSIG_KEY_NAME": "key.", "USE_TCP": "true"}, nil},
		{"dnsmasq needs a new file", "dnsmasq", nil, []string{"new record file"}},
		{"pihole API needs evidence", "pihole", nil, []string{"upgrade evidence", prefix + "STATE_DIR"}},
		{"pihole file mode needs an include", "pihole", map[string]string{"ACCESS_MODE": "FILE"}, []string{"conf-file include"}},
		{"pihole v5 has its own warning", "pihole", map[string]string{"API_VERSION": "v5"}, nil},
		{"adguard needs evidence and a shared directory", "adguard", nil, []string{"upgrade evidence", prefix + "STATE_DIR", "one directory"}},
		{"adguard with CNAME records also needs a target check", "adguard", map[string]string{"RECORD_TYPE": "CNAME", "TARGET": "proxy.example.com"}, []string{"upgrade evidence", "set RECORD_TYPE=A"}},
		{"unifi needs a state directory", "unifi", nil, []string{prefix + "STATE_DIR", "adds no new records"}},
		{"unifi with a relative state directory", "unifi", map[string]string{"STATE_DIR": "state"}, []string{"absolute path"}},
		{"unifi with a state directory is ready", "unifi", map[string]string{"STATE_DIR": "/state"}, nil},
		{"ovh needs a state directory", "ovh", nil, []string{prefix + "STATE_DIR"}},
		{"ovh with a state directory is ready", "ovh", map[string]string{"STATE_DIR": "/state"}, nil},
		{"webhook needs an updated receiver", "webhook", nil, []string{"receiver before upgrading", "can't add them back"}},
		{"cloudflare needs nothing", "cloudflare", nil, nil},
		{"opnsense needs nothing", "opnsense", nil, nil},
		{"pfsense needs nothing", "pfsense", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			providerEnv(t, tt.providerType)
			for key, value := range tt.env {
				t.Setenv(prefix+key, value)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}

			notices := cfg.ProviderNotices()

			if len(tt.want) == 0 {
				if len(notices) != 0 {
					t.Fatalf("notices = %+v, want none", notices)
				}
				return
			}
			if len(notices) != 1 {
				t.Fatalf("notices = %+v, want exactly one", notices)
			}
			if notices[0].Provider != "dns" || notices[0].Type != tt.providerType {
				t.Errorf("notice names %s (%s), want dns (%s)", notices[0].Provider, notices[0].Type, tt.providerType)
			}
			for _, fragment := range tt.want {
				if !strings.Contains(notices[0].Action, fragment) {
					t.Errorf("action = %q, want it to contain %q", notices[0].Action, fragment)
				}
			}
		})
	}
}

func TestProviderNotices_PiholeFileModeFromLegacyYAMLKey(t *testing.T) {
	cfg := &Config{ProviderInstances: []*ProviderInstanceConfig{
		{Name: "dns", TypeName: "pihole", ProviderConfig: map[string]string{"MODE": "file"}},
	}}

	notices := cfg.ProviderNotices()

	if len(notices) != 1 || !strings.Contains(notices[0].Action, "conf-file include") {
		t.Fatalf("notices = %+v, want the file mode notice", notices)
	}
}

func TestLogProviderNotices_WritesOneWarningPerProvider(t *testing.T) {
	cfg := &Config{ProviderInstances: []*ProviderInstanceConfig{
		{Name: "internal", TypeName: "powerdns"},
		{Name: "public", TypeName: "cloudflare"},
		{Name: "router", TypeName: "unifi"},
	}}
	var out bytes.Buffer

	LogProviderNotices(slog.New(slog.NewJSONHandler(&out, nil)), cfg.ProviderNotices())

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("logged %d lines, want one each for internal and router:\n%s", len(lines), out.String())
	}
	for i, wantProvider := range []string{"internal", "router"} {
		var entry map[string]string
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatalf("line %d is not a JSON object of strings: %v", i, err)
		}
		if entry["level"] != "WARN" || entry["provider"] != wantProvider || entry["action"] == "" {
			t.Errorf("line %d = %v, want a warning with an action for %s", i, entry, wantProvider)
		}
		if entry["guide_url"] != "https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/#provider-changes-in-40" {
			t.Errorf("guide_url = %q", entry["guide_url"])
		}
	}
}
