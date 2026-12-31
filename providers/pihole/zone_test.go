package pihole

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The API lists every record, so two instances with different zones still see
// each other's.
func TestFilteredStore(t *testing.T) {
	store, zone := (&Provider{mode: ModeAPI, url: "http://pihole", zone: "example.com"}).FilteredStore()
	if store != "http://pihole" || zone != "" {
		t.Errorf("the API lists zone %q of %q", zone, store)
	}
	store, zone = (&Provider{mode: ModeFile, configPath: "/custom.list", zone: "example.com"}).FilteredStore()
	if store != "file:/custom.list" || zone != "example.com" {
		t.Errorf("the file lists zone %q of %q", zone, store)
	}
}

func TestAPIZoneWarnsWithoutFilteringInventory(t *testing.T) {
	fixture := &fakePihole{hosts: []string{"192.0.2.1 app.example.test", "192.0.2.2 app.other.test"}}
	server := fixture.server(t)

	for _, tt := range []struct {
		name, mode, zone string
		wantWarnings     int
	}{
		{name: "configured zone in default API mode", zone: "example.test", wantWarnings: 1},
		{name: "unset zone in API mode", mode: "api"},
		{name: "configured zone in file mode", mode: "file", zone: "example.test"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			config := map[string]string{
				"ACCESS_MODE": tt.mode, "ZONE": tt.zone, "URL": server.URL, "PASSWORD": "fixture", "API_VERSION": "v6",
				"CONFIG_DIR": t.TempDir(),
			}
			WarnAboutAPIZone(provider.ProviderInstanceConfig{Name: "fixture", TypeName: "pihole", ProviderConfig: config}, logger)
			backend, err := Factory()(provider.FactoryConfig{
				Context: t.Context(), Name: "fixture", InstanceID: "test-owner", HTTP: provider.HTTPConfig{Logger: logger},
				ProviderConfig: config,
			})
			if err != nil {
				t.Fatalf("create provider: %v", err)
			}
			if tt.mode != "file" {
				records, err := backend.List(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if got := hostnames(records); !slices.Equal(got, []string{"app.example.test", "app.other.test"}) {
					t.Fatalf("inventory = %v, want records from both zones", got)
				}
			}
			if count := strings.Count(logs.String(), "ZONE does not filter Pi-hole records in API mode"); count != tt.wantWarnings {
				t.Fatalf("got %d ZONE warnings, want %d", count, tt.wantWarnings)
			}
		})
	}
}
