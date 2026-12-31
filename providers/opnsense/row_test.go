package opnsense

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestCreateReportsTheRowTheListingShows(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			p, _, cleanup := newTestProvider(t, engine, ReconfigureModePerWrite)
			defer cleanup()
			record := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5"}

			ctx, created := provider.TrackRow(t.Context(), record)
			if err := p.Create(ctx, record); err != nil {
				t.Fatal(err)
			}

			listed, err := p.List(t.Context())
			if err != nil || len(listed) != 1 || created.ID() == "" || listed[0].ProviderID != created.ID() {
				t.Fatalf("created %q, listed %+v, %v", created.ID(), listed, err)
			}
		})
	}
}
