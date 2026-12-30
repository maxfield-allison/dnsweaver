package unifi

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestWritesReportTheRowTheListingShows(t *testing.T) {
	p := newOwnedFixture(t).provider("")
	record := aRecord("app.example.com", "192.0.2.1")

	ctx, created := provider.TrackRow(t.Context(), record)
	mustDo(t, p.Create(ctx, record))
	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 1 || created.ID() == "" || listed[0].ProviderID != created.ID() {
		t.Fatalf("created %q, listed %+v, %v", created.ID(), listed, err)
	}

	next := aRecord("app.example.com", "192.0.2.2")
	ctx, updated := provider.TrackRow(t.Context(), next)
	mustDo(t, p.Update(ctx, listed[0], next))
	listed, err = p.List(t.Context())
	if err != nil || len(listed) != 1 || updated.ID() == "" || listed[0].ProviderID != updated.ID() {
		t.Fatalf("updated %q, listed %+v, %v", updated.ID(), listed, err)
	}
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
