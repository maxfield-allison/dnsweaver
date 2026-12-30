package ovh

import (
	"errors"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestWritesReportTheRowTheListingShows(t *testing.T) {
	p := newZoneFixture(t).provider("")
	record := aRecord("app.example.com", "10.0.0.1")

	ctx, created := provider.TrackRow(t.Context(), record)
	mustDo(t, p.Create(ctx, record))
	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 1 || created.ID() == "" || listed[0].ProviderID != created.ID() {
		t.Fatalf("created %q, listed %+v, %v", created.ID(), listed, err)
	}

	next := aRecord("app.example.com", "10.0.0.2")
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

// A TXT record is not in the ID file. The ID the caller names is all that tells
// it from an identical one that somebody else wrote.
func TestDeleteRemovesOnlyTheTXTRowTheCallerNames(t *testing.T) {
	const text = "heritage=dnsweaver"
	record := provider.Record{Hostname: "_dnsweaver.app.example.com", Type: provider.RecordTypeTXT, Target: text, TTL: 3600}
	for _, tc := range []struct {
		name     string
		id       string
		content  string // of row 100
		wantErr  error
		wantLeft []int64
	}{
		{"the named row", "100", text, nil, []int64{50}},
		{"the named row is gone", "70", text, nil, []int64{50, 100}},
		{"the named row changed", "100", "other", provider.ErrConflict, []int64{50, 100}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newZoneFixture(t)
			f.zone.seed(50, "_dnsweaver.app", "TXT", `"`+text+`"`)
			f.zone.seed(100, "_dnsweaver.app", "TXT", `"`+tc.content+`"`)
			named := record
			named.ProviderID = tc.id

			err := f.provider("").Delete(t.Context(), named)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Delete() = %v, want %v", err, tc.wantErr)
			}
			for _, id := range tc.wantLeft {
				if _, held := f.zone.get(id); !held {
					t.Errorf("row %d was deleted", id)
				}
			}
			if f.zone.count() != len(tc.wantLeft) {
				t.Errorf("%d rows left, want %d", f.zone.count(), len(tc.wantLeft))
			}
		})
	}
}
