package cloudflare

import (
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestCreateReportsTheRow(t *testing.T) {
	record := addressRecord()
	for _, tc := range []struct {
		name   string
		api    *createOnlyAPI
		create func(*Provider, *testing.T) *provider.WrittenRow
		want   string
	}{
		{"plain create", &createOnlyAPI{}, plainCreate, "created-1"},
		{"plain create with an unreadable result", &createOnlyAPI{reply: unreadableResult}, plainCreate, ""},
		{"confirmed create", &createOnlyAPI{}, confirmedCreate, "created-1"},
		{"confirmed create found after a lost reply", &createOnlyAPI{reply: loseReply}, confirmedCreate, "created-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := insertingProvider(t, tc.api.serve(t), "writer", false)

			row := tc.create(p, t)

			if row.ID() != tc.want {
				t.Fatalf("reported %q for %+v, want %q; zone %+v", row.ID(), record, tc.want, tc.api.rows)
			}
		})
	}
}

func unreadableResult(w http.ResponseWriter, _ dnsRecord) {
	_, _ = io.WriteString(w, `{"success":true,"result":"accepted"}`)
}

func plainCreate(p *Provider, t *testing.T) *provider.WrittenRow {
	t.Helper()
	ctx, row := provider.TrackRow(t.Context(), addressRecord())
	if err := p.Create(ctx, addressRecord()); err != nil {
		t.Fatal(err)
	}
	return row
}

func confirmedCreate(p *Provider, t *testing.T) *provider.WrittenRow {
	t.Helper()
	ctx, row := provider.TrackRow(t.Context(), addressRecord())
	if created, err := p.CreateWithOutcome(ctx, addressRecord()); err != nil || !created {
		t.Fatalf("CreateWithOutcome() = %t, %v", created, err)
	}
	return row
}

func TestPairedCreateReportsTheRecordAndNotItsClaim(t *testing.T) {
	member := addressRecord()
	claim := claimBy("writer", member)
	withClaim := &batchAPI{}
	withClaim.add(claim, "")
	for _, tc := range []struct {
		name string
		api  *batchAPI
	}{
		{"both created", &batchAPI{}},
		{"reply lost", &batchAPI{lose: 1}},
		{"reply without IDs", &batchAPI{unnamed: 1}},
		{"reply with nothing but IDs", &batchAPI{bare: 1}},
		{"the claim was there", withClaim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, row := provider.TrackRow(t.Context(), member)
			if created, err := tc.api.serve(t).CreatePairedMember(ctx, member, claim); err != nil || !created {
				t.Fatalf("CreatePairedMember() = %t, %v", created, err)
			}
			for _, stored := range tc.api.rows {
				if isStoredRecord(stored, member) && stored.ID == row.ID() {
					return
				}
			}
			t.Fatalf("reported %q; zone %+v", row.ID(), tc.api.rows)
		})
	}
}

// The record is stored beside the claim that was there, but the reply does not
// say which row it is. The next cycle finds both.
func TestPairedCreateFailsWithoutARow(t *testing.T) {
	member := addressRecord()
	claim := claimBy("writer", member)
	for _, api := range []*batchAPI{{unnamed: 1}, {bare: 1}} {
		api.add(claim, "")
		ctx, row := provider.TrackRow(t.Context(), member)
		created, err := api.serve(t).CreatePairedMember(ctx, member, claim)
		if created || err == nil || row.ID() != "" {
			t.Fatalf("CreatePairedMember() = %t, %v, row %q; want an error", created, err, row.ID())
		}
		if !api.holds(member) || !api.holds(claim) {
			t.Fatalf("zone %+v", api.rows)
		}
	}
}

// The change can be applied although its reply is lost, so the row has to be
// known before the request is sent.
func TestUpdateReportsTheRowAlsoWhenItFails(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	api := &createOnlyAPI{rows: []dnsRecord{{ID: "row-1", Type: "CNAME", Name: old.Hostname, Content: old.Target, TTL: 300}}}
	p := insertingProvider(t, api.serve(t), "writer", false)
	p.client = NewClient("fixture-token", WithAPIEndpoint(p.client.apiEndpoint), WithHTTPClient(&http.Client{Transport: losePatches{}}))

	ctx, row := provider.TrackRow(t.Context(), next)
	err := p.Update(ctx, old, next)

	if err == nil || row.ID() != "row-1" {
		t.Fatalf("Update() = %v, reported %q; want an error and row-1", err, row.ID())
	}
}

type losePatches struct{}

func (losePatches) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPatch {
		return nil, errors.New("connection reset")
	}
	return http.DefaultTransport.RoundTrip(r)
}
