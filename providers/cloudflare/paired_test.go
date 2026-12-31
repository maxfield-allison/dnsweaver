package cloudflare

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// freePlanComment is the longest record comment a Free zone accepts.
const freePlanComment = 100

// batchAPI is a zone whose batch endpoint makes every change or none.
type batchAPI struct {
	rows     []dnsRecord
	nextID   int
	batches  int
	drop     int // batches to refuse before applying them
	lose     int // batches to apply without a usable reply
	unnamed  int // batches to answer without record IDs
	bare     int // batches to answer with nothing but record IDs
	failFind bool
	onBatch  func(*batchAPI) // runs before a batch is applied
}

func (a *batchAPI) serve(t *testing.T) *Provider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /zones/"+insertZone+"/dns_records/batch", a.batch)
	mux.HandleFunc("GET /zones/"+insertZone, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(successResponse(map[string]string{"id": insertZone, "name": "example.com"}))
	})
	mux.HandleFunc("DELETE /zones/"+insertZone+"/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.rows = slices.DeleteFunc(a.rows, func(row dnsRecord) bool { return row.ID == r.PathValue("id") })
		_ = json.NewEncoder(w).Encode(successResponse(nil))
	})
	mux.HandleFunc("GET /zones/"+insertZone+"/dns_records", func(w http.ResponseWriter, r *http.Request) {
		if a.failFind {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		found := []dnsRecord{}
		for _, row := range a.rows {
			recordType, name := r.URL.Query().Get("type"), r.URL.Query().Get("name")
			if (recordType == "" || row.Type == recordType) && (name == "" || row.Name == name) {
				found = append(found, row)
			}
		}
		// Cloudflare returns the first 100 records when no page is asked for.
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil {
			page = 1
		}
		first := min((page-1)*100, len(found))
		found = found[first:min(first+100, len(found))]
		_ = json.NewEncoder(w).Encode(successResponse(found))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	p := insertingProvider(t, server.URL, "writer", false)
	p.EnableLegacyOwnership()
	return p
}

func (a *batchAPI) batch(w http.ResponseWriter, r *http.Request) {
	a.batches++
	if a.drop > 0 {
		a.drop--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if a.onBatch != nil {
		a.onBatch(a)
	}
	var request batchRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	refuse := func(code string) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":`+code+`,"message":"refused"}]}`)
	}
	index := func(rows []dnsRecord, id string) int {
		return slices.IndexFunc(rows, func(row dnsRecord) bool { return row.ID == id })
	}
	next := slices.Clone(a.rows)
	deleted, posted := []dnsRecord{}, []dnsRecord{}
	for _, change := range request.Deletes {
		i := index(next, change.ID)
		if i < 0 {
			refuse("81044")
			return
		}
		deleted = append(deleted, next[i])
		next = slices.Delete(next, i, i+1)
	}
	for _, change := range request.Patches {
		i := index(next, change.ID)
		if i < 0 {
			refuse("81044")
			return
		}
		if len(change.Comment) > freePlanComment {
			refuse("9313")
			return
		}
		if change.Content != "" {
			next[i].Content = change.Content
		}
		if change.Comment != "" {
			next[i].Comment = change.Comment
		}
		if change.TTL != 0 {
			next[i].TTL = change.TTL
		}
		if change.Proxied != nil {
			next[i].Proxied = *change.Proxied
		}
	}
	for _, change := range request.Posts {
		for _, row := range next {
			if row.Name == change.Name && row.Type == change.Type && row.Content == change.Content {
				refuse("81058")
				return
			}
		}
		a.nextID++
		row := dnsRecord{ID: "row-" + strconv.Itoa(a.nextID), Name: change.Name, Type: change.Type, Content: change.Content,
			TTL: change.TTL, Proxied: change.Proxied, Comment: change.Comment}
		next, posted = append(next, row), append(posted, row)
	}
	a.rows = next
	if a.lose > 0 {
		a.lose--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if a.unnamed > 0 {
		a.unnamed--
		posted = make([]dnsRecord, len(posted))
	}
	if a.bare > 0 {
		a.bare--
		for i := range posted {
			posted[i] = dnsRecord{ID: posted[i].ID}
		}
	}
	_ = json.NewEncoder(w).Encode(successResponse(map[string]any{"deletes": deleted, "posts": posted}))
}

func (a *batchAPI) add(record provider.Record, comment string) {
	a.nextID++
	a.rows = append(a.rows, dnsRecord{ID: "row-" + strconv.Itoa(a.nextID), Name: record.Hostname, Type: string(record.Type),
		Content: record.Target, TTL: record.TTL, Comment: comment})
}

func (a *batchAPI) holds(record provider.Record) bool {
	return slices.ContainsFunc(a.rows, func(row dnsRecord) bool { return isStoredRecord(row, record) })
}

func claimBy(owner string, member provider.Record) provider.Record {
	return provider.MemberOwnershipRecord(member.Hostname, 300, owner, member, nil)
}

func TestCreatePairedMember(t *testing.T) {
	member := addressRecord()
	claim := claimBy("writer", member)
	type testCase struct {
		name        string
		api         *batchAPI
		wantCreated bool
		wantErr     error // nil with wantCreated false means any error
		wantRows    int
	}
	manual, stale := &batchAPI{}, &batchAPI{}
	manual.add(member, "entered by hand")
	stale.add(claim, "")
	for _, tt := range []testCase{
		{name: "empty zone", api: &batchAPI{}, wantCreated: true, wantRows: 2},
		{name: "reply lost after the batch", api: &batchAPI{lose: 1}, wantCreated: true, wantRows: 2},
		{name: "batch never applied", api: &batchAPI{drop: 1}, wantRows: 0},
		{name: "reply and readback lost", api: &batchAPI{lose: 1, failFind: true}, wantRows: 2},
		{name: "manual record", api: manual, wantErr: provider.ErrConflict, wantRows: 1},
		{name: "own claim without its record", api: stale, wantCreated: true, wantRows: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			created, err := tt.api.serve(t).CreatePairedMember(t.Context(), member, claim)
			if created != tt.wantCreated || (err == nil) != tt.wantCreated || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
				t.Fatalf("create = %v, %v", created, err)
			}
			if len(tt.api.rows) != tt.wantRows {
				t.Fatalf("the zone holds %+v, want %d rows", tt.api.rows, tt.wantRows)
			}
			if tt.wantCreated && (!tt.api.holds(member) || !tt.api.holds(claim)) {
				t.Fatalf("the zone holds %+v, want the record and its claim", tt.api.rows)
			}
		})
	}
}

func TestCreatePairedMemberNeedsTheClaimToRepair(t *testing.T) {
	// The claim disappears between the read and the repair, so adding the
	// record alone would leave it without an owner.
	member := addressRecord()
	claim := claimBy("writer", member)
	api := &batchAPI{}
	api.add(claim, "")
	api.onBatch = func(a *batchAPI) {
		if a.batches == 2 {
			a.rows = nil
		}
	}
	if created, err := api.serve(t).CreatePairedMember(t.Context(), member, claim); created || err == nil || len(api.rows) != 0 {
		t.Fatalf("repair without a claim = %v, %v; the zone holds %+v", created, err, api.rows)
	}
}

func TestDeletePairedMember(t *testing.T) {
	member := addressRecord()
	claim, other := claimBy("writer", member), claimBy("other", member)
	sibling := member
	sibling.Target = "192.0.2.77"
	damaged := provider.OwnershipRecord(member.Hostname, 300, "writer", nil)
	damaged.Target += ",record-version=2,record-type=A"
	tests := []struct {
		name    string
		zone    []provider.Record
		api     batchAPI
		want    []provider.Record
		wantErr bool
	}{
		{name: "pair", zone: []provider.Record{member, claim, sibling}, want: []provider.Record{sibling}},
		{name: "already gone", zone: []provider.Record{sibling}, want: []provider.Record{sibling}},
		{name: "reply lost", zone: []provider.Record{member, claim}, api: batchAPI{lose: 1}},
		{name: "batch never applied", zone: []provider.Record{member, claim}, api: batchAPI{drop: 1}, want: []provider.Record{member, claim}, wantErr: true},
		{name: "claim gone", zone: []provider.Record{member}, want: []provider.Record{member}, wantErr: true},
		{name: "a damaged claim appeared", zone: []provider.Record{member, claim, damaged}, want: []provider.Record{member, claim, damaged}, wantErr: true},
		{name: "another owner", zone: []provider.Record{member, claim, other}, want: []provider.Record{member, other}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := tt.api
			for _, record := range tt.zone {
				api.add(record, "")
			}
			err := api.serve(t).DeletePairedMember(t.Context(), member, claim)
			if (err != nil) != tt.wantErr {
				t.Fatalf("delete returned %v", err)
			}
			if len(api.rows) != len(tt.want) {
				t.Fatalf("the zone holds %+v, want %+v", api.rows, tt.want)
			}
			for _, record := range tt.want {
				if !api.holds(record) {
					t.Fatalf("the zone holds %+v, want %+v", api.rows, tt.want)
				}
			}
		})
	}
}

func TestRetargetPairedMember(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next, edited := old, old
	next.Target, next.TTL = "new.example.com", 600
	edited.Target = "edited.example.com"
	oldClaim, claim := claimBy("writer", old), claimBy("writer", next)
	damaged := provider.OwnershipRecord(old.Hostname, 300, "writer", nil)
	damaged.Target += ",record-ver"
	tests := []struct {
		name     string
		zone     []provider.Record
		api      batchAPI
		want     []provider.Record
		wantErr  bool
		conflict bool
	}{
		{name: "record and claim move", zone: []provider.Record{old, oldClaim}, want: []provider.Record{next, claim}},
		{name: "reply lost", zone: []provider.Record{old, oldClaim}, api: batchAPI{lose: 1}, want: []provider.Record{next, claim}},
		{name: "batch never applied", zone: []provider.Record{old, oldClaim}, api: batchAPI{drop: 1},
			want: []provider.Record{old, oldClaim}, wantErr: true},
		{name: "edited since it was read", zone: []provider.Record{edited, oldClaim}, want: []provider.Record{edited, oldClaim}, wantErr: true, conflict: true},
		{name: "claim gone", zone: []provider.Record{old}, want: []provider.Record{old}, wantErr: true, conflict: true},
		{name: "claimed by another owner too", zone: []provider.Record{old, oldClaim, claimBy("other", old)},
			want: []provider.Record{old, oldClaim, claimBy("other", old)}, wantErr: true, conflict: true},
		{name: "a damaged claim appeared", zone: []provider.Record{old, oldClaim, damaged},
			want: []provider.Record{old, oldClaim, damaged}, wantErr: true, conflict: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := tt.api
			for _, record := range tt.zone {
				api.add(record, "a note")
			}
			err := api.serve(t).RetargetPairedMember(t.Context(), old, oldClaim, next, claim)
			if (err != nil) != tt.wantErr || errors.Is(err, provider.ErrConflict) != tt.conflict {
				t.Fatalf("retarget = %v; want error %v, conflict %v", err, tt.wantErr, tt.conflict)
			}
			if len(api.rows) != len(tt.want) {
				t.Fatalf("the zone holds %+v, want %+v", api.rows, tt.want)
			}
			for _, record := range tt.want {
				if !api.holds(record) {
					t.Fatalf("the zone holds %+v, want %+v", api.rows, tt.want)
				}
			}
			if row := api.rows[0]; row.Comment != "a note" || row.TTL != tt.want[0].TTL {
				t.Fatalf("record = %+v; want its note kept and TTL %d", row, tt.want[0].TTL)
			}
		})
	}
}

func TestUpdateRefusesACNAMEChangedSinceItWasRead(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300, ProviderID: "row-1"}
	edited, next := old, old
	edited.Target, next.Target = "edited.example.com", "new.example.com"
	var api batchAPI
	api.add(edited, "")
	if err := api.serve(t).Update(t.Context(), old, next); !errors.Is(err, provider.ErrConflict) || !api.holds(edited) {
		t.Fatalf("update = %v with %+v; want ErrConflict and the edit kept", err, api.rows)
	}
}

func TestPairedWritesNeedPerHostClaims(t *testing.T) {
	p := insertingProvider(t, "http://127.0.0.1:0", "writer", false)
	if p.CanWritePairedMember(provider.RecordTypeA) {
		t.Fatal("a provider with compact claims offered a paired write")
	}
	if _, err := p.CreatePairedMember(t.Context(), addressRecord(), claimBy("writer", addressRecord())); !errors.Is(err, provider.ErrInsertionUnsupported) {
		t.Fatalf("create = %v, want ErrInsertionUnsupported", err)
	}
}

func TestPairedDeleteReadsAClaimOnALaterPage(t *testing.T) {
	member := addressRecord()
	claim, other := claimBy("writer", member), claimBy("other", member)
	api := &batchAPI{}
	api.add(member, "")
	api.add(claim, "")
	for i := range 100 {
		sibling := member
		sibling.Target = "198.51.100." + strconv.Itoa(i+1)
		api.add(claimBy("writer", sibling), "")
	}
	api.add(other, "")
	if err := api.serve(t).DeletePairedMember(t.Context(), member, claim); err != nil {
		t.Fatal(err)
	}
	if !api.holds(member) || !api.holds(other) || api.holds(claim) {
		t.Fatal("want the record kept for the owner on the second page and only this claim removed")
	}
}

func TestFindRecordsRefusesAnIncompletePageSet(t *testing.T) {
	rows := func(first, n int) []dnsRecord {
		found := make([]dnsRecord, n)
		for i := range found {
			found[i] = dnsRecord{ID: "row-" + strconv.Itoa(first+i), Type: "TXT", Name: "app.example.com"}
		}
		return found
	}
	type page struct {
		rows               []dnsRecord
		number, pages, all int // result_info; a zero number leaves it out
	}
	for _, tt := range []struct {
		name    string
		pages   []page // a missing page fails the request
		want    int
		wantErr bool
	}{
		{name: "two pages", pages: []page{{rows(0, 100), 1, 2, 101}, {rows(100, 1), 2, 2, 101}}, want: 101},
		{name: "no result info", pages: []page{{rows: rows(0, 100)}, {rows: rows(100, 1)}}, want: 101},
		{name: "second page fails", pages: []page{{rows(0, 100), 1, 2, 101}}, wantErr: true},
		{name: "a record on both pages", pages: []page{{rows(0, 100), 1, 2, 101}, {rows(99, 1), 2, 2, 101}}, wantErr: true},
		{name: "wrong page number", pages: []page{{rows(0, 100), 1, 2, 101}, {rows(100, 1), 1, 2, 101}}, wantErr: true},
		{name: "page count shrinks", pages: []page{{rows(0, 100), 1, 3, 201}, {rows(100, 100), 2, 2, 200}}, wantErr: true},
		{name: "record count shrinks", pages: []page{{rows(0, 100), 1, 2, 102}, {rows(100, 1), 2, 2, 101}}, wantErr: true},
		{name: "last page without a count", pages: []page{{rows(0, 100), 1, 2, 101}, {rows: rows(100, 0)}}, wantErr: true},
		{name: "no pages but a count", pages: []page{{rows(0, 0), 1, 0, 3}}, wantErr: true},
		{name: "no records", pages: []page{{rows(0, 0), 1, 0, 0}}},
		{name: "fewer records than counted", pages: []page{{rows(0, 100), 1, 2, 102}, {rows(100, 1), 2, 2, 102}}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				number, err := strconv.Atoi(r.URL.Query().Get("page"))
				if err != nil {
					number = 1
				}
				if number > len(tt.pages) {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				current := tt.pages[number-1]
				response := map[string]any{"success": true, "result": current.rows}
				if current.number != 0 {
					response["result_info"] = map[string]int{"page": current.number, "total_pages": current.pages, "total_count": current.all}
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			t.Cleanup(server.Close)
			found, err := NewClient("fixture-token", WithAPIEndpoint(server.URL)).FindRecords(t.Context(), insertZone, "TXT", "app.example.com")
			if (err != nil) != tt.wantErr || len(found) != tt.want {
				t.Fatalf("FindRecords = %d records, %v; want %d, error %v", len(found), err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestPairedWritesHoldWhenTheRecordWasRecreated(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	oldClaim, claim := claimBy("writer", old), claimBy("writer", next)
	remove := func(p *Provider, read provider.Record) error {
		return p.DeletePairedMember(t.Context(), read, oldClaim)
	}
	retarget := func(p *Provider, read provider.Record) error {
		return p.RetargetPairedMember(t.Context(), read, oldClaim, next, claim)
	}
	for _, tt := range []struct {
		name  string
		zone  []provider.Record
		write func(*Provider, provider.Record) error
	}{
		{"delete", []provider.Record{old, oldClaim}, remove},
		{"delete with the claim gone", []provider.Record{old}, remove},
		{"retarget", []provider.Record{old, oldClaim}, retarget},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &batchAPI{}
			for _, record := range tt.zone {
				api.add(record, "")
			}
			read := old
			read.ProviderID = "row-before-it-was-recreated"
			before := slices.Clone(api.rows)
			if err := tt.write(api.serve(t), read); !errors.Is(err, provider.ErrConflict) {
				t.Fatalf("write = %v, want ErrConflict", err)
			}
			if !slices.Equal(api.rows, before) || api.batches != 0 {
				t.Fatalf("the zone holds %+v after %d batches, want it untouched", api.rows, api.batches)
			}
		})
	}
}

func TestPairedWritesAcceptTheRowThatWasRead(t *testing.T) {
	member := addressRecord()
	claim := claimBy("writer", member)
	api := &batchAPI{}
	api.add(member, "")
	api.add(claim, "")
	read := member
	read.ProviderID = api.rows[0].ID
	if err := api.serve(t).DeletePairedMember(t.Context(), read, claim); err != nil || len(api.rows) != 0 {
		t.Fatalf("delete = %v; the zone holds %+v", err, api.rows)
	}
}

func TestListingStartsOverWhenTheZoneChanges(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		row, count := "row-1", 2
		if r.URL.Query().Get("page") == "2" {
			row = "row-2"
			if requests == 2 { // another writer removed a record in between
				row, count = "row-3", 1
			}
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true,
			"result":      []dnsRecord{{ID: row, Type: "A", Name: "app.example.com"}},
			"result_info": map[string]int{"page": page, "total_pages": 2, "total_count": count}})
	}))
	t.Cleanup(server.Close)

	records, err := NewClient("fixture-token", WithAPIEndpoint(server.URL)).ListRecords(t.Context(), insertZone, "")

	if err != nil || len(records) != 2 || records[1].ID != "row-2" {
		t.Fatalf("records = %+v, %v; want the second reading", records, err)
	}
}
