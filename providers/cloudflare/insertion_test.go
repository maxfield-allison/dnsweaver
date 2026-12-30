package cloudflare

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	insertZone    = "zone-id"
	insertComment = "dnsweaver-created=v1 instance=writer"
)

// createOnlyAPI is a zone that stores records the way Cloudflare's create
// endpoint does: it inserts a new row or refuses an identical one.
type createOnlyAPI struct {
	mu       sync.Mutex
	rows     []dnsRecord
	posts    int
	finds    int
	patch    string
	reply    func(w http.ResponseWriter, stored dnsRecord) // replaces the create reply
	drop     bool                                          // the create never reaches the zone
	failFind bool
}

func (a *createOnlyAPI) serve(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /zones/"+insertZone+"/dns_records", a.create)
	mux.HandleFunc("GET /zones/"+insertZone+"/dns_records", a.find)
	mux.HandleFunc("PATCH /zones/"+insertZone+"/dns_records/{id}", a.update)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func (a *createOnlyAPI) create(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.posts++
	var row dnsRecord
	if err := json.NewDecoder(r.Body).Decode(&row); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if a.drop {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	for _, existing := range a.rows {
		if existing.Name == row.Name && existing.Type == row.Type && existing.Content == row.Content {
			if a.reply != nil {
				a.reply(w, dnsRecord{})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":81058,"message":"An identical record already exists"}]}`)
			return
		}
	}
	row.ID = fmt.Sprintf("created-%d", a.posts)
	if row.Proxied {
		row.TTL = 1
	}
	a.rows = append(a.rows, row)
	if a.reply != nil {
		a.reply(w, row)
		return
	}
	_ = json.NewEncoder(w).Encode(successResponse(row))
}

func (a *createOnlyAPI) find(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.finds++
	if a.failFind {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	found := []dnsRecord{}
	for _, row := range a.rows {
		if row.Type == r.URL.Query().Get("type") && row.Name == r.URL.Query().Get("name") {
			found = append(found, row)
		}
	}
	_ = json.NewEncoder(w).Encode(successResponse(found))
}

func (a *createOnlyAPI) update(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	a.patch = string(body)
	for i := range a.rows {
		if a.rows[i].ID == r.PathValue("id") {
			// Cloudflare changes only the fields a PATCH names.
			_ = json.Unmarshal(body, &a.rows[i])
			_ = json.NewEncoder(w).Encode(successResponse(a.rows[i]))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func insertingProvider(t *testing.T, url, instance string, proxied bool) *Provider {
	t.Helper()
	p, err := New("cf", &Config{ZoneID: insertZone, Token: "fixture-token", TTL: 300, Proxied: proxied, InstanceID: instance})
	if err != nil {
		t.Fatal(err)
	}
	p.client = NewClient("fixture-token", WithAPIEndpoint(url))
	return p
}

func addressRecord() provider.Record {
	return provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9", TTL: 300}
}

func loseReply(w http.ResponseWriter, _ dnsRecord) {
	_, _ = io.WriteString(w, `{"success":true,"result":`)
}

func TestCreateWithOutcomeConfirmsEveryRecordType(t *testing.T) {
	records := []provider.Record{
		addressRecord(),
		{Hostname: "app.example.com", Type: provider.RecordTypeAAAA, Target: "2001:DB8::9", TTL: 300},
		{Hostname: "www.example.com", Type: provider.RecordTypeCNAME, Target: "app.example.com.", TTL: 300},
		{Hostname: "note.example.com", Type: provider.RecordTypeTXT, Target: `"literal" value`, TTL: 300},
		{Hostname: "example.com", Type: provider.RecordTypeMX, Target: "mail.example.com", TTL: 300, MX: &provider.MXData{Preference: 10}},
		{Hostname: "sub.example.com", Type: provider.RecordTypeNS, Target: "ns.example.net", TTL: 300},
		{Hostname: "_game._tcp.example.com", Type: provider.RecordTypeSRV, Target: "app.example.com", TTL: 300,
			SRV: &provider.SRVData{Priority: 1, Weight: 2, Port: 25565}},
	}
	for _, record := range records {
		for _, proxied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s proxied=%v", record.Type, proxied), func(t *testing.T) {
				api := &createOnlyAPI{}
				p := insertingProvider(t, api.serve(t), "writer", proxied)
				if !p.CanConfirmInsertionFor(record.Type) || p.InsertionProvenanceFor(record.Type) != provider.ProvenanceConditional {
					t.Fatal("the type is not declared as confirmable")
				}
				inserted, err := p.CreateWithOutcome(t.Context(), record)
				if err != nil || !inserted {
					t.Fatalf("create = %v, %v; want a confirmed insertion", inserted, err)
				}
				if len(api.rows) != 1 || api.rows[0].Comment != insertComment || api.finds != 0 {
					t.Fatalf("stored rows %+v after %d reads; want one marked row and no read", api.rows, api.finds)
				}
			})
		}
	}
}

func TestCreateWithOutcomeLeavesAnExistingRecordAlone(t *testing.T) {
	for _, comment := range []string{"", "entered by hand", "dnsweaver-created=v1 instance=other", insertComment} {
		t.Run(comment, func(t *testing.T) {
			existing := dnsRecord{ID: "existing", Name: "app.example.com", Type: "A", Content: "192.0.2.9", TTL: 3600, Comment: comment}
			api := &createOnlyAPI{rows: []dnsRecord{existing}}
			p := insertingProvider(t, api.serve(t), "writer", false)
			inserted, err := p.CreateWithOutcome(t.Context(), addressRecord())
			if inserted || !errors.Is(err, provider.ErrConflict) {
				t.Fatalf("create over an existing record = %v, %v; want ErrConflict", inserted, err)
			}
			if len(api.rows) != 1 || api.rows[0] != existing {
				t.Fatalf("existing record changed: %+v", api.rows)
			}
		})
	}
}

func TestCreateWithOutcomeRecoversWhenTheReplyIsUnusable(t *testing.T) {
	replies := map[string]func(http.ResponseWriter, dnsRecord){
		"truncated": loseReply,
		"gateway error": func(w http.ResponseWriter, _ dnsRecord) {
			w.WriteHeader(http.StatusBadGateway)
		},
		"no record": func(w http.ResponseWriter, _ dnsRecord) {
			_, _ = io.WriteString(w, `{"success":true,"result":null}`)
		},
		"other content": func(w http.ResponseWriter, stored dnsRecord) {
			stored.Content = "192.0.2.200"
			_ = json.NewEncoder(w).Encode(successResponse(stored))
		},
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			api := &createOnlyAPI{reply: reply}
			p := insertingProvider(t, api.serve(t), "writer", false)
			inserted, err := p.CreateWithOutcome(t.Context(), addressRecord())
			if err != nil || !inserted {
				t.Fatalf("create = %v, %v; want the stored record recognized", inserted, err)
			}
			if api.posts != 1 || api.finds != 1 {
				t.Fatalf("%d creates and %d reads; want one of each", api.posts, api.finds)
			}
		})
	}
}

func TestCreateWithOutcomeClaimsNothingItCannotProve(t *testing.T) {
	manual := dnsRecord{ID: "manual", Name: "app.example.com", Type: "A", Content: "192.0.2.9", TTL: 300, Comment: "entered by hand"}
	tests := map[string]*createOnlyAPI{
		"create never applied":            {drop: true},
		"reply lost over a manual record": {rows: []dnsRecord{manual}, reply: loseReply},
		"reply and readback both lost":    {reply: loseReply, failFind: true},
	}
	for name, api := range tests {
		t.Run(name, func(t *testing.T) {
			p := insertingProvider(t, api.serve(t), "writer", false)
			inserted, err := p.CreateWithOutcome(t.Context(), addressRecord())
			if inserted || err == nil {
				t.Fatalf("create = %v, %v; want an error and no claim", inserted, err)
			}
			if api.failFind != strings.Contains(err.Error(), "may exist without an ownership claim") {
				t.Fatalf("error %q does not match what is known about the record", err)
			}
		})
	}
}

func TestCreateWithOutcomeHasOneWinner(t *testing.T) {
	const writers = 16
	api := &createOnlyAPI{}
	url := api.serve(t)
	results := make(chan bool, writers)
	start := make(chan struct{})
	for i := range writers {
		p := insertingProvider(t, url, fmt.Sprintf("writer-%d", i), false)
		go func() {
			<-start
			inserted, err := p.CreateWithOutcome(t.Context(), addressRecord())
			if !inserted && !errors.Is(err, provider.ErrConflict) {
				t.Errorf("losing writer got %v; want ErrConflict", err)
			}
			results <- inserted
		}()
	}
	close(start)
	winners := 0
	for range writers {
		if <-results {
			winners++
		}
	}
	if winners != 1 || len(api.rows) != 1 {
		t.Fatalf("%d winners and %d rows; want one of each", winners, len(api.rows))
	}
}

func TestCreateWithOutcomeRefusesOwnershipRecords(t *testing.T) {
	api := &createOnlyAPI{}
	p := insertingProvider(t, api.serve(t), "writer", false)
	record := provider.Record{Hostname: provider.OwnershipRecordName("app.example.com"), Type: provider.RecordTypeTXT, Target: provider.OwnershipValue}
	if inserted, err := p.CreateWithOutcome(t.Context(), record); inserted || err == nil || api.posts != 0 {
		t.Fatalf("ownership TXT create = %v, %v after %d requests; want it refused first", inserted, err, api.posts)
	}
}

func TestUpdateKeepsTheStoredComment(t *testing.T) {
	stored := dnsRecord{ID: "row", Name: "app.example.com", Type: "A", Content: "192.0.2.9", TTL: 300, Comment: "edited by hand"}
	api := &createOnlyAPI{rows: []dnsRecord{stored}}
	p := insertingProvider(t, api.serve(t), "writer", false)
	desired := addressRecord()
	desired.Target = "192.0.2.10"
	if err := p.Update(t.Context(), addressRecord(), desired); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(api.patch, "comment") || api.rows[0].Comment != stored.Comment || api.rows[0].Content != desired.Target {
		t.Fatalf("update sent %s and stored %+v; want the comment untouched", api.patch, api.rows[0])
	}
}

func TestCommentMarksFitEveryPlan(t *testing.T) {
	for _, kind := range []string{createdMark, ownerMark} {
		if got := commentMark(kind, strings.Repeat("a", 63)); len(got) > freePlanComment {
			t.Fatalf("comment is %d characters; the limit is %d", len(got), freePlanComment)
		}
	}
	if got := commentMark(createdMark, ""); got != "dnsweaver-created=v1 instance=default" {
		t.Fatalf("comment without an instance ID = %q", got)
	}
}
