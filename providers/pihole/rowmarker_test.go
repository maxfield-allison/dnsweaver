package pihole

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestSplitRowComment(t *testing.T) {
	for _, tc := range []struct {
		entry, row, comment string
	}{
		{"192.0.2.1 app.example.test", "192.0.2.1 app.example.test", ""},
		{"192.0.2.1 app.example.test # note", "192.0.2.1 app.example.test", "# note"},
		{"192.0.2.1 app.example.test\t# note", "192.0.2.1 app.example.test", "# note"},
		{"192.0.2.1 app#1.example.test", "192.0.2.1 app#1.example.test", ""},
		{"# only a comment", "", "# only a comment"},
		{"alias.test,target.test # c # d", "alias.test,target.test", "# c # d"},
	} {
		row, comment := splitRowComment(tc.entry)
		if row != tc.row || comment != tc.comment {
			t.Errorf("splitRowComment(%q) = (%q, %q), want (%q, %q)", tc.entry, row, comment, tc.row, tc.comment)
		}
	}
}

func TestRowOwner(t *testing.T) {
	for entry, want := range map[string]string{
		"192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01": "prod-01",
		"a.test,b.test # dnsweaver-owner=v1 instance=default":              "default",
		"192.0.2.1 app.example.test":                                       "",
		"192.0.2.1 app.example.test # kept by hand":                        "",
		"192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=a b":     "",
		"192.0.2.1 app.example.test #dnsweaver-owner=v1 instance=prod-01":  "",
	} {
		if got := rowOwner(entry); got != want {
			t.Errorf("rowOwner(%q) = %q, want %q", entry, got, want)
		}
	}
	if got, want := markedRow("192.0.2.1 app.example.test", "prod-01"), "192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01"; got != want {
		t.Errorf("markedRow = %q, want %q", got, want)
	}
}

func TestParseHostEntryReadsRowsWithComments(t *testing.T) {
	c := NewV6APIClient("http://pihole.example.test", "x", "")
	got := c.parseHostEntry("192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01")
	if len(got) != 1 || got[0].Hostname != "app.example.test" || got[0].Target != "192.0.2.1" ||
		got[0].owner != "prod-01" || got[0].names != 1 {
		t.Fatalf("parseHostEntry() = %+v, want one record owned by prod-01", got)
	}
	shared := c.parseHostEntry("192.0.2.2 a.example.test b.example.test # note")
	if len(shared) != 2 || shared[0].names != 2 || shared[0].owner != "" {
		t.Fatalf("parseHostEntry(shared) = %+v, want two records from a two-name row", shared)
	}
}

// fakePihole holds the two arrays the provider reads and writes and enforces
// what Pi-hole v6.9 was observed to do: an array-item PUT of a string already
// present is a 400 "Item already present", and DELETE removes only an exact
// string and answers 404 for any other.
type fakePihole struct {
	mu      sync.Mutex
	hosts   []string
	cnames  []string
	deletes []string
	puts    []string
}

func (f *fakePihole) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"sid","validity":300}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
			_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{"dns": map[string]any{
				"hosts": nonNil(f.hosts), "cnameRecords": nonNil(f.cnames),
			}}})
		case r.URL.Path != "" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
			f.item(w, r)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func nonNil(rows []string) []string {
	if rows == nil {
		return []string{}
	}
	return rows
}

func (f *fakePihole) item(w http.ResponseWriter, r *http.Request) {
	section, raw, ok := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/api/config/dns/"), "/")
	row, err := url.PathUnescape(raw)
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	rows := &f.hosts
	if section == "cnameRecords" {
		rows = &f.cnames
	}
	index := slices.Index(*rows, row)
	switch r.Method {
	case http.MethodPut:
		f.puts = append(f.puts, row)
		if index >= 0 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"key":"bad_request","message":"Item already present","hint":"Uniqueness of items is enforced"}}`))
			return
		}
		*rows = append(*rows, row)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"took":0.01}`))
	default:
		f.deletes = append(f.deletes, row)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		*rows = slices.Delete(*rows, index, index+1)
		w.WriteHeader(http.StatusNoContent)
	}
}

func apiProvider(t *testing.T, f *fakePihole, instanceID string) *Provider {
	t.Helper()
	srv := f.server(t)
	p, err := New("pihole", &Config{Mode: ModeAPI, URL: srv.URL, Password: "x", APIVersion: "v6", InstanceID: instanceID},
		WithProviderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func hostnames(records []provider.Record) []string {
	names := make([]string, 0, len(records))
	for _, r := range records {
		names = append(names, r.Hostname)
	}
	slices.Sort(names)
	return names
}

func TestAPIModeWritesTheMarkerInTheSameStringAsTheRow(t *testing.T) {
	f := &fakePihole{}
	p := apiProvider(t, f, "prod-01")

	a, errA := p.CreateWithOutcome(t.Context(), provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"})
	c, errC := p.CreateWithOutcome(t.Context(), provider.Record{Hostname: "www.example.test", Type: provider.RecordTypeCNAME, Target: "app.example.test"})

	if errA != nil || errC != nil || !a || !c {
		t.Fatalf("outcomes = (%v, %v), (%v, %v), want both inserted", a, errA, c, errC)
	}
	if want := []string{"192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01"}; !slices.Equal(f.hosts, want) {
		t.Errorf("hosts = %q, want %q", f.hosts, want)
	}
	if want := []string{"www.example.test,app.example.test # dnsweaver-owner=v1 instance=prod-01"}; !slices.Equal(f.cnames, want) {
		t.Errorf("cnames = %q, want %q", f.cnames, want)
	}
}

func TestAPIModeListsOnlyTheRowsThisInstanceMarked(t *testing.T) {
	f := &fakePihole{
		hosts: []string{
			"192.0.2.1 ours.example.test # dnsweaver-owner=v1 instance=prod-01",
			"192.0.2.2 hand-made.example.test",
			"192.0.2.3 other.example.test # dnsweaver-owner=v1 instance=prod-02",
			"192.0.2.4 noted.example.test # kept by hand",
			"192.0.2.5 shared-a.example.test shared-b.example.test # dnsweaver-owner=v1 instance=prod-01",
		},
		cnames: []string{
			"alias.example.test,ours.example.test # dnsweaver-owner=v1 instance=prod-01",
			"manual.example.test,ours.example.test",
			"other-alias.example.test,ours.example.test # dnsweaver-owner=v1 instance=prod-02",
		},
	}
	p := apiProvider(t, f, "prod-01")

	owned, err := p.ListOwnedMembers(t.Context())

	if err != nil {
		t.Fatalf("ListOwnedMembers: %v", err)
	}
	if got, want := hostnames(owned), []string{"alias.example.test", "ours.example.test"}; !slices.Equal(got, want) {
		t.Fatalf("owned = %v, want %v", got, want)
	}
	all, _ := p.List(t.Context())
	if len(all) != 9 {
		t.Errorf("List() returned %d records, want every row's records so hand-made rows stay visible", len(all))
	}
}

func TestAPIModeDeleteRemovesOnlyTheMarkedRow(t *testing.T) {
	const marked = "192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01"
	const plain = "192.0.2.1 app.example.test"
	f := &fakePihole{hosts: []string{plain, marked}}
	p := apiProvider(t, f, "prod-01")
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 {
		t.Fatalf("owned = %v, %v", owned, err)
	}

	if err := p.Delete(t.Context(), owned[0]); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if !slices.Equal(f.hosts, []string{plain}) || !slices.Equal(f.deletes, []string{marked}) {
		t.Fatalf("hosts = %q, deletes = %q, want the hand-made twin kept and only the marked row deleted", f.hosts, f.deletes)
	}
}

func TestAPIModeDeleteWithoutARowFindsTheMarkedRowBeforeAHandMadeTwin(t *testing.T) {
	const marked = "192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-01"
	const plain = "192.0.2.1 app.example.test"
	f := &fakePihole{hosts: []string{plain, marked}}
	p := apiProvider(t, f, "prod-01")

	if err := p.Delete(t.Context(), provider.Record{Hostname: "App.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if !slices.Equal(f.hosts, []string{plain}) {
		t.Fatalf("hosts = %q, want the hand-made twin kept", f.hosts)
	}

	// With no marked row left, the same request removes the unmarked row the
	// way adoption and 3.x did.
	if err := p.Delete(t.Context(), provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}); err != nil {
		t.Fatalf("Delete of an adopted row: %v", err)
	}
	if len(f.hosts) != 0 {
		t.Fatalf("hosts = %q, want the adopted row removed", f.hosts)
	}
}

func TestAPIModeDeleteRefusesWhatItDoesNotOwn(t *testing.T) {
	for name, row := range map[string]string{
		"another instance's row": "192.0.2.1 app.example.test # dnsweaver-owner=v1 instance=prod-02",
		"a shared row":           "192.0.2.1 app.example.test other.example.test",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakePihole{hosts: []string{row}}
			p := apiProvider(t, f, "prod-01")
			listed, err := p.List(t.Context())
			if err != nil || len(listed) == 0 {
				t.Fatalf("List = %v, %v", listed, err)
			}

			err = p.Delete(t.Context(), listed[0])

			if err == nil || len(f.deletes) != 0 || !slices.Equal(f.hosts, []string{row}) {
				t.Fatalf("Delete = %v, deletes = %q, hosts = %q, want a refusal and the row kept", err, f.deletes, f.hosts)
			}
		})
	}
}

func TestAPIModeCNAMEDeleteRefusesAnotherInstancesRow(t *testing.T) {
	const row = "alias.example.test,app.example.test # dnsweaver-owner=v1 instance=prod-02"
	f := &fakePihole{cnames: []string{row}}
	p := apiProvider(t, f, "prod-01")
	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 1 {
		t.Fatalf("List = %v, %v", listed, err)
	}

	if err := p.Delete(t.Context(), listed[0]); err == nil || len(f.deletes) != 0 {
		t.Fatalf("Delete = %v, deletes = %q, want a refusal", err, f.deletes)
	}
}

// The marker survives a restart: a new provider with no memory lists the row
// and nothing else, and a lost reply is the same case, because the row exists
// with its marker whether or not the reply arrived.
func TestAPIModeOwnershipSurvivesARestartAndALostReply(t *testing.T) {
	f := &fakePihole{hosts: []string{"192.0.2.2 hand-made.example.test"}}
	first := apiProvider(t, f, "prod-01")
	if inserted, err := first.CreateWithOutcome(t.Context(), provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}); err != nil || !inserted {
		t.Fatalf("create = (%v, %v)", inserted, err)
	}

	restarted := apiProvider(t, f, "prod-01")
	owned, err := restarted.ListOwnedMembers(t.Context())

	if err != nil || !slices.Equal(hostnames(owned), []string{"app.example.test"}) {
		t.Fatalf("owned after restart = %v, %v, want only the row dnsweaver added", hostnames(owned), err)
	}
	if again, err := restarted.CreateWithOutcome(t.Context(), provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}); again || err != nil {
		t.Errorf("repeat create = (%v, %v), want a no-op", again, err)
	}
}
