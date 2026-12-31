package ovh

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestRecordIDInventoryRejectsInvalidArrays(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		status     int
	}{
		{"null array", `null`, http.StatusOK},
		{"null member", `[null,12]`, http.StatusOK},
		{"wrong shape", `{}`, http.StatusOK},
		{"wrong member type", `["12"]`, http.StatusOK},
		{"unauthorized", `[]`, http.StatusUnauthorized},
		{"forbidden", `[]`, http.StatusForbidden},
		{"server error", `[]`, http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != zoneRecordPath {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})
			t.Cleanup(server.Close)
			p := &Provider{client: newTestClient(server.URL), zone: "example.com", logger: slog.Default()}

			t.Run("list", func(t *testing.T) {
				if records, err := p.List(t.Context()); err == nil || records != nil {
					t.Errorf("List() = %+v, %v, want error and no inventory", records, err)
				}
			})
			t.Run("read before delete", func(t *testing.T) {
				record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
				if err := p.Delete(t.Context(), record); err == nil {
					t.Error("Delete() accepted an invalid ID inventory")
				}
			})
		})
	}
}

func TestRecordDetailInventoryRejectsUnidentifiableRows(t *testing.T) {
	for _, tt := range []struct {
		name, body string
	}{
		{"null detail", `null`},
		{"empty detail", `{}`},
		{"missing zero ID", `{"subDomain":"app","fieldType":"A","target":"192.0.2.10"}`},
		{"null zero ID", `{"id":null,"subDomain":"app","fieldType":"A","target":"192.0.2.10"}`},
		{"missing field type", `{"id":0,"subDomain":"app","target":"192.0.2.10"}`},
		{"mismatched ID", `{"id":13,"subDomain":"app","fieldType":"A","target":"192.0.2.10"}`},
		{"mismatched type", `{"id":0,"subDomain":"app","fieldType":"AAAA","target":"2001:db8::1"}`},
		{"missing subdomain", `{"id":0,"fieldType":"A","target":"192.0.2.10"}`},
		{"wrong subdomain type", `{"id":0,"subDomain":0,"fieldType":"A","target":"192.0.2.10"}`},
		{"missing target", `{"id":0,"subDomain":"app","fieldType":"A"}`},
		{"null target", `{"id":0,"subDomain":"app","fieldType":"A","target":null}`},
		{"wrong target type", `{"id":0,"subDomain":"app","fieldType":"A","target":[]}`},
		{"empty address", `{"id":0,"subDomain":"app","fieldType":"A","target":""}`},
		{"blank address", `{"id":0,"subDomain":"app","fieldType":"A","target":" \t"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected method: %s", r.Method)
					http.NotFound(w, r)
					return
				}
				switch r.URL.Path {
				case zoneRecordPath:
					if r.URL.Query().Get("fieldType") == "A" {
						_, _ = io.WriteString(w, `[12,0]`)
						return
					}
					_, _ = io.WriteString(w, `[]`)
				case zoneRecordPath + "/12":
					_, _ = io.WriteString(w, `{"id":12,"subDomain":"","fieldType":"A","target":"192.0.2.12","ttl":300}`)
				case zoneRecordPath + "/0":
					_, _ = io.WriteString(w, tt.body)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			t.Cleanup(server.Close)
			p := &Provider{client: newTestClient(server.URL), zone: "example.com", logger: slog.Default()}

			records, err := p.List(t.Context())

			if err == nil || records != nil {
				t.Errorf("List() = %+v, %v, want error and no partial inventory", records, err)
			}
		})
	}
}

func TestIncompleteRecordDetailCannotAuthorizeCreateOrDiscardOwnership(t *testing.T) {
	for _, tt := range []struct{ name, body string }{
		{"missing subdomain", `{"id":12,"fieldType":"A","target":"192.0.2.10"}`},
		{"missing target", `{"id":12,"subDomain":"app","fieldType":"A"}`},
		{"null target", `{"id":12,"subDomain":"app","fieldType":"A","target":null}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath && r.URL.Query().Get("subDomain") == "app":
					_, _ = io.WriteString(w, `[12]`)
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/12":
					_, _ = io.WriteString(w, tt.body)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
					http.NotFound(w, r)
				}
			})
			t.Cleanup(server.Close)
			f := &zoneFixture{t: t, dir: t.TempDir()}
			p := &Provider{client: newTestClient(server.URL), zone: "example.com", stateDir: f.dir, logger: slog.Default()}
			record := aRecord("app.example.com", "192.0.2.10")
			ledger, err := p.openLedger()
			if err != nil {
				t.Fatal(err)
			}
			if err := p.rememberRecord(t.Context(), ledger, 12, record); err != nil {
				t.Fatal(err)
			}
			before := f.idFileText()
			if before == "" {
				t.Fatal("fixture did not record ownership")
			}

			t.Run("create", func(t *testing.T) {
				if inserted, err := p.CreateWithOutcome(t.Context(), record); inserted || err == nil {
					t.Errorf("CreateWithOutcome() = %v, %v, want inventory error and no insertion", inserted, err)
				}
			})
			t.Run("list owned", func(t *testing.T) {
				if records, err := p.ListOwnedMembers(t.Context()); records != nil || err == nil || errors.Is(err, provider.ErrNotFound) {
					t.Errorf("ListOwnedMembers() = %+v, %v, want inventory error and no records", records, err)
				}
				if f.idFileText() != before {
					t.Error("incomplete record detail changed the ID file")
				}
			})
		})
	}
}

func TestRecordIDInventoryPreservesZeroAndDisappearedIDs(t *testing.T) {
	server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method: %s", r.Method)
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case zoneRecordPath:
			if r.URL.Query().Get("fieldType") == "A" {
				_, _ = io.WriteString(w, `[0,12,13]`)
				return
			}
			_, _ = io.WriteString(w, `[]`)
		case zoneRecordPath + "/0":
			_, _ = io.WriteString(w, `{"id":0,"zone":"example.com","subDomain":"","fieldType":"A","target":"192.0.2.10","ttl":300}`)
		case zoneRecordPath + "/12":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Record not found","errorCode":"NOT_FOUND"}`)
		case zoneRecordPath + "/13":
			_, _ = io.WriteString(w, `{"id":13,"subDomain":null,"fieldType":"A","target":"192.0.2.13","ttl":300}`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	t.Cleanup(server.Close)
	p := &Provider{client: newTestClient(server.URL), zone: "example.com", logger: slog.Default()}

	want := []provider.Record{
		{Hostname: "example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300, ProviderID: "0"},
		{Hostname: "example.com", Type: provider.RecordTypeA, Target: "192.0.2.13", TTL: 300, ProviderID: "13"},
	}
	if records, err := p.List(t.Context()); err != nil || !reflect.DeepEqual(records, want) {
		t.Errorf("List() = %+v, %v, want %+v", records, err, want)
	}
}

func TestTXTRecordDetailRequiresAnExplicitValue(t *testing.T) {
	for _, tt := range []struct {
		name, body, want string
		wantError        bool
	}{
		{"missing", `{"id":12,"subDomain":"app","fieldType":"TXT"}`, "", true},
		{"null", `{"id":12,"subDomain":"app","fieldType":"TXT","target":null}`, "", true},
		{"empty", `{"id":12,"subDomain":"app","fieldType":"TXT","target":""}`, "", false},
		{"whitespace", `{"id":12,"subDomain":"app","fieldType":"TXT","target":" \t"}`, " \t", false},
		{"quoted", `{"id":12,"subDomain":"app","fieldType":"TXT","target":"\"a value\""}`, "a value", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tt.body) })
			t.Cleanup(server.Close)
			p := &Provider{client: newTestClient(server.URL), zone: "example.com"}

			record, err := p.client.GetRecord(t.Context(), p.zone, 12)

			if tt.wantError {
				if record != nil || err == nil {
					t.Errorf("GetRecord() = %+v, %v, want inventory error and no record", record, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := p.toProviderRecord(record).Target; got != tt.want {
				t.Errorf("TXT value = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRecordDetailMustMatchSentSubdomainFilter(t *testing.T) {
	for _, tt := range []struct {
		name, hostname, filter, detail string
		wantID                         int64
	}{
		{"filtered case-insensitive match", "app.example.com", "app", `"APP"`, 12},
		{"filtered mismatch", "app.example.com", "app", `"other"`, 0},
		{"filtered apex mismatch", "app.example.com", "app", `null`, 0},
		{"unfiltered sibling before apex", "example.com", "", `"app"`, 13},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath:
					if got := r.URL.Query(); got.Get("subDomain") != tt.filter || got.Has("subDomain") != (tt.filter != "") {
						t.Errorf("query = %s, want subdomain filter %q", got.Encode(), tt.filter)
					}
					if tt.filter == "" {
						_, _ = io.WriteString(w, `[12,13]`)
					} else {
						_, _ = io.WriteString(w, `[12]`)
					}
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/12":
					_, _ = io.WriteString(w, `{"id":12,"subDomain":`+tt.detail+`,"fieldType":"A","target":"192.0.2.10"}`)
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/13":
					_, _ = io.WriteString(w, `{"id":13,"subDomain":null,"fieldType":"A","target":"192.0.2.10"}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
					http.NotFound(w, r)
				}
			})
			t.Cleanup(server.Close)
			p := &Provider{client: newTestClient(server.URL), zone: "example.com", stateDir: t.TempDir(), logger: slog.Default()}
			record := aRecord(tt.hostname, "192.0.2.10")

			found, err := p.findRecord(t.Context(), record)
			if tt.wantID == 0 {
				if found != nil || err == nil || !strings.Contains(err.Error(), "requested subdomain") {
					t.Errorf("findRecord() = %+v, %v, want a filter mismatch", found, err)
				}
			} else if err != nil || found == nil || found.ID != tt.wantID {
				t.Errorf("findRecord() = %+v, %v, want record ID %d", found, err, tt.wantID)
			}
			if inserted, err := p.CreateWithOutcome(t.Context(), record); inserted || (err != nil) != (tt.wantID == 0) {
				t.Errorf("CreateWithOutcome() = %v, %v, want no insertion, error = %v", inserted, err, tt.wantID == 0)
			}
		})
	}
}

func TestRecordDetailInventoryChecksOVHSubdomainPattern(t *testing.T) {
	for _, tt := range []struct {
		name, owner, filter, sibling string
		wantError                    bool
	}{
		{"single character sibling", "_sip._tcp", "_sip._tcp", `{"id":12,"subDomain":"xsip.ytcp","fieldType":"TXT","target":"metadata"}`, false},
		{"impossible sibling", "_sip._tcp", "_sip._tcp", `{"id":12,"subDomain":"xxsip.ytcp","fieldType":"TXT","target":"metadata"}`, true},
		{"missing sibling identity", "_sip._tcp", "_sip._tcp", `{"id":12,"fieldType":"TXT","target":"metadata"}`, true},
		{"percent owner", "app%", "", `{"id":12,"subDomain":"app42","fieldType":"TXT","target":"metadata"}`, false},
		{"escape owner", `app\_`, "", `{"id":12,"subDomain":"app_","fieldType":"TXT","target":"metadata"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath:
					if q := r.URL.Query(); q.Get("fieldType") != "TXT" || q.Get("subDomain") != tt.filter || q.Has("subDomain") != (tt.filter != "") {
						t.Errorf("unexpected list query: %s", q.Encode())
					}
					_, _ = io.WriteString(w, `[12,13]`)
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/12":
					_, _ = io.WriteString(w, tt.sibling)
				case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/13":
					_ = json.NewEncoder(w).Encode(ovhRecord{ID: 13, SubDomain: strings.ToUpper(tt.owner), FieldType: "TXT", Target: "metadata"})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
					http.NotFound(w, r)
				}
			})
			t.Cleanup(server.Close)
			p := &Provider{client: newTestClient(server.URL), zone: "example.com", stateDir: t.TempDir(), logger: slog.Default()}
			record := provider.Record{Hostname: tt.owner + ".example.com", Type: provider.RecordTypeTXT, Target: "metadata"}

			t.Run("find record", func(t *testing.T) {
				found, err := p.findRecord(t.Context(), record)
				if tt.wantError {
					if found != nil || err == nil {
						t.Errorf("findRecord() = %+v, %v, want inventory error and no match", found, err)
					}
				} else if err != nil || found == nil || found.ID != 13 {
					t.Errorf("findRecord() = %+v, %v, want exact owner ID 13", found, err)
				}
			})
			t.Run("create", func(t *testing.T) {
				if inserted, err := p.CreateWithOutcome(t.Context(), record); inserted || (err != nil) != tt.wantError {
					t.Errorf("CreateWithOutcome() = %v, %v, want no insertion, error = %v", inserted, err, tt.wantError)
				}
			})
		})
	}
}

func TestOVHSubdomainFilterSiblingDoesNotBlockExactOwnerInsertion(t *testing.T) {
	zone := &fakeZone{t: t, records: map[int64]ovhRecord{}, nextID: 13}
	zone.seed(12, "xsip.ytcp", "TXT", "metadata")
	sibling, _ := zone.get(12)
	var creates atomic.Int32
	server := ovhMux(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath:
			if q := r.URL.Query(); q.Get("fieldType") != "TXT" || q.Get("subDomain") != "_sip._tcp" {
				t.Errorf("unexpected list query: %s", q.Encode())
			}
			// OVH's ILIKE filter returns ID 12 even though the exact owner is absent.
			_, _ = io.WriteString(w, `[12]`)
		case r.Method == http.MethodGet && r.URL.Path == zoneRecordPath+"/12":
			zone.handle(w, r)
		case r.Method == http.MethodPost && r.URL.Path == zoneRecordPath:
			creates.Add(1)
			zone.handle(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/domain/zone/example.com/refresh":
			zone.handle(w, r)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
		}
	})
	t.Cleanup(server.Close)
	p := &Provider{client: newTestClient(server.URL), zone: "example.com", stateDir: t.TempDir(), logger: slog.Default()}
	record := provider.Record{Hostname: "_sip._tcp.example.com", Type: provider.RecordTypeTXT, Target: "metadata", TTL: 300}

	inserted, err := p.CreateWithOutcome(t.Context(), record)

	if err != nil || !inserted {
		t.Errorf("CreateWithOutcome() = %v, %v, want insertion without error", inserted, err)
	}
	if got := creates.Load(); got != 1 {
		t.Errorf("create POST count = %d, want 1", got)
	}
	want := ovhRecord{ID: 13, Zone: "example.com", SubDomain: "_sip._tcp", FieldType: "TXT", Target: "metadata", TTL: 300}
	if created, ok := zone.get(13); !ok || created != want {
		t.Errorf("created row = %+v, present = %v, want %+v", created, ok, want)
	}
	if got, ok := zone.get(12); !ok || got != sibling {
		t.Errorf("sibling row = %+v, present = %v, want unchanged %+v", got, ok, sibling)
	}
}
