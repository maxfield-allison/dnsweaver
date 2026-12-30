package pihole

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	aliasRaw    = "App.example.test , target.example.test , 42"
	aliasMarked = aliasRaw + " # dnsweaver-owner=v1 instance=migration"
	aliasOther  = "other.example.test,extra.example.test,example.test # external"
)

func TestLegacyCNAMEReplacementChecksBackupAndServedDNS(t *testing.T) {
	initial := fmt.Sprintf("[%q,%q]", aliasRaw, aliasOther)
	replaced := fmt.Sprintf("[%q,%q]", aliasMarked, aliasOther)
	for _, tt := range []struct {
		name            string
		readbacks       []string
		patchStatus     int
		windowConfirmed bool
		backupMissing   bool
		verifyMissing   bool
		backupErr       error
		dnsErr          error
		wantErr         string
		wantBackup      bool
		wantPatch       int32
		wantVerify      bool
	}{
		{name: "one full replacement", readbacks: []string{initial, initial, replaced}, patchStatus: 200, windowConfirmed: true, wantBackup: true, wantPatch: 1, wantVerify: true},
		{name: "lost patch response", readbacks: []string{initial, initial, replaced}, windowConfirmed: true, wantBackup: true, wantPatch: 1, wantVerify: true},
		{name: "no exclusive window", wantErr: "confirmed exclusive window"},
		{name: "no backup callback", windowConfirmed: true, backupMissing: true, wantErr: "durable backup"},
		{name: "no verification callback", windowConfirmed: true, verifyMissing: true, wantErr: "DNS verification"},
		{name: "backup fails", readbacks: []string{initial}, windowConfirmed: true, backupErr: errors.New("disk full"), wantErr: "saving Pi-hole CNAME backup", wantBackup: true},
		{name: "unrelated row changed", readbacks: []string{initial, fmt.Sprintf("[%q]", aliasRaw)}, windowConfirmed: true, wantErr: "changed after Pi-hole backup", wantBackup: true},
		{name: "list reordered", readbacks: []string{initial, fmt.Sprintf("[%q,%q]", aliasOther, aliasRaw)}, windowConfirmed: true, wantErr: "changed after Pi-hole backup", wantBackup: true},
		{name: "server rejected PATCH", readbacks: []string{initial, initial, initial}, patchStatus: 400, windowConfirmed: true, wantErr: "HTTP 400", wantBackup: true, wantPatch: 1},
		{name: "missing row after PATCH", readbacks: []string{initial, initial, fmt.Sprintf("[%q]", aliasMarked)}, patchStatus: 200, windowConfirmed: true, wantErr: "readback differs", wantBackup: true, wantPatch: 1},
		{name: "DNS verification fails", readbacks: []string{initial, initial, replaced}, patchStatus: 200, windowConfirmed: true, dnsErr: errors.New("unexpected CNAME"), wantErr: "verifying served Pi-hole CNAME", wantBackup: true, wantPatch: 1, wantVerify: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var backupCalled atomic.Bool
			p := aliasFixture(t, tt.readbacks, tt.wantPatch, tt.patchStatus, func(r *http.Request) {
				if !backupCalled.Load() {
					t.Error("PATCH arrived before the backup")
				}
				if r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("PATCH Content-Type = %q", r.Header.Get("Content-Type"))
				}
				body, err := io.ReadAll(r.Body)
				want := fmt.Sprintf(`{"config":{"dns":{"cnameRecords":%s}}}`, replaced)
				if err != nil || string(body) != want {
					t.Errorf("PATCH body = %s, %v; want %s", body, err, want)
				}
			})
			verifyCalled := false
			options := LegacyCNAMEMigrationOptions{
				ExclusiveWindowConfirmed: tt.windowConfirmed,
				SaveBackup: func(_ context.Context, rows []string) error {
					backupCalled.Store(true)
					if !slices.Equal(rows, []string{aliasRaw, aliasOther}) {
						t.Errorf("backup = %v", rows)
					}
					rows[0] = "callback edit must not affect migration"
					return tt.backupErr
				},
				VerifyDNS: func(_ context.Context, records []provider.Record) error {
					verifyCalled = true
					checkAdoptedAlias(t, records)
					records[0].Hostname = "callback edit must not affect result"
					return tt.dnsErr
				},
			}
			if tt.backupMissing {
				options.SaveBackup = nil
			}
			if tt.verifyMissing {
				options.VerifyDNS = nil
			}

			got, err := p.MigrateLegacyCNAMERecords(t.Context(), []provider.Record{aliasCandidate()}, options)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				checkAdoptedAlias(t, got)
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) || len(got) != 0 {
				t.Errorf("migration returned (%+v, %v), want error containing %q and no adoption", got, err, tt.wantErr)
			}
			if backupCalled.Load() != tt.wantBackup || verifyCalled != tt.wantVerify {
				t.Errorf("backup and verify called = %t, %t, want %t, %t", backupCalled.Load(), verifyCalled, tt.wantBackup, tt.wantVerify)
			}
		})
	}
}

func TestLegacyCNAMERecoveryRequiresExactListDerivedFromBackup(t *testing.T) {
	replaced := fmt.Sprintf("[%q,%q]", aliasMarked, aliasOther)
	original := []string{aliasRaw, aliasOther}
	for _, tt := range []struct {
		name, current, wantErr string
		backup                 []string
		loadErr                error
		skipLoad               bool
	}{
		{name: "exact recovery", current: replaced, backup: original},
		{name: "lost unrelated row", current: fmt.Sprintf("[%q]", aliasMarked), backup: original, wantErr: "differs from the replacement derived from backup"},
		{name: "edited unrelated row", current: fmt.Sprintf("[%q,%q]", aliasMarked, aliasOther+" edited"), backup: original, wantErr: "differs from the replacement derived from backup"},
		{name: "reordered list", current: fmt.Sprintf("[%q,%q]", aliasOther, aliasMarked), backup: original, wantErr: "differs from the replacement derived from backup"},
		{name: "marked backup", current: replaced, backup: []string{aliasMarked, aliasOther}, wantErr: "backup must precede replacement"},
		{name: "missing load callback", current: replaced, skipLoad: true, wantErr: "requires its durable pre-write backup"},
		{name: "unavailable backup", current: replaced, loadErr: errors.New("backup not found"), wantErr: "loading Pi-hole CNAME migration backup"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := aliasFixture(t, []string{tt.current}, 0, 0, nil)
			loaded, verified := false, false
			options := LegacyCNAMEMigrationOptions{
				ExclusiveWindowConfirmed: true,
				SaveBackup: func(context.Context, []string) error {
					t.Fatal("recovery must not overwrite the original backup")
					return nil
				},
				VerifyDNS: func(_ context.Context, records []provider.Record) error {
					verified = true
					checkAdoptedAlias(t, records)
					return nil
				},
			}
			if !tt.skipLoad {
				options.LoadBackup = func(context.Context) ([]string, error) {
					loaded = true
					return tt.backup, tt.loadErr
				}
			}

			got, err := p.MigrateLegacyCNAMERecords(t.Context(), []provider.Record{aliasCandidate()}, options)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				checkAdoptedAlias(t, got)
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) || len(got) != 0 {
				t.Errorf("recovery returned (%+v, %v), want error containing %q and no adoption", got, err, tt.wantErr)
			}
			if loaded == tt.skipLoad || verified != (tt.wantErr == "") {
				t.Errorf("load and verify called = %t, %t", loaded, verified)
			}
		})
	}
}

func TestLegacyCNAMEReplacementRefusesChangedInventories(t *testing.T) {
	for _, tt := range []struct{ name, rows, wantErr string }{
		{"missing", "[]", "disappeared"},
		{"null", "null", "missing or null"},
		{"malformed unrelated row", fmt.Sprintf("[%q,%q]", aliasRaw, "invalid"), "invalid row"},
		{"changed target", `["App.example.test,new.example.test"]`, "changed"},
		{"shared alias", `["other.example.test,App.example.test,target.example.test"]`, "shared"},
		{"competing alias", fmt.Sprintf("[%q,%q]", aliasRaw, "APP.example.test.,else.example.test"), "competing"},
		{"foreign owner", fmt.Sprintf("[%q]", aliasRaw+" # dnsweaver-owner=v1 instance=foreign"), "owned by another instance"},
		{"both copies", fmt.Sprintf("[%q,%q]", aliasRaw, aliasMarked), "competing"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := aliasFixture(t, []string{tt.rows}, 0, 0, nil)
			options := LegacyCNAMEMigrationOptions{
				ExclusiveWindowConfirmed: true,
				SaveBackup: func(context.Context, []string) error {
					t.Fatal("unexpected backup")
					return nil
				},
				VerifyDNS: func(context.Context, []provider.Record) error {
					t.Fatal("unexpected DNS verification")
					return nil
				},
			}

			got, err := p.MigrateLegacyCNAMERecords(t.Context(), []provider.Record{aliasCandidate()}, options)

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || len(got) != 0 {
				t.Errorf("migration returned (%+v, %v), want error containing %q and no adoption", got, err, tt.wantErr)
			}
		})
	}
}

func TestLegacyCNAMEReplacementRejectsIncompleteOrAmbiguousHTTPInventory(t *testing.T) {
	const incomplete = "expected complete Pi-hole DNS inventory"
	const duplicate = "duplicate Pi-hole DNS inventory field"
	validDNS := fmt.Sprintf(`{"hosts":[],"cnameRecords":[%q]}`, aliasRaw)
	validConfig := fmt.Sprintf(`{"dns":%s}`, validDNS)
	for _, tt := range []struct {
		name, contentRange, body, wantErr string
		status                            int
	}{
		{name: "partial content status", status: http.StatusPartialContent, wantErr: incomplete},
		{name: "content range header", status: http.StatusOK, contentRange: "bytes 0-99/200", wantErr: incomplete},
		{name: "duplicate CNAME array", status: http.StatusOK, body: fmt.Sprintf(`{"config":{"dns":{"cnameRecords":[%q,%q],"cnameRecords":[%q]}}}`, aliasRaw, aliasOther, aliasRaw), wantErr: duplicate},
		{name: "case variant array", status: http.StatusOK, body: fmt.Sprintf(`{"config":{"dns":{"CNAMERECORDS":null,"cnameRecords":[%q]}}}`, aliasRaw), wantErr: duplicate},
		{name: "duplicate hosts", status: http.StatusOK, body: fmt.Sprintf(`{"config":{"dns":{"hosts":[],"hosts":[],"cnameRecords":[%q]}}}`, aliasRaw), wantErr: duplicate},
		{name: "duplicate dns object", status: http.StatusOK, body: fmt.Sprintf(`{"config":{"dns":null,"dns":%s}}`, validDNS), wantErr: duplicate},
		{name: "duplicate config object", status: http.StatusOK, body: fmt.Sprintf(`{"config":null,"config":%s}`, validConfig), wantErr: duplicate},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
					_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
					if tt.contentRange != "" {
						w.Header().Set("Content-Range", tt.contentRange)
					}
					w.WriteHeader(tt.status)
					body := tt.body
					if body == "" {
						body = fmt.Sprintf(`{"config":%s}`, validConfig)
					}
					_, _ = fmt.Fprint(w, body)
				default:
					t.Errorf("unexpected Pi-hole request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			p := aliasProvider(t, server)
			options := LegacyCNAMEMigrationOptions{
				ExclusiveWindowConfirmed: true,
				SaveBackup: func(context.Context, []string) error {
					t.Fatal("unexpected backup")
					return nil
				},
				VerifyDNS: func(context.Context, []provider.Record) error {
					t.Fatal("unexpected DNS verification")
					return nil
				},
			}

			got, err := p.MigrateLegacyCNAMERecords(t.Context(), []provider.Record{aliasCandidate()}, options)

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || len(got) != 0 {
				t.Errorf("migration returned (%+v, %v), want error containing %q and no adoption", got, err, tt.wantErr)
			}
		})
	}
}

func TestLegacyCNAMEReplacementBatchesCandidatesInInventoryOrder(t *testing.T) {
	const another = "more.example.test,target.example.test"
	const anotherMarked = another + " # dnsweaver-owner=v1 instance=migration"
	original := fmt.Sprintf("[%q,%q,%q]", another, aliasOther, aliasRaw)
	replaced := fmt.Sprintf("[%q,%q,%q]", anotherMarked, aliasOther, aliasMarked)
	p := aliasFixture(t, []string{original, original, replaced}, 1, http.StatusOK, func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		want := fmt.Sprintf(`{"config":{"dns":{"cnameRecords":%s}}}`, replaced)
		if err != nil || string(body) != want {
			t.Errorf("PATCH body = %s, %v; want %s", body, err, want)
		}
	})
	options := LegacyCNAMEMigrationOptions{
		ExclusiveWindowConfirmed: true,
		SaveBackup: func(_ context.Context, list []string) error {
			if !slices.Equal(list, []string{another, aliasOther, aliasRaw}) {
				t.Errorf("backup = %q", list)
			}
			return nil
		},
		VerifyDNS: func(_ context.Context, records []provider.Record) error {
			if len(records) != 2 || records[0].ProviderID != anotherMarked || records[1].ProviderID != aliasMarked {
				t.Errorf("verified = %+v, want both adoptions in inventory order", records)
			}
			return nil
		},
	}
	candidates := []provider.Record{aliasCandidate(), {
		Type: provider.RecordTypeCNAME, Hostname: "more.example.test", Target: "target.example.test", ProviderID: another,
	}}

	got, err := p.MigrateLegacyCNAMERecords(t.Context(), candidates, options)

	if err != nil || len(got) != 2 || got[0].ProviderID != anotherMarked || got[1].ProviderID != aliasMarked {
		t.Fatalf("migration returned (%+v, %v), want both adoptions in inventory order", got, err)
	}
}

func TestLegacyCNAMEReplacementHoldsMixedState(t *testing.T) {
	const another = "more.example.test,target.example.test"
	p := aliasFixture(t, []string{fmt.Sprintf("[%q,%q]", aliasMarked, another)}, 0, 0, nil)
	options := LegacyCNAMEMigrationOptions{
		ExclusiveWindowConfirmed: true,
		SaveBackup: func(context.Context, []string) error {
			t.Fatal("unexpected backup")
			return nil
		},
		VerifyDNS: func(context.Context, []provider.Record) error {
			t.Fatal("unexpected DNS verification")
			return nil
		},
	}
	candidates := []provider.Record{aliasCandidate(), {
		Type: provider.RecordTypeCNAME, Hostname: "more.example.test", Target: "target.example.test", ProviderID: another,
	}}

	got, err := p.MigrateLegacyCNAMERecords(t.Context(), candidates, options)

	if err == nil || !strings.Contains(err.Error(), "mixed legacy and owned CNAME rows") || len(got) != 0 {
		t.Fatalf("migration returned (%+v, %v), want mixed-state error and no adoption", got, err)
	}
}

func aliasCandidate() provider.Record {
	return provider.Record{Type: provider.RecordTypeCNAME, Hostname: "app.example.test.", Target: "target.example.test.", ProviderID: aliasRaw}
}

func checkAdoptedAlias(t *testing.T, records []provider.Record) {
	t.Helper()
	if len(records) != 1 || records[0].Hostname != "App.example.test" || records[0].Type != provider.RecordTypeCNAME ||
		records[0].Target != "target.example.test" || records[0].TTL != 42 || records[0].ProviderID != aliasMarked {
		t.Errorf("adopted = %+v, want exact marked CNAME with original alias, target and TTL", records)
	}
}

func aliasFixture(t *testing.T, readbacks []string, wantPatch int32, patchStatus int, checkPatch func(*http.Request)) *Provider {
	t.Helper()
	var reads, patches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/auth" {
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
			return
		}
		if r.Header.Get("X-FTL-SID") != "fixture-session" || r.URL.RawQuery != "" {
			t.Error("expected a session header and no query")
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns":
			index := int(reads.Add(1)) - 1
			if index >= len(readbacks) {
				t.Error("unexpected CNAME read")
				http.NotFound(w, r)
				return
			}
			_, _ = fmt.Fprintf(w, `{"config":{"dns":{"hosts":[],"cnameRecords":%s}}}`, readbacks[index])
		case r.Method == http.MethodPatch && r.URL.Path == "/api/config" && patches.Add(1) <= wantPatch:
			checkPatch(r)
			if patchStatus != 0 {
				w.WriteHeader(patchStatus)
				return
			}
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("dropping response: %v", err)
				return
			}
			if err = conn.Close(); err != nil {
				t.Errorf("closing connection: %v", err)
			}
		default:
			t.Errorf("unexpected Pi-hole request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() {
		server.Close()
		if reads.Load() != int32(len(readbacks)) || patches.Load() != wantPatch {
			t.Errorf("read/PATCH counts = %d/%d, want %d/%d", reads.Load(), patches.Load(), len(readbacks), wantPatch)
		}
	})
	return aliasProvider(t, server)
}

func aliasProvider(t *testing.T, server *httptest.Server) *Provider {
	t.Helper()
	p, err := New("fixture", &Config{
		URL: server.URL, Password: "fixture-password", APIVersion: "v6", InstanceID: "migration", TTL: DefaultTTL,
	}, WithProviderHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
