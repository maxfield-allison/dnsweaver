package pihole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/dnsmasq"
)

func TestProvider_APICreateWithOutcome(t *testing.T) {
	const duplicate = `{"error":{"key":"bad_request","message":"Item already present","hint":"Uniqueness of items is enforced"},"took":0.003}`
	for _, tt := range []struct {
		name, body       string
		status           int
		inserted         bool
		unknown          bool
		failed           bool
		ordinarySucceeds bool
	}{
		{name: "direct insertion", status: http.StatusCreated, body: `{"took":0.003}`, inserted: true, ordinarySucceeds: true},
		{name: "documented empty insertion response", status: http.StatusCreated, inserted: true, ordinarySucceeds: true},
		{name: "duplicate", status: http.StatusBadRequest, body: duplicate, ordinarySucceeds: true},
		{name: "generic OK", status: http.StatusOK, body: `{}`, unknown: true, ordinarySucceeds: true},
		{name: "generic no content", status: http.StatusNoContent, unknown: true, ordinarySucceeds: true},
		{name: "non-FTL response", status: http.StatusCreated, body: `<html>created</html>`, unknown: true, ordinarySucceeds: true},
		{name: "contradictory create response", status: http.StatusCreated, body: duplicate, unknown: true, ordinarySucceeds: true},
		{name: "unstructured duplicate error", status: http.StatusBadRequest, body: "duplicate", failed: true, ordinarySucceeds: true},
		{name: "authorization rejected", status: http.StatusUnauthorized, failed: true},
		{name: "gateway response after request", status: http.StatusBadGateway, unknown: true},
		{name: "redirect", status: http.StatusTemporaryRedirect, unknown: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var redirected atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
					_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
				case r.Method == http.MethodPut && r.URL.Path == "/api/config/dns/hosts/192.0.2.20 app.example.test # dnsweaver-owner=v1 instance=default":
					if tt.status == http.StatusTemporaryRedirect {
						http.Redirect(w, r, "/other-endpoint", tt.status)
						return
					}
					w.WriteHeader(tt.status)
					_, _ = fmt.Fprint(w, tt.body)
				case r.URL.Path == "/other-endpoint":
					redirected.Store(true)
					w.WriteHeader(http.StatusCreated)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			p, err := New("fixture", &Config{URL: server.URL, Password: "fixture-password", APIVersion: "v6"}, WithProviderHTTPClient(server.Client()))
			if err != nil {
				t.Fatal(err)
			}
			record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.20"}
			inserted, err := p.CreateWithOutcome(t.Context(), record)
			if inserted != tt.inserted || errors.Is(err, ErrCreateOutcomeUnknown) != tt.unknown || (err != nil) != (tt.unknown || tt.failed) {
				t.Fatalf("CreateWithOutcome() = (%v, %v), want inserted=%v, unconfirmed=%v, failed=%v", inserted, err, tt.inserted, tt.unknown, tt.failed)
			}
			if redirected.Load() {
				t.Fatal("ownership create followed a redirect")
			}
			if tt.ordinarySucceeds {
				if err := p.Create(t.Context(), record); err != nil {
					t.Fatalf("ordinary Create() rejected the response: %v", err)
				}
			}
		})
	}
}

func TestProvider_FileCreateWithOutcome(t *testing.T) {
	writer, err := dnsmasq.New("fixture", &dnsmasq.Config{
		ConfigDir: t.TempDir(), ConfigFile: "records.conf", ReloadCommand: "true",
	}, dnsmasq.WithReloadOnWrite(false))
	if err != nil {
		t.Fatal(err)
	}
	p, err := New("fixture", &Config{
		Mode: ModeFile, ConfigDir: t.TempDir(), ConfigFile: "unused.conf", ReloadCommand: "true",
	}, WithFileProvider(writer))
	if err != nil {
		t.Fatal(err)
	}
	record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.20"}
	_, reportsOutcome := any(writer).(interface {
		CreateWithOutcome(context.Context, provider.Record) (bool, error)
	})
	for _, wantInserted := range []bool{reportsOutcome, false} {
		inserted, err := p.CreateWithOutcome(t.Context(), record)
		if inserted != wantInserted || (reportsOutcome && err != nil) || (!reportsOutcome && !errors.Is(err, ErrCreateOutcomeUnknown)) {
			t.Fatalf("file CreateWithOutcome() = (%v, %v), want inserted=%v and reporter=%v", inserted, err, wantInserted, reportsOutcome)
		}
	}
	if err := p.Create(t.Context(), record); err != nil {
		t.Fatalf("ordinary idempotent file Create() failed: %v", err)
	}
	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 1 || listed[0].Hostname != record.Hostname || listed[0].Target != record.Target {
		t.Fatalf("List() = (%v, %v), want one copy of the saved record", listed, err)
	}
}

type fileOutcomeFixture struct {
	provider.Provider
	created bool
	err     error
}

func (f fileOutcomeFixture) CreateWithOutcome(context.Context, provider.Record) (bool, error) {
	return f.created, f.err
}

func TestProvider_FileOutcomeDelegatesBackendResult(t *testing.T) {
	const recordType = provider.RecordTypeCNAME
	record := provider.Record{Hostname: "app.example.test", Type: recordType, Target: "target.example.test"}
	for _, tt := range []struct {
		name    string
		backend fileOutcomeFixture
		created bool
	}{
		{name: "known insert", backend: fileOutcomeFixture{created: true}, created: true},
		{name: "known no-op", backend: fileOutcomeFixture{}},
		{name: "failed write unconfirmed", backend: fileOutcomeFixture{created: true, err: errors.New("file write error")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &Provider{mode: ModeFile, fileProvider: tt.backend}
			inserted, err := p.CreateWithOutcome(t.Context(), record)
			if inserted != tt.created || !errors.Is(err, tt.backend.err) {
				t.Errorf("CreateWithOutcome() = (%v, %v), want (%v, %v)", inserted, err, tt.created, tt.backend.err)
			}
		})
	}
}
