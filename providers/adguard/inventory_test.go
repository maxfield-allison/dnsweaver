package adguard

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestRewriteInventory(t *testing.T) {
	const populated = `[
		{"domain":"app.example.test","answer":"192.0.2.10"},
		{"domain":"alias.example.test","answer":"app.example.test","enabled":true},
		{"domain":"disabled.example.test","answer":"192.0.2.20","enabled":false},
		{"domain":"blocked.example.test","answer":""}
	]`
	tests := []struct {
		name       string
		status     int
		body       string
		want       []provider.Record
		wantErr    bool
		wantUnauth bool
	}{
		{name: "empty", status: http.StatusOK, body: `[]`},
		{name: "populated", status: http.StatusOK, body: populated, want: []provider.Record{
			{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300, ProviderID: "app.example.test:192.0.2.10"},
			{Hostname: "alias.example.test", Type: provider.RecordTypeCNAME, Target: "app.example.test", TTL: 300, ProviderID: "alias.example.test:app.example.test"},
		}},
		{name: "null", status: http.StatusOK, body: `null`, wantErr: true},
		{name: "null member", status: http.StatusOK, body: `[{"domain":"app.example.test","answer":"192.0.2.10"},null]`, wantErr: true},
		{name: "empty member", status: http.StatusOK, body: `[{"domain":"app.example.test","answer":"192.0.2.10"},{}]`, wantErr: true},
		{name: "missing domain", status: http.StatusOK, body: `[{"answer":"192.0.2.10"}]`, wantErr: true},
		{name: "empty domain", status: http.StatusOK, body: `[{"domain":"","answer":"192.0.2.10"}]`, wantErr: true},
		{name: "missing answer", status: http.StatusOK, body: `[{"domain":"app.example.test"}]`, wantErr: true},
		{name: "null answer", status: http.StatusOK, body: `[{"domain":"app.example.test","answer":null}]`, wantErr: true},
		{name: "wrong shape", status: http.StatusOK, body: `{}`, wantErr: true},
		{name: "malformed JSON", status: http.StatusOK, body: `[`, wantErr: true},
		{name: "unauthorized", status: http.StatusUnauthorized, body: `[]`, wantErr: true, wantUnauth: true},
		{name: "forbidden", status: http.StatusForbidden, body: `[]`, wantErr: true, wantUnauth: true},
		{name: "server error", status: http.StatusInternalServerError, body: `[]`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/control/rewrite/list" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			t.Cleanup(server.Close)
			dir := t.TempDir()
			const filename = "dnsweaver-prod-01.txt"
			const owned = "! dnsweaver-owner=v1 instance=prod-01\n|owned.example.test^$dnsrewrite=NOERROR;A;192.0.2.30\n"
			if tt.wantErr {
				if err := os.WriteFile(filepath.Join(dir, filename), []byte(owned), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			p, _ := newProvider(t, server, dir, "prod-01")

			records, err := p.List(t.Context())

			if tt.wantErr {
				if err == nil || records != nil || errors.Is(err, provider.ErrUnauthorized) != tt.wantUnauth {
					t.Errorf("List() = %+v, %v, want error, unauthorized=%t, and no partial inventory", records, err, tt.wantUnauth)
				}
				if content := readList(t, dir, filename); content != owned {
					t.Errorf("listing changed the owned filter file: %q", content)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(records, tt.want) {
				t.Errorf("List() = %+v, %v, want %+v", records, err, tt.want)
			}
		})
	}
}
