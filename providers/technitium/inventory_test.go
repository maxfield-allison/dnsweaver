package technitium

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestIncompleteRecordInventory(t *testing.T) {
	const validRow = `{"name":"app.example.com","type":"A","ttl":300,"disabled":false,"rData":{"ipAddress":"192.0.2.10"}}`
	const emptyRecords = `{"status":"ok","response":{"records":[]}}`
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"missing response", http.StatusOK, `{"status":"ok"}`},
		{"null response", http.StatusOK, `{"status":"ok","response":null}`},
		{"missing records", http.StatusOK, `{"status":"ok","response":{"zone":{"name":"example.com","type":"Primary"}}}`},
		{"null records", http.StatusOK, `{"status":"ok","response":{"records":null}}`},
		{"null record", http.StatusOK, `{"status":"ok","response":{"records":[` + validRow + `,null]}}`},
		{"empty record", http.StatusOK, `{"status":"ok","response":{"records":[` + validRow + `,{}]}}`},
		{"missing name", http.StatusOK, `{"status":"ok","response":{"records":[` + validRow + `,{"type":"A","disabled":false,"rData":{"ipAddress":"192.0.2.20"}}]}}`},
		{"null name", http.StatusOK, `{"status":"ok","response":{"records":[{"name":null,"type":"A","disabled":false,"rData":{"ipAddress":"192.0.2.20"}}]}}`},
		{"empty type", http.StatusOK, `{"status":"ok","response":{"records":[{"name":"other.example.com","type":"","disabled":false,"rData":{}}]}}`},
		{"missing disabled", http.StatusOK, `{"status":"ok","response":{"records":[{"name":"other.example.com","type":"A","rData":{"ipAddress":"192.0.2.20"}}]}}`},
		{"null disabled", http.StatusOK, `{"status":"ok","response":{"records":[{"name":"other.example.com","type":"A","disabled":null,"rData":{"ipAddress":"192.0.2.20"}}]}}`},
		{"wrong response shape", http.StatusOK, `{"status":"ok","response":[]}`},
		{"wrong records shape", http.StatusOK, `{"status":"ok","response":{"records":{}}}`},
		{"missing status", http.StatusOK, `{"response":{"records":[]}}`},
		{"unknown status", http.StatusOK, `{"status":"unknown","response":{"records":[]}}`},
		{"invalid token", http.StatusOK, `{"status":"invalid-token","errorMessage":"Invalid token."}`},
		{"API error", http.StatusOK, `{"status":"error","errorMessage":"Access was denied."}`},
		{"HTTP error", http.StatusInternalServerError, emptyRecords},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture, p := readyProvider(t, nil)
			fixture.seed(appName, "A", 300, "192.0.2.10", true)
			fixture.mu.Lock()
			fixture.recordsBody = tt.body
			fixture.recordsStatus = tt.status
			fixture.mu.Unlock()

			t.Run("zone list", func(t *testing.T) {
				if records, err := p.List(t.Context()); err == nil || records != nil {
					t.Errorf("List() = %+v, %v, want error and no inventory", records, err)
				}
			})
			t.Run("host read before delete", func(t *testing.T) {
				if err := p.Delete(t.Context(), aRecord(appHost, "192.0.2.10")); err == nil {
					t.Error("Delete() accepted an incomplete pre-write read")
				}
			})

			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if len(fixture.httpWrites) != 0 || len(fixture.updates) != 0 {
				t.Errorf("incomplete reads sent writes: HTTP %v, DNS updates %v", fixture.httpWrites, fixture.updates)
			}
		})
	}
}

func TestCompleteRecordInventory(t *testing.T) {
	t.Run("empty zone", func(t *testing.T) {
		_, p := readyProvider(t, nil)
		if records, err := p.List(t.Context()); err != nil || len(records) != 0 {
			t.Fatalf("List() = %+v, %v, want an empty inventory", records, err)
		}
	})
	t.Run("explicit root name and unknown type", func(t *testing.T) {
		const response = `{"records":[{"name":"","type":"TYPE65280","ttl":0,"disabled":true,"rData":{}}]}`
		records, err := decodeRecords([]byte(response))
		want := []apiRecord{{Name: "", Type: "TYPE65280", Disabled: true}}
		if err != nil || !reflect.DeepEqual(records, want) {
			t.Fatalf("decodeRecords() = %+v, %v, want %+v", records, err, want)
		}
	})
	t.Run("populated zone", func(t *testing.T) {
		fixture, p := readyProvider(t, nil)
		fixture.seed(appName, "A", 300, "192.0.2.10", false)
		want := provider.Record{
			Hostname: appHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300,
			ProviderID: "app.example.com:A:192.0.2.10",
			Metadata:   map[string]string{"technitium.companion_https": "missing"},
		}
		if records, err := p.List(t.Context()); err != nil || !reflect.DeepEqual(records, []provider.Record{want}) {
			t.Fatalf("List() = %+v, %v, want %+v", records, err, want)
		}
	})
	t.Run("no matching hostname", func(t *testing.T) {
		fixture, p := readyProvider(t, nil)
		fixture.seed("other.example.com.", "A", 300, "192.0.2.20", false)
		if inserted, err := p.CreateWithOutcome(t.Context(), aRecord(appHost, "192.0.2.10")); err != nil || !inserted {
			t.Fatalf("CreateWithOutcome() = %t, %v, want insertion after empty host read", inserted, err)
		}
	})
	t.Run("disabled record at matching hostname", func(t *testing.T) {
		fixture, p := readyProvider(t, nil)
		fixture.seed(appName, "A", 300, "192.0.2.10", true)
		if err := p.Delete(t.Context(), aRecord(appHost, "192.0.2.10")); !errors.Is(err, provider.ErrInsertionUnsupported) {
			t.Fatalf("Delete() = %v, want hold for disabled record", err)
		}
	})
}
