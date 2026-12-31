package provider

import "testing"

func TestReportRowReachesOnlyTheRecordAskedAbout(t *testing.T) {
	asked := Record{Hostname: "app.example.com", Type: RecordTypeA, Target: "192.0.2.10"}
	for _, tc := range []struct {
		name     string
		reported Record
		want     string
	}{
		{"the same record", asked, "row-1"},
		{"another spelling of the name", Record{Hostname: "APP.example.com.", Type: RecordTypeA, Target: "192.0.2.10"}, "row-1"},
		{"a page of ownership state", Record{Hostname: "_dnsweaver-state.example.com", Type: RecordTypeTXT, Target: "page"}, ""},
		{"a sibling", Record{Hostname: "app.example.com", Type: RecordTypeA, Target: "192.0.2.20"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, row := TrackRow(t.Context(), asked)

			ReportRow(ctx, tc.reported, "row-1")

			if got := row.ID(); got != tc.want {
				t.Fatalf("ID() = %q, want %q", got, tc.want)
			}
		})
	}
	ReportRow(t.Context(), asked, "row-1") // Nobody asked.
}

func TestIdentifiesRowsLooksThroughOwnershipStorage(t *testing.T) {
	for _, identifies := range []bool{false, true} {
		var backend Provider = &stateTestDNS{}
		if identifies {
			backend = rowIDBackend{&stateTestDNS{}}
		}
		storage, err := NewCompactOwnershipProvider(backend, "test-instance", "example.com", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []Provider{backend, storage} {
			if got := (&ProviderInstance{Provider: p}).IdentifiesRows(); got != identifies {
				t.Errorf("IdentifiesRows() through %T = %t, want %t", p, got, identifies)
			}
		}
	}
}

type rowIDBackend struct{ *stateTestDNS }

func (rowIDBackend) IdentifiesRows() {}
