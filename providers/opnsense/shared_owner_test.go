package opnsense

import (
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestSharedAliasIsolatesForeignAndStaleUUIDs(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			fake := newFakeOPNsense(t, engine)
			srv := httptest.NewServer(fake.handler())
			t.Cleanup(srv.Close)
			owner := newProviderFor(t, fake, srv, "shared-fw", "owner-a")
			other := newProviderFor(t, fake, srv, "shared-fw", "owner-b")
			seedRow(fake, "manual", "web", "example.com", "192.0.2.8", "manual override")
			seedRow(fake, "annotated", "old", "example.com", "192.0.2.8", "dnsweaver:shared-fw | operator note")

			base := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.8"}
			extra := provider.Record{Hostname: base.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::8"}
			for _, record := range []provider.Record{base, extra} {
				if inserted, err := owner.CreateWithOutcome(t.Context(), record); err != nil || !inserted {
					t.Fatalf("owner create %v, %v", inserted, err)
				}
			}
			if before, err := other.ListOwnedMembers(t.Context()); err != nil || len(before) != 0 {
				t.Fatalf("foreign inventory before restart: %v, %v", before, err)
			}
			owner = newProviderFor(t, fake, srv, "shared-fw", "owner-a")
			other = newProviderFor(t, fake, srv, "shared-fw", "owner-b")
			owned, err := owner.ListOwnedMembers(t.Context())
			if err != nil || len(owned) != 2 {
				t.Fatalf("restarted owner inventory: %v, %v", owned, err)
			}
			foreign, err := other.ListOwnedMembers(t.Context())
			if err != nil || len(foreign) != 0 {
				t.Fatalf("restarted foreign inventory: %v, %v", foreign, err)
			}
			for _, record := range owned {
				switch record.Type {
				case provider.RecordTypeA:
					base.ProviderID = record.ProviderID
				case provider.RecordTypeAAAA:
					extra.ProviderID = record.ProviderID
				default:
					t.Fatalf("unexpected owned type: %s", record.Type)
				}
			}
			if base.ProviderID == "" || extra.ProviderID == "" || base.ProviderID == extra.ProviderID {
				t.Fatalf("want distinct member UUIDs: %v", owned)
			}

			fake.mu.Lock()
			before := len(fake.requestPaths)
			fake.mu.Unlock()
			for _, r := range []provider.Record{base, extra} {
				if err := other.Delete(t.Context(), r); !provider.IsNotFound(err) {
					t.Errorf("foreign delete: %v", err)
				}
			}
			fake.mu.Lock()
			for _, path := range fake.requestPaths[before:] {
				if !fake.isSearchPath(path) {
					t.Errorf("foreign delete issued %s", path)
				}
			}
			fake.mu.Unlock()

			// An overlapping create can add a separate row, without replacing an owner's member.
			overlap := base
			overlap.ProviderID = ""
			if inserted, err := other.CreateWithOutcome(t.Context(), overlap); err != nil || !inserted {
				t.Fatalf("overlapping create %v, %v", inserted, err)
			}
			if err := owner.Delete(t.Context(), base); err != nil {
				t.Fatalf("owner withdraw: %v", err)
			}
			foreign, err = other.ListOwnedMembers(t.Context())
			if err != nil || len(foreign) != 1 || foreign[0].Target != overlap.Target {
				t.Fatalf("owner withdraw affected another owner's inventory: %v, %v", foreign, err)
			}

			// A row with the old UUID but a different owner no longer matches.
			fake.mu.Lock()
			desc := "description"
			if engine == EngineDnsmasq {
				desc = "descr"
			}
			for _, row := range fake.rows {
				if row["uuid"] == extra.ProviderID {
					row[desc] = "dnsweaver:v2|owner-b|shared-fw"
				}
			}
			before = len(fake.requestPaths)
			fake.mu.Unlock()
			if err := owner.Delete(t.Context(), extra); !provider.IsNotFound(err) {
				t.Errorf("stale UUID delete: %v", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for _, path := range fake.requestPaths[before:] {
				if !fake.isSearchPath(path) {
					t.Errorf("stale UUID delete issued %s", path)
				}
			}
			rows := map[string]string{}
			for _, row := range fake.rows {
				rows[row["uuid"]] = row[desc]
			}
			if rows["manual"] != "manual override" || rows["annotated"] != "dnsweaver:shared-fw | operator note" ||
				rows[extra.ProviderID] != "dnsweaver:v2|owner-b|shared-fw" || len(rows) != 4 {
				t.Errorf("unexpected preserved rows: %v", rows)
			}
		})
	}
}
