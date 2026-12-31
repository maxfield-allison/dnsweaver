package pfsense

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestSharedAliasIsolatesForeignAndReplacedOverrides(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			fake := newFakePfrest(t, engine)
			owner := newInstanceProvider(t, fake, engine, "shared-fw", "owner-a")
			other := newInstanceProvider(t, fake, engine, "shared-fw", "owner-b")
			base := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.8"}
			extra := provider.Record{Hostname: base.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::8"}
			if inserted, err := owner.CreateWithOutcome(t.Context(), base); err != nil || !inserted {
				t.Fatalf("owner create %v, %v", inserted, err)
			}
			if before, err := other.ListOwnedMembers(t.Context()); err != nil || len(before) != 0 {
				t.Fatalf("foreign inventory before restart: %v, %v", before, err)
			}
			owner = newInstanceProvider(t, fake, engine, "shared-fw", "owner-a")
			other = newInstanceProvider(t, fake, engine, "shared-fw", "owner-b")
			owned, err := owner.ListOwnedMembers(t.Context())
			if err != nil || len(owned) != 1 || owned[0].Target != base.Target {
				t.Fatalf("restarted owner inventory: %v, %v", owned, err)
			}
			foreign, err := other.ListOwnedMembers(t.Context())
			if err != nil || len(foreign) != 0 {
				t.Fatalf("restarted foreign inventory: %v, %v", foreign, err)
			}

			writes := func() int {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				return fake.createCount + fake.patchCount + fake.deleteCount + fake.idDeleteCount + fake.applyCount
			}
			before := writes()
			for _, record := range []provider.Record{base, extra} {
				if inserted, err := other.CreateWithOutcome(t.Context(), record); err == nil || inserted {
					t.Errorf("foreign create %v, %v", inserted, err)
				}
			}
			if err := other.Delete(t.Context(), base); !provider.IsNotFound(err) {
				t.Errorf("foreign delete: %v", err)
			}
			if got := writes(); got != before {
				t.Fatalf("foreign operations sent %d mutation requests", got-before)
			}

			inserted, err := owner.CreateWithOutcome(t.Context(), extra)
			if engine == EngineUnbound {
				if err != nil || !inserted {
					t.Fatalf("owner extension %v, %v", inserted, err)
				}
				if err := owner.Delete(t.Context(), extra); err != nil {
					t.Fatalf("owner withdraw one member: %v", err)
				}
			} else if err == nil || inserted || writes() != before {
				t.Fatalf("single-address owner extension mutated with result %v, %v", inserted, err)
			}

			// The API requires unique host/domain on create. Seed a manual
			// sibling for filtered-deletion coverage after the positive writes.
			fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"192.0.2.9"}, descr: "manual override"})
			fake.seed(fakeRow{host: "old", domain: "example.com", ips: []string{"192.0.2.10"}, descr: "dnsweaver:shared-fw | operator note"})
			// Replace the owner after matching, before the change's recheck.
			fake.mu.Lock()
			fake.afterList = func(int) {
				for i := range fake.rows {
					if fake.rows[i].descr == "dnsweaver:v2|owner-a|shared-fw" {
						fake.rows[i].descr = "dnsweaver:v2|owner-b|shared-fw"
					}
				}
				fake.afterList = nil
			}
			fake.mu.Unlock()
			before = writes()
			if err := owner.Delete(t.Context(), base); !errors.Is(err, provider.ErrConflict) {
				t.Errorf("delete after replacement: %v", err)
			}
			if got := writes(); got != before {
				t.Fatalf("stale delete sent %d mutation requests", got-before)
			}
			fake.mu.Lock()
			rows := make(map[string][]string)
			for _, row := range fake.rows {
				rows[row.descr] = slices.Clone(row.ips)
			}
			fake.mu.Unlock()
			want := map[string][]string{
				"manual override":                     {"192.0.2.9"},
				"dnsweaver:shared-fw | operator note": {"192.0.2.10"},
				"dnsweaver:v2|owner-b|shared-fw":      {"192.0.2.8"},
			}
			if !reflect.DeepEqual(rows, want) {
				t.Errorf("preserved rows: %v, want %v", rows, want)
			}
			if err := other.Delete(t.Context(), base); err != nil {
				t.Errorf("current owner withdraw: %v", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.rows) != 2 || fake.rows[0].descr != "manual override" ||
				fake.rows[1].descr != "dnsweaver:shared-fw | operator note" {
				t.Errorf("withdrawal did not preserve both siblings: %v", fake.rows)
			}
		})
	}
}
