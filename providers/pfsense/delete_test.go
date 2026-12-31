package pfsense

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const ourMarker = "dnsweaver:v2|site-a|edge-fw"

func hostsLeft(fake *fakePfrest) []string {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	hosts := make([]string, 0, len(fake.rows))
	for _, r := range fake.rows {
		hosts = append(hosts, r.host)
	}
	slices.Sort(hosts)
	return hosts
}

func recordA(name, target string) provider.Record {
	return provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: target}
}

// The REST API names a row by its position in a list sorted by host name, so a
// row that sorts earlier going away moves every later row up one place. The
// delete must not send the position of the row it matched.
func TestDeleteLeavesTheRowThatSlidIntoThePosition(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.positionalIDs = true
	fake.seed(fakeRow{host: "a-early", domain: "example.com", ips: []string{"10.0.0.1"}, descr: "ops"})
	fake.seed(fakeRow{host: "b-target", domain: "example.com", ips: []string{"10.0.0.2"}, descr: ourMarker})
	fake.seed(fakeRow{host: "c-handmade", domain: "example.com", ips: []string{"10.0.0.3"}, descr: "ops"})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	// The second read is the one straight before the delete. The earlier row
	// goes after it, so the target moves from position 1 to position 0.
	fake.afterList = func(n int) {
		if n == 2 {
			fake.rows = slices.DeleteFunc(fake.rows, func(r fakeRow) bool { return r.host == "a-early" })
		}
	}

	err := p.Delete(t.Context(), recordA("b-target.example.com", "10.0.0.2"))

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, want := hostsLeft(fake), []string{"c-handmade"}; !slices.Equal(got, want) {
		t.Fatalf("rows left = %v, want %v: only the target goes", got, want)
	}
}

func TestDeleteSendsHostDomainAndMarkerAndNoPosition(t *testing.T) {
	for _, tt := range []struct {
		name  string
		descr string
	}{
		{"4 marker", ourMarker},
		{"3.x marker", "dnsweaver:edge-fw"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakePfrest(t, EngineUnbound)
			fake.seed(fakeRow{host: "Web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: tt.descr})
			p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

			err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

			if err != nil {
				t.Fatalf("Delete: %v", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			want := url.Values{"host": {"Web"}, "domain": {"example.com"}, "descr": {tt.descr}}
			if len(fake.deleteQueries) != 1 || fake.deleteQueries[0].Encode() != want.Encode() {
				t.Fatalf("filtered deletes = %v, want exactly one with %v", fake.deleteQueries, want)
			}
			if len(fake.rows) != 0 || fake.applyCount != 1 {
				t.Errorf("rows = %d, applies = %d, want the row gone and one apply", len(fake.rows), fake.applyCount)
			}
		})
	}
}

func TestDeleteLeavesAHandMadeRowAtTheSameHostInAnotherDomain(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "other.org", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: "ops"})
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	got := []string{}
	for _, r := range fake.rows {
		got = append(got, r.host+"."+r.domain+" "+r.descr)
	}
	want := []string{"web.other.org " + ourMarker, "web.example.com ops"}
	if !slices.Equal(got, want) {
		t.Fatalf("rows left = %v, want %v", got, want)
	}
}

// The filtered delete answers 200 with an empty array when nothing matches. A
// row whose description changed after the provider's last read is such a case.
func TestDeleteWithNoMatchingRowIsNotFoundAndWritesNothingMore(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	fake.afterList = func(n int) {
		if n == 2 {
			fake.rows[0].descr = ourMarker + " | edited by hand"
		}
	}

	err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("Delete = %v, want ErrNotFound", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.rows) != 1 || fake.applyCount != 0 {
		t.Errorf("rows = %d, applies = %d, want the edited row kept and no apply", len(fake.rows), fake.applyCount)
	}
}

// pfrest holds one row per (host, domain), so a reply with several rows means
// the configuration held a duplicate. It is accepted and reported, not silent.
func TestDeleteThatRemovesSeveralRowsIsLoggedAndApplied(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "api", domain: "example.com", ips: []string{"10.0.0.2"}, descr: ourMarker})
	var logs bytes.Buffer
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a",
		WithProviderLogger(slog.New(slog.NewTextHandler(&logs, nil))))

	err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, want := hostsLeft(fake), []string{"api"}; !slices.Equal(got, want) {
		t.Errorf("rows left = %v, want %v", got, want)
	}
	if !strings.Contains(logs.String(), "removed more than one") || !strings.Contains(logs.String(), "removed=2") {
		t.Errorf("log = %q, want a warning that two rows were removed", logs.String())
	}
	if fake.applies() != 1 {
		t.Errorf("applies = %d, want 1", fake.applies())
	}
}

// A delete with no filters removes every row. The client must refuse to send
// one, whatever its caller passes.
func TestFilteredDeleteIsRefusedWhenAFilterIsEmpty(t *testing.T) {
	for name, args := range map[string][3]string{
		"no host":   {"", "example.com", ourMarker},
		"no domain": {"web", "", ourMarker},
		"no descr":  {"web", "example.com", ""},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakePfrest(t, EngineUnbound)
			fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ""})
			p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

			_, err := p.client.removeMatching(t.Context(), args[0], args[1], args[2])

			if err == nil {
				t.Fatal("removeMatching succeeded with an empty filter")
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.deleteCount != 0 || len(fake.rows) != 1 {
				t.Errorf("deletes = %d, rows = %d, want nothing sent", fake.deleteCount, len(fake.rows))
			}
		})
	}
}

func TestDnsmasqDeleteUsesTheFilteredEndpoint(t *testing.T) {
	fake := newFakePfrest(t, EngineDnsmasq)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "keep", domain: "example.com", ips: []string{"10.0.0.2"}, descr: "ops"})
	p := newInstanceProvider(t, fake, EngineDnsmasq, "edge-fw", "site-a")

	err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, want := hostsLeft(fake), []string{"keep"}; !slices.Equal(got, want) {
		t.Fatalf("rows left = %v, want %v", got, want)
	}
}

// Taking one address off a row, and adding one, replace the row: a filtered
// delete, then a create. Neither names a position, so an earlier row going away
// at any moment cannot send the write to a row the instance did not write.
func TestReplacingARowNeverChangesAForeignRowWhenPositionsShift(t *testing.T) {
	setup := func(t *testing.T, shiftAfterRead int) (*fakePfrest, *Provider) {
		fake := newFakePfrest(t, EngineUnbound)
		fake.positionalIDs = true
		fake.seed(fakeRow{host: "a-early", domain: "example.com", ips: []string{"10.0.0.1"}, descr: "ops"})
		fake.seed(fakeRow{host: "b-target", domain: "example.com", ips: []string{"10.0.0.2", "3fff::2"}, descr: ourMarker})
		fake.seed(fakeRow{host: "c-handmade", domain: "example.com", ips: []string{"10.0.0.3"}, descr: "ops"})
		fake.afterList = func(n int) {
			if n == shiftAfterRead {
				fake.rows = slices.DeleteFunc(fake.rows, func(r fakeRow) bool { return r.host == "a-early" })
			}
		}
		return fake, newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	}
	check := func(t *testing.T, fake *fakePfrest, wantTarget []string) {
		t.Helper()
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.patchCount+fake.idDeleteCount != 0 {
			t.Errorf("by-id writes = %d, want none", fake.patchCount+fake.idDeleteCount)
		}
		seen := 0
		for _, r := range fake.rows {
			switch r.host {
			case "c-handmade":
				seen++
				if r.descr != "ops" || !slices.Equal(r.ips, []string{"10.0.0.3"}) {
					t.Errorf("hand-made row = %+v, want it untouched", r)
				}
			case "b-target":
				seen++
				if r.descr != ourMarker || !slices.Equal(r.ips, wantTarget) {
					t.Errorf("target row = %+v, want marker %q and addresses %v", r, ourMarker, wantTarget)
				}
			}
		}
		if seen != 2 {
			t.Errorf("rows = %+v, want the target and the hand-made row", fake.rows)
		}
	}
	// 1: the row moves between the first read and the re-read. 2: it moves
	// after the re-read, in the window the positional write could not close.
	for _, shift := range []int{1, 2} {
		t.Run("removing one address, shift after read "+string(rune('0'+shift)), func(t *testing.T) {
			fake, p := setup(t, shift)

			err := p.Delete(t.Context(), recordA("b-target.example.com", "10.0.0.2"))

			if err != nil {
				t.Fatalf("Delete: %v", err)
			}
			check(t, fake, []string{"3fff::2"})
			if fake.applies() != 1 {
				t.Errorf("applies = %d, want one after both writes", fake.applies())
			}
		})
		t.Run("adding one address, shift after read "+string(rune('0'+shift)), func(t *testing.T) {
			fake, p := setup(t, shift)

			err := p.Create(t.Context(), recordA("b-target.example.com", "10.0.0.9"))

			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			check(t, fake, []string{"10.0.0.2", "3fff::2", "10.0.0.9"})
			if fake.applies() != 1 {
				t.Errorf("applies = %d, want one after both writes", fake.applies())
			}
		})
	}
}

// A row that no longer matches by name, marker and addresses is not replaced:
// the call stops with ErrConflict before any write.
func TestReplacingARowThatChangedWritesNothing(t *testing.T) {
	for name, change := range map[string]func(*fakePfrest){
		"marker edited": func(f *fakePfrest) { f.rows[0].descr = ourMarker + " | note" },
		"other address": func(f *fakePfrest) { f.rows[0].ips = []string{"10.0.0.2", "3fff::99"} },
		"row gone":      func(f *fakePfrest) { f.rows = nil },
	} {
		for op, run := range map[string]func(*Provider) error{
			"remove one address": func(p *Provider) error {
				return p.Delete(t.Context(), recordA("web.example.com", "10.0.0.2"))
			},
			"add one address": func(p *Provider) error {
				return p.Create(t.Context(), recordA("web.example.com", "10.0.0.9"))
			},
		} {
			t.Run(op+", "+name, func(t *testing.T) {
				fake := newFakePfrest(t, EngineUnbound)
				fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.2", "3fff::2"}, descr: ourMarker})
				p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
				fake.afterList = func(n int) {
					if n == 1 {
						change(fake)
					}
				}

				err := run(p)

				if !errors.Is(err, provider.ErrConflict) {
					t.Fatalf("err = %v, want ErrConflict", err)
				}
				fake.mu.Lock()
				defer fake.mu.Unlock()
				if fake.deleteCount+fake.createCount+fake.patchCount+fake.applyCount != 0 {
					t.Errorf("DELETE = %d, POST = %d, PATCH = %d, apply = %d, want no write",
						fake.deleteCount, fake.createCount, fake.patchCount, fake.applyCount)
				}
			})
		}
	}
}

// When the create after the delete fails, the row is gone. The error says so and
// that the next cycle recreates it, and no apply goes out for a half-written change.
func TestReplacingARowWhoseCreateFailsSaysTheRowIsGone(t *testing.T) {
	for op, run := range map[string]func(*Provider) error{
		"remove one address": func(p *Provider) error {
			return p.Delete(t.Context(), recordA("web.example.com", "10.0.0.2"))
		},
		"add one address": func(p *Provider) error {
			return p.Create(t.Context(), recordA("web.example.com", "10.0.0.9"))
		},
	} {
		t.Run(op, func(t *testing.T) {
			fake := newFakePfrest(t, EngineUnbound)
			fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.2", "3fff::2"}, descr: ourMarker})
			fake.seed(fakeRow{host: "other", domain: "example.com", ips: []string{"10.0.0.3"}, descr: "ops"})
			// Without the package, pfSense answers "not found".
			fake.createStatus = http.StatusNotFound
			p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

			err := run(p)

			if sent, known := provider.WriteSent(err); !sent || !known || errors.Is(err, provider.ErrNotFound) {
				t.Errorf("err = %v; want an unknown outcome, not a record that was already gone", err)
			}
			if err == nil || !strings.Contains(err.Error(), "the row is gone and will be recreated on the next cycle") {
				t.Fatalf("err = %v, want one that says the row is gone and will be recreated", err)
			}
			if got, want := hostsLeft(fake), []string{"other"}; !slices.Equal(got, want) {
				t.Errorf("rows left = %v, want %v", got, want)
			}
		})
	}
}
