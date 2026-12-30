//go:build integration

package pfsense

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const liveMarkerB = "dnsweaver:v2|inst-b|pf-live"

// TestIntegration_RowProvenance checks the row marker, the delete by marker
// and the positional row ID against a live pfSense with the REST API package,
// on the selected DNS engine.
//
// To run: go test -tags=integration -run TestIntegration ./providers/pfsense/ -v
//
// Expects:
//   - PFSENSE_TEST_URL (required; the test is skipped when unset)
//   - PFSENSE_TEST_KEY_FILE (required): a file that holds an API key
//   - PFSENSE_TEST_ENGINE: unbound (the default) or dnsmasq
//   - DNSWEAVER_TEST_16_WRITERS=true: also run the 16-writer races
//
// The firewall's self-signed certificate is not verified. Point this at a
// disposable firewall only.
func TestIntegration_RowProvenance(t *testing.T) {
	live := loadLive(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	admin := live.provider(t, "pf-live", "inst-a")
	if rows := live.rows(ctx, t, admin); len(rows) != 0 {
		t.Fatalf("generated test domain %s is already in use", live.domain)
	}
	domainFilter := url.Values{"domain": {live.domain}}
	clearDomain := func() {
		live.removeWhere(ctx, t, admin, domainFilter)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := cleanLiveRows(cleanupCtx, admin.client, live.domain); err != nil {
			t.Errorf("cleanup incomplete for %s on %s: %s", live.domain, live.engine, err)
		} else {
			t.Logf("cleanup complete for %s on %s: reload acknowledged and no saved test rows", live.domain, live.engine)
		}
	})

	record := func(name, target string) provider.Record {
		return provider.Record{Hostname: name + "." + live.domain, Type: provider.RecordTypeA, Target: target}
	}
	hostsLeft := func(t *testing.T) []string {
		t.Helper()
		var hosts []string
		for _, r := range live.rows(ctx, t, admin) {
			hosts = append(hosts, r.Host)
		}
		slices.Sort(hosts)
		return hosts
	}

	t.Run("a created row carries the instance marker", func(t *testing.T) {
		clearDomain()
		p := live.provider(t, "pf-live", "inst-a")

		err := p.Create(ctx, record("created", "192.0.2.10"))

		rows := live.rows(ctx, t, admin)
		if err != nil || len(rows) != 1 || rows[0].Descr != liveMarkerA {
			t.Fatalf("Create() = %s, row count = %d, want one row with the marker for instance inst-a", liveRequestErrorKind(err), len(rows))
		}
	})

	t.Run("a restarted provider deletes its own rows and no one else's", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, "pf-live", "inst-a")
		other := live.provider(t, "pf-live", "inst-b")
		for _, name := range []string{"own1", "own2"} {
			if err := a.Create(ctx, record(name, "192.0.2.20")); err != nil {
				t.Fatalf("create %s failed (%s)", name, liveRequestErrorKind(err))
			}
		}
		if err := other.Create(ctx, record("theirs", "192.0.2.21")); err != nil {
			t.Fatalf("creating the peer row failed (%s)", liveRequestErrorKind(err))
		}
		live.addRow(ctx, t, admin, "handmade", "192.0.2.22", "")
		live.addRow(ctx, t, admin, "edited", "192.0.2.23", liveMarkerA+" and a note")

		restarted := live.provider(t, "pf-live", "inst-a")
		listed, err := restarted.List(ctx)
		if err != nil {
			t.Fatalf("listing marked rows failed (%s)", liveRequestErrorKind(err))
		}
		var listedHosts []string
		for _, r := range listed {
			listedHosts = append(listedHosts, strings.TrimSuffix(r.Hostname, "."+live.domain))
		}
		slices.Sort(listedHosts)
		if want := []string{"edited", "own1", "own2", "theirs"}; !slices.Equal(listedHosts, want) {
			t.Errorf("List() returned %d hosts, want exactly %v", len(listedHosts), want)
		}
		owned, err := restarted.ListOwnedMembers(ctx)
		if err != nil {
			t.Fatalf("listing owned rows failed (%s)", liveRequestErrorKind(err))
		}
		var ownedHosts []string
		for _, r := range owned {
			ownedHosts = append(ownedHosts, strings.TrimSuffix(r.Hostname, "."+live.domain))
		}
		slices.Sort(ownedHosts)
		if want := []string{"own1", "own2"}; !slices.Equal(ownedHosts, want) {
			t.Errorf("ListOwnedMembers() returned %d hosts, want exactly %v", len(ownedHosts), want)
		}
		for _, name := range []string{"own1", "own2"} {
			if err := restarted.Delete(ctx, record(name, "192.0.2.20")); err != nil {
				t.Errorf("Delete(%s) failed (%s)", name, liveRequestErrorKind(err))
			}
		}
		for _, name := range []string{"theirs", "edited", "handmade"} {
			target := map[string]string{"theirs": "192.0.2.21", "edited": "192.0.2.23", "handmade": "192.0.2.22"}[name]
			if err := restarted.Delete(ctx, record(name, target)); !errors.Is(err, provider.ErrNotFound) {
				t.Errorf("Delete(%s) = %s, want ErrNotFound", name, liveRequestErrorKind(err))
			}
		}
		if got, want := hostsLeft(t), []string{"edited", "handmade", "theirs"}; !slices.Equal(got, want) {
			t.Fatalf("%d rows left, want the rows for %v", len(got), want)
		}
	})

	t.Run("a hand-made identical row blocks the create and is never touched", func(t *testing.T) {
		clearDomain()
		rec := record("twin", "192.0.2.30")
		live.addRow(ctx, t, admin, "twin", rec.Target, "")
		p := live.provider(t, "pf-live", "inst-a")

		createErr := p.Create(ctx, rec)
		deleteErr := p.Delete(ctx, rec)

		if createErr == nil || !errors.Is(deleteErr, provider.ErrNotFound) {
			t.Fatalf("Create = %s, Delete = %s, want a refusal and ErrNotFound", liveRequestErrorKind(createErr), liveRequestErrorKind(deleteErr))
		}
		rows := live.rows(ctx, t, admin)
		if len(rows) != 1 || rows[0].Descr != "" || !slices.Equal(rows[0].IPs, []string{rec.Target}) {
			t.Fatalf("row count = %d, want one unchanged hand-made row", len(rows))
		}
		if listed, err := p.List(ctx); err != nil || len(listed) != 0 {
			t.Errorf("List() = %s with %d rows, want a successful empty list", liveRequestErrorKind(err), len(listed))
		}
	})

	t.Run("a delete removes only our row and the rows after it keep their data", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, "pf-live", "inst-a")
		live.addRow(ctx, t, admin, "first", "192.0.2.40", "")
		if err := a.Create(ctx, record("gone", "192.0.2.41")); err != nil {
			t.Fatalf("creating the row to delete failed (%s)", liveRequestErrorKind(err))
		}
		live.addRow(ctx, t, admin, "last", "192.0.2.42", "")

		if err := a.Delete(ctx, record("gone", "192.0.2.41")); err != nil {
			t.Fatalf("Delete failed (%s)", liveRequestErrorKind(err))
		}

		if got, want := hostsLeft(t), []string{"first", "last"}; !slices.Equal(got, want) {
			t.Fatalf("%d rows left, want the rows for %v", len(got), want)
		}
	})

	runRaces := func(t *testing.T, mode ReconfigureMode, writers int, recordFor func(int) provider.Record) ([]liveWriteResult, []hostOverride) {
		t.Helper()
		clearDomain()
		fixtures := []hostOverride{
			{Host: "race-manual", IPs: []string{"192.0.2.200"}},
			{Host: "race-peer", IPs: []string{"192.0.2.201"}, Descr: liveMarkerB},
		}
		for _, row := range fixtures {
			live.addRow(ctx, t, admin, row.Host, row.IPs[0], row.Descr)
		}
		results := live.raceCreates(ctx, t, mode, writers, recordFor)
		rows := live.rows(ctx, t, admin)
		return results, checkRaceRows(t, rows, fixtures)
	}

	scale := os.Getenv("DNSWEAVER_TEST_16_WRITERS")
	for _, writers := range liveWriterCounts(scale, 2, 8) {
		t.Run(fmt.Sprintf("%d concurrent writers creating one host", writers), func(t *testing.T) {
			host := fmt.Sprintf("race%d", writers)
			rec := record(host, "192.0.2.50")
			results, rows := runRaces(t, ReconfigureModeNever, writers, func(int) provider.Record { return rec })

			succeeded, acknowledged := raceCounts(results)
			t.Logf("%d writers: %d returned nil, %d inserts acknowledged, %d race rows persisted", writers, succeeded, acknowledged, len(rows))
			if len(rows) != 1 || rows[0].Host != host || rows[0].Descr != liveMarkerA || !slices.Equal(rows[0].IPs, []string{rec.Target}) {
				t.Errorf("persisted %d race rows, want one marked row for %s at %s", len(rows), rec.Hostname, rec.Target)
			}
			if succeeded == 0 || acknowledged == 0 {
				t.Errorf("want at least one successful writer and at least one acknowledged insert")
			}
		})
	}

	t.Run("concurrent creates of different hosts never persist more rows than were acknowledged", func(t *testing.T) {
		for _, writers := range liveWriterCounts(scale, 8) {
			t.Run(fmt.Sprintf("%d writers", writers), func(t *testing.T) {
				results, rows := runRaces(t, ReconfigureModeNever, writers, func(i int) provider.Record {
					return record(fmt.Sprintf("distinct%d", i), fmt.Sprintf("192.0.2.%d", 100+i))
				})

				for i, result := range results {
					if result.err != nil {
						t.Logf("writer %d for %s failed (%s)", i, result.record.Hostname, liveRequestErrorKind(result.err))
					}
				}
				succeeded, acknowledged := raceCounts(results)
				t.Logf("%d writers of distinct hosts: %d returned nil, %d inserts acknowledged, %d race rows persisted",
					writers, succeeded, acknowledged, len(rows))
				// The default burst measures losses as requests race to
				// rewrite pfrest's configuration. The 16-writer burst
				// requires every writer to acknowledge an insert and persist it.
				if err := checkDistinctRace(results, rows, writers == 16); err != nil {
					t.Error(err)
				}
			})
		}
	})

	// pfSense keeps host overrides sorted by name, so the ID of a row also
	// moves when a row that sorts before it is added. The cases below name their
	// rows so the order is a-early, b-target, c-handmade.
	t.Run("the row ID is a position that shifts when an earlier row goes", func(t *testing.T) {
		clearDomain()
		live.addRow(ctx, t, admin, "early", "192.0.2.60", "")
		live.addRow(ctx, t, admin, "middle", "192.0.2.61", "")
		before := live.rows(ctx, t, admin)
		middleID := before[1].ID

		live.removeID(ctx, t, admin, before[0].ID)

		after := live.rows(ctx, t, admin)
		if len(after) != 1 || after[0].Host != "middle" || after[0].ID == middleID {
			t.Fatalf("%d rows after removing the first, want only middle with a changed position", len(after))
		}
	})

	t.Run("a delete that follows an earlier row's removal between the two reads removes only the target", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, "pf-live", "inst-a")
		live.addRow(ctx, t, admin, "a-early", "192.0.2.70", "")
		if err := a.Create(ctx, record("b-target", "192.0.2.71")); err != nil {
			t.Fatalf("creating the target row failed (%s)", liveRequestErrorKind(err))
		}
		live.addRow(ctx, t, admin, "c-handmade", "192.0.2.72", "")
		earlyID := live.rows(ctx, t, admin)[0].ID

		// The second read is the one that re-checks the row before the delete.
		// The row has moved by then, and the re-check finds it by name.
		reads := 0
		hooked := live.provider(t, "pf-live", "inst-a", WithProviderHTTPClient(live.hookedClient(func(req *http.Request) {
			if req.Method == http.MethodGet {
				reads++
				if reads == 2 {
					live.removeID(ctx, t, admin, earlyID)
				}
			}
		})))

		err := hooked.Delete(ctx, record("b-target", "192.0.2.71"))

		if err != nil {
			t.Fatalf("Delete failed (%s)", liveRequestErrorKind(err))
		}
		if got, want := hostsLeft(t), []string{"c-handmade"}; !slices.Equal(got, want) {
			t.Fatalf("%d rows left, want the rows for %v", len(got), want)
		}
	})

	// The removal of an earlier row in the one request between the re-check and
	// the delete moves a hand-made row into the position the target had. The
	// delete names the row by host, domain and marker, so the hand-made row stays.
	t.Run("a delete that follows an earlier row's removal after the re-check leaves the row that slid in", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, "pf-live", "inst-a")
		live.addRow(ctx, t, admin, "a-early", "192.0.2.80", "")
		if err := a.Create(ctx, record("b-target", "192.0.2.81")); err != nil {
			t.Fatalf("creating the target row failed (%s)", liveRequestErrorKind(err))
		}
		live.addRow(ctx, t, admin, "c-handmade", "192.0.2.82", "")
		earlyID := live.rows(ctx, t, admin)[0].ID

		hooked := live.provider(t, "pf-live", "inst-a", WithProviderHTTPClient(live.hookedClient(func(req *http.Request) {
			if req.Method == http.MethodDelete && strings.HasSuffix(req.URL.Path, "host_overrides") {
				live.removeID(ctx, t, admin, earlyID)
			}
		})))

		err := hooked.Delete(ctx, record("b-target", "192.0.2.81"))

		if err != nil {
			t.Fatalf("Delete failed (%s)", liveRequestErrorKind(err))
		}
		if got, want := hostsLeft(t), []string{"c-handmade"}; !slices.Equal(got, want) {
			t.Fatalf("%d rows left, want only the hand-made row %s", len(got), want[0])
		}
	})

	t.Run("the filtered delete removes the matching row whatever its position", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, "pf-live", "inst-a")
		live.addRow(ctx, t, admin, "a-early", "192.0.2.90", "")
		if err := a.Create(ctx, record("b-target", "192.0.2.91")); err != nil {
			t.Fatalf("creating the target row failed (%s)", liveRequestErrorKind(err))
		}
		live.addRow(ctx, t, admin, "c-handmade", "192.0.2.92", "")
		live.removeID(ctx, t, admin, live.rows(ctx, t, admin)[0].ID)

		removed := live.removeWhere(ctx, t, admin, url.Values{"host": {"b-target"}, "domain": {live.domain}, "descr": {liveMarkerA}})

		if removed != 1 {
			t.Errorf("filtered delete removed %d rows, want 1", removed)
		}
		if got, want := hostsLeft(t), []string{"c-handmade"}; !slices.Equal(got, want) {
			t.Fatalf("%d rows left, want the rows for %v", len(got), want)
		}
	})

	t.Run("the filtered delete removes nothing when the description differs", func(t *testing.T) {
		clearDomain()
		live.addRow(ctx, t, admin, "edited", "192.0.2.95", liveMarkerA+" and a note")

		removed := live.removeWhere(ctx, t, admin, url.Values{"host": {"edited"}, "domain": {live.domain}, "descr": {liveMarkerA}})

		if removed != 0 || len(live.rows(ctx, t, admin)) != 1 {
			t.Fatalf("filtered delete removed %d rows, want none and the row kept", removed)
		}
	})

	t.Run("a failed apply leaves a marked row that a restarted provider owns", func(t *testing.T) {
		clearDomain()
		rec := record("applyfail", "192.0.2.110")
		hooked := live.providerWithApply(t, "pf-live", "inst-a", WithProviderHTTPClient(live.failingClient(admin.res.apply)))

		inserted, err := hooked.CreateWithOutcome(ctx, rec)

		if !inserted || err == nil || !strings.Contains(err.Error(), "apply failed") {
			t.Fatalf("CreateWithOutcome = %t, %s, want an acknowledged insert and apply error", inserted, liveRequestErrorKind(err))
		}
		rows := live.rows(ctx, t, admin)
		if len(rows) != 1 || rows[0].Host != "applyfail" || rows[0].Descr != liveMarkerA || !slices.Equal(rows[0].IPs, []string{rec.Target}) {
			t.Fatalf("%d rows after failed apply, want the marked row for %s", len(rows), rec.Hostname)
		}
		restarted := live.providerWithApply(t, "pf-live", "inst-a")
		if again, err := restarted.CreateWithOutcome(ctx, rec); again || err != nil {
			t.Errorf("retry = %t, %s, want a no-op", again, liveRequestErrorKind(err))
		}
		if err := restarted.Delete(ctx, rec); err != nil {
			t.Errorf("Delete after the failed apply failed (%s)", liveRequestErrorKind(err))
		}
	})

	t.Run("a second address replaces the row by marker and never touches a hand-made row", func(t *testing.T) {
		if !admin.res.multiIP {
			t.Skip("Dnsmasq supports one address per host override")
		}
		clearDomain()
		p := live.provider(t, "pf-live", "inst-a")
		live.addRow(ctx, t, admin, "aaa-handmade", "192.0.2.120", "")
		v4 := record("dual", "192.0.2.121")
		v6 := provider.Record{Hostname: "dual." + live.domain, Type: provider.RecordTypeAAAA, Target: "2001:db8::121"}

		if err := p.Create(ctx, v4); err != nil {
			t.Fatalf("creating the A record failed (%s)", liveRequestErrorKind(err))
		}
		if err := p.Create(ctx, v6); err != nil {
			t.Fatalf("Create(AAAA) failed (%s)", liveRequestErrorKind(err))
		}
		rowFor := func(host string) (hostOverride, int) {
			var found hostOverride
			n := 0
			for _, r := range live.rows(ctx, t, admin) {
				if r.Host == host {
					found, n = r, n+1
				}
			}
			return found, n
		}
		dual, n := rowFor("dual")
		if n != 1 || dual.Descr != liveMarkerA || !dual.containsIP("192.0.2.121") || !dual.containsIP("2001:db8::121") {
			t.Fatalf("dual rows = %d, want one marked row with both addresses", n)
		}
		if hand, n := rowFor("aaa-handmade"); n != 1 || hand.Descr != "" || len(hand.IPs) != 1 || !hand.containsIP("192.0.2.120") {
			t.Fatalf("hand-made row count = %d, want one unchanged row", n)
		}

		if err := p.Delete(ctx, v6); err != nil {
			t.Fatalf("Delete(AAAA) failed (%s)", liveRequestErrorKind(err))
		}
		dual, n = rowFor("dual")
		if n != 1 || dual.Descr != liveMarkerA || len(dual.IPs) != 1 || !dual.containsIP("192.0.2.121") {
			t.Fatalf("after removing AAAA: rows = %d, want one marked row with only the A address", n)
		}
		if hand, n := rowFor("aaa-handmade"); n != 1 || hand.Descr != "" || len(hand.IPs) != 1 {
			t.Fatalf("hand-made row count after the replace = %d, want one unchanged row", n)
		}
	})

	// Keep the apply burst last so its queue refusals cannot affect the other cases.
	t.Run("a burst of concurrent applies is refused as unavailable, not as a wrong answer", func(t *testing.T) {
		for _, writers := range liveWriterCounts(scale, 8) {
			t.Run(fmt.Sprintf("%d writers", writers), func(t *testing.T) {
				results, rows := runRaces(t, ReconfigureModePerWrite, writers, func(i int) provider.Record {
					return record(fmt.Sprintf("burst%d", i), fmt.Sprintf("192.0.2.%d", 120+i))
				})

				refused := 0
				for i, result := range results {
					switch {
					case result.err == nil:
					case result.inserted && errors.Is(result.err, provider.ErrProviderUnavailable) && strings.Contains(result.err.Error(), "apply failed"):
						refused++
						t.Logf("writer %d for %s received an insert acknowledgement and an apply failure (%s)",
							i, result.record.Hostname, liveRequestErrorKind(result.err))
					default:
						t.Errorf("writer %d for %s failed (%s), want nil or an unavailable apply",
							i, result.record.Hostname, liveRequestErrorKind(result.err))
					}
				}
				succeeded, acknowledged := raceCounts(results)
				t.Logf("%d writers: %d returned nil, %d inserts acknowledged, %d apply refusals, %d race rows persisted",
					writers, succeeded, acknowledged, refused, len(rows))
				if err := checkDistinctRace(results, rows, writers == 16); err != nil {
					t.Error(err)
				}
			})
		}
	})
}

func (l liveFirewall) raceCreates(ctx context.Context, t *testing.T, mode ReconfigureMode, writers int, recordFor func(int) provider.Record) []liveWriteResult {
	t.Helper()
	providers := make([]*Provider, writers)
	for i := range providers {
		providers[i] = l.providerIn(t, mode, "pf-live", "inst-a")
	}
	results := make([]liveWriteResult, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, p := range providers {
		record := recordFor(i)
		wg.Go(func() {
			<-start
			inserted, err := p.CreateWithOutcome(ctx, record)
			results[i] = liveWriteResult{record: record, inserted: inserted, err: err}
		})
	}
	close(start)
	wg.Wait()
	return results
}

func checkRaceRows(t *testing.T, rows, fixtures []hostOverride) []hostOverride {
	t.Helper()
	var raced []hostOverride
	for _, row := range rows {
		if !slices.ContainsFunc(fixtures, func(fixture hostOverride) bool { return row.Host == fixture.Host }) {
			raced = append(raced, row)
		}
	}
	for _, want := range fixtures {
		matches := 0
		for _, row := range rows {
			if row.Host == want.Host && row.Descr == want.Descr && slices.Equal(row.IPs, want.IPs) {
				matches++
			}
		}
		if matches != 1 {
			t.Errorf("found %d copies of %+v, want one unchanged fixture row", matches, want)
		}
	}
	if len(rows)-len(raced) != len(fixtures) {
		t.Errorf("fixture row count = %d, want %d", len(rows)-len(raced), len(fixtures))
	}
	return raced
}

// liveFirewall holds the disposable firewall configuration and an isolated
// name for the rows created and cleaned up during this run.
type liveFirewall struct {
	url, key, domain string
	engine           Engine
}

func loadLive(t *testing.T) liveFirewall {
	t.Helper()
	engine, err := liveTestEngine(os.Getenv("PFSENSE_TEST_ENGINE"))
	if err != nil {
		t.Fatal("PFSENSE_TEST_ENGINE must be unbound or dnsmasq")
	}
	url, keyFile := os.Getenv("PFSENSE_TEST_URL"), os.Getenv("PFSENSE_TEST_KEY_FILE")
	if url == "" || keyFile == "" {
		t.Skip("PFSENSE_TEST_URL and PFSENSE_TEST_KEY_FILE not set")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal("reading PFSENSE_TEST_KEY_FILE failed")
	}
	domain := strings.ToLower(rand.Text()) + ".row-provenance.test"
	return liveFirewall{url: url, key: strings.TrimSpace(string(key)), domain: domain, engine: engine}
}

func (liveFirewall) baseTransport() http.RoundTripper {
	//nolint:gosec // disposable lab firewall with a self-signed certificate
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
}

// provider writes without reloading the resolver, so a case about rows does
// not depend on the REST API's apply queue, which refuses a burst for minutes.
func (l liveFirewall) provider(t *testing.T, name, instance string, opts ...ProviderOption) *Provider {
	t.Helper()
	return l.providerIn(t, ReconfigureModeNever, name, instance, opts...)
}

// providerWithApply reloads the resolver after every write, as the default does.
func (l liveFirewall) providerWithApply(t *testing.T, name, instance string, opts ...ProviderOption) *Provider {
	t.Helper()
	return l.providerIn(t, ReconfigureModePerWrite, name, instance, opts...)
}

func (l liveFirewall) providerIn(t *testing.T, mode ReconfigureMode, name, instance string, opts ...ProviderOption) *Provider {
	t.Helper()
	client := &http.Client{Timeout: 60 * time.Second, Transport: l.baseTransport()}
	// Keep the trial output limited to its redacted diagnostics. The provider
	// passes this logger to its client as well.
	opts = append([]ProviderOption{WithProviderHTTPClient(client), WithProviderLogger(slog.New(slog.DiscardHandler))}, opts...)
	p, err := New(name, &Config{
		URL: l.url, APIKey: l.key, Engine: l.engine, Zone: l.domain,
		ReconfigureMode: mode, TTL: DefaultTTL, InstanceID: instance,
	}, opts...)
	if err != nil {
		t.Fatalf("building the test provider failed (%s)", liveRequestErrorKind(err))
	}
	return p
}

// hookedClient runs before on every request, then forwards it.
func (l liveFirewall) hookedClient(before func(*http.Request)) *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		before(req)
		return l.baseTransport().RoundTrip(req)
	})}
}

// failingClient answers the given path with a server error and forwards the rest.
func (l liveFirewall) failingClient(path string) *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == path {
			return &http.Response{
				StatusCode: http.StatusInternalServerError, Status: "500 Internal Server Error",
				Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"code":500,"status":"error"}`)), Request: req,
			}, nil
		}
		return l.baseTransport().RoundTrip(req)
	})}
}

// rows returns every row under this run's domain, whoever wrote it.
func (l liveFirewall) rows(ctx context.Context, t *testing.T, p *Provider) []hostOverride {
	t.Helper()
	all, err := p.client.list(ctx)
	if err != nil {
		t.Fatalf("listing rows failed (%s)", liveRequestErrorKind(err))
	}
	var out []hostOverride
	for _, r := range all {
		if r.Domain == l.domain {
			out = append(out, r)
		}
	}
	return out
}

// addRow writes a row straight through the API, as an operator would.
func (l liveFirewall) addRow(ctx context.Context, t *testing.T, p *Provider, host, ip, descr string) {
	t.Helper()
	if err := p.client.create(ctx, hostOverride{Host: host, Domain: l.domain, IPs: []string{ip}, Descr: descr}); err != nil {
		t.Fatalf("adding %s failed (%s)", host, liveRequestErrorKind(err))
	}
}

// removeID deletes one row by its position, as another writer's delete would.
// The provider no longer sends a position, so the test sends it.
func (liveFirewall) removeID(ctx context.Context, t *testing.T, p *Provider, id string) {
	t.Helper()
	if _, err := p.client.do(ctx, http.MethodDelete, p.client.res.single, url.Values{"id": {id}}.Encode(), nil); err != nil {
		t.Fatalf("removing row by position failed (%s)", liveRequestErrorKind(err))
	}
}

// removeWhere deletes every row that matches the query through the plural,
// filtered delete and returns how many it removed.
func (liveFirewall) removeWhere(ctx context.Context, t *testing.T, p *Provider, query url.Values) int {
	t.Helper()
	env, err := p.client.do(ctx, http.MethodDelete, p.client.res.plural, query.Encode(), nil)
	if err != nil {
		t.Fatalf("filtered delete failed (%s)", liveRequestErrorKind(err))
	}
	var removed []json.RawMessage
	if err := json.Unmarshal(env.Data, &removed); err != nil {
		t.Fatal("filtered delete returned an invalid response")
	}
	return len(removed)
}
