//go:build integration

package pihole

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestIntegration_RowProvenance checks the API mode ownership comment against a
// live Pi-hole v6.9 or later. It adds and removes only names under its per-run
// subdomain of row-provenance.test.
//
// To run: go test -tags=integration -run TestIntegration ./providers/pihole/ -v
//
// Expects:
//   - PIHOLE_TEST_URL (required; the test is skipped when unset)
//   - PIHOLE_TEST_PASSWORD (required)
//   - DNSWEAVER_TEST_16_WRITERS=true adds a case requiring
//     PIHOLE_TEST_DISPOSABLE=yes and room for 17 additional API sessions
func TestIntegration_RowProvenance(t *testing.T) {
	url, password := os.Getenv("PIHOLE_TEST_URL"), os.Getenv("PIHOLE_TEST_PASSWORD")
	if url == "" || password == "" {
		t.Skip("PIHOLE_TEST_URL and PIHOLE_TEST_PASSWORD not set")
	}
	domain := "run-" + strings.ToLower(rand.Text()[:12]) + ".row-provenance.test"
	inRun := func(hostname string) bool {
		return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(hostname), "."), "."+domain)
	}
	newProvider := func(t *testing.T, instance string, opts ...ProviderOption) *Provider {
		t.Helper()
		p, err := New("pihole", &Config{Mode: ModeAPI, URL: url, Password: password, Zone: domain, APIVersion: "v6", InstanceID: instance}, opts...)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	admin := NewV6APIClient(url, password, "")
	ctx := t.Context()
	rows, err := admin.List(ctx)
	if err != nil {
		t.Fatalf("checking test domain: %v", err)
	}
	for _, row := range rows {
		if inRun(row.Hostname) {
			t.Fatal("the per-run test domain must start empty")
		}
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		rows, err := admin.List(cleanupCtx)
		if err != nil {
			t.Errorf("cleanup: listing rows: %v", err)
			return
		}
		for _, r := range rows {
			if inRun(r.Hostname) {
				if err := admin.Delete(cleanupCtx, r); err != nil {
					t.Errorf("cleanup: deleting %s: %v", r.Hostname, err)
				}
			}
		}
	})

	record := func(name string) provider.Record {
		return provider.Record{Hostname: name + "." + domain, Type: provider.RecordTypeA, Target: "192.0.2.77"}
	}
	owned := func(ctx context.Context, t *testing.T, p *Provider) []string {
		t.Helper()
		members, err := p.ListOwnedMembers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, m := range members {
			if inRun(m.Hostname) {
				names = append(names, m.Hostname)
			}
		}
		slices.Sort(names)
		return names
	}

	writerCounts := []int{2, 8}
	if os.Getenv("DNSWEAVER_TEST_16_WRITERS") == "true" {
		writerCounts = append(writerCounts, 16)
	}
	for _, writers := range writerCounts {
		t.Run(fmt.Sprintf("concurrent create by %d writers", writers), func(t *testing.T) {
			if writers == 16 && os.Getenv("PIHOLE_TEST_DISPOSABLE") != "yes" {
				t.Skip("16 writers require PIHOLE_TEST_DISPOSABLE=yes and spare API session capacity")
			}
			raceCtx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			rec := record(fmt.Sprintf("race%d", writers))
			var wg sync.WaitGroup
			results := make([]bool, writers)
			errs := make([]error, writers)
			start := make(chan struct{})
			// Each writer has its own session. Pi-hole rate-limits logins, so
			// they sign in one at a time before the race starts.
			writersByIndex := make([]*Provider, writers)
			for i := range writers {
				writersByIndex[i] = newProvider(t, "integration-a")
				if err := writersByIndex[i].Ping(raceCtx); err != nil {
					t.Fatalf("writer %d sign-in: %v", i, err)
				}
				time.Sleep(300 * time.Millisecond)
			}
			for i := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					results[i], errs[i] = writersByIndex[i].CreateWithOutcome(raceCtx, rec)
				}()
			}
			close(start)
			wg.Wait()
			inserted := 0
			for i := range writers {
				if errs[i] != nil {
					t.Fatalf("writer %d: %v", i, errs[i])
				}
				if results[i] {
					inserted++
				}
			}
			if inserted != 1 {
				t.Fatalf("%d of %d writers reported the insertion, want exactly one", inserted, writers)
			}
			if got := owned(raceCtx, t, newProvider(t, "integration-a")); !slices.Contains(got, rec.Hostname) {
				t.Fatalf("owned = %v, want %s", got, rec.Hostname)
			}
			rows, err := admin.List(raceCtx)
			if err != nil {
				t.Fatalf("reading rows after the race: %v", err)
			}
			matching := 0
			for _, row := range rows {
				if row.Hostname != rec.Hostname {
					continue
				}
				matching++
				if row.Type != rec.Type || row.Target != rec.Target || row.owner != "integration-a" || row.names != 1 {
					t.Errorf("row for %s has type %s, target %s, owner %q and %d names", row.Hostname, row.Type, row.Target, row.owner, row.names)
				}
			}
			if matching != 1 {
				t.Errorf("rows for %s = %d, want exactly one", rec.Hostname, matching)
			}
		})
	}

	t.Run("a reply lost after the send leaves a row the next listing owns", func(t *testing.T) {
		rec := record("lost")
		dropping := &http.Client{Timeout: 30 * time.Second, Transport: &dropReplyTransport{base: http.DefaultTransport}}
		lossy := newProvider(t, "integration-a", WithProviderHTTPClient(dropping))
		inserted, err := lossy.CreateWithOutcome(ctx, rec)
		if inserted || !errors.Is(err, ErrCreateOutcomeUnknown) {
			t.Fatalf("CreateWithOutcome() = (%v, %v), want an unconfirmed outcome", inserted, err)
		}
		restarted := newProvider(t, "integration-a")
		if got := owned(ctx, t, restarted); !slices.Contains(got, rec.Hostname) {
			t.Fatalf("owned after the lost reply = %v, want %s", got, rec.Hostname)
		}
		again, err := restarted.CreateWithOutcome(ctx, rec)
		if again || err != nil {
			t.Errorf("retry = (%v, %v), want a no-op", again, err)
		}
	})

	t.Run("a hand-made row is left alone and another instance does not own ours", func(t *testing.T) {
		rec := record("shared")
		if _, err := admin.CreateWithOutcome(ctx, piholeRecord{Hostname: rec.Hostname, Target: rec.Target, Type: rec.Type}); err != nil {
			t.Fatal(err)
		}
		a := newProvider(t, "integration-a")
		inserted, err := a.CreateWithOutcome(ctx, rec)
		if err != nil || !inserted {
			t.Fatalf("create beside the hand-made row = (%v, %v), want inserted", inserted, err)
		}
		if got := owned(ctx, t, newProvider(t, "integration-b")); slices.Contains(got, rec.Hostname) {
			t.Errorf("instance b owns %v, want nothing of instance a's", got)
		}
		members, _ := a.ListOwnedMembers(ctx)
		var ours provider.Record
		for _, m := range members {
			if m.Hostname == rec.Hostname {
				ours = m
			}
		}
		if ours.ProviderID == "" {
			t.Fatal("our row is not listed")
		}
		if err := a.Delete(ctx, ours); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		rows, err := admin.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var plain, marked int
		for _, r := range rows {
			if r.Hostname == rec.Hostname {
				if r.owner == "" {
					plain++
				} else {
					marked++
				}
			}
		}
		if plain != 1 || marked != 0 {
			t.Fatalf("after the delete, hand-made rows = %d and marked rows = %d, want 1 and 0", plain, marked)
		}
		if err := admin.Delete(ctx, piholeRecord{Hostname: rec.Hostname, Target: rec.Target, Type: rec.Type}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a CNAME carries the marker and is removed by its row", func(t *testing.T) {
		rec := provider.Record{Hostname: "alias." + domain, Type: provider.RecordTypeCNAME, Target: "lost." + domain}
		p := newProvider(t, "integration-a")
		inserted, err := p.CreateWithOutcome(ctx, rec)
		if err != nil || !inserted {
			t.Fatalf("CreateWithOutcome() = (%v, %v)", inserted, err)
		}
		restarted := newProvider(t, "integration-a")
		members, err := restarted.ListOwnedMembers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var ours provider.Record
		for _, m := range members {
			if m.Hostname == rec.Hostname {
				ours = m
			}
		}
		if ours.ProviderID == "" {
			t.Fatalf("owned = %v, want the CNAME", members)
		}
		if err := restarted.Delete(ctx, ours); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	})
}

// dropReplyTransport sends the request, waits for the reply, and then reports a
// timeout, as a client whose deadline expires after the server has acted does.
type dropReplyTransport struct{ base http.RoundTripper }

func (d *dropReplyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if req.Method == http.MethodPut {
		_ = resp.Body.Close()
		return nil, context.DeadlineExceeded
	}
	return resp, nil
}
