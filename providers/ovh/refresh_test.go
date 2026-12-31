package ovh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type refreshTestTransport func(*http.Request) (*http.Response, error)

func (transport refreshTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestRestartPublishesDeleteInterruptedBeforeRefresh(t *testing.T) {
	f := newZoneFixture(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	f.transport = refreshTestTransport(func(req *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(req)
		if req.Method == http.MethodDelete && err == nil {
			// The server removed the record. Stop this operation before any
			// subsequent request can publish the removal.
			stop()
		}
		return resp, err
	})
	p := f.providerWith("writer", f.dir)
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	if err := p.Create(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, record); !errors.Is(err, context.Canceled) {
		t.Fatalf("delete error = %v, want cancellation", err)
	}
	if f.zone.count() != 0 || f.zone.refreshes != 1 {
		t.Fatalf("records = %d, refreshes = %d, want deleted record with no refresh", f.zone.count(), f.zone.refreshes)
	}
	assertRefreshMarkers(t, f.dir, 1)

	f.transport = nil
	restarted := f.providerWith("writer", f.dir)
	if err := restarted.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := restarted.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.zone.refreshes != 2 || strings.Count(f.logs.String(), "published pending OVH zone changes") != 1 {
		t.Fatalf("refreshes = %d, want two with one successful retry logged", f.zone.refreshes)
	}
	assertRefreshMarkers(t, f.dir, 0)
}

func TestRefreshKeepsMarkerForChangeSentWhileItWasRunning(t *testing.T) {
	for _, mode := range []string{"memory", "disk"} {
		t.Run(mode, func(t *testing.T) {
			f := newZoneFixture(t)
			var refreshes atomic.Int32
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			firstRefreshSent := make(chan struct{})
			releaseFirst := make(chan struct{})
			f.transport = refreshTestTransport(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, "/refresh") {
					return http.DefaultTransport.RoundTrip(req)
				}
				switch refreshes.Add(1) {
				case 1:
					resp, err := http.DefaultTransport.RoundTrip(req)
					close(firstRefreshSent)
					select {
					case <-releaseFirst:
					case <-ctx.Done():
					}
					return resp, err
				case 2:
					return nil, errors.New("second refresh unavailable")
				default:
					return http.DefaultTransport.RoundTrip(req)
				}
			})
			var dir string
			if mode == "disk" {
				dir = f.dir
			}
			p := f.providerWith("writer", dir)
			first := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
			firstDone := make(chan error, 1)
			go func() { firstDone <- p.Create(ctx, first) }()
			select {
			case <-firstRefreshSent:
			case <-ctx.Done():
				t.Fatal("first refresh did not start")
			}
			second := provider.Record{Hostname: "new.example.com", Type: provider.RecordTypeA, Target: "192.0.2.20"}
			err := p.Create(ctx, second)
			close(releaseFirst)
			if firstErr := <-firstDone; firstErr != nil {
				t.Fatal(firstErr)
			}
			if err == nil || !strings.Contains(err.Error(), "second refresh unavailable") || f.zone.count() != 2 {
				t.Fatalf("second create error = %v, records = %d, want staged change and failed refresh", err, f.zone.count())
			}

			if dir != "" {
				assertRefreshMarkers(t, dir, 1)
				p = f.providerWith("writer", dir)
			}
			if err := p.RetryPendingPublishWithOutcome(ctx); err != nil {
				t.Fatal(err)
			}
			if count := refreshes.Load(); count != 3 {
				t.Fatalf("refresh attempts = %d, want 3", count)
			}
		})
	}
}

func TestSuccessfulTXTChangePublishesOnceAndClearsMarker(t *testing.T) {
	f := newZoneFixture(t)
	p := f.providerWith("writer", f.dir)
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "a claim"}
	if err := p.Create(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	assertRefreshMarkers(t, f.dir, 0)
	if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.zone.refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1", f.zone.refreshes)
	}
}

func TestTXTChangeIsNotSentWhenRefreshMarkerCannotBeSaved(t *testing.T) {
	f := newZoneFixture(t)
	p := f.providerWith("writer", f.dir)
	ledger, err := p.openLedger()
	if err != nil {
		t.Fatal(err)
	}
	path := strings.TrimSuffix(ledger.Path(), ".ids.json") + ".refresh"
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "a claim"}
	if err := p.Create(t.Context(), record); err == nil || !strings.Contains(err.Error(), "OVH change not sent") {
		t.Fatalf("create error = %v, want a marker error explaining that no change was sent", err)
	}
	if f.zone.count() != 0 || f.zone.refreshes != 0 {
		t.Fatalf("records = %d, refreshes = %d, want no mutations", f.zone.count(), f.zone.refreshes)
	}
}

func assertRefreshMarkers(t *testing.T, dir string, want int) {
	t.Helper()
	markers, err := filepath.Glob(filepath.Join(dir, "*.refresh"))
	if err != nil || len(markers) != want {
		t.Fatalf("found %d refresh markers, want %d (error %v)", len(markers), want, err)
	}
}

// The zone already holds the change when its publication is refused.
func TestRefusedRefreshDoesNotLookLikeARefusedChange(t *testing.T) {
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	next := record
	next.Target = "192.0.2.20"
	for name, change := range map[string]func(*provider.ProviderInstance) error{
		"delete": func(i *provider.ProviderInstance) error { return i.DeleteMember(t.Context(), record) },
		"update": func(i *provider.ProviderInstance) error { return i.UpdateRecord(t.Context(), record, next) },
	} {
		for _, withIDFile := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, ID file=%t", name, withIDFile), func(t *testing.T) {
				f := newZoneFixture(t)
				refused := false
				f.transport = refreshTestTransport(func(req *http.Request) (*http.Response, error) {
					if refused && strings.HasSuffix(req.URL.Path, "/refresh") {
						return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
					}
					return http.DefaultTransport.RoundTrip(req)
				})
				dir := ""
				if withIDFile {
					dir = f.dir
				}
				p := f.providerWith("writer", dir)
				if err := p.Create(t.Context(), record); err != nil {
					t.Fatal(err)
				}
				refused = true

				err := change(&provider.ProviderInstance{Provider: p})

				if sent, known := provider.WriteSent(err); err == nil || !sent || !known {
					t.Fatalf("%v: sent = %t, known = %t; want an unknown outcome", err, sent, known)
				}
			})
		}
	}
}

// Another writer removes a record between the list of IDs and the read of that
// record. The rest of the zone is still readable.
func TestListLeavesOutARecordRemovedMeanwhile(t *testing.T) {
	f := newZoneFixture(t)
	f.zone.seed(1, "gone", "A", "192.0.2.10")
	f.zone.seed(2, "app", "A", "192.0.2.20")
	f.transport = refreshTestTransport(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/record/1") {
			f.zone.remove(1)
		}
		return http.DefaultTransport.RoundTrip(req)
	})

	records, err := f.providerWith("writer", "").List(t.Context())

	if err != nil || len(records) != 1 || records[0].Hostname != "app.example.com" {
		t.Fatalf("List() = %+v, %v; want the record that is left", records, err)
	}
}
