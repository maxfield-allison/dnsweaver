package opnsense

import (
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The row is written and marked, but the resolver does not know it yet. Only a
// complete cycle's retry reloads it, and it does so until the firewall answers.
func TestAFailedReloadIsRetriedUntilItSucceeds(t *testing.T) {
	for name, fail := range map[string]http.HandlerFunc{
		"refused": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		},
		"unanswered": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
			defer cleanup()
			var failed atomic.Int32
			setReload := func(handler http.HandlerFunc) {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				delete(fake.override, fake.reconfigurePath())
				if handler != nil {
					fake.override[fake.reconfigurePath()] = handler
				}
			}
			setReload(func(w http.ResponseWriter, r *http.Request) { failed.Add(1); fail(w, r) })
			record := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"}

			inserted, err := p.CreateWithOutcome(t.Context(), record)
			if !inserted || !errors.Is(err, provider.ErrProviderUnavailable) || !p.PublishPending() {
				t.Fatalf("CreateWithOutcome() = %t, %v, pending %t; want an insertion that waits for its reload", inserted, err, p.PublishPending())
			}
			attempts := []int32{failed.Load()}
			if err := p.maybeReconfigure(t.Context()); !errors.Is(err, provider.ErrProviderUnavailable) {
				t.Errorf("another write's reload = %v; want it to wait for the retry", err)
			}
			if _, err := p.List(t.Context()); err != nil {
				t.Fatal(err)
			}
			attempts = append(attempts, failed.Load())
			if err := p.RetryPendingPublishWithOutcome(t.Context()); !errors.Is(err, provider.ErrProviderUnavailable) {
				t.Errorf("failed retry = %v, want ErrProviderUnavailable", err)
			}
			attempts = append(attempts, failed.Load())
			setReload(nil)
			for range 2 {
				if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
					t.Fatal(err)
				}
			}

			if want := []int32{1, 1, 2}; !slices.Equal(attempts, want) {
				t.Errorf("failed reloads after each step = %v, want %v", attempts, want)
			}
			if fake.reloadCount != 1 || p.PublishPending() {
				t.Errorf("reloads = %d, pending = %t; want one reload and nothing pending", fake.reloadCount, p.PublishPending())
			}
		})
	}
}

// A refusal the next attempt cannot change, such as a missing privilege, is
// returned and does not hold later writes.
func TestAReloadRefusedForGoodIsNotRetried(t *testing.T) {
	p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()
	fake.override[fake.reconfigurePath()] = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}

	_, err := p.CreateWithOutcome(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"})

	if !errors.Is(err, provider.ErrUnauthorized) || p.PublishPending() {
		t.Fatalf("err = %v, pending = %t; want ErrUnauthorized and nothing pending", err, p.PublishPending())
	}
}
