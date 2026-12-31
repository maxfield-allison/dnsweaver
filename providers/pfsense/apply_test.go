package pfsense

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func (f *fakePfrest) setApplyStatus(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyStatus = status
}

// pfrest refuses a burst of reloads with 503. The row is already written and
// carries the marker, so the write is reported as inserted, with an error that
// says the provider is unavailable.
func TestCreateThatMeetsARefusedReloadReportsInsertedAndUnavailable(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.setApplyStatus(http.StatusServiceUnavailable)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	inserted, err := p.CreateWithOutcome(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if !inserted {
		t.Error("inserted = false, want true: the row is in the configuration")
	}
	if !errors.Is(err, provider.ErrProviderUnavailable) || !strings.Contains(err.Error(), "created but apply failed") {
		t.Fatalf("err = %v, want an unavailable error that says the apply failed", err)
	}
	owned, listErr := p.ListOwnedMembers(t.Context())
	if listErr != nil || len(owned) != 1 || owned[0].Hostname != "web.example.com" {
		t.Fatalf("owned = %+v, %v, want the new row listed as ours", owned, listErr)
	}
}

func TestDeleteThatMeetsARefusedReloadReportsTheRowGone(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.setApplyStatus(http.StatusServiceUnavailable)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	err := p.Delete(t.Context(), recordA("web.example.com", "10.0.0.1"))

	if !errors.Is(err, provider.ErrProviderUnavailable) || !strings.Contains(err.Error(), "deleted but apply failed") {
		t.Fatalf("err = %v, want an unavailable error that says the apply failed", err)
	}
	if len(hostsLeft(fake)) != 0 {
		t.Error("the row is still in the configuration")
	}
}

// A reload that is answered with "not found" says nothing about the row.
func TestAReloadThatIsNotFoundIsNotAMissingRecord(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.setApplyStatus(http.StatusNotFound)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	record := recordA("web.example.com", "10.0.0.1")

	created := p.Create(t.Context(), record)
	deleted := p.Delete(t.Context(), record)

	for _, err := range []error{created, deleted} {
		if sent, known := provider.WriteSent(err); !sent || !known || errors.Is(err, provider.ErrNotFound) {
			t.Errorf("err = %v; want an unknown outcome, not a record that was already gone", err)
		}
	}
}

func TestRefusedReloadWaitsForExplicitRetryUntilItSucceeds(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.setApplyStatus(http.StatusServiceUnavailable)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	if _, err := p.CreateWithOutcome(t.Context(), recordA("web.example.com", "10.0.0.1")); err == nil {
		t.Fatal("Create did not meet the refusal")
	}
	attempts := []int{fake.applies()}
	if !p.PublishPending() {
		t.Fatal("failed apply was not retained")
	}
	if err := p.maybeApply(t.Context()); !errors.Is(err, provider.ErrProviderUnavailable) || fake.applies() != attempts[0] {
		t.Fatal("another write retried the pending reload before a complete cycle")
	}

	for range 2 {
		records, err := p.List(t.Context())
		if err != nil || len(records) != 1 {
			t.Fatalf("List = %+v, %v, want the row and no error", records, err)
		}
		if fake.applies() != attempts[len(attempts)-1] {
			t.Fatal("inventory triggered a resolver reload")
		}
		if err := p.RetryPendingPublishWithOutcome(t.Context()); !errors.Is(err, provider.ErrProviderUnavailable) {
			t.Fatalf("refused retry = %v, want ErrProviderUnavailable", err)
		}
		attempts = append(attempts, fake.applies())
	}
	fake.setApplyStatus(0)
	for range 2 {
		if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := p.List(t.Context()); err != nil {
			t.Fatalf("List: %v", err)
		}
		attempts = append(attempts, fake.applies())
	}

	if want := []int{1, 2, 3, 4, 4}; !slices.Equal(attempts, want) {
		t.Fatalf("apply calls after each step = %v, want %v", attempts, want)
	}
}

// A refusal the next attempt cannot change, such as a bad key, is returned and
// not remembered.
func TestAnApplyRefusedForGoodIsNotRetried(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.setApplyStatus(http.StatusUnauthorized)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	_, err := p.CreateWithOutcome(t.Context(), recordA("web.example.com", "10.0.0.1"))
	_, listErr := p.List(t.Context())
	retryErr := p.RetryPendingPublishWithOutcome(t.Context())

	if !errors.Is(err, provider.ErrUnauthorized) || listErr != nil || retryErr != nil {
		t.Fatalf("Create = %v, List = %v, retry = %v, want ErrUnauthorized, a clean listing and nothing to retry", err, listErr, retryErr)
	}
	if fake.applies() != 1 {
		t.Errorf("applies = %d, want only the one the write made", fake.applies())
	}
}

func TestNeverModeRemembersNoReload(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.setApplyStatus(http.StatusServiceUnavailable)
	p, _ := newTestProvider(t, fake, EngineUnbound, ReconfigureModeNever)

	if err := p.Create(t.Context(), recordA("web.example.com", "10.0.0.1")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := p.List(t.Context()); err != nil {
		t.Fatalf("List: %v", err)
	}

	if fake.applies() != 0 {
		t.Errorf("applies = %d, want none in never mode", fake.applies())
	}
}
