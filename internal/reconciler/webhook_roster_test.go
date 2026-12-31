package reconciler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

type webhookOwnershipHook struct {
	*webhook.Provider
	beforeSnapshot func()
}

func (p webhookOwnershipHook) MoveOwnershipProof(context.Context, func(string) bool, bool) (provider.OwnershipProofMove, error) {
	if p.beforeSnapshot != nil {
		p.beforeSnapshot()
	}
	return provider.OwnershipProofMove{}, nil
}

func TestWebhookLateProtocol1SiblingRetainsWithdrawnMembers(t *testing.T) {
	var declaresV2 atomic.Bool
	var writes atomic.Int32
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !declaresV2.Load() {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodGet {
			writes.Add(1)
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)

	declaresV2.Store(true)
	first := startWebhook(t, receiver.URL)
	declaresV2.Store(false)
	late := startNamedWebhook(t, "late", receiver.URL)

	var keep []provider.Record
	for _, host := range []string{"a.example.com", "b.example.com"} {
		member := ownedA(host, "192.0.2.10")
		keep = append(keep, member, provider.MemberOwnershipRecord(host, member.TTL, "test-instance", member, nil))
	}
	for _, row := range keep {
		if err := late.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	firstWithHook := &webhookOwnershipHook{Provider: first}
	h := newOwnedHarness(t, firstWithHook)
	lateConfig := provider.ProviderInstanceConfig{
		Name: late.Name(), TypeName: "mock", RecordType: provider.RecordTypeA,
		Target: "192.0.2.10", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
	}
	h.providers.RegisterFactory(lateConfig.TypeName, func(provider.FactoryConfig) (provider.Provider, error) {
		return nil, errors.New("receiver temporarily unavailable")
	})
	manager := provider.NewManager(h.providers, provider.WithManagerLogger(quietLogger()))
	if err := manager.InitializeProvider(lateConfig); err != nil {
		t.Fatal(err)
	}
	if missing := h.providers.UnstartedSiblings()[first.Name()]; missing != late.Name() {
		t.Fatalf("pending sibling = %q, want %q", missing, late.Name())
	}
	// Publish between the protocol hold calculation and the record snapshot.
	firstWithHook.beforeSnapshot = func() {
		h.providers.RegisterFactory(lateConfig.TypeName, func(provider.FactoryConfig) (provider.Provider, error) {
			return late, nil
		})
		if err := h.providers.CreateInstance(lateConfig); err != nil {
			t.Fatal(err)
		}
	}

	before := writes.Load()
	result := h.reconcile(h.restart())

	if _, published := h.providers.Get(late.Name()); !published {
		t.Fatal("the protocol 1 sibling was not published")
	}
	if made := writes.Load() - before; made != 0 || result.HasErrors() {
		t.Fatalf("reconcile sent %d writes, want none (actions %+v)", made, result.Actions)
	}
	left, err := first.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range keep {
		if !recordMemberPresent(left, row) {
			t.Fatalf("physical inventory = %v, missing %v", left, row)
		}
	}
}

type unreadyWebhookPeer struct {
	*webhook.Provider
}

func (unreadyWebhookPeer) Ping(context.Context) error {
	return errors.New("receiver temporarily unavailable")
}

func TestWebhookPendingSiblingHoldsOwnershipMigration(t *testing.T) {
	for _, tt := range []struct {
		name             string
		migrationPending bool
		wantCreated      int
	}{
		{name: "existing layout permits additions", wantCreated: 1},
		{name: "layout transition holds writes", migrationPending: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var writes atomic.Int32
			handler := example.NewHandlerV2("", "")
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					writes.Add(1)
				}
				handler.ServeHTTP(w, req)
			}))
			t.Cleanup(receiver.Close)
			first := startWebhook(t, receiver.URL)
			late := startNamedWebhook(t, "late", receiver.URL)

			address := ownedA("old.example.com", "192.0.2.10")
			marker := provider.MemberOwnershipRecord(address.Hostname, address.TTL, "test-instance", address, nil)
			if tt.migrationPending {
				for _, row := range []provider.Record{address, marker} {
					if err := first.Create(t.Context(), row); err != nil {
						t.Fatal(err)
					}
				}
			}
			compact, err := provider.NewCompactOwnershipProvider(first, "test-instance", "example.com", quietLogger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			h := newOwnedHarness(t, compact, hintedA("new.example.com", "192.0.2.11"))
			h.providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) {
				return unreadyWebhookPeer{late}, nil
			})
			manager := provider.NewManager(h.providers, provider.WithManagerLogger(quietLogger()))
			if err := manager.InitializeProvider(provider.ProviderInstanceConfig{
				Name: late.Name(), TypeName: "mock", RecordType: provider.RecordTypeA,
				Target: "192.0.2.10", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
			}); err != nil {
				t.Fatal(err)
			}
			if missing := h.providers.UnstartedSiblings()[first.Name()]; missing != late.Name() {
				t.Fatalf("pending sibling = %q, want %q", missing, late.Name())
			}

			before := writes.Load()
			result := h.reconcile(h.restart())

			if result.CreatedCount() != tt.wantCreated || result.HasErrors() {
				t.Fatalf("reconcile created %d records, want %d (actions %+v)", result.CreatedCount(), tt.wantCreated, result.Actions)
			}
			if !tt.migrationPending {
				return
			}
			if made := writes.Load() - before; made != 0 {
				t.Fatalf("reconcile sent %d writes during a pending migration, want none", made)
			}
			left, err := first.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !recordMemberPresent(left, address) || !recordMemberPresent(left, marker) {
				t.Fatalf("physical inventory = %v, want the answer and original marker", left)
			}
		})
	}
}
