package reconciler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	proxmoxclient "github.com/maxfield-allison/dnsweaver/internal/proxmox"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	proxmoxsource "github.com/maxfield-allison/dnsweaver/sources/proxmox"
)

// A guest whose addresses cannot be read holds only its own names. Cleanup
// for everything else continues: a guest that actually left the inventory
// loses its records in the same cycle, and a guest never seen with an
// address gets no record at all.
func TestReconcile_UnreadableProxmoxGuestHoldsOnlyItsOwnNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var phase atomic.Int32
	server := newProxmoxHoldServer(t, &phase)
	client, err := proxmoxclient.NewClient(proxmoxclient.ClientConfig{
		BaseURL: server.URL, TokenID: "fixture@pve!dns", TokenSecret: "fixture",
		TLS: &httputil.TLSConfig{}, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	lister := proxmoxclient.NewWorkloadListerAdapter(client, proxmoxclient.AdapterConfig{}, quietLogger())
	r, backend := discoveryLifecycleReconciler(t, lister)
	reconcile := func() {
		t.Helper()
		if _, err := r.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}

	reconcile()
	guest := assertProxmoxLifecyclePair(ctx, t, backend, "guest.example.com")
	keep := assertProxmoxLifecyclePair(ctx, t, backend, "keep.example.com")
	assertProxmoxLifecyclePair(ctx, t, backend, "leaver.example.com")
	assertProxmoxLifecycleWrites(t, backend, 6, 0)

	// The guest's agent is disabled with no static address, a never-seen
	// agentless guest appears, and the leaver is gone.
	phase.Store(proxmoxHoldAgentGone)
	outage := checkHeldLogCycles(ctx, t, r, "guest.example.com", "all", "workload addresses unavailable; keeping existing records")
	if outage.DeletedCount() != 1 {
		t.Fatalf("first outage cycle recorded %d deletions, want one for the departed guest", outage.DeletedCount())
	}
	assertProxmoxLifecycleWrites(t, backend, 6, 2)
	remaining, err := backend.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]any{}, toAny(guest)...), toAny(keep)...)
	if got := toAny(remaining); !sameRecordSet(got, want) {
		t.Fatalf("after the outage DNS = %+v; want only the held guest's and keeper's records", remaining)
	}

	// A restarted process knows the held name only from its durable ownership TXT.
	r = discoveryLifecycleReconcilerWith(t, lister, backend)
	reconcile()
	assertProxmoxLifecycleWrites(t, backend, 6, 2)
	if got, err := backend.List(ctx); err != nil || !sameRecordSet(toAny(got), want) {
		t.Fatalf("an unreadable cycle after restart changed DNS: %+v, err=%v", got, err)
	}

	// When the agent answers again, the guest's records are already right.
	phase.Store(proxmoxHoldAgentBack)
	reconcile()
	assertProxmoxLifecycleWrites(t, backend, 6, 2)
	if got, err := backend.List(ctx); err != nil || !sameRecordSet(toAny(got), want) {
		t.Fatalf("recovery changed DNS: %+v, err=%v", got, err)
	}
}

// In guest-ip mode the record follows the guest's address. A guest that
// comes back on a new address after an outage gets its record moved, so the
// hold ends when the agent answers rather than pinning the old address.
func TestReconcile_HeldProxmoxGuestMovesToItsNewAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var phase atomic.Int32
	server := newProxmoxHoldServer(t, &phase)
	client, err := proxmoxclient.NewClient(proxmoxclient.ClientConfig{
		BaseURL: server.URL, TokenID: "fixture@pve!dns", TokenSecret: "fixture",
		TLS: &httputil.TLSConfig{}, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	lister := proxmoxclient.NewWorkloadListerAdapter(client, proxmoxclient.AdapterConfig{}, quietLogger())
	backend := newTestMockProvider("dns")
	r := discoveryLifecycleReconcilerMode(t, lister, backend, proxmoxsource.TargetModeGuestIP)
	guestA := func() []string {
		t.Helper()
		records, err := backend.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var targets []string
		for _, record := range records {
			if record.Hostname == "guest.example.com" && record.Type == provider.RecordTypeA {
				targets = append(targets, record.Target)
			}
		}
		return targets
	}
	for _, step := range []struct {
		phase int32
		want  string
	}{
		{0, "10.0.0.5"},
		{proxmoxHoldAgentGone, "10.0.0.5"},
		{proxmoxHoldAgentMoved, "10.0.0.6"},
	} {
		phase.Store(step.phase)
		if _, err := r.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if got := guestA(); len(got) != 1 || got[0] != step.want {
			t.Fatalf("phase %d: guest A targets = %v; want [%s]", step.phase, got, step.want)
		}
	}
}

const (
	proxmoxHoldAgentGone = iota + 1
	proxmoxHoldAgentBack
	proxmoxHoldAgentMoved
)

func newProxmoxHoldServer(t *testing.T, phase *atomic.Int32) *httptest.Server {
	t.Helper()
	const (
		guest     = `{"vmid":101,"name":"guest","node":"node","type":"qemu","status":"running"}`
		keep      = `{"vmid":102,"name":"keep","node":"node","type":"qemu","status":"running"}`
		leaver    = `{"vmid":103,"name":"leaver","node":"node","type":"qemu","status":"running"}`
		appliance = `{"vmid":104,"name":"appliance","node":"node","type":"qemu","status":"running"}`
		networks  = `{"data":{"result":[{"name":"eth0","ip-addresses":[{"ip-address":"10.0.0.5","ip-address-type":"ipv4"}]}]}}`
		moved     = `{"data":{"result":[{"name":"eth0","ip-addresses":[{"ip-address":"10.0.0.6","ip-address-type":"ipv4"}]}]}}`
		noAgent   = `{"data":null,"message":"No QEMU guest agent configured\n"}`
		dhcpOnly  = `{"data":{"ipconfig0":"ip=dhcp"}}`
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stage := phase.Load()
		gone := stage == proxmoxHoldAgentGone
		status, body := http.StatusOK, networks
		switch req.URL.Path {
		case "/api2/json/cluster/resources":
			body = `{"data":[` + guest + `,` + keep + `,` + leaver + `]}`
			if stage != 0 {
				body = `{"data":[` + guest + `,` + keep + `,` + appliance + `]}`
			}
		case "/api2/json/nodes/node/qemu/101/agent/network-get-interfaces":
			switch {
			case gone:
				status, body = http.StatusInternalServerError, noAgent
			case stage == proxmoxHoldAgentMoved:
				body = moved
			}
		case "/api2/json/nodes/node/qemu/104/agent/network-get-interfaces":
			status, body = http.StatusInternalServerError, noAgent
		case "/api2/json/nodes/node/qemu/101/config", "/api2/json/nodes/node/qemu/104/config":
			body = dhcpOnly
		case "/api2/json/nodes/node/qemu/102/agent/network-get-interfaces",
			"/api2/json/nodes/node/qemu/103/agent/network-get-interfaces":
		default:
			t.Errorf("unexpected Proxmox request: %s", req.URL.Path)
			status, body = http.StatusNotFound, `{"data":null}`
		}
		w.WriteHeader(status)
		if _, err := fmt.Fprint(w, body); err != nil {
			t.Errorf("write Proxmox fixture response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func toAny[T any](in []T) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// sameRecordSet compares two record lists without regard to order.
func sameRecordSet(got, want []any) bool {
	if len(got) != len(want) {
		return false
	}
	used := make([]bool, len(want))
	for _, g := range got {
		found := false
		for i, w := range want {
			if !used[i] && reflect.DeepEqual(g, w) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// A held name is fenced on every backend even when no current route matches
// it, so a route that changed or stopped matching cannot retire or repair the
// guest's records on the backend that published them.
func TestCompileHoldsNameOnEveryBackendWithoutARoute(t *testing.T) {
	r, _ := discoveryLifecycleReconciler(t, nil)
	claim := &source.Hostname{Name: "guest.elsewhere.test", Source: "proxmox", Held: true}

	compiled := r.compileDesiredRecordSets([]*source.Hostname{claim})

	if len(compiled.Sets) != 0 {
		t.Fatalf("held claim compiled %d sets; want none", len(compiled.Sets))
	}
	instances := r.providers.All()
	if len(instances) == 0 {
		t.Fatal("fixture has no provider")
	}
	for _, instance := range instances {
		if _, held := compiled.RejectedNames[replacementKey{instance.Identity, "guest.elsewhere.test"}]; !held {
			t.Fatalf("held name is not fenced on unrouted backend %s", instance.Name())
		}
	}
	for _, skip := range compiled.Skipped {
		if skip.Error == errNoMatchingProvider {
			t.Fatalf("held claim reported as unrouted instead of held: %+v", skip)
		}
	}
}
