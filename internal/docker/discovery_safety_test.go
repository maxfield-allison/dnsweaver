package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/api/types/system"
)

func TestAutoRejectsUnusableDaemonInfo(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*discoveryAPI)
		text   string
		want   error
	}{
		{"forbidden", func(a *discoveryAPI) { a.infoStatus = http.StatusForbidden }, "allow /info, or select explicit standalone", nil},
		{"invalid JSON", func(a *discoveryAPI) { a.infoReplies = map[int]any{1: json.RawMessage(`{"ID":`)} }, "invalid response", nil},
		{"partial info", func(a *discoveryAPI) { a.infoStatus = http.StatusPartialContent }, "partial content from Docker API", errPartialDockerResponse},
		{"missing daemon ID", func(a *discoveryAPI) { a.info.ID = "" }, "missing the daemon ID", ErrInvalidDiscoveryScope},
		{"missing swarm state", func(a *discoveryAPI) { a.info.Swarm = swarm.Info{} }, "unknown or missing Swarm state", ErrInvalidDiscoveryScope},
		{"pending", func(a *discoveryAPI) { a.info.Swarm.LocalNodeState = swarm.LocalNodeStatePending }, "Swarm state is pending", ErrInvalidDiscoveryScope},
		{"error", func(a *discoveryAPI) { a.info.Swarm.LocalNodeState = swarm.LocalNodeStateError }, "Swarm state is error", ErrInvalidDiscoveryScope},
		{"locked", func(a *discoveryAPI) { a.info.Swarm.LocalNodeState = swarm.LocalNodeStateLocked }, "Swarm state is locked", ErrInvalidDiscoveryScope},
		{"unknown", func(a *discoveryAPI) { a.info.Swarm.LocalNodeState = "unknown" }, "unknown or missing Swarm state", ErrInvalidDiscoveryScope},
		{"inactive with membership", func(a *discoveryAPI) { a.info.Swarm.LocalNodeState = swarm.LocalNodeStateInactive }, "inactive Swarm reports active membership", ErrInvalidDiscoveryScope},
		{"missing node ID", func(a *discoveryAPI) { a.info.Swarm.NodeID = "" }, "missing the node ID", ErrInvalidDiscoveryScope},
		{"missing manager cluster", func(a *discoveryAPI) { a.info.Swarm.Cluster = nil }, "missing the cluster ID", ErrInvalidDiscoveryScope},
		{"empty cluster ID", func(a *discoveryAPI) { a.info.Swarm.Cluster.ID = "" }, "cluster without an ID", ErrInvalidDiscoveryScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := mixedManagerAPI()
			tc.change(api)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c, err := api.connect(ctx, t)
			if c != nil || err == nil || !strings.Contains(err.Error(), tc.text) || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("client initialized = %t, error = %v, want failure containing %q", c != nil, err, tc.text)
			}
			api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 1})
		})
	}
}

func TestAutoInventoryDiscardsChangedScopeAndRecoversOriginalScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		read   int
		change func(*system.Info)
		want   error
	}{
		{"role lost before enumeration", 2, func(info *system.Info) { info.Swarm.ControlAvailable = false }, ErrDiscoveryScopeChanged},
		{"daemon replaced during enumeration", 3, func(info *system.Info) { info.ID = "replacement-engine" }, ErrDiscoveryScopeChanged},
		{"role lost during enumeration", 3, func(info *system.Info) { info.Swarm.ControlAvailable = false }, ErrDiscoveryScopeChanged},
		{"swarm rejoined during enumeration", 3, func(info *system.Info) { info.Swarm.NodeID = "rejoined-node" }, ErrDiscoveryScopeChanged},
		{"cluster replaced during enumeration", 3, func(info *system.Info) { info.Swarm.Cluster = &swarm.ClusterInfo{ID: "other-cluster"} }, ErrDiscoveryScopeChanged},
		{"daemon identity missing after enumeration", 3, func(info *system.Info) { info.ID = "" }, ErrInvalidDiscoveryScope},
		{"cluster identity missing after enumeration", 3, func(info *system.Info) { info.Swarm.Cluster = nil }, ErrInvalidDiscoveryScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := mixedManagerAPI()
			changed := api.info
			tc.change(&changed)
			api.infoReplies = map[int]any{tc.read: changed}
			ctx, c := connectDiscoveryClient(t, api)

			lister := NewWorkloadListerAdapter(c)
			workloads, err := lister.ListWorkloads(ctx)
			if workloads != nil || !errors.Is(err, tc.want) {
				t.Fatalf("changed scope: ListWorkloads() = %v, %v; want nil inventory and %v", workloads, err, tc.want)
			}
			calls := map[string]int{"/_ping": 1, "/info": tc.read}
			if tc.read == 3 {
				calls["/containers/json"], calls["/services"] = 1, 1
			}
			api.assertCalls(t, calls)

			workloads, err = lister.ListWorkloads(ctx)
			if err != nil || len(workloads) != 2 || lister.Scope().ClusterID != "fixture-cluster" {
				t.Fatalf("recovered scope: inventory size = %d, scope = %+v, error = %v", len(workloads), lister.Scope(), err)
			}
		})
	}
}

func TestAutoInventoryRejectsFailedOrIncompleteListings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*discoveryAPI)
		text   string
	}{
		{"containers forbidden", func(a *discoveryAPI) { a.containerStatus = http.StatusForbidden }, "listing containers: forbidden"},
		{"services forbidden", func(a *discoveryAPI) { a.serviceStatus = http.StatusForbidden }, "listing services: forbidden"},
		{"partial containers", func(a *discoveryAPI) { a.containerStatus = http.StatusPartialContent }, "listing containers: partial content from Docker API"},
		{"null containers", func(a *discoveryAPI) { a.containerBody = json.RawMessage(`null`) }, "listing containers: expected an array"},
		{"truncated services", func(a *discoveryAPI) { a.serviceBody = json.RawMessage(`[{"ID":`) }, "listing services: failed request or invalid response"},
		{"null services", func(a *discoveryAPI) { a.services = nil }, "listing services: expected an array"},
		{"missing container name", func(a *discoveryAPI) { a.containers[1].Names = nil }, "invalid Docker container listing"},
		{"duplicate container ID", func(a *discoveryAPI) { a.containers[1].ID = a.containers[0].ID }, "duplicate ID"},
		{"missing service ID", func(a *discoveryAPI) { a.services[0].ID = "" }, "invalid Docker service listing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := mixedManagerAPI()
			tc.change(api)
			ctx, c := connectDiscoveryClient(t, api)
			workloads, err := NewWorkloadListerAdapter(c).ListWorkloads(ctx)
			if workloads != nil || err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("ListWorkloads() = %v, %v; want nil inventory and failure containing %q", workloads, err, tc.text)
			}
		})
	}
}

func TestAutoAcceptsCompleteEmptyInventory(t *testing.T) {
	api := mixedManagerAPI()
	api.containers = []container.Summary{}
	api.services = []swarm.Service{}
	ctx, c := connectDiscoveryClient(t, api)
	workloads, err := c.ListWorkloads(ctx)
	if err != nil || workloads == nil || len(workloads) != 0 {
		t.Fatalf("ListWorkloads() = %#v, %v; want successful empty inventory", workloads, err)
	}
	api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 3, "/containers/json": 1, "/services": 1})
}

func TestAutoInventoryCancellationDiscardsListedContainers(t *testing.T) {
	api := mixedManagerAPI()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	api.beforeReply = func(_ *http.Request, endpoint string) {
		if endpoint == "/services" {
			cancel()
		}
	}
	_, c := connectDiscoveryClient(t, api)
	workloads, err := c.ListWorkloads(ctx)
	if workloads != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("ListWorkloads() = %v, %v; want nil inventory and cancellation", workloads, err)
	}
	api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 2, "/containers/json": 1, "/services": 1})
}

func connectDiscoveryClient(t *testing.T, api *discoveryAPI, opts ...Option) (context.Context, *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	c, err := api.connect(ctx, t, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, c
}
