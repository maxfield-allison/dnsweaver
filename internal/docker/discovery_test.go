package docker

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/swarm"
)

type discoveryWorkload struct {
	name     string
	kind     WorkloadType
	hostname string
}

func TestExplicitDockerDiscoveryOnManager(t *testing.T) {
	for _, tc := range []struct {
		mode  Mode
		want  map[string]discoveryWorkload
		calls map[string]int
	}{
		{
			mode: ModeStandalone,
			want: map[string]discoveryWorkload{
				"compose-id":        {"demo-web-1", WorkloadTypeContainer, "compose.example.test"},
				"task-container-id": {"demo_api.1.task-id", WorkloadTypeContainer, "task.example.test"},
			},
			calls: map[string]int{"/_ping": 1, "/containers/json": 1},
		},
		{
			mode: ModeSwarm,
			want: map[string]discoveryWorkload{
				"service-id": {"demo_api", WorkloadTypeService, "service.example.test"},
			},
			calls: map[string]int{"/_ping": 1, "/info": 1, "/services": 1},
		},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			api := mixedManagerAPI()
			if tc.mode == ModeStandalone {
				api.infoStatus = http.StatusForbidden
				api.serviceStatus = http.StatusForbidden
			}
			assertDiscoveryInventory(t, api, tc.want, WithMode(tc.mode))
			api.assertCalls(t, tc.calls)
		})
	}
}

func TestExplicitSwarmRequiresManager(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state swarm.LocalNodeState
		want  error
	}{
		{"active worker", swarm.LocalNodeStateActive, ErrNotManager},
		{"inactive daemon", swarm.LocalNodeStateInactive, ErrSwarmNotActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := mixedManagerAPI()
			api.info.Swarm = swarm.Info{LocalNodeState: tc.state}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := api.connect(ctx, t, WithMode(ModeSwarm)); !errors.Is(err, tc.want) {
				t.Fatalf("swarm initialization error = %v, want %v", err, tc.want)
			}
			api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 1})
		})
	}
}

func TestAutoDockerDiscoversWorkloadKindsByRole(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode []Option
	}{
		{name: "default"},
		{name: "explicit auto", mode: []Option{WithMode(ModeAuto)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, role := range []SwarmRole{SwarmManager, SwarmWorker, SwarmInactive} {
				t.Run(string(role), func(t *testing.T) {
					api := mixedManagerAPI()
					want := map[string]discoveryWorkload{
						"compose-id": {"demo-web-1", WorkloadTypeContainer, "compose.example.test"},
					}
					calls := map[string]int{"/_ping": 1, "/info": 3, "/containers/json": 1}
					wantScope := DiscoveryScope{ConfiguredMode: ModeAuto, Role: role, DaemonID: "manager-engine"}
					switch role {
					case SwarmManager:
						want["service-id"] = discoveryWorkload{"demo_api", WorkloadTypeService, "service.example.test"}
						calls["/services"] = 1
						wantScope.NodeID, wantScope.ClusterID = "manager-node", "fixture-cluster"
					case SwarmWorker:
						api.info.ID = "worker-engine"
						api.info.Swarm = swarm.Info{LocalNodeState: swarm.LocalNodeStateActive, NodeID: "worker-node"}
						wantScope.DaemonID, wantScope.NodeID = "worker-engine", "worker-node"
					case SwarmInactive:
						api.info.ID = "standalone-engine"
						api.info.Swarm = swarm.Info{LocalNodeState: swarm.LocalNodeStateInactive}
						api.containers = api.containers[:1]
						wantScope.DaemonID = "standalone-engine"
					}
					scope := assertDiscoveryInventory(t, api, want, tc.mode...)
					if scope != wantScope || !scope.DiscoversContainers() || scope.DiscoversServices() != (role == SwarmManager) {
						t.Fatalf("discovery scope = %+v, want %+v", scope, wantScope)
					}
					api.assertCalls(t, calls)
				})
			}
		})
	}
}

func TestDockerFailedServiceListReturnsNoInventory(t *testing.T) {
	for _, mode := range []Mode{ModeAuto, ModeSwarm} {
		t.Run(string(mode), func(t *testing.T) {
			api := mixedManagerAPI()
			api.serviceStatus = http.StatusServiceUnavailable
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c, err := api.connect(ctx, t, WithMode(mode))
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.ListWorkloads(ctx)
			if err == nil || !strings.Contains(err.Error(), "listing services") || !strings.Contains(err.Error(), "Service Unavailable") {
				t.Fatalf("ListWorkloads error = %v, want service list failure", err)
			}
			if got != nil {
				t.Fatalf("ListWorkloads returned an inventory on error: %+v", got)
			}
			t.Log("workloads returned: 0 (enumeration failed)")
			if mode == ModeSwarm {
				api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 1, "/services": 1})
			} else {
				api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 2, "/containers/json": 1, "/services": 1})
			}
		})
	}
}

func TestStandaloneDiscoveryKeepsStoppedContainerWhenCleanupDisabled(t *testing.T) {
	api := mixedManagerAPI()
	api.containers = api.containers[:1]
	api.containers[0].State = container.StateExited
	assertDiscoveryInventory(t, api, map[string]discoveryWorkload{
		"compose-id": {"demo-web-1", WorkloadTypeContainer, "compose.example.test"},
	}, WithMode(ModeStandalone), WithCleanupOnStop(false))
	api.assertCalls(t, map[string]int{"/_ping": 1, "/containers/json": 1})
}

func assertDiscoveryInventory(t *testing.T, api *discoveryAPI, want map[string]discoveryWorkload, opts ...Option) DiscoveryScope {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := api.connect(ctx, t, opts...)
	if err != nil {
		t.Fatal(err)
	}
	workloads, err := c.ListWorkloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]discoveryWorkload, len(workloads))
	for _, w := range workloads {
		got[w.ID] = discoveryWorkload{w.Name, w.Type, w.Labels["dnsweaver.hostname"]}
	}
	if len(workloads) != len(want) || !maps.Equal(got, want) {
		t.Fatalf("ListWorkloads returned %d workloads %+v, want %d %+v", len(workloads), got, len(want), want)
	}
	t.Logf("workloads returned: %d (%+v)", len(workloads), got)
	return NewWorkloadListerAdapter(c).Scope()
}

func (a *discoveryAPI) assertCalls(t *testing.T, want map[string]int) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !maps.Equal(a.calls, want) {
		t.Errorf("Docker API calls = %v, want %v", a.calls, want)
	}
	t.Logf("Docker API calls: %v", a.calls)
}
