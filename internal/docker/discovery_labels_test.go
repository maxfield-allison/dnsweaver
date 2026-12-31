package docker

import (
	"errors"
	"testing"

	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/api/types/system"
)

func TestIsSwarmTaskUsesDockerTaskMetadata(t *testing.T) {
	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"empty task marker", map[string]string{"com.docker.swarm.task": ""}, true},
		{"task ID", map[string]string{"com.docker.swarm.task.id": "task-id"}, true},
		{"service ID alone", map[string]string{"com.docker.swarm.service.id": "service-id"}, false},
		{"no labels", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSwarmTask(tc.labels); got != tc.want {
				t.Fatalf("IsSwarmTask() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestAutoLabelLookupUsesWorkloadTypeEvenWhenIDsMatch(t *testing.T) {
	api := mixedManagerAPI()
	api.services[0].ID = "compose-id"
	ctx, c := connectDiscoveryClient(t, api)
	for _, tc := range []struct {
		kind WorkloadType
		want string
	}{
		{WorkloadTypeContainer, "compose.example.test"},
		{WorkloadTypeService, "service.example.test"},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			labels, err := c.GetWorkloadLabelsByType(ctx, tc.kind, "compose-id")
			if err != nil || labels["dnsweaver.hostname"] != tc.want {
				t.Fatalf("labels = %v, error = %v; want hostname %q", labels, err, tc.want)
			}
		})
	}
	if labels, err := c.GetWorkloadLabels(ctx, "compose-id"); labels != nil || !errors.Is(err, ErrWorkloadTypeRequired) {
		t.Fatalf("ID-only lookup = %v, %v; want workload type required", labels, err)
	}
	api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 5, "/containers/compose-id/json": 1, "/services/compose-id": 1})
}

func TestAutoLookupExcludesTasksWhileExplicitStandaloneReturnsTheirLabels(t *testing.T) {
	for _, tc := range []struct {
		mode Mode
		want error
	}{
		{ModeAuto, ErrSwarmTaskContainer},
		{ModeStandalone, nil},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			api := mixedManagerAPI()
			ctx, c := connectDiscoveryClient(t, api, WithMode(tc.mode))
			labels, err := c.GetWorkloadLabelsByType(ctx, WorkloadTypeContainer, "task-container-id")
			if !errors.Is(err, tc.want) {
				t.Fatalf("label lookup error = %v; want %v", err, tc.want)
			}
			if tc.mode == ModeAuto && labels != nil || tc.mode == ModeStandalone && labels["dnsweaver.hostname"] != "task.example.test" {
				t.Fatalf("unexpected task labels in %s: %v", tc.mode, labels)
			}
		})
	}
}

func TestAutoLabelNotFoundRequiresStableScope(t *testing.T) {
	for _, changedScope := range []bool{false, true} {
		name := "stable"
		if changedScope {
			name = "changed"
		}
		t.Run(name, func(t *testing.T) {
			api := mixedManagerAPI()
			if changedScope {
				changed := api.info
				changed.ID = "replacement-engine"
				api.infoReplies = map[int]any{3: changed}
			}
			ctx, c := connectDiscoveryClient(t, api)
			labels, err := c.GetWorkloadLabelsByType(ctx, WorkloadTypeContainer, "removed-container")
			if labels != nil || err == nil || errors.Is(err, ErrWorkloadNotFound) == changedScope || errors.Is(err, ErrDiscoveryScopeChanged) != changedScope {
				t.Fatalf("lookup during %s scope = %v, %v", name, labels, err)
			}
			api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 3, "/containers/removed-container/json": 1})
		})
	}
}

func TestDockerScopeIDIsStableAndTracksIdentity(t *testing.T) {
	api := mixedManagerAPI()
	_, c := connectDiscoveryClient(t, api)
	id := NewWorkloadListerAdapter(c).DockerScopeID()
	const want = "v1-8726bf7b6d0fa34acdab0e79e8d549e9"
	if id != want {
		t.Fatalf("scope ID = %q, want stable v1 encoding %q", id, want)
	}
	_, same := connectDiscoveryClient(t, mixedManagerAPI(), WithMode(ModeAuto))
	if next := NewWorkloadListerAdapter(same).DockerScopeID(); next != id {
		t.Fatalf("same scope from a new connection = %q, want %q", next, id)
	}
	for _, tc := range []struct {
		name   string
		change func(*system.Info)
	}{
		{"daemon", func(info *system.Info) { info.ID = "other-daemon" }},
		{"role", func(info *system.Info) { info.Swarm.ControlAvailable = false }},
		{"node", func(info *system.Info) { info.Swarm.NodeID = "other-node" }},
		{"cluster", func(info *system.Info) { info.Swarm.Cluster = &swarm.ClusterInfo{ID: "other-cluster"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := mixedManagerAPI()
			tc.change(&api.info)
			_, other := connectDiscoveryClient(t, api)
			if changed := NewWorkloadListerAdapter(other).DockerScopeID(); changed == "" || changed == id {
				t.Fatalf("changed %s identity produced %q, original %q", tc.name, changed, id)
			}
		})
	}
	for _, mode := range []Mode{ModeStandalone, ModeSwarm} {
		t.Run(string(mode), func(t *testing.T) {
			_, explicit := connectDiscoveryClient(t, mixedManagerAPI(), WithMode(mode))
			if id := NewWorkloadListerAdapter(explicit).DockerScopeID(); id != "" {
				t.Fatalf("explicit %s scope ID = %q, want empty", mode, id)
			}
		})
	}
}
