package docker

import (
	"errors"
	"testing"

	"github.com/moby/moby/api/types/swarm"
)

func TestLegacyAutoSelectsOnlyThe3xWorkloadKinds(t *testing.T) {
	t.Run("manager services only", func(t *testing.T) {
		api := mixedManagerAPI()
		scope := assertDiscoveryInventory(t, api, map[string]discoveryWorkload{
			"service-id": {"demo_api", WorkloadTypeService, "service.example.test"},
		}, WithLegacyAuto(true))
		if !scope.DiscoversServices() || scope.DiscoversContainers() || scope.id() == "" {
			t.Fatalf("wrong startup scope: %+v", scope)
		}
		api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 3, "/services": 1})
	})
	t.Run("inactive standalone containers", func(t *testing.T) {
		api := mixedManagerAPI()
		api.info.Swarm = swarm.Info{LocalNodeState: swarm.LocalNodeStateInactive}
		scope := assertDiscoveryInventory(t, api, map[string]discoveryWorkload{
			"compose-id":        {"demo-web-1", WorkloadTypeContainer, "compose.example.test"},
			"task-container-id": {"demo_api.1.task-id", WorkloadTypeContainer, "task.example.test"},
		}, WithMode(ModeAuto), WithLegacyAuto(true))
		_, mixed := connectDiscoveryClient(t, api)
		if scope.DiscoversServices() || !scope.DiscoversContainers() || scope.id() == mixed.Scope().id() {
			t.Fatalf("compatibility and mixed authority must differ: %+v", scope)
		}
	})
	t.Run("active worker refuses startup", func(t *testing.T) {
		api := mixedManagerAPI()
		api.info.Swarm.ControlAvailable = false
		if _, err := api.connect(t.Context(), t, WithLegacyAuto(true)); !errors.Is(err, ErrNotManager) {
			t.Fatalf("startup error = %v; want worker rejection", err)
		}
		api.assertCalls(t, map[string]int{"/_ping": 1, "/info": 1})
	})
}
