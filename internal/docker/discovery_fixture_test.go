package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/api/types/system"
)

const discoveryAPIVersion = "1.52"

type discoveryAPI struct {
	info            system.Info
	infoReplies     map[int]any
	containers      []container.Summary
	services        []swarm.Service
	infoStatus      int
	containerStatus int
	serviceStatus   int
	containerBody   json.RawMessage
	serviceBody     json.RawMessage
	beforeReply     func(*http.Request, string)

	mu    sync.Mutex
	calls map[string]int
}

func mixedManagerAPI() *discoveryAPI {
	return &discoveryAPI{
		info: system.Info{
			ID: "manager-engine",
			Swarm: swarm.Info{
				LocalNodeState:   swarm.LocalNodeStateActive,
				ControlAvailable: true,
				NodeID:           "manager-node",
				Cluster:          &swarm.ClusterInfo{ID: "fixture-cluster"},
			},
		},
		containers: []container.Summary{
			{
				ID:    "compose-id",
				Names: []string{"/demo-web-1"},
				State: container.StateRunning,
				Labels: map[string]string{
					"com.docker.compose.project": "demo",
					"com.docker.compose.service": "web",
					"dnsweaver.hostname":         "compose.example.test",
				},
			},
			{
				ID:    "task-container-id",
				Names: []string{"/demo_api.1.task-id"},
				State: container.StateRunning,
				Labels: map[string]string{
					"com.docker.swarm.service.id":   "service-id",
					"com.docker.swarm.service.name": "demo_api",
					"com.docker.swarm.task.id":      "task-id",
					"dnsweaver.hostname":            "task.example.test",
				},
			},
		},
		services: []swarm.Service{{
			ID: "service-id",
			Spec: swarm.ServiceSpec{Annotations: swarm.Annotations{
				Name:   "demo_api",
				Labels: map[string]string{"dnsweaver.hostname": "service.example.test"},
			}},
		}},
	}
}

func (a *discoveryAPI) connect(ctx context.Context, t *testing.T, opts ...Option) (*Client, error) {
	t.Helper()
	a.calls = make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a.serve(t, w, req)
	}))
	t.Cleanup(server.Close)
	for _, key := range []string{"DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION"} {
		t.Setenv(key, "")
	}
	c, err := NewClient(ctx, append(opts, WithHost(server.URL))...)
	if err == nil {
		t.Cleanup(func() {
			if closeErr := c.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		})
	}
	return c, err
}

func (a *discoveryAPI) serve(t *testing.T, w http.ResponseWriter, req *http.Request) {
	endpoint := strings.TrimPrefix(req.URL.Path, "/v"+discoveryAPIVersion)
	a.mu.Lock()
	a.calls[endpoint]++
	call := a.calls[endpoint]
	a.mu.Unlock()
	if a.beforeReply != nil {
		a.beforeReply(req, endpoint)
	}

	if endpoint == "/_ping" && (req.Method == http.MethodHead || req.Method == http.MethodGet) {
		w.Header().Set("API-Version", discoveryAPIVersion)
		w.WriteHeader(http.StatusOK)
		return
	}
	if req.Method != http.MethodGet {
		t.Errorf("unexpected Docker API method %s for %s", req.Method, req.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch endpoint {
	case "/info":
		info, exists := a.infoReplies[call]
		if !exists {
			info = a.info
		}
		writeDiscoveryJSON(t, w, a.infoStatus, info)
	case "/containers/json":
		if a.containerBody != nil {
			writeDiscoveryJSON(t, w, a.containerStatus, a.containerBody)
			return
		}
		all := req.URL.Query().Get("all") == "1"
		summaries := make([]container.Summary, 0, len(a.containers))
		for _, summary := range a.containers {
			running := summary.State == container.StateRunning || summary.State == container.StatePaused || summary.State == container.StateRestarting
			if running || all {
				summaries = append(summaries, summary)
			}
		}
		writeDiscoveryJSON(t, w, a.containerStatus, summaries)
	case "/services":
		status := a.serviceStatus
		if status == 0 && !a.info.Swarm.ControlAvailable {
			status = http.StatusServiceUnavailable
		}
		if a.serviceBody != nil {
			writeDiscoveryJSON(t, w, status, a.serviceBody)
			return
		}
		writeDiscoveryJSON(t, w, status, a.services)
	default:
		a.serveInspect(t, w, endpoint)
	}
}

func (a *discoveryAPI) serveInspect(t *testing.T, w http.ResponseWriter, endpoint string) {
	if id, ok := strings.CutPrefix(endpoint, "/services/"); ok {
		for _, service := range a.services {
			if service.ID == id {
				writeDiscoveryJSON(t, w, http.StatusOK, service)
				return
			}
		}
	} else if id, ok := strings.CutPrefix(endpoint, "/containers/"); ok {
		for _, summary := range a.containers {
			if summary.ID+"/json" == id {
				writeDiscoveryJSON(t, w, http.StatusOK, container.InspectResponse{
					ID:     summary.ID,
					Config: &container.Config{Labels: summary.Labels},
				})
				return
			}
		}
	} else {
		t.Errorf("unexpected Docker API endpoint %s", endpoint)
	}
	writeDiscoveryJSON(t, w, http.StatusNotFound, nil)
}

func writeDiscoveryJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	if status != 0 {
		w.WriteHeader(status)
		if status >= http.StatusBadRequest {
			body = map[string]string{"message": http.StatusText(status)}
		}
	}
	if raw, ok := body.(json.RawMessage); ok {
		if _, err := w.Write(raw); err != nil {
			t.Error(err)
		}
		return
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Error(err)
	}
}
