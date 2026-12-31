package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/maxfield-allison/dnsweaver/internal/docker"
)

func TestClosedStreamsReturnEOF(t *testing.T) {
	messages := make(chan events.Message)
	close(messages)
	errs := make(chan error)
	close(errs)
	for _, stream := range []client.EventsResult{{Messages: messages}, {Err: errs}} {
		w := New(nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := w.consume(ctx, docker.DiscoveryScope{ConfiguredMode: docker.ModeStandalone}, stream)
		cancel()
		if !errors.Is(err, io.EOF) {
			t.Fatalf("closed stream: %v", err)
		}
	}
}

// Exercise the real Moby subscription handshake. The second stream carries
// no events. Only a post-subscription rescan can see the missed workload.
func TestReconnectWithoutPolling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var connections atomic.Int32
	disconnect := make(chan struct{})
	send := make(chan events.Message)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(req.URL.Path, "/_ping"):
			w.Header().Set("API-Version", "1.52")
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(req.URL.Path, "/info"):
			_, _ = io.WriteString(w, `{"ID":"daemon","Swarm":{"NodeID":"node","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"cluster"}}}`)
		case strings.HasSuffix(req.URL.Path, "/containers/json"):
			if connections.Load() < 2 {
				_, _ = io.WriteString(w, "[]")
				return
			}
			_, _ = io.WriteString(w, `[{"Id":"local","Names":["/app"],"State":"running","Labels":{}}]`)
		case strings.HasSuffix(req.URL.Path, "/services"):
			_, _ = io.WriteString(w, "[]")
		case strings.HasSuffix(req.URL.Path, "/events"):
			var filters client.Filters
			if err := json.Unmarshal([]byte(req.URL.Query().Get("filters")), &filters); err != nil || !slices.Equal(filterValues(filters, "type"), []string{"container", "service"}) {
				t.Errorf("filters=%v err=%v", filters, err)
			}
			n := connections.Add(1)
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			if n > 1 {
				select {
				case <-req.Context().Done():
				case <-ctx.Done():
				}
				return
			}
			for {
				select {
				case <-disconnect:
					return
				case <-ctx.Done():
					return
				case <-req.Context().Done():
					return
				case event := <-send:
					if err := json.NewEncoder(w).Encode(event); err != nil {
						return
					}
					if err := http.NewResponseController(w).Flush(); err != nil {
						return
					}
				}
			}
		default:
			t.Errorf("unexpected API %s", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	for _, key := range []string{"DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION"} {
		t.Setenv(key, "")
	}
	c, err := docker.NewClient(ctx, docker.WithHost(server.URL), docker.WithMode(docker.ModeAuto), docker.WithConnectTimeout(0))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	scans := make(chan int, 8)
	w := New(c, func() {
		workloads, err := c.ListWorkloads(ctx)
		if err != nil && ctx.Err() == nil {
			t.Errorf("scan: %v", err)
		}
		select {
		case scans <- len(workloads):
		case <-ctx.Done():
		}
	}, WithConfig(Config{DebounceInterval: time.Millisecond, ReconnectInterval: 5 * time.Millisecond}))
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	check := func(want int) {
		t.Helper()
		select {
		case got := <-scans:
			if got != want {
				t.Fatalf("inventory %d, want %d", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("missing scan on connection %d", connections.Load())
		}
	}
	check(0)
	for _, event := range []events.Message{{Type: events.ContainerEventType, Action: events.ActionStart}, {Type: events.ServiceEventType, Action: events.ActionUpdate}} {
		select {
		case send <- event:
		case <-ctx.Done():
			t.Fatal("subscription lost")
		}
		check(0)
	}
	close(disconnect)
	check(1)
}
