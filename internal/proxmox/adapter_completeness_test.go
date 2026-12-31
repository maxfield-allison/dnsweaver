package proxmox

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAdapterScopesGuestInventoryBeforeStateAndTagFilters(t *testing.T) {
	const (
		selectedNode = "pve-a"
		unknown      = "unknown"
	)
	for _, tc := range []struct {
		name, filter, node, status, tags, wantErr string
	}{
		{name: "excluded node with unknown status", filter: selectedNode, node: "pve-b", status: unknown},
		{name: "excluded node with blank status", filter: selectedNode, node: "pve-b", status: ""},
		{name: "excluded node with known status", filter: selectedNode, node: "pve-b", status: "running", tags: "dnsweaver"},
		{name: "selected node with unknown status", filter: selectedNode, node: selectedNode, status: unknown, wantErr: `guest 101 on node "pve-a"`},
		{name: "selected node with blank status", filter: selectedNode, node: selectedNode, status: " ", wantErr: `guest 101 on node "pve-a"`},
		{name: "missing node with unknown status", filter: selectedNode, status: unknown, wantErr: "node unavailable for guest 101"},
		{name: "missing node with known status", filter: selectedNode, status: "running", wantErr: "node unavailable for guest 101"},
		{name: "unfiltered nodes with unknown status", node: "pve-b", status: unknown, wantErr: `guest 101 on node "pve-b"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api2/json/cluster/resources":
					_, _ = fmt.Fprintf(w, `{"data":[{"vmid":100,"node":"pve-a","type":"lxc","status":"running","tags":"dnsweaver"},{"vmid":101,"node":%q,"type":"lxc","status":%q,"tags":%q}]}`, tc.node, tc.status, tc.tags)
				case "/api2/json/nodes/pve-a/lxc/100/config":
					if tc.wantErr != "" {
						t.Error("fetched guest configuration from an incomplete inventory")
					}
					_, _ = fmt.Fprint(w, `{"data":{"net0":"name=eth0,ip=10.0.0.5/24"}}`)
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			})
			a := NewWorkloadListerAdapter(client, AdapterConfig{
				NodeFilter: tc.filter, StateFilter: "running", TagFilter: "dnsweaver",
			}, testLogger())

			workloads, err := a.ListWorkloads(t.Context())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || workloads != nil {
					t.Fatalf("got workloads=%+v, error=%v, want no workloads and error containing %q", workloads, err, tc.wantErr)
				}
				return
			}
			if err != nil || len(workloads) != 1 || workloads[0].ID != "pve-a/100" {
				t.Fatalf("got workloads=%+v, error=%v, want only pve-a/100", workloads, err)
			}
		})
	}
}

func TestAdapterReportsIncompleteIPDiscovery(t *testing.T) {
	_, client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = fmt.Fprint(w, `{"data":[{"vmid":100,"name":"web","node":"node","type":"lxc","status":"running"},{"vmid":101,"name":"db","node":"node","type":"lxc","status":"running"}]}`)
		case "/api2/json/nodes/node/lxc/100/config":
			_, _ = fmt.Fprint(w, `{"data":{"net0":"name=eth0,ip=10.0.0.5/24"}}`)
		case "/api2/json/nodes/node/lxc/101/config":
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	a := NewWorkloadListerAdapter(client, AdapterConfig{}, testLogger())
	if _, err := a.ListWorkloads(context.Background()); err == nil {
		t.Fatal("a failed guest lookup was reported as a successful complete snapshot")
	}
}

func TestAdapterReportsFailedLiveAddressDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, net string
		version   IPVersion
		status    int
		body      string
	}{
		{name: "DHCP lookup unavailable", net: "name=eth0,ip=dhcp", version: IPVersionIPv4, status: http.StatusServiceUnavailable},
		{name: "missing IPv6 alongside known IPv4", net: "name=eth0,ip=10.0.0.5/24", version: IPVersionDual, status: http.StatusServiceUnavailable},
		{name: "guest stopped before live lookup", net: "name=eth0,ip=dhcp", version: IPVersionIPv4, status: http.StatusOK, body: `{"data":null}`},
		{name: "guest stopped with static IPv4 and unknown IPv6", net: "name=eth0,ip=10.0.0.5/24", version: IPVersionDual, status: http.StatusOK, body: `{"data":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api2/json/cluster/resources":
					_, _ = fmt.Fprint(w, `{"data":[{"vmid":100,"name":"web","node":"node","type":"lxc","status":"running"}]}`)
				case "/api2/json/nodes/node/lxc/100/config":
					_, _ = fmt.Fprintf(w, `{"data":{"net0":%q}}`, tc.net)
				case "/api2/json/nodes/node/lxc/100/interfaces":
					w.WriteHeader(tc.status)
					_, _ = fmt.Fprint(w, tc.body)
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			})
			a := NewWorkloadListerAdapter(client, AdapterConfig{IPVersion: tc.version}, testLogger())
			if workloads, err := a.ListWorkloads(t.Context()); err == nil || len(workloads) != 0 {
				t.Fatalf("failed live address read returned workloads=%+v, error=%v", workloads, err)
			}
		})
	}
}
