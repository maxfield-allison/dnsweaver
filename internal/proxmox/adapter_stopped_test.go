package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// stoppedFixture serves a cluster listing and per-path response bodies, and
// records every path requested so tests can assert which endpoints were used.
type stoppedFixture struct {
	resources string
	bodies    map[string]string // request path -> JSON for "data"
	failures  map[string]string // request path -> raw response body, served with HTTP 500
	statuses  map[string]int    // request path -> status for a failures entry, instead of 500
	drops     map[string]bool   // request path -> close the connection without answering

	mu    sync.Mutex
	paths []string
}

func (f *stoppedFixture) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()

		if r.URL.Path == "/api2/json/cluster/resources" {
			_, _ = fmt.Fprintf(w, `{"data":%s}`, f.resources)
			return
		}
		if f.drops[r.URL.Path] {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		if body, ok := f.failures[r.URL.Path]; ok {
			status := http.StatusInternalServerError
			if override, ok := f.statuses[r.URL.Path]; ok {
				status = override
			}
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, body)
			return
		}
		if body, ok := f.bodies[r.URL.Path]; ok {
			_, _ = fmt.Fprintf(w, `{"data":%s}`, body)
			return
		}
		t.Errorf("unexpected request: %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *stoppedFixture) requested(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.paths {
		if strings.Contains(p, substr) {
			return true
		}
	}
	return false
}

// listMetadata lists workloads and returns each one's metadata by name.
func listMetadata(t *testing.T, a *WorkloadListerAdapter) map[string]map[string]string {
	t.Helper()
	ws, err := a.ListWorkloads(context.Background())
	if err != nil {
		t.Fatalf("ListWorkloads: %v", err)
	}
	out := make(map[string]map[string]string, len(ws))
	for _, w := range ws {
		out[w.Name] = w.Metadata
	}
	return out
}

func TestListWorkloads_LXCOnlyLooksUpMissingRequestedFamilies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		version  IPVersion
		wantIPv4 string
		wantLive bool
	}{
		{name: "static IPv6", version: IPVersionIPv6},
		{name: "dual stack needs live IPv4", version: IPVersionDual, wantIPv4: "10.0.0.9", wantLive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &stoppedFixture{
				resources: `[{"vmid":100,"name":"web","node":"n","type":"lxc","status":"running"}]`,
				bodies: map[string]string{
					"/api2/json/nodes/n/lxc/100/config":     `{"net0":"name=eth0,ip=dhcp,ip6=fd00::9/64"}`,
					"/api2/json/nodes/n/lxc/100/interfaces": `[{"name":"eth0","inet":"10.0.0.9/24"}]`,
				},
			}
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{IPVersion: tc.version}, testLogger())

			got := listMetadata(t, a)["web"]
			if got["ip"] != tc.wantIPv4 || got["ip6"] != "fd00::9" {
				t.Fatalf("guest addresses = %v; want IPv4 %q and IPv6 fd00::9", got, tc.wantIPv4)
			}
			if called := f.requested("/interfaces"); called != tc.wantLive {
				t.Errorf("live interfaces requested = %v, want %v", called, tc.wantLive)
			}
		})
	}
}

func TestMatchesFilters_StateAllListsEveryStatus(t *testing.T) {
	for _, filter := range []string{"all", "ALL"} {
		a := &WorkloadListerAdapter{cfg: AdapterConfig{StateFilter: filter}}
		for _, status := range []string{"running", "stopped", "paused"} {
			if !a.matchesFilters(ClusterResource{Status: status}) {
				t.Errorf("filter %q rejected status %q", filter, status)
			}
		}
	}
}

func TestMatchesFilters_DefaultStillRunningOnly(t *testing.T) {
	a := NewWorkloadListerAdapter(nil, AdapterConfig{}, testLogger())
	if a.matchesFilters(ClusterResource{Status: "stopped"}) {
		t.Error("default filter listed a stopped guest")
	}
	if !a.matchesFilters(ClusterResource{Status: "running"}) {
		t.Error("default filter dropped a running guest")
	}
}

func TestListWorkloads_StateAllResolvesStoppedGuestsFromStaticConfig(t *testing.T) {
	f := &stoppedFixture{
		resources: `[
			{"vmid":100,"name":"vm-static","node":"n","type":"qemu","status":"stopped"},
			{"vmid":101,"name":"vm-dhcp","node":"n","type":"qemu","status":"stopped"},
			{"vmid":102,"name":"vm-noconfig","node":"n","type":"qemu","status":"stopped"},
			{"vmid":200,"name":"ct-static","node":"n","type":"lxc","status":"stopped"},
			{"vmid":201,"name":"ct-dhcp","node":"n","type":"lxc","status":"stopped"}
		]`,
		bodies: map[string]string{
			"/api2/json/nodes/n/qemu/100/config": `{"ipconfig0":"ip=192.168.50.10/24,gw=192.168.50.1","name":"vm-static"}`,
			"/api2/json/nodes/n/qemu/101/config": `{"ipconfig0":"ip=dhcp,ip6=auto"}`,
			"/api2/json/nodes/n/qemu/102/config": `{"name":"vm-noconfig"}`,
			"/api2/json/nodes/n/lxc/200/config":  `{"net0":"name=eth0,ip=192.168.50.20/24"}`,
			"/api2/json/nodes/n/lxc/201/config":  `{"net0":"name=eth0,ip=dhcp"}`,
		},
	}
	_, client := newTestServer(t, f.handler(t))
	a := NewWorkloadListerAdapter(client, AdapterConfig{StateFilter: "all"}, testLogger())

	got := listMetadata(t, a)

	if got["vm-static"]["ip"] != "192.168.50.10" {
		t.Errorf("stopped QEMU with static ipconfig0: ip = %q, want 192.168.50.10", got["vm-static"]["ip"])
	}
	if got["ct-static"]["ip"] != "192.168.50.20" {
		t.Errorf("stopped LXC with static ip: ip = %q, want 192.168.50.20", got["ct-static"]["ip"])
	}
	for _, name := range []string{"vm-dhcp", "vm-noconfig", "ct-dhcp"} {
		if ip := got[name]["ip"]; ip != "" {
			t.Errorf("%s: ip = %q, want none", name, ip)
		}
	}

	// A stopped guest has no live address, so neither the guest agent nor the
	// live interfaces endpoint is asked.
	for _, endpoint := range []string{"/agent/", "/interfaces"} {
		if f.requested(endpoint) {
			t.Errorf("stopped guests must not query %s", endpoint)
		}
	}
}

// A static address must resolve identically whether the guest is running (via
// the guest agent) or stopped (via ipconfig0), so a stop/start cycle leaves the
// workload unchanged and cannot churn its DNS record.
func TestListWorkloads_StateAllKeepsStaticAddressAcrossStopAndStart(t *testing.T) {
	agent := `{"result":[{"name":"eth0","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"192.168.50.10"}]}]}`
	for _, status := range []string{"running", "stopped"} {
		t.Run(status, func(t *testing.T) {
			f := &stoppedFixture{
				resources: fmt.Sprintf(`[{"vmid":100,"name":"vm","node":"n","type":"qemu","status":%q}]`, status),
				bodies: map[string]string{
					"/api2/json/nodes/n/qemu/100/config":                       `{"ipconfig0":"ip=192.168.50.10/24"}`,
					"/api2/json/nodes/n/qemu/100/agent/network-get-interfaces": agent,
				},
			}
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{StateFilter: "all"}, testLogger())

			got := listMetadata(t, a)
			if got["vm"]["ip"] != "192.168.50.10" {
				t.Errorf("ip = %q, want 192.168.50.10", got["vm"]["ip"])
			}
		})
	}
}

func TestListWorkloads_RunningPathUnchanged(t *testing.T) {
	f := &stoppedFixture{
		resources: `[
			{"vmid":100,"name":"vm","node":"n","type":"qemu","status":"running"},
			{"vmid":101,"name":"vm-off","node":"n","type":"qemu","status":"stopped"},
			{"vmid":200,"name":"ct","node":"n","type":"lxc","status":"running"}
		]`,
		bodies: map[string]string{
			"/api2/json/nodes/n/qemu/100/agent/network-get-interfaces": `{"result":[{"name":"eth0","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"192.168.50.30"}]}]}`,
			"/api2/json/nodes/n/lxc/200/config":                        `{"net0":"name=eth0,ip=dhcp"}`,
			"/api2/json/nodes/n/lxc/200/interfaces":                    `[{"name":"eth0","ip-addresses":[{"ip-address-type":"inet","ip-address":"192.168.50.40"}]}]`,
		},
	}
	_, client := newTestServer(t, f.handler(t))
	a := NewWorkloadListerAdapter(client, AdapterConfig{}, testLogger())

	got := listMetadata(t, a)

	if got["vm"]["ip"] != "192.168.50.30" {
		t.Errorf("running QEMU ip = %q, want agent address 192.168.50.30", got["vm"]["ip"])
	}
	if got["ct"]["ip"] != "192.168.50.40" {
		t.Errorf("running LXC ip = %q, want live address 192.168.50.40", got["ct"]["ip"])
	}
	if _, ok := got["vm-off"]; ok {
		t.Error("default filter listed a stopped guest")
	}
	if f.requested("/qemu/100/config") {
		t.Error("running QEMU must not fetch its static config")
	}
}

// assertHeldGuest checks that a listing reports one guest whose addresses
// could not be read: present, marked AddressesUnavailable, carrying no
// address, and not turning the whole listing incomplete.
func assertHeldGuest(t *testing.T, ws []workload.Workload, err error, name string) {
	t.Helper()
	if err != nil {
		t.Fatalf("ListWorkloads() error = %v; an unreadable guest must not make the whole listing incomplete", err)
	}
	if len(ws) != 1 || ws[0].Name != name || !ws[0].AddressesUnavailable {
		t.Fatalf("ListWorkloads() = %+v; want only %q, held with its addresses unavailable", ws, name)
	}
	if ws[0].Metadata["ip"] != "" || ws[0].Metadata["ip6"] != "" {
		t.Fatalf("held guest carries an address: %+v", ws[0].Metadata)
	}
}

// An unreadable config on a stopped guest is not absence: the guest is held
// so its records stay, and the rest of the listing remains usable.
func TestListWorkloads_StoppedConfigFailureIsNotAbsence(t *testing.T) {
	_, client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/cluster/resources" {
			_, _ = fmt.Fprint(w, `{"data":[{"vmid":100,"name":"vm","node":"n","type":"qemu","status":"stopped"}]}`)
			return
		}
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	})
	a := NewWorkloadListerAdapter(client, AdapterConfig{StateFilter: "all"}, testLogger())
	ws, err := a.ListWorkloads(context.Background())
	assertHeldGuest(t, ws, err, "vm")
}

func TestResolveVMFromConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  map[string]string
		opts ResolveOptions
		want ResolvedIPs
	}{
		{
			name: "static ipv4 with gateway",
			cfg:  map[string]string{"ipconfig0": "ip=192.168.50.10/24,gw=192.168.50.1"},
			want: ResolvedIPs{V4: "192.168.50.10"},
		},
		{
			name: "dhcp yields nothing",
			cfg:  map[string]string{"ipconfig0": "ip=dhcp"},
		},
		{
			name: "ipv6 auto yields nothing even when wanted",
			cfg:  map[string]string{"ipconfig0": "ip6=auto"},
			opts: ResolveOptions{WantV6: true},
		},
		{
			name: "static ipv6 ignored when only ipv4 is wanted",
			cfg:  map[string]string{"ipconfig0": "ip6=fd00::5/64"},
		},
		{
			name: "static ipv6 used when wanted",
			cfg:  map[string]string{"ipconfig0": "ip=192.168.50.10/24,ip6=fd00::5/64"},
			opts: ResolveOptions{WantV6: true},
			want: ResolvedIPs{V4: "192.168.50.10", V6: "fd00::5"},
		},
		{
			name: "numeric key order holds past nine",
			cfg: map[string]string{
				"ipconfig10": "ip=192.168.50.99/24",
				"ipconfig2":  "ip=192.168.50.12/24",
			},
			want: ResolvedIPs{V4: "192.168.50.12"},
		},
		{
			name: "non-routable address skipped, next entry used",
			cfg: map[string]string{
				"ipconfig0": "ip=169.254.1.1/16",
				"ipconfig1": "ip=192.168.50.11/24",
			},
			want: ResolvedIPs{V4: "192.168.50.11"},
		},
		{
			name: "no ipconfig",
			cfg:  map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveVMFromConfig(&VMConfig{IPConfigs: tt.cfg}, tt.opts)
			if got != tt.want {
				t.Errorf("resolveVMFromConfig = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestGetVMConfig_CollectsOnlyStringIPConfigs(t *testing.T) {
	_, client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api2/json/nodes/n/qemu/100/config" {
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"data":{"name":"vm","ipconfig0":"ip=192.168.50.10/24","ipconfig1":"ip=dhcp","ipconfigX":"x","ipconfig2":7,"net0":"virtio=AA:BB"}}`)
	})
	cfg, err := client.GetVMConfig(context.Background(), "n", 100)
	if err != nil {
		t.Fatalf("GetVMConfig: %v", err)
	}
	keys := cfg.SortedIPConfigKeys()
	if len(keys) != 2 || keys[0] != "ipconfig0" || keys[1] != "ipconfig1" {
		t.Errorf("keys = %v, want [ipconfig0 ipconfig1]", keys)
	}
}

const (
	runningVMResource = `[{"vmid":100,"name":"vm","node":"n","type":"qemu","status":"running"}]`
	vmAgentPath       = "/api2/json/nodes/n/qemu/100/agent/network-get-interfaces"
	vmConfigPath      = "/api2/json/nodes/n/qemu/100/config"

	agentAbsentBody  = `{"data":null,"message":"No QEMU guest agent configured\n"}`
	agentFaultBody   = `{"message":"storage unavailable"}`
	configDeniedBody = `{"message":"Permission check failed"}`
)

// A running VM whose guest agent is absent resolves from its static ipconfigN
// through the same path a stopped VM uses. If that fallback is unavailable,
// the reconciler holds this guest's records while other guests can still publish.
// Agent failures unrelated to an absent agent still fail the listing.
func TestListWorkloads_RunningVMFallsBackToStaticIPConfig(t *testing.T) {
	tests := []struct {
		name       string
		agentBody  string
		configBody string // JSON for "data"; empty means the config read fails
		wantIP     string
		wantErr    bool
		wantHeld   bool
	}{
		{
			name:       "absent agent uses static ipconfig",
			agentBody:  agentAbsentBody,
			configBody: `{"ipconfig0":"ip=192.168.50.10/24,gw=192.168.50.1"}`,
			wantIP:     "192.168.50.10",
		},
		{
			name:       "failing agent fails the listing despite a static ipconfig",
			agentBody:  agentFaultBody,
			configBody: `{"ipconfig0":"ip=192.168.50.10/24,gw=192.168.50.1"}`,
			wantErr:    true,
		},
		{
			name:       "absent agent and dhcp ipconfig hold the guest",
			agentBody:  agentAbsentBody,
			configBody: `{"ipconfig0":"ip=dhcp"}`,
			wantHeld:   true,
		},
		{
			name:       "failing agent and dhcp ipconfig fails the listing",
			agentBody:  agentFaultBody,
			configBody: `{"ipconfig0":"ip=dhcp"}`,
			wantErr:    true,
		},
		{
			name:      "absent agent and config permission denial hold the guest",
			agentBody: agentAbsentBody,
			wantHeld:  true,
		},
		{
			name:      "failing agent and unreadable config fails the listing",
			agentBody: agentFaultBody,
			wantErr:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &stoppedFixture{
				resources: runningVMResource,
				bodies:    map[string]string{},
				failures:  map[string]string{vmAgentPath: tt.agentBody},
			}
			if tt.configBody != "" {
				f.bodies[vmConfigPath] = tt.configBody
			} else {
				f.failures[vmConfigPath] = configDeniedBody
				f.statuses = map[string]int{vmConfigPath: http.StatusForbidden}
			}
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{}, testLogger())

			ws, err := a.ListWorkloads(context.Background())
			if tt.wantErr {
				if err == nil || errors.Is(err, workload.ErrIncompleteListing) || len(ws) != 0 {
					t.Fatalf("ListWorkloads() = %+v, %v; want a failed listing", ws, err)
				}
				if f.requested("/qemu/100/config") {
					t.Error("a failing agent must fail the listing without reading the static config")
				}
				return
			}
			if !f.requested("/agent/") || !f.requested("/qemu/100/config") {
				t.Error("running VM fallback must query the guest agent and then the static config")
			}
			if tt.wantHeld {
				assertHeldGuest(t, ws, err, "vm")
				return
			}
			if err != nil {
				t.Fatalf("ListWorkloads: %v", err)
			}
			if len(ws) != 1 || ws[0].Metadata["ip"] != tt.wantIP {
				t.Fatalf("workloads = %+v, want one with ip %q", ws, tt.wantIP)
			}
		})
	}
}

// A config outage holds this guest's records. The VM may have a static address
// that the outage hides, and treating it as absent would let orphan cleanup delete it.
func TestListWorkloads_RunningVMConfigOutageHoldsTheGuest(t *testing.T) {
	tests := []struct {
		name string
		fix  func(f *stoppedFixture)
	}{
		{"server error", func(f *stoppedFixture) {
			f.failures[vmConfigPath] = `{"message":"unavailable"}`
			f.statuses = map[string]int{vmConfigPath: http.StatusServiceUnavailable}
		}},
		{"internal error", func(f *stoppedFixture) {
			f.failures[vmConfigPath] = configDeniedBody
		}},
		{"dropped connection", func(f *stoppedFixture) {
			f.drops = map[string]bool{vmConfigPath: true}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &stoppedFixture{
				resources: runningVMResource,
				bodies:    map[string]string{},
				failures:  map[string]string{vmAgentPath: agentAbsentBody},
			}
			tt.fix(f)
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{}, testLogger())

			ws, err := a.ListWorkloads(context.Background())

			assertHeldGuest(t, ws, err, "vm")
			if !f.requested("/qemu/100/config") {
				t.Error("the static config was never read")
			}
		})
	}
}

// An agent that answers always wins over the static address, so a VM whose
// live address differs from its config keeps the live one.
func TestListWorkloads_RunningVMPrefersAgentOverStaticIPConfig(t *testing.T) {
	f := &stoppedFixture{
		resources: runningVMResource,
		bodies: map[string]string{
			vmAgentPath:  `{"result":[{"name":"eth0","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"192.168.50.77"}]}]}`,
			vmConfigPath: `{"ipconfig0":"ip=192.168.50.10/24"}`,
		},
	}
	_, client := newTestServer(t, f.handler(t))
	a := NewWorkloadListerAdapter(client, AdapterConfig{}, testLogger())

	if got := listMetadata(t, a)["vm"]["ip"]; got != "192.168.50.77" {
		t.Errorf("ip = %q, want the agent address 192.168.50.77", got)
	}
	if f.requested("/qemu/100/config") {
		t.Error("a VM whose agent answers must not fetch its static config")
	}
}

// The static answer replaces the agent only when it covers every family the
// configured IP_VERSION asks for. A partial answer would drop the missing
// family's record, so discovery must report the VM as unresolved instead.
func TestListWorkloads_RunningVMFallbackNeedsEveryWantedFamily(t *testing.T) {
	const (
		v4Only = `{"ipconfig0":"ip=192.168.50.10/24,ip6=dhcp"}`
		v6Only = `{"ipconfig0":"ip=dhcp,ip6=fd00::5/64"}`
		both   = `{"ipconfig0":"ip=192.168.50.10/24,ip6=fd00::5/64"}`
	)
	tests := []struct {
		name    string
		version IPVersion
		config  string
		wantIP  string
		wantIP6 string
	}{
		{"ipv4 with a v4 address", IPVersionIPv4, v4Only, "192.168.50.10", ""},
		{"ipv4 with only a v6 address", IPVersionIPv4, v6Only, "", ""},
		{"ipv6 with a v6 address", IPVersionIPv6, v6Only, "", "fd00::5"},
		{"ipv6 with only a v4 address", IPVersionIPv6, v4Only, "", ""},
		{"dual with both addresses", IPVersionDual, both, "192.168.50.10", "fd00::5"},
		{"dual with only a v4 address", IPVersionDual, v4Only, "", ""},
		{"dual with only a v6 address", IPVersionDual, v6Only, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &stoppedFixture{
				resources: runningVMResource,
				bodies:    map[string]string{vmConfigPath: tt.config},
				failures:  map[string]string{vmAgentPath: agentAbsentBody},
			}
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{IPVersion: tt.version}, testLogger())

			ws, err := a.ListWorkloads(context.Background())
			if tt.wantIP == "" && tt.wantIP6 == "" {
				assertHeldGuest(t, ws, err, "vm")
				return
			}
			if err != nil || len(ws) != 1 {
				t.Fatalf("ListWorkloads() = %+v, %v; want one resolved VM", ws, err)
			}
			got := ws[0].Metadata

			if got["ip"] != tt.wantIP || got["ip6"] != tt.wantIP6 {
				t.Errorf("metadata = %v, want ip %q and ip6 %q", got, tt.wantIP, tt.wantIP6)
			}
		})
	}
}

func TestListWorkloads_RunningVMLogsStaticFallback(t *testing.T) {
	f := &stoppedFixture{
		resources: runningVMResource,
		bodies:    map[string]string{vmConfigPath: `{"ipconfig0":"ip=192.168.50.10/24"}`},
		failures:  map[string]string{vmAgentPath: agentAbsentBody},
	}
	_, client := newTestServer(t, f.handler(t))
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := NewWorkloadListerAdapter(client, AdapterConfig{}, logger)

	listMetadata(t, a)

	const wantMessage = "qemu-guest-agent not running; using the static ipconfig address"
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, wantMessage) && strings.Contains(line, "level=DEBUG") && strings.Contains(line, "vmid=100") {
			return
		}
	}
	t.Errorf("log output has no debug line with %q and vmid=100:\n%s", wantMessage, logs.String())
}

// A template is a disk image to clone, not a guest. It is always stopped, so
// the state filters that admit stopped guests would publish it from its static
// configuration; no filter may.
func TestListWorkloads_SkipsTemplatesUnderEveryStateFilter(t *testing.T) {
	for _, filter := range []string{"all", "stopped"} {
		t.Run(filter, func(t *testing.T) {
			f := &stoppedFixture{
				resources: `[
					{"vmid":100,"name":"base-template","node":"n","type":"qemu","status":"stopped","template":1},
					{"vmid":101,"name":"base-lxc-template","node":"n","type":"lxc","status":"stopped","template":1},
					{"vmid":102,"name":"vm-off","node":"n","type":"qemu","status":"stopped","template":0},
					{"vmid":103,"name":"vm-off-noflag","node":"n","type":"qemu","status":"stopped"}
				]`,
				bodies: map[string]string{
					"/api2/json/nodes/n/qemu/100/config": `{"ipconfig0":"ip=192.168.50.10/24"}`,
					"/api2/json/nodes/n/lxc/101/config":  `{"net0":"name=eth0,ip=192.168.50.11/24"}`,
					"/api2/json/nodes/n/qemu/102/config": `{"ipconfig0":"ip=192.168.50.12/24"}`,
					"/api2/json/nodes/n/qemu/103/config": `{"ipconfig0":"ip=192.168.50.13/24"}`,
				},
			}
			_, client := newTestServer(t, f.handler(t))
			a := NewWorkloadListerAdapter(client, AdapterConfig{StateFilter: filter}, testLogger())

			got := listMetadata(t, a)

			for _, name := range []string{"base-template", "base-lxc-template"} {
				if _, ok := got[name]; ok {
					t.Errorf("template %s was listed", name)
				}
			}
			if f.requested("/qemu/100/") || f.requested("/lxc/101/") {
				t.Error("a template's configuration must not be read")
			}
			if got["vm-off"]["ip"] != "192.168.50.12" || got["vm-off-noflag"]["ip"] != "192.168.50.13" {
				t.Errorf("non-template stopped guests = %v, want both listed with their static addresses", got)
			}
		})
	}
}

// PVE sends booleans as 0 or 1, and some versions as true or false.
func TestClusterResource_ReadsTemplateFlag(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{`{"template":1}`, true},
		{`{"template":true}`, true},
		{`{"template":"1"}`, true},
		{`{"template":0}`, false},
		{`{"template":false}`, false},
		{`{}`, false},
	}
	for _, tt := range tests {
		var r ClusterResource
		if err := json.Unmarshal([]byte(tt.body), &r); err != nil {
			t.Fatalf("%s: %v", tt.body, err)
		}
		if bool(r.Template) != tt.want {
			t.Errorf("%s: Template = %v, want %v", tt.body, r.Template, tt.want)
		}
	}
}
