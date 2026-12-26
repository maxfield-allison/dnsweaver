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
)

func TestReconcile_ProxmoxGuestAgentLossPreservesDNS(t *testing.T) {
	for _, tc := range []struct {
		name         string
		configStatus int
		configBody   string
		ipVersion    proxmoxclient.IPVersion
	}{
		{"DHCP only", http.StatusOK, `{"data":{"ipconfig0":"ip=dhcp"}}`, proxmoxclient.IPVersionIPv4},
		{"forbidden config", http.StatusForbidden, `{"message":"permission denied"}`, proxmoxclient.IPVersionIPv4},
		{"partial dual stack", http.StatusOK, `{"data":{"ipconfig0":"ip=dhcp,ip6=3fff::5/64"}}`, proxmoxclient.IPVersionDual},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var phase atomic.Int32
			server := newProxmoxAgentLifecycleServer(t, &phase, tc.configStatus, tc.configBody)
			client, err := proxmoxclient.NewClient(proxmoxclient.ClientConfig{
				BaseURL: server.URL, TokenID: "fixture@pve!dns", TokenSecret: "fixture",
				TLS: &httputil.TLSConfig{}, Logger: quietLogger(),
			})
			if err != nil {
				t.Fatal(err)
			}
			lister := proxmoxclient.NewWorkloadListerAdapter(client, proxmoxclient.AdapterConfig{IPVersion: tc.ipVersion}, quietLogger())
			r, backend := discoveryLifecycleReconciler(t, lister)
			reconcile := func() {
				t.Helper()
				if _, err := r.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
			}

			reconcile()
			guest := assertProxmoxLifecyclePair(ctx, t, backend, "guest.example.com")

			phase.Store(proxmoxAgentUnavailable)
			reconcile()
			sibling := assertProxmoxLifecyclePair(ctx, t, backend, "sibling.example.com")
			if got := assertProxmoxLifecyclePair(ctx, t, backend, "guest.example.com"); !reflect.DeepEqual(got, guest) {
				t.Fatalf("outage changed guest DNS or ownership: got %+v, want %+v", got, guest)
			}
			assertProxmoxLifecycleWrites(t, backend, 4, 0)

			reconcile()
			assertProxmoxLifecycleWrites(t, backend, 4, 0)
			phase.Store(proxmoxAgentRestored)
			reconcile()
			assertProxmoxLifecycleWrites(t, backend, 4, 0)

			phase.Store(proxmoxGuestRemoved)
			reconcile()
			assertProxmoxLifecycleWrites(t, backend, 4, 2)
			remaining, err := backend.List(ctx)
			if err != nil || !reflect.DeepEqual(remaining, sibling) {
				t.Fatalf("confirmed removal must leave only the sibling's DNS and TXT: %+v, err=%v", remaining, err)
			}
		})
	}
}

const (
	proxmoxAgentUnavailable = iota + 1
	proxmoxAgentRestored
	proxmoxGuestRemoved
)

func newProxmoxAgentLifecycleServer(t *testing.T, phase *atomic.Int32, configStatus int, configBody string) *httptest.Server {
	t.Helper()
	const guest = `{"vmid":101,"name":"guest","node":"node","type":"qemu","status":"running"}`
	const sibling = `{"vmid":102,"name":"sibling","node":"node","type":"qemu","status":"running"}`
	const networks = `{"data":{"result":[{"name":"eth0","ip-addresses":[{"ip-address":"10.0.0.5","ip-address-type":"ipv4"},{"ip-address":"3fff::5","ip-address-type":"ipv6"}]}]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stage := phase.Load()
		status, body := http.StatusOK, networks
		switch req.URL.Path {
		case "/api2/json/cluster/resources":
			switch stage {
			case 0:
				body = `{"data":[` + guest + `]}`
			case proxmoxGuestRemoved:
				body = `{"data":[` + sibling + `]}`
			default:
				body = `{"data":[` + guest + `,` + sibling + `]}`
			}
		case "/api2/json/nodes/node/qemu/101/agent/network-get-interfaces":
			if stage == proxmoxAgentUnavailable {
				status, body = http.StatusInternalServerError, `{"message":"QEMU guest agent is not running"}`
			}
		case "/api2/json/nodes/node/qemu/102/agent/network-get-interfaces":
		case "/api2/json/nodes/node/qemu/101/config":
			if stage != proxmoxAgentUnavailable {
				t.Errorf("unexpected static config read during phase %d", stage)
			}
			status, body = configStatus, configBody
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

func assertProxmoxLifecyclePair(ctx context.Context, t *testing.T, backend *testMockProvider, name string) []provider.Record {
	t.Helper()
	records, err := backend.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	address := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	var pair []provider.Record
	var hasAddress, hasMarker bool
	for _, record := range records {
		switch record.Hostname {
		case name:
			pair = append(pair, record)
			hasAddress = provider.SameRecordMember(record, address) && record.TTL == address.TTL
		case provider.OwnershipRecordName(name):
			pair = append(pair, record)
			hasMarker = record.Type == provider.RecordTypeTXT && provider.MatchesMemberOwnership(record.Target, "", address)
		}
	}
	if len(pair) != 2 || !hasAddress || !hasMarker {
		t.Fatalf("expected an A record and its ownership TXT for %s, got %+v", name, pair)
	}
	return pair
}

func assertProxmoxLifecycleWrites(t *testing.T, backend *testMockProvider, creates, deletes int) {
	t.Helper()
	if gotCreate, gotDelete := len(backend.GetCreated()), len(backend.GetDeleted()); gotCreate != creates || gotDelete != deletes {
		t.Fatalf("total DNS writes = %d creates and %d deletes, want %d and %d", gotCreate, gotDelete, creates, deletes)
	}
}
