//go:build integration

package reconciler

// Live trials of the PowerDNS hybrid through the real reconciler, factory and
// provider registry, against a disposable PowerDNS Authoritative server:
//
//	PDNS_URL, PDNS_KEY, PDNS_ZONE (e.g. trial.test), PDNS_DNS (host:port, TCP)
//
// The server must run with dnsupdate=yes and hold the zone. Each trial clears
// the zone, its update metadata and dnsweaver's keys first.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/powerdns"
)

const pdnsLiveOwner = "live-owner"

type pdnsLive struct {
	t                   *testing.T
	url, key, zone, dns string
}

type pdnsRow struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

func newPDNSLive(t *testing.T) *pdnsLive {
	t.Helper()
	l := &pdnsLive{t: t, url: os.Getenv("PDNS_URL"), key: os.Getenv("PDNS_KEY"), zone: os.Getenv("PDNS_ZONE"), dns: os.Getenv("PDNS_DNS")}
	if l.url == "" || l.key == "" || l.zone == "" || l.dns == "" {
		t.Skip("set PDNS_URL, PDNS_KEY, PDNS_ZONE and PDNS_DNS to run the PowerDNS live trials")
	}
	if os.Getenv("PDNS_DNSUPDATE") == "no" {
		t.Skip("this trial needs a server with dnsupdate=yes")
	}
	l.reset()
	return l
}

func (l *pdnsLive) call(method, path string, body any) []byte {
	l.t.Helper()
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			l.t.Fatal(err)
		}
		reader = bytes.NewReader(payload)
	}
	ctx, cancel := context.WithTimeout(l.t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, l.url+"/api/v1/servers/localhost"+path, reader)
	if err != nil {
		l.t.Fatal(err)
	}
	req.Header.Set("X-API-Key", l.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		l.t.Fatalf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return out
}

func (l *pdnsLive) zonePath() string { return "/zones/" + url.PathEscape(l.zone+".") }

func (l *pdnsLive) rrsets() map[string][]pdnsRow {
	l.t.Helper()
	var z struct {
		RRsets []struct {
			Name    string    `json:"name"`
			Type    string    `json:"type"`
			Records []pdnsRow `json:"records"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(l.call(http.MethodGet, l.zonePath(), nil), &z); err != nil {
		l.t.Fatal(err)
	}
	out := map[string][]pdnsRow{}
	for _, rs := range z.RRsets {
		out[rs.Type+" "+strings.TrimSuffix(rs.Name, ".")] = rs.Records
	}
	return out
}

func (l *pdnsLive) reset() {
	l.t.Helper()
	for _, kind := range []string{"TSIG-ALLOW-DNSUPDATE", "ALLOW-DNSUPDATE-FROM"} {
		l.call(http.MethodDelete, l.zonePath()+"/metadata/"+kind, nil)
	}
	var keys []struct{ ID, Name string }
	if err := json.Unmarshal(l.call(http.MethodGet, "/tsigkeys", nil), &keys); err == nil {
		for _, k := range keys {
			if strings.HasPrefix(k.Name, "dnsweaver-") {
				l.call(http.MethodDelete, "/tsigkeys/"+url.PathEscape(k.ID), nil)
			}
		}
	}
	var drop []map[string]any
	for key := range l.rrsets() {
		rtype, name, _ := strings.Cut(key, " ")
		if rtype == "SOA" || rtype == "NS" || name == "ns."+l.zone {
			continue
		}
		drop = append(drop, map[string]any{"name": name + ".", "type": rtype, "changetype": "DELETE"})
	}
	if len(drop) > 0 {
		l.call(http.MethodPatch, l.zonePath(), map[string]any{"rrsets": drop})
	}
}

// plant writes one RRset over the HTTP API, as dnsweaver 3.x or an operator did.
func (l *pdnsLive) plant(name, rtype string, rows ...pdnsRow) {
	l.t.Helper()
	l.call(http.MethodPatch, l.zonePath(), map[string]any{"rrsets": []map[string]any{{
		"name": name + ".", "type": rtype, "ttl": 300, "changetype": "REPLACE", "records": rows,
	}}})
}

// plantOwned writes an answer and the 3.x per-host ownership TXT beside it.
func (l *pdnsLive) plantOwned(name, target string, disabled bool) {
	l.t.Helper()
	l.plant(name, "A", pdnsRow{Content: target, Disabled: disabled})
	l.plant(provider.OwnershipRecordName(name), "TXT", pdnsRow{Content: `"` + provider.MakeOwnershipValue(pdnsLiveOwner, nil) + `"`})
}

func (l *pdnsLive) keyCount() int {
	l.t.Helper()
	var keys []struct{ Name string }
	if err := json.Unmarshal(l.call(http.MethodGet, "/tsigkeys", nil), &keys); err != nil {
		l.t.Fatal(err)
	}
	n := 0
	for _, k := range keys {
		if strings.HasPrefix(k.Name, "dnsweaver-") {
			n++
		}
	}
	return n
}

func (l *pdnsLive) snapshot() string {
	l.t.Helper()
	var lines []string
	for key, rows := range l.rrsets() {
		for _, r := range rows {
			lines = append(lines, key+" "+r.Content+" disabled="+map[bool]string{true: "true", false: "false"}[r.Disabled])
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// reconciler builds the real factory path: registry, powerdns.Factory, the
// default legacy ownership storage, and a mock source.
func (l *pdnsLive) reconciler(input *testMockSource) (*Reconciler, *provider.ProviderInstance) {
	l.t.Helper()
	logger := quietLogger()
	if os.Getenv("PDNS_DEBUG") != "" {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID(pdnsLiveOwner)
	registry.SetOwnershipStorage("legacy")
	registry.RegisterFactory("powerdns", powerdns.Factory())
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "live-pdns", TypeName: "powerdns", Mode: provider.ModeManaged,
		RecordType: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300,
		Domains: []string{"*." + l.zone},
		ProviderConfig: map[string]string{
			"URL": l.url, "API_KEY": l.key, "ZONE": l.zone, "DNSUPDATE_SERVER": l.dns,
		},
	}); err != nil {
		l.t.Fatal(err)
	}
	instance, ok := registry.Get("live-pdns")
	if !ok {
		l.t.Fatal("PowerDNS instance missing")
	}
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("fixture", nil)
	cfg := DefaultConfig()
	cfg.InstanceID = pdnsLiveOwner
	return New([]workload.Lister{lister}, testSourceRegistry(logger, input), registry, WithConfig(cfg), WithLogger(logger)), instance
}

func (l *pdnsLive) host(label string) string { return label + "." + l.zone }

func hostnames(names ...string) []source.Hostname {
	out := make([]source.Hostname, 0, len(names))
	for _, n := range names {
		out = append(out, source.Hostname{Name: n, Source: "fixture"})
	}
	return out
}

func (l *pdnsLive) wantA(rows map[string][]pdnsRow, name, target string) {
	l.t.Helper()
	got := rows["A "+name]
	if len(got) != 1 || got[0].Content != target || got[0].Disabled {
		l.t.Errorf("A %s = %+v, want one enabled %s", name, got, target)
	}
}

func (l *pdnsLive) wantNoName(rows map[string][]pdnsRow, name string) {
	l.t.Helper()
	for _, key := range []string{"A " + name, "TXT " + provider.OwnershipRecordName(name)} {
		if got := rows[key]; len(got) != 0 {
			l.t.Errorf("%s = %+v, want nothing", key, got)
		}
	}
}

// Trial (a): a zone dnsweaver 3.x managed over HTTP, with legacy ownership
// TXT, meets a fresh 4.0 instance that provisions its own key. The 3.x claims
// are recognized before anything is written, the records they cover keep their
// answers, a new record is created with its claim, and a record that leaves the
// source is withdrawn with its claim.
func TestPowerDNSLiveAdoptsLegacyClaimsAndWritesOverUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	l := newPDNSLive(t)
	keep, add, orphan, foreign := l.host("keep"), l.host("add"), l.host("orphan"), l.host("foreign")
	l.plantOwned(keep, "192.0.2.10", false)
	l.plantOwned(orphan, "192.0.2.10", false)
	l.plant(foreign, "A", pdnsRow{Content: "192.0.2.99"})
	if l.keyCount() != 0 {
		t.Fatal("the trial must start with no dnsweaver key")
	}

	input := newTestMockSource("fixture", hostnames(keep, orphan, add)...)
	r, instance := l.reconciler(input)
	if err := instance.Provider.Ping(ctx); err != nil {
		t.Fatalf("startup check on a zone 3.x managed: %v", err)
	}
	if l.keyCount() != 1 {
		t.Fatalf("auto-provisioning should have made one key, found %d", l.keyCount())
	}
	ownedNames := func() []string {
		owned, err := instance.RecoverOwnedHostnames(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, h := range owned {
			names = append(names, h.Hostname)
		}
		slices.Sort(names)
		return slices.Compact(names)
	}
	if got, want := ownedNames(), []string{keep, orphan}; !slices.Equal(got, want) {
		t.Fatalf("before any write the 3.x claims should be recognized: owned = %v, want %v", got, want)
	}
	if err := r.RecoverOwnership(ctx); err != nil {
		t.Fatalf("startup ownership recovery: %v", err)
	}

	first, err := r.Reconcile(ctx)
	if err != nil || first.HasErrors() {
		t.Fatalf("first reconcile: %+v, %v", first, err)
	}
	for _, a := range first.Actions {
		t.Logf("RECEIPT first reconcile: %s", a.String())
	}
	rows := l.rrsets()
	for _, name := range []string{keep, orphan, add} {
		l.wantA(rows, name, "192.0.2.10")
		claims := rows["TXT "+provider.OwnershipRecordName(name)]
		if len(claims) != 1 || !strings.Contains(claims[0].Content, "instance="+pdnsLiveOwner) || !strings.Contains(claims[0].Content, "record-type=A") {
			t.Errorf("%s should hold one claim naming this instance and its A record: %+v", name, claims)
		}
	}
	l.wantA(rows, foreign, "192.0.2.99")
	if got := rows["TXT _dnsweaver-startup-check."+l.zone]; len(got) != 0 {
		t.Errorf("the startup probe left a record behind: %+v", got)
	}
	t.Logf("RECEIPT zone after the first reconcile:\n%s", l.snapshot())

	before := l.snapshot()
	assertRFC2136Reconciled(ctx, t, r)
	if after := l.snapshot(); after != before {
		t.Errorf("a second reconcile changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// The record leaves the source: its answer and claim go in one update.
	input.hostnames = hostnames(keep, add)
	withdrawn, err := r.Reconcile(ctx)
	if err != nil || withdrawn.HasErrors() {
		t.Fatalf("withdrawal reconcile: %+v, %v", withdrawn, err)
	}
	for _, a := range withdrawn.Actions {
		t.Logf("RECEIPT withdrawal reconcile: %s", a.String())
	}
	rows = l.rrsets()
	l.wantNoName(rows, orphan)
	l.wantA(rows, keep, "192.0.2.10")
	l.wantA(rows, add, "192.0.2.10")
	l.wantA(rows, foreign, "192.0.2.99")
	if got, want := ownedNames(), []string{add, keep}; !slices.Equal(got, want) {
		t.Errorf("owned after withdrawal = %v, want %v", got, want)
	}

	// A restart: a new process on the same zone reuses the key and finds the
	// same ownership.
	_, restarted := l.reconciler(input)
	if err := restarted.Provider.Ping(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if l.keyCount() != 1 {
		t.Errorf("a restart made another key: %d", l.keyCount())
	}
}

// Trial (d): a record the operator disabled in PowerDNS stays disabled whether
// dnsweaver is asked to create it or to withdraw it.
func TestPowerDNSLiveNeverReenablesADisabledRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	l := newPDNSLive(t)
	create, sibling, withdraw := l.host("disabled-create"), l.host("disabled-sibling"), l.host("disabled-withdraw")

	// The operator disabled an address dnsweaver is now asked to publish.
	l.plant(create, "A", pdnsRow{Content: "192.0.2.10", Disabled: true})
	// The operator disabled a different address of the same name.
	l.plant(sibling, "A", pdnsRow{Content: "192.0.2.55", Disabled: true})
	// dnsweaver owns this name and publishes it; the operator disables the
	// record later, below.
	l.plantOwned(withdraw, "192.0.2.10", false)

	input := newTestMockSource("fixture", hostnames(create, sibling, withdraw)...)
	r, instance := l.reconciler(input)
	if err := instance.Provider.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.RecoverOwnership(ctx); err != nil {
		t.Fatalf("startup ownership recovery: %v", err)
	}

	stillDisabled := func(stage string, names ...string) {
		t.Helper()
		rows := l.rrsets()
		for _, name := range names {
			want := map[string]string{create: "192.0.2.10", sibling: "192.0.2.55", withdraw: "192.0.2.10"}[name]
			got := rows["A "+name]
			if len(got) != 1 || got[0].Content != want || !got[0].Disabled {
				t.Errorf("%s: A %s = %+v, want the one record still disabled", stage, name, got)
			}
		}
		for _, name := range []string{create, sibling} {
			if got := rows["TXT "+provider.OwnershipRecordName(name)]; len(got) != 0 {
				t.Errorf("%s: a held name must not be claimed: %s = %+v", stage, name, got)
			}
		}
	}
	reconcile := func(stage string, disabled ...string) *Result {
		t.Helper()
		result, err := r.Reconcile(ctx)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		for _, a := range result.Actions {
			t.Logf("RECEIPT %s: %s", stage, a.String())
		}
		stillDisabled(stage, disabled...)
		return result
	}

	// Cycle 1: the enabled, owned record is published and its claim brought up
	// to date; the two names with a disabled record are held.
	created := reconcile("create while disabled", create, sibling)
	holds := 0
	for _, action := range created.Skipped() {
		if strings.Contains(action.Error, "disabled in PowerDNS") {
			holds++
		}
	}
	if holds != 2 {
		t.Errorf("both held creates should be skips that carry the reason; skipped = %+v", created.Skipped())
	}
	if created.HasErrors() {
		t.Errorf("a hold is not an error: %+v", created.Actions)
	}
	if got := l.rrsets()["A "+withdraw]; len(got) != 1 || got[0].Disabled {
		t.Fatalf("the owned record should still be enabled before the operator disables it: %+v", got)
	}

	// The operator disables the record dnsweaver owns, then it leaves the
	// source. Withdrawal must remove neither the record nor its disabled state.
	l.plant(withdraw, "A", pdnsRow{Content: "192.0.2.10", Disabled: true})
	input.hostnames = nil
	reconcile("withdrawal while disabled", create, sibling, withdraw)
	reconcile("second withdrawal cycle", create, sibling, withdraw)

	// Straight at the provider, the same writes are held with the reason.
	held := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, provider.ErrInsertionUnsupported) || !strings.Contains(err.Error(), "disabled in PowerDNS") {
			t.Errorf("%s = %v, want a hold naming the disabled record", name, err)
		}
	}
	member := provider.Record{Hostname: withdraw, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	held("Delete", instance.Provider.Delete(ctx, member))
	if paired, ok := instance.Provider.(provider.PairedWriter); ok {
		claim := provider.MemberOwnershipRecord(withdraw, 300, pdnsLiveOwner, member, nil)
		held("DeletePairedMember", paired.DeletePairedMember(ctx, member, claim))
	}
	stillDisabled("direct withdrawal", create, sibling, withdraw)
	t.Logf("RECEIPT zone at the end:\n%s", l.snapshot())
}
