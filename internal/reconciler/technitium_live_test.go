//go:build integration

package reconciler

// Live trials of the Technitium hybrid through the real reconciler, factory and
// provider registry, against a disposable Technitium DNS Server 15.6:
//
//	TECH_URL, TECH_TOKEN, TECH_ZONE (e.g. trial.test), TECH_DNS (host:port, TCP)
//
// Each trial resets the TSIG key list and recreates the zone first.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/technitium"
)

const techLiveOwner = "live-owner"

type techLive struct {
	t                     *testing.T
	url, token, zone, dns string
}

func newTechLive(t *testing.T) *techLive {
	t.Helper()
	l := &techLive{t: t, url: os.Getenv("TECH_URL"), token: os.Getenv("TECH_TOKEN"), zone: os.Getenv("TECH_ZONE"), dns: os.Getenv("TECH_DNS")}
	if l.url == "" || l.token == "" || l.zone == "" || l.dns == "" {
		t.Skip("set TECH_URL, TECH_TOKEN, TECH_ZONE and TECH_DNS to run the Technitium live trials")
	}
	l.reset()
	return l
}

// call sends one API request. The token is added here and never printed.
func (l *techLive) call(endpoint string, params url.Values) json.RawMessage {
	l.t.Helper()
	out, err := l.try(endpoint, params)
	if err != nil {
		l.t.Fatalf("%s: %v", endpoint, err)
	}
	return out
}

func (l *techLive) try(endpoint string, params url.Values) (json.RawMessage, error) {
	if params == nil {
		params = url.Values{}
	}
	params.Set("token", l.token)
	ctx, cancel := context.WithTimeout(l.t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.url+endpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var envelope struct {
		Status       string          `json:"status"`
		ErrorMessage string          `json:"errorMessage"`
		Response     json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("HTTP %d: unreadable response", resp.StatusCode)
	}
	if envelope.Status != "ok" {
		return nil, fmt.Errorf("%s", envelope.ErrorMessage)
	}
	return envelope.Response, nil
}

func (l *techLive) reset() {
	l.t.Helper()
	l.call("/api/settings/set", url.Values{"tsigKeys": {""}})
	_, _ = l.try("/api/zones/delete", url.Values{"zone": {l.zone}}) // absent on a first run
	l.call("/api/zones/create", url.Values{"zone": {l.zone}, "type": {"Primary"}})
}

type techRow struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Disabled bool   `json:"disabled"`
	RData    struct {
		IPAddress     string `json:"ipAddress"`
		Text          string `json:"text"`
		SvcPriority   int    `json:"svcPriority"`
		SvcTargetName string `json:"svcTargetName"`
		SvcParams     any    `json:"svcParams"`
	} `json:"rData"`
}

func (r techRow) content() string {
	switch r.Type {
	case "A", "AAAA":
		return r.RData.IPAddress
	case "TXT":
		return r.RData.Text
	case "HTTPS":
		target := r.RData.SvcTargetName
		if target == "" {
			target = "."
		}
		return fmt.Sprintf("%d %s %v", r.RData.SvcPriority, target, r.RData.SvcParams)
	}
	return ""
}

// rows is every A, TXT and HTTPS record of the zone as "TYPE name" -> contents.
func (l *techLive) rows() map[string][]string {
	l.t.Helper()
	var listed struct {
		Records []techRow `json:"records"`
	}
	if err := json.Unmarshal(l.call("/api/zones/records/get", url.Values{"zone": {l.zone}, "domain": {l.zone}, "listZone": {"true"}}), &listed); err != nil {
		l.t.Fatal(err)
	}
	out := map[string][]string{}
	for _, r := range listed.Records {
		if r.Type != "A" && r.Type != "TXT" && r.Type != "HTTPS" {
			continue
		}
		content := r.content()
		if r.Disabled {
			content += " (disabled)"
		}
		key := r.Type + " " + strings.TrimSuffix(r.Name, ".")
		out[key] = append(out[key], content)
	}
	for _, v := range out {
		slices.Sort(v)
	}
	return out
}

func (l *techLive) snapshot() string {
	l.t.Helper()
	var lines []string
	for key, values := range l.rows() {
		for _, v := range values {
			lines = append(lines, key+" "+v)
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (l *techLive) plant(host, rtype string, params url.Values) {
	l.t.Helper()
	params.Set("zone", l.zone)
	params.Set("domain", host)
	params.Set("type", rtype)
	params.Set("ttl", "300")
	l.call("/api/zones/records/add", params)
}

// plantOwned writes what dnsweaver 3.x wrote for one name over the HTTP API: the
// answer, its per-host ownership TXT and the companion HTTPS record.
func (l *techLive) plantOwned(host, target string) {
	l.t.Helper()
	l.plant(host, "A", url.Values{"ipAddress": {target}})
	l.plant(provider.OwnershipRecordName(host), "TXT", url.Values{"text": {provider.MakeOwnershipValue(techLiveOwner, nil)}})
	l.plant(host, "HTTPS", url.Values{"svcPriority": {"1"}, "svcTargetName": {"."}, "svcParams": {"alpn|h2"}})
}

func (l *techLive) keyCount() int {
	l.t.Helper()
	var settings struct {
		TSIGKeys []struct {
			KeyName string `json:"keyName"`
		} `json:"tsigKeys"`
	}
	if err := json.Unmarshal(l.call("/api/settings/get", nil), &settings); err != nil {
		l.t.Fatal(err)
	}
	n := 0
	for _, k := range settings.TSIGKeys {
		if strings.HasPrefix(k.KeyName, "dnsweaver-") {
			n++
		}
	}
	return n
}

// reconciler builds the real factory path: registry, technitium.Factory, the
// default legacy ownership storage, and a mock source.
func (l *techLive) reconciler(input *testMockSource) (*Reconciler, *provider.ProviderInstance) {
	l.t.Helper()
	logger := quietLogger()
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID(techLiveOwner)
	registry.SetOwnershipStorage("legacy")
	registry.RegisterFactory("technitium", technitium.Factory())
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "live-tech", TypeName: "technitium", Mode: provider.ModeManaged,
		RecordType: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300,
		Domains: []string{"*." + l.zone},
		ProviderConfig: map[string]string{
			"URL": l.url, "TOKEN": l.token, "ZONE": l.zone, "DNSUPDATE_SERVER": l.dns,
		},
	}); err != nil {
		l.t.Fatal(err)
	}
	instance, ok := registry.Get("live-tech")
	if !ok {
		l.t.Fatal("Technitium instance missing")
	}
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("fixture", nil)
	cfg := DefaultConfig()
	cfg.InstanceID = techLiveOwner
	return New([]workload.Lister{lister}, testSourceRegistry(logger, input), registry, WithConfig(cfg), WithLogger(logger)), instance
}

func (l *techLive) host(label string) string { return label + "." + l.zone }

func (l *techLive) wantRow(rows map[string][]string, key string, want ...string) {
	l.t.Helper()
	if got := rows[key]; !slices.Equal(got, want) {
		l.t.Errorf("%s = %v, want %v", key, got, want)
	}
}

func (l *techLive) wantNoName(rows map[string][]string, name string) {
	l.t.Helper()
	for _, key := range []string{"A " + name, "HTTPS " + name, "TXT " + provider.OwnershipRecordName(name)} {
		if got := rows[key]; len(got) != 0 {
			l.t.Errorf("%s = %v, want nothing", key, got)
		}
	}
}

// Trials (a) and (g): a zone dnsweaver 3.x managed over HTTP, with legacy
// ownership TXT and companion HTTPS records, meets a fresh 4.0 instance that
// provisions its own key. The 3.x claims are recognized before anything is
// written, the records they cover keep their answers and companions, a new
// record is created with its claim and companion in one update, and a record
// that leaves the source is withdrawn with its claim and companion. After a
// restart, withdrawing everything removes exactly what dnsweaver owns.
func TestTechnitiumLiveAdoptsLegacyClaimsAndWithdrawsAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	l := newTechLive(t)
	keep, add, orphan, foreign := l.host("keep"), l.host("add"), l.host("orphan"), l.host("foreign")
	// stay1 and stay2 keep the owned set large enough that removing two names
	// after the restart stays under the member-deletion circuit breaker.
	stay1, stay2 := l.host("stay1"), l.host("stay2")
	l.plantOwned(keep, "192.0.2.10")
	l.plantOwned(orphan, "192.0.2.10")
	l.plant(foreign, "A", url.Values{"ipAddress": {"192.0.2.99"}})
	l.plant(foreign, "HTTPS", url.Values{"svcPriority": {"2"}, "svcTargetName": {"."}, "svcParams": {"alpn|h3"}})
	if l.keyCount() != 0 {
		t.Fatal("the trial must start with no dnsweaver key")
	}
	t.Logf("RECEIPT zone as 3.x left it:\n%s", l.snapshot())

	input := newTestMockSource("fixture", hostnames(keep, orphan, add, stay1, stay2)...)
	r, instance := l.reconciler(input)
	if err := instance.Provider.Ping(ctx); err != nil {
		t.Fatalf("startup check on a zone 3.x managed: %v", err)
	}
	if l.keyCount() != 1 {
		t.Fatalf("auto-provisioning should have made one key, found %d", l.keyCount())
	}
	ownedNames := func(of *provider.ProviderInstance) []string {
		owned, err := of.RecoverOwnedHostnames(ctx)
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
	if got, want := ownedNames(instance), []string{keep, orphan}; !slices.Equal(got, want) {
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
	rows := l.rows()
	for _, name := range []string{keep, orphan, add, stay1, stay2} {
		l.wantRow(rows, "A "+name, "192.0.2.10")
		l.wantRow(rows, "HTTPS "+name, "1 . map[alpn:h2]")
		claims := rows["TXT "+provider.OwnershipRecordName(name)]
		if len(claims) != 1 || !strings.Contains(claims[0], "instance="+techLiveOwner) || !strings.Contains(claims[0], "record-type=A") {
			t.Errorf("%s should hold one claim naming this instance and its A record: %v", name, claims)
		}
	}
	l.wantRow(rows, "A "+foreign, "192.0.2.99")
	l.wantRow(rows, "HTTPS "+foreign, "2 . map[alpn:h3]")
	if got := rows["TXT _dnsweaver-startup-check."+l.zone]; len(got) != 0 {
		t.Errorf("the startup probe left a record behind: %v", got)
	}
	t.Logf("RECEIPT zone after the first reconcile:\n%s", l.snapshot())

	before := l.snapshot()
	assertRFC2136Reconciled(ctx, t, r)
	if after := l.snapshot(); after != before {
		t.Errorf("a second reconcile changed the zone:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// The record leaves the source: its answer, claim and companion go in one update.
	input.hostnames = hostnames(keep, add, stay1, stay2)
	withdrawn, err := r.Reconcile(ctx)
	if err != nil || withdrawn.HasErrors() {
		t.Fatalf("withdrawal reconcile: %+v, %v", withdrawn, err)
	}
	for _, a := range withdrawn.Actions {
		t.Logf("RECEIPT withdrawal reconcile: %s", a.String())
	}
	rows = l.rows()
	l.wantNoName(rows, orphan)
	l.wantRow(rows, "A "+keep, "192.0.2.10")
	l.wantRow(rows, "HTTPS "+keep, "1 . map[alpn:h2]")
	l.wantRow(rows, "A "+add, "192.0.2.10")
	l.wantRow(rows, "A "+foreign, "192.0.2.99")
	l.wantRow(rows, "HTTPS "+foreign, "2 . map[alpn:h3]")
	if got, want := ownedNames(instance), []string{add, keep, stay1, stay2}; !slices.Equal(got, want) {
		t.Errorf("owned after withdrawal = %v, want %v", got, want)
	}

	// Trial (g): a new process on the same zone reuses the key, recognizes the
	// same ownership, and withdraws exactly the two names that left the source.
	input.hostnames = hostnames(stay1, stay2)
	restartedReconciler, restarted := l.reconciler(input)
	if err := restarted.Provider.Ping(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if l.keyCount() != 1 {
		t.Errorf("a restart made another key: %d", l.keyCount())
	}
	if got, want := ownedNames(restarted), []string{add, keep, stay1, stay2}; !slices.Equal(got, want) {
		t.Fatalf("after a restart owned = %v, want %v", got, want)
	}
	if err := restartedReconciler.RecoverOwnership(ctx); err != nil {
		t.Fatalf("recovery after restart: %v", err)
	}
	for cycle := 1; cycle <= 2; cycle++ {
		result, err := restartedReconciler.Reconcile(ctx)
		if err != nil || result.HasErrors() {
			t.Fatalf("withdrawal after restart, cycle %d: %+v, %v", cycle, result, err)
		}
		for _, a := range result.Actions {
			t.Logf("RECEIPT withdrawal after restart, cycle %d: %s", cycle, a.String())
		}
	}
	rows = l.rows()
	for _, name := range []string{keep, add, orphan} {
		l.wantNoName(rows, name)
	}
	for _, name := range []string{stay1, stay2} {
		l.wantRow(rows, "A "+name, "192.0.2.10")
		l.wantRow(rows, "HTTPS "+name, "1 . map[alpn:h2]")
		if len(rows["TXT "+provider.OwnershipRecordName(name)]) != 1 {
			t.Errorf("%s lost its claim", name)
		}
	}
	l.wantRow(rows, "A "+foreign, "192.0.2.99")
	l.wantRow(rows, "HTTPS "+foreign, "2 . map[alpn:h3]")
	for key := range rows {
		if !strings.HasSuffix(key, "."+foreign) && !strings.HasSuffix(key, " "+foreign) && !strings.HasSuffix(key, " "+stay1) && !strings.HasSuffix(key, "."+stay1) && !strings.HasSuffix(key, " "+stay2) && !strings.HasSuffix(key, "."+stay2) {
			t.Errorf("a record that should be gone is still there: %s = %v", key, rows[key])
		}
	}
	t.Logf("RECEIPT zone at the end:\n%s", l.snapshot())
}
