package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// fakeAdGuard answers the parts of AdGuard Home's API the provider uses and
// records every call, so a test can see what the provider asked for.
type fakeAdGuard struct {
	mu       sync.Mutex
	filters  []filterEntry
	rewrites []rewriteEntry
	calls    []string
	// failRefresh makes the refresh call answer 500.
	failRefresh bool
	// local lists the names AdGuard Home answers itself.
	local []string
	// reason and contentRange replace parts of the host check's reply.
	reason, contentRange string
}

func (f *fakeAdGuard) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	var body struct {
		Name string `json:"name"`
		URL  string `json:"url"`
		Data struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"data"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	switch r.URL.Path {
	case "/control/filtering/status":
		_ = json.NewEncoder(w).Encode(map[string]any{"filters": f.filters})
	case "/control/filtering/add_url":
		f.filters = append(f.filters, filterEntry{URL: body.URL, Name: body.Name, Enabled: true})
	case "/control/filtering/set_url":
		for i := range f.filters {
			if f.filters[i].URL == body.URL {
				f.filters[i].Enabled = body.Data.Enabled
			}
		}
	case "/control/filtering/refresh":
		if f.failRefresh {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	case "/control/filtering/check_host":
		reason := "NotFilteredNotFound"
		if slices.Contains(f.local, r.URL.Query().Get("name")) {
			reason = "RewriteRule"
		}
		if f.reason != "" {
			reason = f.reason
		}
		if f.contentRange != "" {
			w.Header().Set("Content-Range", f.contentRange)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"reason": reason})
	case "/control/rewrite/list":
		_ = json.NewEncoder(w).Encode(f.rewrites)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAdGuard) count(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (f *fakeAdGuard) rewriteWrites() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, "/control/rewrite/") && !strings.HasSuffix(c, "/list") {
			n++
		}
	}
	return n
}

func newFake(t *testing.T) (*fakeAdGuard, *httptest.Server) {
	t.Helper()
	fake := &fakeAdGuard{rewrites: []rewriteEntry{}}
	server := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(server.Close)
	return fake, server
}

func newProvider(t *testing.T, server *httptest.Server, dir, instanceID string, opts ...ProviderOption) (*Provider, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := &Config{
		URL: server.URL, Username: "admin", Password: "secret", TTL: 300,
		InstanceID: instanceID, FilterDir: dir, AdGuardDir: "/adguard/userfilters",
	}
	opts = append([]ProviderOption{WithProviderHTTPClient(server.Client()), WithProviderLogger(logger)}, opts...)
	p, err := New("test", cfg, opts...)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return p, logs
}

func rec(host string, rt provider.RecordType, target string) provider.Record {
	return provider.Record{Hostname: host, Type: rt, Target: target}
}

func readList(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// AdGuard Home resolves a filter rule's CNAME target on its upstream servers
// only, so an alias of a name it answers itself would not work.
func TestCNAMEToALocallyAnsweredTargetIsRefused(t *testing.T) {
	fake, server := newFake(t)
	fake.local = []string{"proxy.example.test"}
	dir := t.TempDir()
	p, _ := newProvider(t, server, dir, "prod")
	good := rec("app.example.test", provider.RecordTypeCNAME, "upstream.example.test")
	if err := p.Create(t.Context(), good); err != nil {
		t.Fatalf("Create() with an upstream target error = %v", err)
	}
	before := readList(t, dir, "dnsweaver-prod.txt")

	createErr := p.Create(t.Context(), rec("new.example.test", provider.RecordTypeCNAME, "proxy.example.test."))
	updateErr := p.Update(t.Context(), good, rec("app.example.test", provider.RecordTypeCNAME, "proxy.example.test"))

	if !errors.Is(createErr, ErrTargetAnsweredLocally) {
		t.Errorf("Create() error = %v, want ErrTargetAnsweredLocally", createErr)
	}
	if !errors.Is(updateErr, ErrTargetAnsweredLocally) {
		t.Errorf("Update() error = %v, want ErrTargetAnsweredLocally", updateErr)
	}
	if after := readList(t, dir, "dnsweaver-prod.txt"); after != before {
		t.Errorf("list changed from:\n%s\nto:\n%s", before, after)
	}
}

func TestCreateWritesAnOwnedListAndRegistersItOnce(t *testing.T) {
	fake, server := newFake(t)
	dir := t.TempDir()
	p, _ := newProvider(t, server, dir, "prod-01")
	ctx := t.Context()

	records := []provider.Record{
		rec("app.example.test", provider.RecordTypeA, "192.0.2.10"),
		rec("app.example.test", provider.RecordTypeAAAA, "2001:db8::10"),
		rec("alias.example.test", provider.RecordTypeCNAME, "app.example.test"),
	}
	for _, r := range records {
		inserted, err := p.CreateWithOutcome(ctx, r)
		if !inserted || err != nil {
			t.Fatalf("create %s = %t, %v", r.Type, inserted, err)
		}
	}

	content := readList(t, dir, "dnsweaver-prod-01.txt")
	if first, _, _ := strings.Cut(content, "\n"); first != "! dnsweaver-owner=v1 instance=prod-01" {
		t.Errorf("first line = %q, want the owner line", first)
	}
	for _, want := range []string{
		"|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.10\n",
		"|app.example.test^$dnsrewrite=NOERROR;AAAA;2001:db8::10\n",
		"|alias.example.test^$dnsrewrite=NOERROR;CNAME;app.example.test\n",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("list is missing the rule %q:\n%s", want, content)
		}
	}
	if n := fake.count("POST /control/filtering/add_url"); n != 1 {
		t.Errorf("the list was registered %d times, want once", n)
	}
	if n := fake.count("POST /control/filtering/refresh"); n != 2 {
		t.Errorf("refresh calls = %d, want 2 (every change after the registering one)", n)
	}
	if len(fake.filters) != 1 || fake.filters[0].URL != "/adguard/userfilters/dnsweaver-prod-01.txt" {
		t.Errorf("registered filters = %+v, want the list at the path AdGuard Home sees", fake.filters)
	}
}

func TestCreateOfAnExistingRuleIsNotAnInsertion(t *testing.T) {
	fake, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	r := rec("app.example.test", provider.RecordTypeA, "192.0.2.10")

	if inserted, err := p.CreateWithOutcome(t.Context(), r); !inserted || err != nil {
		t.Fatalf("first create = %t, %v", inserted, err)
	}
	before := len(fake.calls)
	if inserted, err := p.CreateWithOutcome(t.Context(), r); inserted || err != nil {
		t.Errorf("second create = %t, %v, want a no-op", inserted, err)
	}
	if len(fake.calls) != before {
		t.Errorf("a create that changed nothing called AdGuard Home: %v", fake.calls[before:])
	}
}

func TestRestartListsTheOwnedRulesBack(t *testing.T) {
	_, server := newFake(t)
	dir := t.TempDir()
	first, _ := newProvider(t, server, dir, "prod-01")
	want := rec("app.example.test", provider.RecordTypeA, "192.0.2.10")
	if _, err := first.CreateWithOutcome(t.Context(), want); err != nil {
		t.Fatal(err)
	}

	restarted, _ := newProvider(t, server, dir, "prod-01")
	owned, err := restarted.ListOwnedMembers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 1 || owned[0].Hostname != want.Hostname || owned[0].Type != want.Type || owned[0].Target != want.Target {
		t.Errorf("ListOwnedMembers() = %+v, want just %+v", owned, want)
	}
}

func TestAListThatIsNotOursIsNeitherListedNorWritten(t *testing.T) {
	tests := []struct {
		name    string
		content string
		reason  string
	}{
		{"another instance", "! dnsweaver-owner=v1 instance=other\n|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.10\n", "other"},
		{"no header", "|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.10\n", "not a dnsweaver owner header"},
		{"edited header", "! dnsweaver-owner=v2 instance=prod-01\n|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.10\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake, server := newFake(t)
			dir := t.TempDir()
			path := filepath.Join(dir, "dnsweaver-prod-01.txt")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatal(err)
			}
			p, logs := newProvider(t, server, dir, "prod-01")

			for range 2 {
				owned, err := p.ListOwnedMembers(t.Context())
				if err != nil || len(owned) != 0 {
					t.Fatalf("ListOwnedMembers() = %+v, %v, want nothing", owned, err)
				}
			}
			if n := strings.Count(logs.String(), "is not owned by this instance"); n != 1 {
				t.Errorf("warned %d times, want once:\n%s", n, logs)
			}
			if tt.reason != "" && !strings.Contains(logs.String(), tt.reason) {
				t.Errorf("the warning does not say why (want %q):\n%s", tt.reason, logs)
			}

			err := p.Create(t.Context(), rec("new.example.test", provider.RecordTypeA, "192.0.2.11"))
			if err == nil {
				t.Fatal("create wrote into a list that is not ours")
			}
			if got := readList(t, dir, "dnsweaver-prod-01.txt"); got != tt.content {
				t.Errorf("the list changed:\n%s", got)
			}
			if len(fake.filters) != 0 {
				t.Errorf("a list that is not ours was registered: %+v", fake.filters)
			}
		})
	}
}

func TestDeleteRemovesOnlyItsOwnRule(t *testing.T) {
	fake, server := newFake(t)
	dir := t.TempDir()
	p, _ := newProvider(t, server, dir, "prod-01")
	keep := rec("keep.example.test", provider.RecordTypeA, "192.0.2.1")
	drop := rec("drop.example.test", provider.RecordTypeA, "192.0.2.2")
	for _, r := range []provider.Record{keep, drop} {
		if err := p.Create(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	refreshes := fake.count("POST /control/filtering/refresh")

	if err := p.Delete(t.Context(), drop); err != nil {
		t.Fatal(err)
	}
	content := readList(t, dir, "dnsweaver-prod-01.txt")
	if strings.Contains(content, "drop.example.test") || !strings.Contains(content, "|keep.example.test^") {
		t.Errorf("list after delete:\n%s", content)
	}
	if fake.count("POST /control/filtering/refresh") != refreshes+1 {
		t.Error("a delete did not ask AdGuard Home to read the list again")
	}
}

func TestDeleteOfARecordThatIsNotInTheListChangesNothing(t *testing.T) {
	fake, server := newFake(t)
	fake.rewrites = []rewriteEntry{{Domain: "hand.example.test", Answer: "192.0.2.50"}}
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")

	if err := p.Delete(t.Context(), rec("hand.example.test", provider.RecordTypeA, "192.0.2.50")); err != nil {
		t.Fatal(err)
	}
	if n := fake.rewriteWrites(); n != 0 {
		t.Errorf("a DNS rewrite was changed (%d calls)", n)
	}
	if len(fake.filters) != 0 {
		t.Errorf("a delete that changed nothing registered a list: %+v", fake.filters)
	}
	if len(fake.rewrites) != 1 {
		t.Errorf("rewrites = %+v, want the hand-made one untouched", fake.rewrites)
	}
}

func TestListShowsRewritesButOwnedMembersDoNot(t *testing.T) {
	fake, server := newFake(t)
	fake.rewrites = []rewriteEntry{{Domain: "hand.example.test", Answer: "192.0.2.50"}}
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	if err := p.Create(t.Context(), rec("app.example.test", provider.RecordTypeA, "192.0.2.10")); err != nil {
		t.Fatal(err)
	}

	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 2 {
		t.Fatalf("List() = %+v, %v, want the rule and the rewrite", listed, err)
	}
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 || owned[0].Hostname != "app.example.test" {
		t.Errorf("ListOwnedMembers() = %+v, %v, want only the rule dnsweaver wrote", owned, err)
	}
}

func TestListDoesNotRepeatARuleThatIsAlsoARewrite(t *testing.T) {
	fake, server := newFake(t)
	fake.rewrites = []rewriteEntry{{Domain: "app.example.test", Answer: "192.0.2.10"}}
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	if err := p.Create(t.Context(), rec("app.example.test", provider.RecordTypeA, "192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	listed, err := p.List(t.Context())
	if err != nil || len(listed) != 1 {
		t.Errorf("List() = %+v, %v, want one record", listed, err)
	}
}

func TestUpdateReplacesOneRuleInOneWrite(t *testing.T) {
	_, server := newFake(t)
	dir := t.TempDir()
	p, _ := newProvider(t, server, dir, "prod-01")
	old := rec("app.example.test", provider.RecordTypeA, "192.0.2.10")
	if err := p.Create(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	if err := p.Create(t.Context(), rec("other.example.test", provider.RecordTypeA, "192.0.2.99")); err != nil {
		t.Fatal(err)
	}

	next := rec("app.example.test", provider.RecordTypeA, "192.0.2.11")
	if err := p.Update(t.Context(), old, next); err != nil {
		t.Fatal(err)
	}
	content := readList(t, dir, "dnsweaver-prod-01.txt")
	if strings.Contains(content, "192.0.2.10") || !strings.Contains(content, "NOERROR;A;192.0.2.11") || !strings.Contains(content, "other.example.test") {
		t.Errorf("list after update:\n%s", content)
	}

	err := p.Update(t.Context(), rec("hand.example.test", provider.RecordTypeA, "192.0.2.50"), next)
	if err == nil || !strings.Contains(err.Error(), "not in the filter list this instance owns") {
		t.Errorf("update of a record that is not ours = %v, want a clear refusal", err)
	}
}

func TestPendingRefreshRejectsAReplacedFile(t *testing.T) {
	for _, replacement := range []string{"! dnsweaver-owner=v1 instance=other\n", "! manual\n", ""} {
		fake, server := newFake(t)
		dir := t.TempDir()
		p, _ := newProvider(t, server, dir, "prod-01")
		if err := p.Create(t.Context(), rec("one.example.test", provider.RecordTypeA, "192.0.2.1")); err != nil {
			t.Fatal(err)
		}
		fake.mu.Lock()
		fake.failRefresh = true
		fake.mu.Unlock()
		if err := p.Create(t.Context(), rec("two.example.test", provider.RecordTypeA, "192.0.2.2")); err == nil {
			t.Fatal("expected refresh failure")
		}
		if err := os.WriteFile(filepath.Join(dir, "dnsweaver-prod-01.txt"), []byte(replacement), 0o644); err != nil {
			t.Fatal(err)
		}
		fake.mu.Lock()
		fake.failRefresh = false
		before := len(fake.calls)
		fake.mu.Unlock()
		err := p.RetryPendingPublishWithOutcome(t.Context())
		fake.mu.Lock()
		after := len(fake.calls)
		fake.mu.Unlock()
		if err == nil || after != before || !p.PublishPending() {
			t.Fatalf("retry = %v, replacement triggered %d API calls, pending = %t", err, after-before, p.PublishPending())
		}
	}
}

func TestAFailedRefreshWaitsForExplicitRetry(t *testing.T) {
	fake, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	if err := p.Create(t.Context(), rec("one.example.test", provider.RecordTypeA, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	fake.failRefresh = true
	fake.mu.Unlock()
	if err := p.Create(t.Context(), rec("two.example.test", provider.RecordTypeA, "192.0.2.2")); err == nil {
		t.Fatal("a create AdGuard Home could not read reported success")
	}
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 2 {
		t.Fatalf("the file should hold both rules: %+v, %v", owned, err)
	}

	fake.mu.Lock()
	fake.failRefresh = false
	fake.mu.Unlock()
	before := fake.count("POST /control/filtering/refresh")
	if _, err := p.List(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fake.count("POST /control/filtering/refresh") != before {
		t.Fatal("inventory activated a pending filter")
	}
	if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fake.count("POST /control/filtering/refresh") != before+1 {
		t.Error("pending refresh was not retried")
	}
	before = fake.count("POST /control/filtering/refresh")
	if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.List(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fake.count("POST /control/filtering/refresh") != before {
		t.Error("List refreshed again after the retry succeeded")
	}
}

func TestAListSwitchedOffInAdGuardHomeIsSwitchedBackOn(t *testing.T) {
	fake, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	if err := p.Create(t.Context(), rec("one.example.test", provider.RecordTypeA, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.filters[0].Enabled = false
	fake.mu.Unlock()

	if err := p.Create(t.Context(), rec("two.example.test", provider.RecordTypeA, "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	if !fake.filters[0].Enabled {
		t.Error("the list is still switched off")
	}
	if fake.count("POST /control/filtering/set_url") != 1 {
		t.Errorf("calls: %v", fake.calls)
	}
}

func TestAListRemovedInAdGuardHomeIsRegisteredAgain(t *testing.T) {
	fake, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	if err := p.Create(t.Context(), rec("one.example.test", provider.RecordTypeA, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.filters = nil
	fake.mu.Unlock()

	if err := p.Create(t.Context(), rec("two.example.test", provider.RecordTypeA, "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	if len(fake.filters) != 1 {
		t.Errorf("filters = %+v, want the list registered again", fake.filters)
	}
}

func TestTwoWritersOfOneListLoseNothing(t *testing.T) {
	_, server := newFake(t)
	dir := t.TempDir()
	// Two providers stand for two processes: they share the file and the
	// lock file but not the in-process mutex.
	a, _ := newProvider(t, server, dir, "prod-01")
	b, _ := newProvider(t, server, dir, "prod-01")

	const each = 25
	var wg sync.WaitGroup
	for w, p := range []*Provider{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				r := rec(fmt.Sprintf("w%d-%02d.example.test", w, i), provider.RecordTypeA, fmt.Sprintf("192.0.2.%d", w*100+i+1))
				if err := p.Create(context.Background(), r); err != nil {
					t.Errorf("create: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	owned, err := a.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 2*each {
		t.Errorf("the list holds %d rules (%v), want %d", len(owned), err, 2*each)
	}
}

func TestOnlyAddressAndNameRecordsAreCreated(t *testing.T) {
	fake, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")

	if err := p.Create(t.Context(), rec("x.example.test", provider.RecordTypeTXT, "v=1")); err != nil {
		t.Errorf("TXT create = %v, want a silent skip", err)
	}
	if err := p.Create(t.Context(), rec("x.example.test", provider.RecordTypeSRV, "0 0 1 y")); err == nil {
		t.Error("SRV create succeeded")
	}
	for _, bad := range []provider.Record{
		rec("x.example.test", provider.RecordTypeA, "2001:db8::1"),
		rec("x.example.test", provider.RecordTypeAAAA, "192.0.2.1"),
		rec("x.example.test", provider.RecordTypeCNAME, "*.example.test"),
		rec("bad host", provider.RecordTypeA, "192.0.2.1"),
		rec("x.example.test", provider.RecordTypeA, "192.0.2.1\n|evil^$dnsrewrite=NOERROR;A;192.0.2.2"),
	} {
		if err := p.Create(t.Context(), bad); err == nil {
			t.Errorf("create of %+v succeeded", bad)
		}
	}
	if len(fake.filters) != 0 {
		t.Errorf("a record that was not written registered a list: %+v", fake.filters)
	}
}

func TestProvenanceIsTheOwnedListForAddressAndNameRecords(t *testing.T) {
	_, server := newFake(t)
	p, _ := newProvider(t, server, t.TempDir(), "prod-01")
	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME} {
		if got := p.InsertionProvenanceFor(rt); got != provider.ProvenanceContainer || !p.CanConfirmInsertionFor(rt) {
			t.Errorf("%s: provenance = %v, want container", rt, got)
		}
	}
	if p.InsertionProvenanceFor(provider.RecordTypeTXT) != provider.ProvenanceNone {
		t.Error("TXT should have no provenance")
	}
}

func TestRuleRoundTrip(t *testing.T) {
	for _, r := range []listRecord{
		{"app.example.test", provider.RecordTypeA, "192.0.2.10"},
		{"app.example.test", provider.RecordTypeAAAA, "2001:db8::10"},
		{"*.apps.example.test", provider.RecordTypeA, "192.0.2.10"},
		{"alias.example.test", provider.RecordTypeCNAME, "app.example.test"},
	} {
		rule, err := formatRule(r)
		if err != nil {
			t.Fatalf("formatRule(%+v) = %v", r, err)
		}
		if back, ok := parseRule(rule); !ok || back != r {
			t.Errorf("parseRule(%q) = %+v, %t, want %+v", rule, back, ok, r)
		}
	}
	for _, line := range []string{"", "! comment", "||app.example.test^", "|app.example.test^$dnsrewrite=NXDOMAIN", "|app.example.test^$dnsrewrite=NOERROR;TXT;x"} {
		if _, ok := parseRule(line); ok {
			t.Errorf("parseRule(%q) read a record from a line that is not one", line)
		}
	}
}

// Only an answer AdGuard Home gave in full says where a target comes from.
func TestCNAMETargetCheckRefusesAnUnclearAnswer(t *testing.T) {
	for _, tc := range []struct{ name, reason, contentRange string }{
		{name: "unknown reason", reason: "SomethingNew"},
		{name: "failed check", reason: "NotFilteredError"},
		{name: "partial reply", reason: "NotFilteredNotFound", contentRange: "bytes 0-9/90"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, server := newFake(t)
			fake.reason, fake.contentRange = tc.reason, tc.contentRange
			p, _ := newProvider(t, server, t.TempDir(), "prod")
			if err := p.CheckInsertion(t.Context(), rec("app.example.test", provider.RecordTypeCNAME, "upstream.example.test")); err == nil {
				t.Fatal("CheckInsertion() accepted a target nobody confirmed")
			}
		})
	}
}

func TestRestoreMemberSkipsTheTargetCheck(t *testing.T) {
	fake, server := newFake(t)
	fake.local = []string{"proxy.example.test"}
	p, _ := newProvider(t, server, t.TempDir(), "prod")
	record := rec("app.example.test", provider.RecordTypeCNAME, "proxy.example.test")
	if inserted, err := p.RestoreMember(t.Context(), record); err != nil || !inserted {
		t.Fatalf("RestoreMember() = %v, %v; want the rule back", inserted, err)
	}
}
