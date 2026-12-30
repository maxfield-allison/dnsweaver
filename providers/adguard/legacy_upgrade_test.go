package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const (
	upgradeDomain = "app.example.test"
	upgradeA      = `{"domain":"app.example.test","answer":"192.0.2.1","enabled":true}`
	upgradeAAAA   = `{"domain":"app.example.test","answer":"2001:db8::1"}`
	upgradeCNAME  = `{"domain":"app.example.test","answer":"target.example.test","enabled":true}`
	upgradePeer   = `{"domain":"control.example.test","answer":"192.0.2.9","enabled":false}`
	upgradeRawErr = "upstream diagnostic must stay private"
)

func TestMigrateLegacyRewritePreservesAndRecovers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		raw    string
		kind   provider.RecordType
		target string
	}{
		{"A", upgradeA, provider.RecordTypeA, "192.0.2.1"},
		{"AAAA", upgradeAAAA, provider.RecordTypeAAAA, "2001:db8::1"},
		{"CNAME", upgradeCNAME, provider.RecordTypeCNAME, "target.example.test"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t, tt.raw, upgradePeer)
			f.dropDeleteReply = true
			desired := provider.Record{Hostname: upgradeDomain, Type: tt.kind, Target: tt.target}
			p := f.provider(t)
			f.writeFile(t, p.list.header()+"|manual.example.test^$dnsrewrite=NOERROR;A;192.0.2.7\n")
			options := f.options()
			got, err := p.MigrateLegacyRewrite(t.Context(), desired, []byte(tt.raw), options)
			if err != nil || got.Hostname != desired.Hostname || !provider.SameRecordMember(got, desired) {
				t.Fatalf("migration = %+v, %v", got, err)
			}
			// Fresh process reading the same file and backup must refresh the
			// rule and confirm DNS without issuing another destructive call.
			p = f.provider(t)
			got, err = p.MigrateLegacyRewrite(t.Context(), desired, []byte(tt.raw), options)
			if err != nil || !provider.SameRecordMember(got, desired) {
				t.Fatalf("recovery = %+v, %v", got, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.publishes != 4 || f.deletes != 1 || f.saves != 1 || f.dnsChecks != 5 {
				t.Fatalf("effects = publish %d, delete %d, backup %d, DNS %d", f.publishes, f.deletes, f.saves, f.dnsChecks)
			}
			if !slices.Equal(f.rows, []string{upgradePeer}) {
				t.Fatalf("legacy inventory changed unexpectedly: %v", f.rows)
			}
			owned, err := os.ReadFile(f.file)
			if err != nil || !bytes.Contains(owned, []byte("|manual.example.test^$dnsrewrite=NOERROR;A;192.0.2.7\n")) {
				t.Fatal("existing owned filter rule was not preserved")
			}
		})
	}
}

// The rewrite works while AdGuard Home answers its target, and the filter rule
// that would replace it does not. The rewrite has to stay.
func TestMigrateLegacyRewriteKeepsACNAMEWhoseTargetAdGuardAnswers(t *testing.T) {
	f := newUpgradeFixture(t, upgradeCNAME, upgradePeer)
	f.targetLocal = true
	desired := provider.Record{Hostname: upgradeDomain, Type: provider.RecordTypeCNAME, Target: "target.example.test"}

	_, err := f.provider(t).MigrateLegacyRewrite(t.Context(), desired, []byte(upgradeCNAME), f.options())

	if !errors.Is(err, ErrTargetAnsweredLocally) {
		t.Fatalf("migration error = %v, want ErrTargetAnsweredLocally", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishes != 0 || f.deletes != 0 || f.saves != 0 || !slices.Equal(f.rows, []string{upgradeCNAME, upgradePeer}) {
		t.Fatalf("effects = publish %d, delete %d, backup %d, rows %v; want none", f.publishes, f.deletes, f.saves, f.rows)
	}
}

func TestMigrateLegacyRewriteHoldsBeforeMutation(t *testing.T) {
	for _, tt := range []struct {
		name string
		rows []string
		edit func(*testing.T, *upgradeFixture, *Provider, *LegacyRewriteMigrationOptions)
	}{
		{name: "disabled", rows: []string{`{"domain":"app.example.test","answer":"192.0.2.1","enabled":false}`}},
		{name: "duplicates", rows: []string{upgradeA, upgradeA}},
		{name: "same-name different type", rows: []string{upgradeA, upgradeAAAA}},
		{name: "same name disabled", rows: []string{upgradeA, `{"domain":"APP.example.test.","answer":"192.0.2.2","enabled":false}`}},
		{name: "applicable wildcard", rows: []string{upgradeA, `{"domain":"*.test","answer":"192.0.2.3"}`}},
		{name: "legacy bare wildcard", rows: []string{upgradeA, `{"domain":"*","answer":"192.0.2.3"}`}},
		{name: "owned bare wildcard", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"|*^$dnsrewrite=NOERROR;A;192.0.2.9\n")
		}},
		{name: "owned embedded wildcard", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"|app*.example.test^$dnsrewrite=NOERROR;A;192.0.2.9\n")
		}},
		{name: "owned wildcard with repeated trailing dots", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"|*.example.test..^$dnsrewrite=NOERROR;A;192.0.2.9\n")
		}},
		{name: "no legacy evidence", rows: []string{upgradePeer}},
		{name: "partial HTTP status", edit: func(_ *testing.T, f *upgradeFixture, _ *Provider, _ *LegacyRewriteMigrationOptions) {
			f.readStatus = http.StatusPartialContent
		}},
		{name: "content range on HTTP 200", edit: func(_ *testing.T, f *upgradeFixture, _ *Provider, _ *LegacyRewriteMigrationOptions) {
			f.contentRange = "items 0-0/2"
		}},
		{name: "filtering disabled", edit: func(_ *testing.T, f *upgradeFixture, _ *Provider, _ *LegacyRewriteMigrationOptions) {
			f.filteringDisabled = true
		}},
		{name: "no exclusive window", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.ExclusiveWindowConfirmed = false
		}},
		{name: "missing backup reader", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.LoadBackup = nil
		}},
		{name: "missing DNS proof", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.VerifyDNS = nil
		}},
		{name: "missing witness proof", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.VerifyWitness = nil
		}},
		{name: "corrupt backup", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.LoadBackup = func(context.Context) ([]json.RawMessage, error) { return nil, errors.New(upgradeRawErr) }
		}},
		{name: "backup could not be saved", edit: func(_ *testing.T, _ *upgradeFixture, _ *Provider, options *LegacyRewriteMigrationOptions) {
			options.SaveBackup = func(context.Context, []json.RawMessage) error { return errors.New(upgradeRawErr) }
		}},
		{name: "foreign file", edit: func(t *testing.T, f *upgradeFixture, _ *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, "! dnsweaver-owner=v1 instance=someone-else\n")
		}},
		{name: "witness marker conflicts", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"! dnsweaver-upgrade-witness=v1 other 2001:db8::1\n")
		}},
		{name: "bare reserved witness marker", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"! dnsweaver-upgrade-witness\n")
		}},
		{name: "truncated witness marker", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"! dnsweaver-upgrade-witness=v1\n")
		}},
		{name: "unknown witness marker version", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			f.writeFile(t, p.list.header()+"! dnsweaver-upgrade-witness=v2 some-marker\n")
		}},
		{name: "detached witness rule", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			raw, err := parseRawRewrite([]byte(upgradeA))
			if err != nil {
				t.Fatal(err)
			}
			witness := p.upgradeWitness(raw, "")
			f.writeFile(t, p.list.header()+witness.marker+"2001:db8::1\n! intervening comment\n|"+witness.name+"^$dnsrewrite=NOERROR;AAAA;2001:db8::1\n")
		}},
		{name: "unmarked witness lookalike", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			raw, err := parseRawRewrite([]byte(upgradeA))
			if err != nil {
				t.Fatal(err)
			}
			witness := p.upgradeWitness(raw, "")
			f.writeFile(t, p.list.header()+"|"+witness.name+"^$dnsrewrite=NOERROR;AAAA;2001:db8::1\n")
		}},
		{name: "symlink with owned target", edit: func(t *testing.T, f *upgradeFixture, p *Provider, _ *LegacyRewriteMigrationOptions) {
			target := filepath.Join(filepath.Dir(f.file), "target.txt")
			if err := os.WriteFile(target, []byte(p.list.header()+"|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, f.file); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rows := tt.rows
			if rows == nil {
				rows = []string{upgradeA}
			}
			f := newUpgradeFixture(t, rows...)
			p := f.provider(t)
			options := f.options()
			if tt.edit != nil {
				tt.edit(t, f, p, &options)
			}
			f.assertHold(t, p, options)
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.saves != 0 || f.publishes != 0 || f.deletes != 0 {
				t.Fatalf("held migration made changes: %d backups, %d publishes, %d deletes", f.saves, f.publishes, f.deletes)
			}
		})
	}
}

func TestMigrateLegacyRewriteHoldsOnFailedTransitions(t *testing.T) {
	for _, tt := range []struct {
		name    string
		edit    func(*upgradeFixture)
		deletes int
	}{
		{name: "publication fails", edit: func(f *upgradeFixture) { f.publishStatus = http.StatusBadRequest }},
		{name: "publication reports stale filter", edit: func(f *upgradeFixture) { f.reportStaleFilter = true }},
		{name: "publication acknowledged before activation", edit: func(f *upgradeFixture) { f.holdActivation = true }},
		{name: "served DNS fails before delete", edit: func(f *upgradeFixture) { f.dnsFailure = 1 }},
		{name: "complete inventory drifts before delete", edit: func(f *upgradeFixture) {
			f.changeOnRead = 2
			f.changedRows = []string{upgradeA}
		}},
		{name: "delete rejected without effect", edit: func(f *upgradeFixture) {
			f.deleteStatus = http.StatusBadRequest
			f.keepOnDelete = true
		}, deletes: 1},
		{name: "post-delete inventory loses control row", edit: func(f *upgradeFixture) {
			f.changeOnRead = 3
			f.changedRows = []string{}
		}, deletes: 1},
		{name: "post-delete read fails", edit: func(f *upgradeFixture) { f.failOnRead = 3 }, deletes: 1},
		{name: "served DNS fails after delete", edit: func(f *upgradeFixture) { f.dnsFailure = 2 }, deletes: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t, upgradeA, upgradePeer)
			tt.edit(f)
			p := f.provider(t)
			f.assertHold(t, p, f.options())
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.deletes != tt.deletes || len(f.backup) != 2 {
				t.Fatalf("delete calls = %d, backup rows = %d", f.deletes, len(f.backup))
			}
		})
	}
}

func TestMigrateLegacyRewriteRequiresFreshWitnessAfterRestart(t *testing.T) {
	f := newUpgradeFixture(t, upgradeA, upgradePeer)
	f.dnsFailure = 1 // A first witness was active, but the alias answer was unverified.
	f.assertHold(t, f.provider(t), f.options())
	f.mu.Lock()
	stale := f.activeWitness
	f.holdActivation = true // Keep serving the old witness on the next attempt.
	f.mu.Unlock()
	f.assertHold(t, f.provider(t), f.options())
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deletes != 0 || stale == nil || f.lastRequestedWitness == "" || f.lastRequestedWitness == stale.Target {
		t.Fatal("a fresh witness value was not required before legacy deletion")
	}
}

func TestMigrateLegacyRewriteResumesCleanupWithoutRenewingWitness(t *testing.T) {
	f := newUpgradeFixture(t, upgradeA, upgradePeer)
	f.holdCleanup = true
	p := f.provider(t)
	options := f.options()
	f.assertHold(t, p, options)
	f.mu.Lock()
	deleted, published, positive := f.deletes, f.publishes, f.witnessPositives
	f.holdCleanup = false
	f.mu.Unlock()
	if deleted != 1 {
		t.Fatal("expected legacy retirement before the witness cleanup failure")
	}
	got, err := f.provider(t).MigrateLegacyRewrite(t.Context(), upgradeDesiredA(), []byte(upgradeA), options)
	if err != nil || !provider.SameRecordMember(got, upgradeDesiredA()) {
		t.Fatalf("cleanup recovery = %+v, %v", got, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deletes != deleted || f.publishes != published+1 || f.witnessPositives != positive || f.activeWitness != nil {
		t.Fatal("cleanup recovery renewed the witness, replayed retirement or left the witness active")
	}
	content, err := os.ReadFile(f.file)
	if err != nil || bytes.Contains(content, []byte("dnsweaver-upgrade")) {
		t.Fatal("cleanup recovery left witness metadata behind")
	}
}

func TestMigrateLegacyRewriteRecoversAfterRetirementBeforeCleanup(t *testing.T) {
	f := newUpgradeFixture(t, upgradeA, upgradePeer)
	f.dnsFailure = 2
	options := f.options()
	f.assertHold(t, f.provider(t), options)
	got, err := f.provider(t).MigrateLegacyRewrite(t.Context(), upgradeDesiredA(), []byte(upgradeA), options)
	if err != nil || !provider.SameRecordMember(got, upgradeDesiredA()) {
		t.Fatalf("retirement recovery = %+v, %v", got, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deletes != 1 || f.witnessPositives != 2 || f.activeWitness != nil {
		t.Fatal("retirement recovery did not prove a fresh witness and remove it without replaying deletion")
	}
}

func TestMigrateLegacyRewriteHoldsRecoveryWithMissingProof(t *testing.T) {
	for _, backupPresent := range []bool{false, true} {
		t.Run(fmt.Sprintf("backup present %t", backupPresent), func(t *testing.T) {
			f := newUpgradeFixture(t, upgradePeer)
			p := f.provider(t)
			if backupPresent {
				f.backup = []json.RawMessage{[]byte(upgradeA), []byte(upgradePeer)}
			} else {
				f.writeFile(t, p.list.header()+"|app.example.test^$dnsrewrite=NOERROR;A;192.0.2.1\n")
			}
			f.assertHold(t, p, f.options())
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.publishes != 0 || f.deletes != 0 {
				t.Fatal("an incomplete recovery caused a rewrite or filter change")
			}
		})
	}
}

func TestUpgradeCandidatesRejectsMalformedInventory(t *testing.T) {
	for _, tt := range []struct {
		name, body, contentRange string
	}{
		{name: "partial range", body: "[]", contentRange: "items 0-1/8"},
		{name: "null inventory", body: "null"},
		{name: "null row", body: "[null]"},
		{name: "duplicate domain", body: `[{"domain":"app.example.test","domain":"control.example.test","answer":"192.0.2.1"}]`},
		{name: "duplicate enabled", body: `[{"domain":"app.example.test","answer":"192.0.2.1","enabled":false,"enabled":true}]`},
		{name: "case variant domain", body: `[{"domain":"control.example.test","Domain":"app.example.test","answer":"192.0.2.1"}]`},
		{name: "case variant answer", body: `[{"domain":"app.example.test","answer":"192.0.2.1","Answer":"192.0.2.2"}]`},
		{name: "case variant enabled", body: `[{"domain":"app.example.test","answer":"192.0.2.1","Enabled":false}]`},
		{name: "domain alias only", body: `[{"Domain":"app.example.test","answer":"192.0.2.1"}]`},
		{name: "null answer", body: `[{"domain":"app.example.test","answer":null}]`},
		{name: "extension", body: `[{"domain":"app.example.test","answer":"192.0.2.1","disabled":false}]`},
		{name: "null enabled", body: `[{"domain":"app.example.test","answer":"192.0.2.1","enabled":null}]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.readBody, f.contentRange = tt.body, tt.contentRange
			p := f.provider(t)
			if candidates, err := p.UpgradeCandidates(t.Context(), []provider.Record{upgradeDesiredA()}); err == nil || candidates != nil {
				t.Errorf("ambiguous inventory produced candidates: %v, %v", candidates, err)
			}
			if states, err := p.InspectUpgradeCandidates(t.Context(), "fixture", nil); (err == nil) != (tt.name == "extension") {
				t.Errorf("live inspection = %v, %v", states, err)
			}
		})
	}
}

func TestUpgradeCandidatesReturnsExactUnambiguousRawRow(t *testing.T) {
	raw := `{"answer":"192.0.2.1", "domain":"app.example.test","enabled":true}`
	f := newUpgradeFixture(t, raw, upgradePeer)
	p := f.provider(t)
	candidates, err := p.UpgradeCandidates(t.Context(), []provider.Record{upgradeDesiredA()})
	if err != nil || len(candidates) != 1 || string(candidates[0].Raw) != raw || candidates[0].Section != "rewrite/list" {
		t.Fatalf("capture produced %v, %v", candidates, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishes != 0 || f.deletes != 0 || f.saves != 0 {
		t.Fatal("read-only candidate preview mutated backend")
	}
}

type upgradeFixture struct {
	server *httptest.Server
	file   string
	mu     sync.Mutex

	rows         []string
	changedRows  []string
	changeOnRead int
	failOnRead   int
	readStatus   int
	readBody     string
	contentRange string
	reads        int

	filteringDisabled bool
	targetLocal       bool
	reportStaleFilter bool
	holdActivation    bool
	holdCleanup       bool
	activeWitness     *listRecord
	registered        bool
	loadedRules       uint64
	publishStatus     int
	keepOnDelete      bool
	dropDeleteReply   bool
	deleteStatus      int
	publishes         int
	deletes           int

	backup     []json.RawMessage
	saves      int
	dnsChecks  int
	dnsFailure int

	witnessPositives     int
	lastRequestedWitness string
}

func newUpgradeFixture(t *testing.T, rows ...string) *upgradeFixture {
	t.Helper()
	f := &upgradeFixture{file: filepath.Join(t.TempDir(), "managed.txt"), rows: rows}
	f.server = httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(f.server.Close)
	return f
}

func (f *upgradeFixture) provider(t *testing.T) *Provider {
	t.Helper()
	p, err := New("upgrade", &Config{
		URL: f.server.URL, Username: "fixture", Password: "fixture", InstanceID: "upgrade",
		Zone: "example.test", FilterDir: filepath.Dir(f.file), FilterFile: filepath.Base(f.file),
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *upgradeFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "GET /control/rewrite/list":
		f.serveRewrites(w)
	case "GET /control/filtering/status":
		var list []filterEntry
		if f.registered {
			list = []filterEntry{{URL: f.file, Name: "dnsweaver", Enabled: true, RulesCount: f.loadedRules}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": !f.filteringDisabled, "filters": list})
	case "POST /control/filtering/add_url", "POST /control/filtering/refresh":
		f.publishes++
		if f.publishStatus != 0 {
			http.Error(w, upgradeRawErr, f.publishStatus)
			return
		}
		f.registered = true
		if !f.reportStaleFilter {
			file, err := os.ReadFile(f.file)
			if err != nil {
				http.Error(w, upgradeRawErr, http.StatusInternalServerError)
				return
			}
			f.loadedRules = uint64(bytes.Count(file, []byte("$dnsrewrite=")))
			f.loadWitness(file)
		}
	case "GET /control/filtering/check_host":
		reason := "NotFilteredNotFound"
		if f.targetLocal {
			reason = "Rewrite"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"reason": reason})
	case "POST /control/rewrite/delete":
		f.serveDelete(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *upgradeFixture) loadWitness(file []byte) {
	var active *listRecord
	for _, line := range strings.Split(string(file), "\n") {
		if record, ok := parseRule(line); ok && strings.HasPrefix(record.Hostname, "dnsweaver-upgrade-") {
			active = &record
		}
	}
	switch {
	case active != nil && f.holdActivation, active == nil && f.holdCleanup:
		return
	default:
		f.activeWitness = active
	}
}

func (f *upgradeFixture) serveRewrites(w http.ResponseWriter) {
	f.reads++
	if f.reads == f.failOnRead {
		http.Error(w, upgradeRawErr, http.StatusBadGateway)
		return
	}
	if f.contentRange != "" {
		w.Header().Set("Content-Range", f.contentRange)
	}
	if f.readStatus != 0 {
		w.WriteHeader(f.readStatus)
	}
	if f.readBody != "" {
		_, _ = fmt.Fprint(w, f.readBody)
		return
	}
	rows := f.rows
	if f.reads == f.changeOnRead {
		rows = f.changedRows
	}
	_, _ = fmt.Fprintf(w, "[%s]", strings.Join(rows, ","))
}

func (f *upgradeFixture) serveDelete(w http.ResponseWriter, r *http.Request) {
	f.deletes++
	var candidate rewriteEntry
	if err := json.NewDecoder(r.Body).Decode(&candidate); err != nil || candidate.Domain != upgradeDomain {
		http.Error(w, "wrong delete request", http.StatusBadRequest)
		return
	}
	if !f.keepOnDelete {
		// The real AdGuard endpoint removes every equivalent row, even a
		// disabled duplicate. The adapter has to rule those out before POST.
		f.rows = slices.DeleteFunc(f.rows, func(raw string) bool {
			var row rewriteEntry
			return json.Unmarshal([]byte(raw), &row) == nil && candidate.Domain == row.Domain && candidate.Answer == row.Answer
		})
	}
	if f.dropDeleteReply {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, upgradeRawErr, http.StatusInternalServerError)
			return
		}
		_ = conn.Close() // The backend has committed the request and loses the HTTP reply.
		return
	}
	if f.deleteStatus != 0 {
		http.Error(w, upgradeRawErr, f.deleteStatus)
		return
	}
}

func (f *upgradeFixture) options() LegacyRewriteMigrationOptions {
	return LegacyRewriteMigrationOptions{
		ExclusiveWindowConfirmed: true,
		LoadBackup: func(context.Context) ([]json.RawMessage, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.backup == nil {
				return nil, os.ErrNotExist
			}
			return f.backup, nil
		},
		SaveBackup: func(_ context.Context, backup []json.RawMessage) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.backup != nil || f.publishes != 0 || f.deletes != 0 {
				return errors.New("backup must precede publication and cannot replace evidence")
			}
			f.backup = backup
			f.saves++
			return nil
		},
		VerifyDNS: func(_ context.Context, _ provider.Record) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.dnsChecks++
			if !f.registered || f.dnsChecks == f.dnsFailure {
				return errors.New(upgradeRawErr)
			}
			return nil
		},
		VerifyWitness: func(_ context.Context, expected provider.Record, present bool) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if present {
				f.lastRequestedWitness = expected.Target
				if f.activeWitness == nil || f.activeWitness.Hostname != expected.Hostname || f.activeWitness.Target != expected.Target {
					return errors.New(upgradeRawErr)
				}
				f.witnessPositives++
			} else if f.activeWitness != nil {
				return errors.New(upgradeRawErr)
			}
			return nil
		},
	}
}

func (f *upgradeFixture) writeFile(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(f.file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *upgradeFixture) assertHold(t *testing.T, p *Provider, options LegacyRewriteMigrationOptions) {
	t.Helper()
	got, err := p.MigrateLegacyRewrite(t.Context(), upgradeDesiredA(), []byte(upgradeA), options)
	if err == nil || got.Hostname != "" || strings.Contains(err.Error(), upgradeRawErr) {
		t.Fatalf("migration should hold without leaking an upstream body: %+v, %v", got, err)
	}
}

func upgradeDesiredA() provider.Record {
	return provider.Record{Hostname: upgradeDomain, Type: provider.RecordTypeA, Target: "192.0.2.1"}
}
