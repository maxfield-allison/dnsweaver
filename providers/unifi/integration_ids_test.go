//go:build integration

package unifi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/idledger"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// These tests exercise the policy-ID file against a live UniFi OS Server or
// console running Network 10.6 or later: what ownership each provider call
// proves, and whether the console's own duplicate check holds under concurrent
// writers. They read the same environment as TestIntegration_FullCRUD.
//
// Every name sits under one per-run zone, and cleanup deletes by ID only the
// policies in that zone, so the tests never touch other records.
//
// To run: go test -tags=integration -run TestIntegrationIDs ./providers/unifi/ -v

// idsRun holds the shared state of one test run.
type idsRun struct {
	t        *testing.T
	zone     string
	stateDir string
	admin    *Provider // creates hand-made policies and reads the console directly
	siteID   string
}

func newIDsRun(t *testing.T) *idsRun {
	t.Helper()
	if os.Getenv("UNIFI_TEST_API_KEY") == "" {
		t.Skip("UNIFI_TEST_API_KEY not set")
	}
	r := &idsRun{t: t, zone: "ids-" + randomSuffix(t) + ".dnsweaver.test", stateDir: t.TempDir()}
	r.admin = r.provider("admin", "", nil, nil)
	ctx := context.Background()
	if err := r.admin.Ping(ctx); err != nil {
		t.Fatalf("Ping() failed: %v", err)
	}
	siteID, err := r.admin.resolveSiteID(ctx)
	if err != nil {
		t.Fatalf("resolveSiteID() failed: %v", err)
	}
	r.siteID = siteID
	t.Cleanup(r.cleanup)
	return r
}

// provider builds a provider with its own HTTP client. An empty stateDir keeps
// no IDs; instance names the ID file's owner. wrap, when set, wraps the
// client's transport.
func (r *idsRun) provider(instance, stateDir string, logger *slog.Logger, wrap func(http.RoundTripper) http.RoundTripper) *Provider {
	r.t.Helper()
	skipVerify := !strings.EqualFold(envOr("UNIFI_TEST_TLS_SKIP_VERIFY", "true"), "false")
	httpClient := httputil.NewClient(&httputil.ClientConfig{TLS: &httputil.TLSConfig{InsecureSkip: skipVerify}})
	if wrap != nil {
		base := httpClient.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		httpClient.Transport = wrap(base)
	}
	opts := []ProviderOption{WithProviderHTTPClient(httpClient)}
	if logger != nil {
		opts = append(opts, WithProviderLogger(logger))
	}
	p, err := New(instance, &Config{
		URL:        envOr("UNIFI_TEST_URL", "https://192.168.1.1"),
		APIKey:     os.Getenv("UNIFI_TEST_API_KEY"),
		Site:       envOr("UNIFI_TEST_SITE", DefaultSite),
		TTL:        300,
		StateDir:   stateDir,
		InstanceID: instance,
	}, opts...)
	if err != nil {
		r.t.Fatalf("New() error: %v", err)
	}
	return p
}

func (r *idsRun) name(label string) string { return label + "." + r.zone }

// rows returns the console's policies for one hostname.
func (r *idsRun) rows(ctx context.Context, hostname string) []dnsPolicy {
	r.t.Helper()
	policies, err := r.admin.client.ListDNSPolicies(ctx, r.siteID)
	if err != nil {
		r.t.Fatalf("ListDNSPolicies() failed: %v", err)
	}
	var out []dnsPolicy
	for _, pol := range policies {
		if sameHostname(pol.Domain, hostname) {
			out = append(out, pol)
		}
	}
	return out
}

// handMade creates a policy the way an operator would, with no ID file.
func (r *idsRun) handMade(record provider.Record) dnsPolicy {
	r.t.Helper()
	pol, err := recordToPolicy(record, 300)
	if err != nil {
		r.t.Fatalf("recordToPolicy(): %v", err)
	}
	created, err := r.admin.client.CreateDNSPolicy(context.Background(), r.siteID, pol)
	if err != nil {
		r.t.Fatalf("hand-made create of %s: %v", record.Hostname, err)
	}
	return created
}

// cleanup deletes every policy in this run's zone, by ID.
func (r *idsRun) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	policies, err := r.admin.client.ListDNSPolicies(ctx, r.siteID)
	if err != nil {
		r.t.Errorf("cleanup: listing policies: %v", err)
		return
	}
	for _, pol := range policies {
		if !r.inRun(pol.Domain) {
			continue
		}
		if err := r.admin.client.DeleteDNSPolicy(ctx, r.siteID, pol.ID); err != nil && !provider.IsNotFound(err) {
			r.t.Errorf("cleanup: deleting policy %s (%s): %v", pol.ID, pol.Domain, err)
		}
	}
}

func (r *idsRun) inRun(hostname string) bool {
	return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(hostname), "."), "."+r.zone)
}

// restart returns a provider for the same instance and state, as after a restart.
func (r *idsRun) restart(instance string, logger *slog.Logger) *Provider {
	return r.provider(instance, r.stateDir, logger, nil)
}

// ownedIn lists what p owns in this run's zone, sorted by hostname.
func (r *idsRun) ownedIn(ctx context.Context, p *Provider) []provider.Record {
	r.t.Helper()
	members, err := p.ListOwnedMembers(ctx)
	if err != nil {
		r.t.Fatalf("ListOwnedMembers() failed: %v", err)
	}
	var out []provider.Record
	for _, m := range members {
		if r.inRun(m.Hostname) {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b provider.Record) int { return strings.Compare(a.Hostname, b.Hostname) })
	return out
}

func hostnames(records []provider.Record) []string {
	var out []string
	for _, rec := range records {
		out = append(out, rec.Hostname)
	}
	return out
}

func warnLogger(buf *syncBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// Cases 1 and 2: a create returns the policy as stored, its ID reaches the ID
// file, and a restarted provider lists exactly its own rows.
func TestIntegrationIDs_CreateAndRestartListing(t *testing.T) {
	r := newIDsRun(t)
	ctx := context.Background()
	records := []provider.Record{
		{Hostname: r.name("host"), Type: provider.RecordTypeA, Target: "10.99.98.1"},
		{Hostname: r.name("host6"), Type: provider.RecordTypeAAAA, Target: "2001:db8:98::1"},
		{Hostname: r.name("alias"), Type: provider.RecordTypeCNAME, Target: r.name("host")},
	}
	p := r.provider("trial-a", r.stateDir, nil, nil)
	for _, rec := range records {
		inserted, err := p.CreateWithOutcome(ctx, rec)
		if err != nil || !inserted {
			t.Fatalf("CreateWithOutcome(%s %s) = (%v, %v), want inserted", rec.Hostname, rec.Type, inserted, err)
		}
	}

	// Another instance and a hand-made policy sit beside ours.
	other := r.provider("trial-b", r.stateDir, nil, nil)
	if _, err := other.CreateWithOutcome(ctx, provider.Record{Hostname: r.name("other"), Type: provider.RecordTypeA, Target: "10.99.98.9"}); err != nil {
		t.Fatalf("other instance create: %v", err)
	}
	r.handMade(provider.Record{Hostname: r.name("manual"), Type: provider.RecordTypeA, Target: "10.99.98.8"})

	t.Run("the console stores each policy with an id and the user-defined origin", func(t *testing.T) {
		for _, rec := range records {
			rows := r.rows(ctx, rec.Hostname)
			if len(rows) != 1 {
				t.Fatalf("%s: %d rows on the console, want 1", rec.Hostname, len(rows))
			}
			pol := rows[0]
			if pol.ID == "" || !pol.Enabled {
				t.Errorf("%s: listed policy lacks an id or is disabled: %+v", rec.Hostname, pol)
			}
			if pol.Metadata == nil || pol.Metadata.Origin != originUserDefined {
				t.Errorf("%s: metadata = %+v, want origin %s", rec.Hostname, pol.Metadata, originUserDefined)
			}
		}
	})

	t.Run("the create reply carries the id and the stored fields", func(t *testing.T) {
		probe := provider.Record{Hostname: r.name("probe"), Type: provider.RecordTypeA, Target: "10.99.98.7"}
		created := r.handMade(probe)
		if created.ID == "" || created.Metadata == nil || created.Metadata.Origin != originUserDefined {
			t.Errorf("create reply = %+v, want an id and origin %s", created, originUserDefined)
		}
		if created.Domain != probe.Hostname || created.IPv4Address != probe.Target || created.Type != "A_RECORD" {
			t.Errorf("create reply type/domain/address = %q/%q/%q, want A_RECORD/%q/%q", created.Type, created.Domain, created.IPv4Address, probe.Hostname, probe.Target)
		}
	})

	t.Run("the ID file names each created id", func(t *testing.T) {
		ledger, err := p.openLedger(r.siteID)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := ledger.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != len(records) {
			t.Fatalf("ID file holds %d entries, want %d", len(entries), len(records))
		}
		for _, rec := range records {
			id := r.rows(ctx, rec.Hostname)[0].ID
			if !slices.ContainsFunc(entries, func(e idledger.Entry) bool { return e.ID == id && strings.EqualFold(e.Name, rec.Hostname) }) {
				t.Errorf("ID file does not name console id %s for %s", id, rec.Hostname)
			}
		}
	})

	t.Run("a restarted provider lists exactly its own rows", func(t *testing.T) {
		got := hostnames(r.ownedIn(ctx, r.restart("trial-a", nil)))
		want := []string{r.name("alias"), r.name("host"), r.name("host6")}
		if !slices.Equal(got, want) {
			t.Errorf("owned = %v, want %v", got, want)
		}
	})
}

// Cases 3 and 4: a hand-made identical policy is left alone, and a delete takes
// only the row it was given, only while that row is unchanged.
func TestIntegrationIDs_HandMadeTwinAndDelete(t *testing.T) {
	r := newIDsRun(t)
	ctx := context.Background()
	var logs syncBuffer
	p := r.provider("trial-a", r.stateDir, warnLogger(&logs), nil)

	twin := provider.Record{Hostname: r.name("twin"), Type: provider.RecordTypeA, Target: "10.99.97.1"}
	manual := r.handMade(twin)

	t.Run("an identical hand-made policy is neither claimed nor listed", func(t *testing.T) {
		inserted, err := p.CreateWithOutcome(ctx, twin)
		if err != nil || inserted {
			t.Fatalf("CreateWithOutcome() beside a hand-made twin = (%v, %v), want (false, nil)", inserted, err)
		}
		if got := r.ownedIn(ctx, r.restart("trial-a", nil)); len(got) != 0 {
			t.Errorf("owned = %+v, want nothing", got)
		}
		if rows := r.rows(ctx, twin.Hostname); len(rows) != 1 || rows[0].ID != manual.ID {
			t.Errorf("rows = %+v, want only the hand-made policy %s", rows, manual.ID)
		}
	})

	ours := provider.Record{Hostname: r.name("ours"), Type: provider.RecordTypeA, Target: "10.99.97.2"}
	if inserted, err := p.CreateWithOutcome(ctx, ours); err != nil || !inserted {
		t.Fatalf("create ours = (%v, %v)", inserted, err)
	}
	oursID := r.rows(ctx, ours.Hostname)[0].ID

	t.Run("a policy changed since it was listed is not deleted", func(t *testing.T) {
		changed, err := recordToPolicy(provider.Record{Hostname: ours.Hostname, Type: ours.Type, Target: "10.99.97.3"}, 300)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.admin.client.UpdateDNSPolicy(ctx, r.siteID, oursID, changed); err != nil {
			t.Fatalf("hand edit: %v", err)
		}
		listed := ours
		listed.ProviderID = oursID
		if err := p.Delete(ctx, listed); !errors.Is(err, provider.ErrConflict) {
			t.Fatalf("Delete() of a changed policy = %v, want ErrConflict", err)
		}
		if len(r.rows(ctx, ours.Hostname)) != 1 {
			t.Fatal("the changed policy was deleted")
		}
		if got := r.ownedIn(ctx, r.restart("trial-a", nil)); len(got) != 0 {
			t.Errorf("owned after the hand edit = %+v, want nothing", got)
		}
	})

	t.Run("an unchanged row is deleted and the hand-made one stays", func(t *testing.T) {
		fresh := provider.Record{Hostname: r.name("fresh"), Type: provider.RecordTypeA, Target: "10.99.97.4"}
		if inserted, err := p.CreateWithOutcome(ctx, fresh); err != nil || !inserted {
			t.Fatalf("create fresh = (%v, %v)", inserted, err)
		}
		listed := r.ownedIn(ctx, r.restart("trial-a", nil))
		if len(listed) != 1 || listed[0].Hostname != fresh.Hostname {
			t.Fatalf("owned = %v, want only %s", hostnames(listed), fresh.Hostname)
		}
		if err := p.Delete(ctx, listed[0]); err != nil {
			t.Fatalf("Delete(): %v", err)
		}
		if len(r.rows(ctx, fresh.Hostname)) != 0 {
			t.Error("the row is still on the console")
		}
		if rows := r.rows(ctx, twin.Hostname); len(rows) != 1 || rows[0].ID != manual.ID {
			t.Errorf("hand-made policy rows = %+v, want %s untouched", rows, manual.ID)
		}
		if got := r.ownedIn(ctx, r.restart("trial-a", nil)); len(got) != 0 {
			t.Errorf("owned after delete = %+v, want nothing", got)
		}
	})
}

// Case 5: the console's own duplicate check under concurrent writers. Each
// writer has its own HTTP client and its own state directory, so only the
// console can serialize them.
//
// A sequential duplicate create is refused (see TestIntegration_FullCRUD), but
// on UniFi Network 10.6.109 concurrent creates of one record are all accepted:
// the check is not atomic. The test therefore does not require a single row. It
// requires what dnsweaver can guarantee either way: a create that reports an
// insertion left exactly one row of its own, and no row exists that no writer
// reported. The duplicate count is logged so a console that fixes the check
// shows up as a change in the log. DNSWEAVER_TEST_16_WRITERS=true adds a case
// with an explicitly configured UNIFI_TEST_URL for a test console.
func TestIntegrationIDs_ConcurrentWriters(t *testing.T) {
	if os.Getenv("UNIFI_TEST_API_KEY") == "" {
		t.Skip("UNIFI_TEST_API_KEY not set")
	}
	const attempts = 5
	writerCounts := []int{2, 8}
	if os.Getenv("DNSWEAVER_TEST_16_WRITERS") == "true" {
		writerCounts = append(writerCounts, 16)
	}
	for _, writers := range writerCounts {
		t.Run(fmt.Sprintf("%d writers", writers), func(t *testing.T) {
			if writers == 16 && os.Getenv("UNIFI_TEST_URL") == "" {
				t.Skip("16 writers require UNIFI_TEST_URL for an explicit test console")
			}
			r := newIDsRun(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			duplicated := 0
			for attempt := range attempts {
				rec := provider.Record{Hostname: r.name(fmt.Sprintf("race%d-%d", writers, attempt)), Type: provider.RecordTypeA, Target: "10.99.96.1"}
				providers := make([]*Provider, writers)
				for i := range writers {
					providers[i] = r.provider(fmt.Sprintf("writer-%d", i), t.TempDir(), nil, nil)
					if _, err := providers[i].resolveSiteID(ctx); err != nil {
						t.Fatal(err)
					}
				}
				results := make([]bool, writers)
				errs := make([]error, writers)
				var wg sync.WaitGroup
				start := make(chan struct{})
				for i := range writers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						results[i], errs[i] = providers[i].CreateWithOutcome(ctx, rec)
					}()
				}
				close(start)
				wg.Wait()

				inserted, failed := 0, 0
				ownedIDs := make(map[string]struct{}, writers)
				for i := range writers {
					if errs[i] != nil {
						// A 500 under load is a failed create; the row count below
						// shows whether it left a row nobody reported.
						failed++
					}
					if results[i] {
						inserted++
					}
					owned := r.ownedIn(ctx, providers[i])
					if !results[i] {
						if len(owned) != 0 {
							t.Errorf("attempt %d: writer %d reported no insertion and owns %d rows", attempt, i, len(owned))
						}
						continue
					}
					if len(owned) != 1 || owned[0].ProviderID == "" || !sameHostname(owned[0].Hostname, rec.Hostname) || owned[0].Type != rec.Type || owned[0].Target != rec.Target {
						t.Errorf("attempt %d: writer %d owns %+v, want one identified row for %+v", attempt, i, owned, rec)
						continue
					}
					if _, duplicate := ownedIDs[owned[0].ProviderID]; duplicate {
						t.Errorf("attempt %d: writer %d shares policy ID %s with another writer", attempt, i, owned[0].ProviderID)
					}
					ownedIDs[owned[0].ProviderID] = struct{}{}
				}
				rows := r.rows(ctx, rec.Hostname)
				if inserted == 0 || len(rows) != inserted || len(ownedIDs) != inserted {
					t.Errorf("attempt %d: console rows = %d, insertions = %d, distinct owned IDs = %d; want equal nonzero counts", attempt, len(rows), inserted, len(ownedIDs))
				}
				for _, row := range rows {
					if _, owned := ownedIDs[row.ID]; !owned || row.Type != policyTypeA || row.IPv4Address != rec.Target {
						t.Errorf("attempt %d: policy %s has no matching writer and A record target %s", attempt, row.ID, rec.Target)
					}
					delete(ownedIDs, row.ID)
				}
				if len(rows) > 1 {
					duplicated++
				}
				t.Logf("attempt %d: %d writers, %d inserted, %d failed, %d rows on the console", attempt, writers, inserted, failed, len(rows))
			}
			t.Logf("%d of %d attempts left more than one row for one record", duplicated, attempts)
		})
	}
}

// Case 6: a client-side timeout after the console acted leaves a row no ID file
// names, and the next create says so in the log.
func TestIntegrationIDs_LostReply(t *testing.T) {
	r := newIDsRun(t)
	ctx := context.Background()
	rec := provider.Record{Hostname: r.name("lost"), Type: provider.RecordTypeA, Target: "10.99.95.1"}

	lossy := r.provider("trial-a", r.stateDir, nil, func(base http.RoundTripper) http.RoundTripper {
		return dropCreateReplyTransport{base: base}
	})
	inserted, err := lossy.CreateWithOutcome(ctx, rec)
	if inserted || err == nil {
		t.Fatalf("CreateWithOutcome() with a dropped reply = (%v, %v), want an error and no claim", inserted, err)
	}
	if rows := r.rows(ctx, rec.Hostname); len(rows) != 1 {
		t.Fatalf("console holds %d rows after the dropped reply, want 1", len(rows))
	}

	var logs syncBuffer
	restarted := r.restart("trial-a", warnLogger(&logs))
	if got := r.ownedIn(ctx, restarted); len(got) != 0 {
		t.Errorf("owned = %+v, want the lost-reply row left unowned", got)
	}
	again, err := restarted.CreateWithOutcome(ctx, rec)
	if again || err != nil {
		t.Errorf("retry = (%v, %v), want (false, nil)", again, err)
	}
	if out := logs.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "leaving it unowned") {
		t.Errorf("no WARN about the unowned policy; log:\n%s", out)
	}
}

// Case 7: the version and endpoints the server serves, against those the
// provider calls.
func TestIntegrationIDs_ServedAPI(t *testing.T) {
	r := newIDsRun(t)
	ctx := context.Background()
	version, err := r.admin.client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping(): %v", err)
	}
	if !meetsMinimumVersion(version) {
		t.Errorf("version %q is below the provider's minimum", version)
	}
	sites, err := listAll[site](ctx, r.admin.client, "/sites")
	if err != nil || len(sites) == 0 {
		t.Fatalf("GET /sites = (%d sites, %v)", len(sites), err)
	}
	policiesURL, err := policiesPath(r.siteID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.admin.client.ListDNSPolicies(ctx, r.siteID); err != nil {
		t.Errorf("GET %s: %v", policiesURL, err)
	}
	t.Logf("applicationVersion=%s base=%s calls: GET /info, GET /sites, GET|POST %s, PUT|DELETE %s/{id}", version, integrationAPIPath, policiesURL, policiesURL)
}

// dropCreateReplyTransport sends a create, waits for the reply and then reports a
// timeout, as a client whose deadline expires after the console acted does.
type dropCreateReplyTransport struct{ base http.RoundTripper }

func (d dropCreateReplyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if req.Method == http.MethodPost {
		_ = resp.Body.Close()
		return nil, context.DeadlineExceeded
	}
	return resp, nil
}

// syncBuffer is a log sink that concurrent loggers may share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
