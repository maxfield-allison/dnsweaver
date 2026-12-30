//go:build integration

package opnsense

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestIntegration_RowProvenance checks the row marker, the listing after a
// restart and the delete against a live OPNsense, once per resolver engine.
//
// To run: go test -tags=integration -run TestIntegration ./providers/opnsense/ -v
//
// Expects:
//   - OPNSENSE_TEST_URL (required; the test is skipped when unset)
//   - OPNSENSE_TEST_KEY_FILE and OPNSENSE_TEST_SECRET_FILE (required): files that
//     hold the API key and secret
//   - DNSWEAVER_TEST_16_WRITERS=true adds the 16-writer case
//
// The firewall's self-signed certificate is not verified. Point this at a
// disposable firewall only.
func TestIntegration_RowProvenance(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) { runRowProvenance(t, engine) })
	}
}

func runRowProvenance(t *testing.T, engine Engine) {
	live := loadLive(t)
	ctx := t.Context()
	admin := live.provider(t, engine, "opn-live", "inst-a")
	clearDomain := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for _, r := range live.rows(cleanupCtx, t, admin) {
			live.removeRow(cleanupCtx, t, admin, r.UUID)
		}
		// A previous delete may have removed the row without applying it.
		var err error
		if !admin.PublishPending() {
			err = admin.maybeReconfigure(cleanupCtx)
			if err != nil && admin.PublishPending() {
				t.Logf("cleanup: initial reload failed, retrying the pending reload: %v", liveErrorClass(err))
			}
		}
		if admin.PublishPending() {
			err = admin.RetryPendingPublishWithOutcome(cleanupCtx)
		}
		if err != nil {
			t.Errorf("cleanup: reconfiguring after deleting test rows: %v", liveErrorClass(err))
		}
	}
	if len(live.rows(ctx, t, admin)) != 0 {
		t.Fatal("the per-run test domain must start empty")
	}
	t.Cleanup(clearDomain)

	record := func(name, target string) provider.Record {
		return provider.Record{Hostname: name + "." + live.domain, Type: provider.RecordTypeA, Target: target}
	}
	ownedNames := func(t *testing.T, p *Provider) []string {
		t.Helper()
		members, err := p.ListOwnedMembers(ctx)
		if err != nil {
			t.Fatalf("listing owned rows: %s", liveErrorClass(err))
		}
		var names []string
		for _, m := range members {
			if strings.HasSuffix(m.Hostname, "."+live.domain) {
				names = append(names, m.Hostname)
			}
		}
		slices.Sort(names)
		return names
	}

	t.Run("a created row carries the instance marker and the returned UUID is listed", func(t *testing.T) {
		clearDomain()
		rec := record("created", "192.0.2.10")
		recorder := &recordingTransport{base: live.baseTransport()}
		p := live.provider(t, engine, "opn-live", "inst-a", WithProviderHTTPClient(&http.Client{Timeout: 60 * time.Second, Transport: recorder}))

		inserted, err := p.CreateWithOutcome(ctx, rec)

		if err != nil || !inserted {
			t.Fatalf("CreateWithOutcome() = (%v, %v), want inserted", inserted, liveErrorClass(err))
		}
		rows := live.rows(ctx, t, admin)
		if len(rows) != 1 || rows[0].Description != "dnsweaver:v2|inst-a|opn-live" {
			t.Fatalf("got %d rows, want exactly one with the marker for instance inst-a", len(rows))
		}
		returned := recorder.addedUUID(t, p.engine.AddPath())
		if returned == "" || returned != rows[0].UUID {
			t.Error("the add reply UUID is empty or differs from the listed row UUID")
		}
		members, err := live.provider(t, engine, "opn-live", "inst-a").ListOwnedMembers(ctx)
		if err != nil || len(members) != 1 || members[0].ProviderID != returned {
			t.Fatalf("listing owned rows: count=%d, result=%s, want the row with the UUID from the add reply", len(members), liveErrorClass(err))
		}
	})

	t.Run("a restarted provider lists exactly its own rows", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, engine, "opn-live", "inst-a")
		other := live.provider(t, engine, "opn-live", "inst-b")
		for _, name := range []string{"own1", "own2", "own3"} {
			if inserted, err := a.CreateWithOutcome(ctx, record(name, "192.0.2.20")); err != nil || !inserted {
				t.Fatalf("create %s = (%v, %v)", name, inserted, liveErrorClass(err))
			}
		}
		if _, err := other.CreateWithOutcome(ctx, record("theirs", "192.0.2.21")); err != nil {
			t.Fatalf("creating the other instance row: %s", liveErrorClass(err))
		}
		live.addRow(ctx, t, admin, "handmade", "192.0.2.22", "")
		live.addRow(ctx, t, admin, "edited", "192.0.2.23", "dnsweaver:v2|inst-a|opn-live and a note")

		got := ownedNames(t, live.provider(t, engine, "opn-live", "inst-a"))

		want := []string{"own1." + live.domain, "own2." + live.domain, "own3." + live.domain}
		if !slices.Equal(got, want) {
			t.Fatalf("got %d owned names, want the exact %d test names", len(got), len(want))
		}
	})

	t.Run("a hand-made identical row is left alone, not listed, and survives our delete", func(t *testing.T) {
		clearDomain()
		rec := record("twin", "192.0.2.30")
		handUUID := live.addRow(ctx, t, admin, "twin", rec.Target, "")
		p := live.provider(t, engine, "opn-live", "inst-a")

		inserted, err := p.CreateWithOutcome(ctx, rec)
		if err != nil || !inserted {
			t.Fatalf("create beside the hand-made row = (%v, %v), want inserted", inserted, liveErrorClass(err))
		}
		members, err := live.provider(t, engine, "opn-live", "inst-a").ListOwnedMembers(ctx)
		if err != nil || len(members) != 1 || members[0].ProviderID == handUUID {
			t.Fatalf("listing owned rows: count=%d, result=%s, want only the row added by dnsweaver", len(members), liveErrorClass(err))
		}
		if err := p.Delete(ctx, members[0]); err != nil {
			t.Fatalf("Delete: %v", liveErrorClass(err))
		}

		rows := live.rows(ctx, t, admin)
		if len(rows) != 1 || rows[0].UUID != handUUID || rows[0].Description != "" || rows[0].Target != rec.Target {
			t.Fatalf("got %d rows after deletion, want only the untouched hand-made row", len(rows))
		}
	})

	t.Run("a delete removes only our row", func(t *testing.T) {
		clearDomain()
		a := live.provider(t, engine, "opn-live", "inst-a")
		other := live.provider(t, engine, "opn-live", "inst-b")
		for _, name := range []string{"keep1", "gone", "keep2"} {
			if _, err := a.CreateWithOutcome(ctx, record(name, "192.0.2.40")); err != nil {
				t.Fatalf("creating the test row: %s", liveErrorClass(err))
			}
		}
		if _, err := other.CreateWithOutcome(ctx, record("gone", "192.0.2.40")); err != nil {
			t.Fatalf("creating the competing row: %s", liveErrorClass(err))
		}
		members, err := a.ListOwnedMembers(ctx)
		if err != nil {
			t.Fatalf("listing owned rows before deletion: %s", liveErrorClass(err))
		}
		var victim provider.Record
		for _, m := range members {
			if m.Hostname == "gone."+live.domain {
				victim = m
			}
		}

		if err := a.Delete(ctx, victim); err != nil {
			t.Fatalf("Delete: %v", liveErrorClass(err))
		}

		var left []string
		for _, r := range live.rows(ctx, t, admin) {
			left = append(left, r.Hostname+"|"+r.Description)
		}
		slices.Sort(left)
		want := []string{"gone|dnsweaver:v2|inst-b|opn-live", "keep1|dnsweaver:v2|inst-a|opn-live", "keep2|dnsweaver:v2|inst-a|opn-live"}
		if !slices.Equal(left, want) {
			t.Fatalf("got %d surviving rows, want the expected hosts and markers on all %d rows", len(left), len(want))
		}
	})

	writerCounts := []int{2, 8}
	if os.Getenv("DNSWEAVER_TEST_16_WRITERS") == "true" {
		writerCounts = append(writerCounts, 16)
	}
	for _, writers := range writerCounts {
		t.Run(fmt.Sprintf("%d concurrent writers each leave a marked row removable by UUID", writers), func(t *testing.T) {
			clearDomain()
			raceCtx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			rec := record(fmt.Sprintf("race%d", writers), "192.0.2.50")
			providers := make([]*Provider, writers)
			for i := range providers {
				providers[i] = live.provider(t, engine, "opn-live", "inst-a")
			}
			claims := make([]bool, writers)
			errs := make([]error, writers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range providers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					claims[i], errs[i] = providers[i].CreateWithOutcome(raceCtx, rec)
				}()
			}
			close(start)
			wg.Wait()

			claimed := 0
			for i := range writers {
				if errs[i] != nil {
					t.Errorf("writer %d: %v", i, liveErrorClass(errs[i]))
				}
				if claims[i] {
					claimed++
				}
			}
			rows := live.rows(raceCtx, t, admin)
			owners := map[string]int{}
			rowIDs := make(map[string]struct{}, len(rows))
			for _, r := range rows {
				owners[r.Description]++
				if _, duplicate := rowIDs[r.UUID]; duplicate || r.UUID == "" || joinFQDN(r.Hostname, r.Domain) != rec.Hostname || r.Type != string(rec.Type) || r.Target != rec.Target {
					t.Errorf("race row has an empty or duplicate UUID, wrong hostname, type or target for %s", rec.Hostname)
				}
				rowIDs[r.UUID] = struct{}{}
			}
			t.Logf("%d writers: %d reported an insertion, %d rows exist, %d have the expected marker", writers, claimed, len(rows), owners["dnsweaver:v2|inst-a|opn-live"])
			// OPNsense does not reject a second row for the same name, so racing
			// writers each insert one. What must hold is that every claimed
			// insertion is a row that exists and carries our marker, and that
			// each of those rows can be listed and removed by its own UUID.
			if claimed == 0 || len(rows) != claimed {
				t.Errorf("rows = %d, insertions claimed = %d, want equal nonzero counts", len(rows), claimed)
			}
			for marker := range owners {
				if marker != "dnsweaver:v2|inst-a|opn-live" {
					t.Error("race inventory includes a row without this instance's marker")
				}
			}
			members, err := live.provider(t, engine, "opn-live", "inst-a").ListOwnedMembers(raceCtx)
			if err != nil || len(members) != len(rows) {
				t.Fatalf("ListOwnedMembers() = (%d rows, %s), want all %d", len(members), liveErrorClass(err), len(rows))
			}
			for _, m := range members {
				if _, found := rowIDs[m.ProviderID]; !found {
					t.Error("owned row has no matching UUID in the firewall inventory")
					continue
				}
				delete(rowIDs, m.ProviderID)
				if err := admin.Delete(raceCtx, m); err != nil {
					t.Errorf("deleting owned race row by UUID: %s", liveErrorClass(err))
				}
			}
			if left := live.rows(raceCtx, t, admin); len(left) != 0 {
				t.Errorf("rows left after deleting each by UUID = %d, want none", len(left))
			}
		})
	}

	t.Run("a 3.x marker is read as ours and restamped by the next write", func(t *testing.T) {
		clearDomain()
		legacyUUID := live.addRow(ctx, t, admin, "legacy", "192.0.2.60", "dnsweaver:opn-live")
		p := live.provider(t, engine, "opn-live", "inst-a")
		if got := ownedNames(t, p); !slices.Equal(got, []string{"legacy." + live.domain}) {
			t.Fatalf("got %d owned names before any write, want only the 3.x row", len(got))
		}

		if _, err := p.CreateWithOutcome(ctx, record("fresh", "192.0.2.61")); err != nil {
			t.Fatalf("creating the restamp trigger row: %s", liveErrorClass(err))
		}

		for _, r := range live.rows(ctx, t, admin) {
			if r.UUID == legacyUUID && r.Description != "dnsweaver:v2|inst-a|opn-live" {
				t.Error("3.x row does not carry the new marker after the write")
			}
		}
		if got := ownedNames(t, live.provider(t, engine, "opn-live", "inst-a")); len(got) != 2 {
			t.Errorf("got %d owned names after the restamp, want both rows", len(got))
		}
	})

	t.Run("a failed reconfigure leaves a marked row that the next listing owns", func(t *testing.T) {
		clearDomain()
		rec := record("reconf", "192.0.2.70")
		failing := &recordingTransport{base: live.baseTransport(), failPath: admin.engine.ReconfigurePath()}
		p := live.provider(t, engine, "opn-live", "inst-a", WithProviderHTTPClient(&http.Client{Timeout: 60 * time.Second, Transport: failing}))

		inserted, err := p.CreateWithOutcome(ctx, rec)

		if !inserted || err == nil || !strings.Contains(err.Error(), "reconfigure failed") {
			t.Fatalf("CreateWithOutcome() = (%v, %v), want inserted with a reconfigure error", inserted, liveErrorClass(err))
		}
		restarted := live.provider(t, engine, "opn-live", "inst-a")
		if got := ownedNames(t, restarted); !slices.Equal(got, []string{rec.Hostname}) {
			t.Fatalf("got %d owned names after the failed reconfigure, want only %s", len(got), rec.Hostname)
		}
		if again, err := restarted.CreateWithOutcome(ctx, rec); again || err != nil {
			t.Errorf("retry = (%v, %v), want a no-op", again, liveErrorClass(err))
		}
	})
}

// liveErrorClass reports only fixed labels. API and transport errors may carry
// response data, endpoint URLs or credential file paths.
func liveErrorClass(err error) string {
	var request *url.Error
	var config *provider.ConfigError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, provider.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, provider.ErrProviderUnavailable):
		return "provider unavailable"
	case errors.Is(err, provider.ErrConflict):
		return "record conflict"
	case errors.Is(err, provider.ErrNotFound):
		return "record not found"
	case errors.Is(err, os.ErrNotExist):
		return "file not found"
	case errors.Is(err, os.ErrPermission):
		return "file permission denied"
	case errors.As(err, &config):
		return "invalid configuration"
	case errors.As(err, &request):
		return "transport error"
	default:
		return "unexpected error"
	}
}

func TestLiveErrorClassOmitsSensitiveDetail(t *testing.T) {
	const detail = "synthetic-private-detail"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{mapStatusError(http.StatusServiceUnavailable, []byte(detail)), "provider unavailable"},
		{mapStatusError(http.StatusBadRequest, []byte(detail)), "unexpected error"},
		{&url.Error{Op: "Get", URL: "https://example.invalid/" + detail, Err: errors.New(detail)}, "transport error"},
		{&os.PathError{Op: "open", Path: detail, Err: os.ErrPermission}, "file permission denied"},
		{provider.ErrConfigInvalid("url", detail, detail), "invalid configuration"},
		{provider.OutcomeUnknown(fmt.Errorf("%s: %w", detail, context.DeadlineExceeded)), "deadline exceeded"},
	} {
		if got := liveErrorClass(tc.err); got != tc.want {
			t.Errorf("diagnostic class does not match safe label %q", tc.want)
		}
	}
}

// liveFirewall holds the endpoint and credentials of the disposable firewall.
type liveFirewall struct {
	url, key, secret, domain string
}

func loadLive(t *testing.T) liveFirewall {
	t.Helper()
	url := os.Getenv("OPNSENSE_TEST_URL")
	keyFile, secretFile := os.Getenv("OPNSENSE_TEST_KEY_FILE"), os.Getenv("OPNSENSE_TEST_SECRET_FILE")
	if url == "" || keyFile == "" || secretFile == "" {
		t.Skip("OPNSENSE_TEST_URL, OPNSENSE_TEST_KEY_FILE and OPNSENSE_TEST_SECRET_FILE not set")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("reading the API key file: %v", liveErrorClass(err))
	}
	secret, err := os.ReadFile(secretFile)
	if err != nil {
		t.Fatalf("reading the API secret file: %v", liveErrorClass(err))
	}
	return liveFirewall{
		url: url, key: strings.TrimSpace(string(key)), secret: strings.TrimSpace(string(secret)),
		domain: "run-" + strings.ToLower(rand.Text()[:12]) + ".row-provenance.test",
	}
}

func (liveFirewall) baseTransport() http.RoundTripper {
	//nolint:gosec // disposable lab firewall with a self-signed certificate
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
}

func (l liveFirewall) provider(t *testing.T, engine Engine, name, instance string, opts ...ProviderOption) *Provider {
	t.Helper()
	client := &http.Client{Timeout: 60 * time.Second, Transport: l.baseTransport()}
	logger := slog.New(slog.DiscardHandler)
	opts = append([]ProviderOption{WithProviderHTTPClient(client), WithProviderLogger(logger)}, opts...)
	p, err := New(name, &Config{
		URL: l.url, APIKey: l.key, APISecret: l.secret, Engine: engine,
		ReconfigureMode: ReconfigureModePerWrite, TTL: DefaultTTL, InstanceID: instance, Zone: l.domain,
	}, opts...)
	if err != nil {
		t.Fatalf("constructing the live provider: %s", liveErrorClass(err))
	}
	// The product logger may include raw API detail when a restamp fails.
	p.client.logger = logger
	return p
}

// rows returns every row in the per-run domain, whoever wrote it.
func (l liveFirewall) rows(ctx context.Context, t *testing.T, p *Provider) []hostRecord {
	t.Helper()
	all, err := p.searchRows(ctx)
	if err != nil {
		t.Fatalf("searching rows: %v", liveErrorClass(err))
	}
	var out []hostRecord
	for _, r := range all {
		if r.Domain == l.domain {
			out = append(out, r)
		}
	}
	return out
}

// addRow writes a row straight through the API, as an operator or an older
// dnsweaver would, and returns its UUID.
func (l liveFirewall) addRow(ctx context.Context, t *testing.T, p *Provider, host, target, description string) string {
	t.Helper()
	payload, err := p.engine.EncodeAddPayload(hostRecord{
		Hostname: host, Domain: l.domain, Type: "A", Target: target, Description: description, Enabled: true,
	})
	if err != nil {
		t.Fatalf("encoding the direct add: %s", liveErrorClass(err))
	}
	body, status, err := p.client.do(ctx, p.engine.AddPath(), payload)
	if err != nil {
		t.Fatalf("sending the direct add: %s", liveErrorClass(err))
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		t.Fatalf("direct add rejected (HTTP %d): %s", status, liveErrorClass(statusErr))
	}
	uuid, err := parseMutationResponse(body)
	if err != nil || uuid == "" {
		t.Fatalf("confirming direct add of %s: UUID present=%t, result=%s", host, uuid != "", liveErrorClass(err))
	}
	return uuid
}

func (liveFirewall) removeRow(ctx context.Context, t *testing.T, p *Provider, uuid string) {
	t.Helper()
	body, status, err := p.client.do(ctx, p.engine.DelPath(uuid), nil)
	if err != nil {
		t.Errorf("cleanup: sending row removal: %s", liveErrorClass(err))
		return
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		t.Errorf("cleanup: removal rejected (HTTP %d): %s", status, liveErrorClass(statusErr))
		return
	}
	if _, err := parseMutationResponse(body); err != nil {
		t.Errorf("cleanup: confirming row removal: %s", liveErrorClass(err))
	}
}

// recordingTransport keeps the body of each reply by request path and can make
// one path fail with a server error before the request reaches the firewall.
type recordingTransport struct {
	base     http.RoundTripper
	failPath string

	mu      sync.Mutex
	replies map[string][]string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.failPath != "" && req.URL.Path == r.failPath {
		return &http.Response{
			StatusCode: http.StatusInternalServerError, Status: "500 Internal Server Error",
			Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"status":"failed"}`)), Request: req,
		}, nil
	}
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.replies == nil {
		r.replies = map[string][]string{}
	}
	r.replies[req.URL.Path] = append(r.replies[req.URL.Path], string(body))
	r.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// addedUUID returns the UUID in the last reply to the add call.
func (r *recordingTransport) addedUUID(t *testing.T, addPath string) string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	replies := r.replies[addPath]
	if len(replies) == 0 {
		t.Fatalf("no reply recorded for %s", addPath)
	}
	uuid, err := parseMutationResponse([]byte(replies[len(replies)-1]))
	if err != nil {
		t.Fatalf("confirming the recorded add reply: %s", liveErrorClass(err))
	}
	return uuid
}
