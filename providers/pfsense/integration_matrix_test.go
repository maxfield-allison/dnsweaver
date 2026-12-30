package pfsense

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const liveMarkerA = "dnsweaver:v2|inst-a|pf-live"

func liveTestEngine(raw string) (Engine, error) {
	engine := engineFromString(raw)
	switch engine {
	case EngineUnbound, EngineDnsmasq:
		return engine, nil
	default:
		return "", errors.New("PFSENSE_TEST_ENGINE must be unbound or dnsmasq")
	}
}

// Inspect only the beginning of each error in the chain for the shape emitted
// by mapStatusError. Error details may contain a URL or a raw response body.
func liveRequestErrorKind(err error) string {
	if err == nil {
		return "no error"
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, provider.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, provider.ErrNotFound):
		return "not found"
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		message := strings.TrimPrefix(cause.Error(), "provider unavailable: ")
		statusText, found := strings.CutPrefix(message, "pfsense returned ")
		if !found {
			continue
		}
		value, _, found := strings.Cut(statusText, ": ")
		status, conversionErr := strconv.Atoi(value)
		if found && len(value) == 3 && conversionErr == nil && status >= 300 && status <= 599 {
			// The mapper also handles status codes inside successful HTTP envelopes.
			return fmt.Sprintf("pfSense status %d", status)
		}
	}
	if errors.Is(err, provider.ErrProviderUnavailable) {
		return "provider unavailable"
	}
	return "unexpected API error"
}

func cleanLiveRows(ctx context.Context, c *client, domain string) error {
	if strings.TrimSpace(domain) == "" {
		return errors.New("cleanup needs a non-empty test domain")
	}
	const stepTimeout = 20 * time.Second
	filter := url.Values{"domain": {domain}}
	var failures []error

	deleteCtx, cancelDelete := context.WithTimeout(ctx, stepTimeout)
	_, err := c.do(deleteCtx, http.MethodDelete, c.res.plural, filter.Encode(), nil)
	cancelDelete()
	if err != nil {
		failures = append(failures, fmt.Errorf("filtered delete failed (%s)", liveRequestErrorKind(err)))
	}

	// A failed delete reply can follow a change. Send one apply to publish
	// whatever was deleted, then read the saved configuration independently.
	applyCtx, cancelApply := context.WithTimeout(ctx, stepTimeout)
	err = c.apply(applyCtx)
	cancelApply()
	if err != nil {
		failures = append(failures, fmt.Errorf("reload unconfirmed (%s)", liveRequestErrorKind(err)))
	}

	readCtx, cancelRead := context.WithTimeout(ctx, stepTimeout)
	rows, err := c.list(readCtx)
	cancelRead()
	if err != nil {
		failures = append(failures, fmt.Errorf("saved rows unverified (%s)", liveRequestErrorKind(err)))
	} else {
		remaining := 0
		for _, row := range rows {
			if row.Domain == domain {
				remaining++
			}
		}
		if remaining != 0 {
			failures = append(failures, fmt.Errorf("%d saved test rows remain", remaining))
		} else if len(failures) != 0 {
			return fmt.Errorf("readback found no saved test rows: %w", errors.Join(failures...))
		}
	}
	return errors.Join(failures...)
}

func liveWriterCounts(optIn string, defaults ...int) []int {
	if optIn == "true" {
		return append(defaults, 16)
	}
	return defaults
}

type liveWriteResult struct {
	record   provider.Record
	inserted bool
	err      error
}

func raceCounts(results []liveWriteResult) (succeeded, acknowledged int) {
	for _, result := range results {
		if result.err == nil {
			succeeded++
		}
		if result.inserted {
			acknowledged++
		}
	}
	return succeeded, acknowledged
}

// checkDistinctRace allows the default burst to measure lost rows.
// The opt-in burst requires every writer to acknowledge and persist an insert.
func checkDistinctRace(results []liveWriteResult, rows []hostOverride, requireAll bool) error {
	acknowledged := make(map[string]string)
	for _, result := range results {
		if result.inserted {
			acknowledged[result.record.Hostname] = result.record.Target
		}
	}
	if len(acknowledged) == 0 || len(rows) == 0 {
		return fmt.Errorf("race had %d acknowledged inserts and %d persisted rows, want evidence of both", len(acknowledged), len(rows))
	}
	if requireAll && len(acknowledged) != len(results) {
		return fmt.Errorf("race had %d acknowledged inserts from %d writers, want every writer acknowledged", len(acknowledged), len(results))
	}
	for i, row := range rows {
		hostname := row.Host + "." + row.Domain
		target, ok := acknowledged[hostname]
		if !ok {
			return fmt.Errorf("unexpected or duplicate persisted race row at index %d", i)
		}
		if row.Descr != liveMarkerA || !slices.Equal(row.IPs, []string{target}) {
			return fmt.Errorf("persisted race row for %s differs from the expected marker or address %s", hostname, target)
		}
		delete(acknowledged, hostname)
	}
	if requireAll && len(acknowledged) > 0 {
		return fmt.Errorf("acknowledged inserts missing from persisted rows: %v", acknowledged)
	}
	return nil
}

func TestLiveMatrixEngineSelection(t *testing.T) {
	for _, tc := range []struct {
		name, env, apply string
		engine           Engine
		dualStack        bool
	}{
		{"default", "", "/api/v2/services/dns_resolver/apply", EngineUnbound, true},
		{"explicit Unbound", "unbound", "/api/v2/services/dns_resolver/apply", EngineUnbound, true},
		{"explicit Dnsmasq", "dnsmasq", "/api/v2/services/dns_forwarder/apply", EngineDnsmasq, false},
		{"unknown engine", "invalid", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine, err := liveTestEngine(tc.env)
			if tc.engine == "" {
				if err == nil || engine != "" {
					t.Fatalf("selection = %q, %v, want a validation error and no engine", engine, err)
				}
				return
			}
			if err != nil || engine != tc.engine {
				t.Fatalf("selection = %q, %v, want %q", engine, err, tc.engine)
			}
			res := resolverFor(engine)
			if res.apply != tc.apply || res.multiIP != tc.dualStack {
				t.Errorf("apply endpoint = %q and dual-stack support = %t, want %q and %t", res.apply, res.multiIP, tc.apply, tc.dualStack)
			}
		})
	}
}

func TestLiveMatrixWriterCounts(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		base      []int
		want      []int
	}{
		{"same-host defaults", "", []int{2, 8}, []int{2, 8}},
		{"distinct-host defaults", "", []int{8}, []int{8}},
		{"disabled", "false", []int{2, 8}, []int{2, 8}},
		{"numeric value does not opt in", "1", []int{2, 8}, []int{2, 8}},
		{"enabled for same host", "true", []int{2, 8}, []int{2, 8, 16}},
		{"enabled for distinct hosts", "true", []int{8}, []int{8, 16}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := liveWriterCounts(tc.env, tc.base...)
			if !slices.Equal(got, tc.want) {
				t.Errorf("writer counts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLiveMatrixAcknowledgementsIncludeWritesWithApplyErrors(t *testing.T) {
	results := []liveWriteResult{
		{inserted: false, err: nil},
		{inserted: true, err: nil},
		{inserted: true, err: errors.New("apply failed")},
		{inserted: true, err: errors.New("apply failed")},
		{inserted: false, err: errors.New("insert failed")},
	}

	succeeded, acknowledged := raceCounts(results)
	if succeeded != 2 || acknowledged != 3 {
		t.Errorf("calls returning nil = %d, inserts acknowledged = %d, want 2 and 3", succeeded, acknowledged)
	}
}

func TestLiveMatrixVerifiesDistinctRaceReadback(t *testing.T) {
	first := hostOverride{Host: "first", Domain: "case.test", IPs: []string{"192.0.2.10"}, Descr: liveMarkerA}
	second := hostOverride{Host: "second", Domain: "case.test", IPs: []string{"192.0.2.11"}, Descr: liveMarkerA}
	writes := []liveWriteResult{
		{record: provider.Record{Hostname: "first.case.test", Target: "192.0.2.10"}, inserted: true},
		{record: provider.Record{Hostname: "second.case.test", Target: "192.0.2.11"}, inserted: true, err: errors.New("apply failed")},
		{record: provider.Record{Hostname: "refused.case.test", Target: "192.0.2.12"}, err: errors.New("insert failed")},
	}
	wrongAddress, wrongMarker, wrongName := second, second, second
	wrongAddress.IPs = []string{"192.0.2.99"}
	wrongMarker.Descr = "operator-owned"
	wrongName.Host = "refused"

	for _, tc := range []struct {
		name       string
		results    []liveWriteResult
		rows       []hostOverride
		requireAll bool
		wantError  string
	}{
		{"all rows including acknowledged apply failure", writes[:2], []hostOverride{second, first}, true, ""},
		{"no acknowledged writes", writes[2:], nil, false, "want evidence of both"},
		{"no rows persisted", writes, nil, false, "want evidence of both"},
		{"partial loss measured by default", writes, []hostOverride{first}, false, ""},
		{"partial loss fails at 16", writes[:2], []hostOverride{first}, true, "second.case.test"},
		{"wrong address", writes[:2], []hostOverride{first, wrongAddress}, true, "differs from the expected marker or address"},
		{"wrong marker", writes[:2], []hostOverride{first, wrongMarker}, true, "differs from the expected marker or address"},
		{"unacknowledged hostname", writes, []hostOverride{first, wrongName}, false, "unexpected or duplicate"},
		{"duplicate", writes[:2], []hostOverride{first, first}, true, "unexpected or duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDistinctRace(tc.results, tc.rows, tc.requireAll)
			if tc.wantError == "" {
				if err != nil {
					t.Errorf("readback verification = %v, want success", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("readback verification = %v, want error containing %q", err, tc.wantError)
			}
		})
	}
}

func TestLiveMatrixRequiresAnAcknowledgementFromAllSixteenWriters(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inserted  int
		wantError string
	}{
		{"every writer acknowledged", 16, ""},
		{"one missing acknowledgement", 15, "15 acknowledged inserts from 16 writers"},
		{"only one acknowledgement", 1, "1 acknowledged inserts from 16 writers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := make([]liveWriteResult, 16)
			var rows []hostOverride
			for i := range results {
				host := fmt.Sprintf("writer%d", i)
				target := fmt.Sprintf("192.0.2.%d", 100+i)
				results[i] = liveWriteResult{
					record:   provider.Record{Hostname: host + ".case.test", Target: target},
					inserted: i < tc.inserted,
				}
				if results[i].inserted {
					rows = append(rows, hostOverride{Host: host, Domain: "case.test", IPs: []string{target}, Descr: liveMarkerA})
				}
			}

			err := checkDistinctRace(results, rows, true)
			if tc.wantError == "" {
				if err != nil {
					t.Errorf("readback verification = %v, want success", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("readback verification = %v, want error containing %q", err, tc.wantError)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestLiveMatrixRedactsRequestErrors(t *testing.T) {
	const detail = "private response with https://secret.invalid"
	tests := []struct {
		err  error
		want string
	}{
		{nil, "no error"},
		{errors.New(detail), "unexpected API error"},
		{errors.New(detail + " mentions pfsense returned 503: queue full"), "unexpected API error"},
		{fmt.Errorf("%s: %w", detail, context.DeadlineExceeded), "timeout"},
		{mapStatusError(401, detail, nil), "unauthorized"},
		{mapStatusError(403, detail, nil), "unauthorized"},
		{mapStatusError(404, detail, nil), "not found"},
		{mapStatusError(400, detail, nil), "pfSense status 400"},
		{mapStatusError(409, detail, nil), "pfSense status 409"},
		{mapStatusError(422, detail, nil), "pfSense status 422"},
		{fmt.Errorf("%s: %w", detail, mapStatusError(503, detail, nil)), "pfSense status 503"},
		{fmt.Errorf("%w: %s", provider.ErrProviderUnavailable, detail), "provider unavailable"},
	}
	for _, tc := range tests {
		if got := liveRequestErrorKind(tc.err); got != tc.want {
			t.Errorf("safe error classification did not match %q", tc.want)
		}
	}
}

func TestLiveMatrixCleanupReadsSavedRowsAfterApply(t *testing.T) {
	const domain = "run.case.test"
	const unrelatedRows = `[{"host":"peer","domain":"other.case.test"}]`
	const leftoverRows = `[{"host":"leftover","domain":"run.case.test"}]`
	const privateDetail = "do not show https://secret.invalid"

	for _, tc := range []struct {
		name             string
		statuses         [3]int
		readback         string
		wantErrorDetails []string
	}{
		{"complete with unrelated rows", [3]int{200, 200, 200}, unrelatedRows, nil},
		{"reload refused after delete", [3]int{200, 503, 200}, "[]", []string{"reload unconfirmed (pfSense status 503)", "readback found no saved test rows"}},
		{"reload refused with rows left", [3]int{200, 503, 200}, leftoverRows, []string{"reload unconfirmed", "1 saved test rows remain"}},
		{"delete failed but apply and readback ran", [3]int{422, 200, 200}, leftoverRows, []string{"filtered delete failed (pfSense status 422)", "1 saved test rows remain"}},
		{"readback failed after apply", [3]int{200, 200, 503}, "[]", []string{"saved rows unverified (pfSense status 503)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := resolverFor(EngineDnsmasq)
			wantMethod := []string{http.MethodDelete, http.MethodPost, http.MethodGet}
			wantPath := []string{res.plural, res.apply, res.plural}
			wantQuery := []string{"domain=run.case.test", "", ""}
			i := 0
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if i >= len(wantMethod) || req.Method != wantMethod[i] || req.URL.Path != wantPath[i] || req.URL.RawQuery != wantQuery[i] {
					t.Fatalf("unexpected cleanup operation at index %d", i)
				}
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) > 20*time.Second {
					t.Errorf("cleanup operation %d lacks its step deadline", i)
				}
				status := tc.statuses[i]
				data := "[]"
				if i == 2 {
					data = tc.readback
				}
				i++
				body := fmt.Sprintf(`{"code":%d,"status":%q,"message":%q,"data":%s}`, status, strings.ToLower(http.StatusText(status)), privateDetail, data)
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			c := newClient("https://fixture.invalid", "synthetic-api-key", res, withHTTPClient(&http.Client{Transport: transport}))
			err := cleanLiveRows(t.Context(), c, domain)
			if i != 3 {
				t.Errorf("cleanup sent %d requests, want delete, apply and readback", i)
			}
			if len(tc.wantErrorDetails) == 0 {
				if err != nil {
					t.Error("cleanup of the isolated domain should succeed")
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), privateDetail) {
				t.Fatal("want a redacted cleanup error")
			}
			for _, want := range tc.wantErrorDetails {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("cleanup diagnostic missing %q", want)
				}
			}
		})
	}
}

func TestLiveMatrixCleanupRefusesAnEmptyDomain(t *testing.T) {
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("cleanup with an empty domain must send no requests")
		return nil, nil
	})
	c := newClient("https://fixture.invalid", "synthetic-api-key", resolverFor(EngineDnsmasq),
		withHTTPClient(&http.Client{Transport: transport}))
	if err := cleanLiveRows(t.Context(), c, ""); err == nil {
		t.Error("cleanup must reject an empty domain")
	}
}
