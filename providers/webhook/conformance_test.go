package webhook_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func runConformance(t *testing.T, h http.Handler) map[string]webhook.CheckResult {
	t.Helper()
	server := serve(t, h)
	client := webhook.NewClient(server.URL, 2*time.Second, "", "",
		webhook.WithRetries(0), webhook.WithLogger(slog.New(slog.DiscardHandler)))
	results := client.Conformance(t.Context(), webhook.ConformanceOptions{
		Owner: "conformance", ProbeName: webhook.DefaultProbeName, Writers: 6,
	})
	byName := make(map[string]webhook.CheckResult, len(results))
	for _, r := range results {
		byName[r.Name] = r
	}
	return byName
}

var allChecks = []string{
	"handshake", "create", "replay", "conflict", "owned-list", "delete", "owner-isolation", "concurrent-writers",
	"protocol-1-writes",
}

// assertChecks wants each named check to have failed, and every other check to have passed.
func assertChecks(t *testing.T, results map[string]webhook.CheckResult, failed, skipped []string) {
	t.Helper()
	if len(results) != len(allChecks) {
		t.Fatalf("ran %d checks, want %d: %v", len(results), len(allChecks), results)
	}
	in := func(list []string, name string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	for _, name := range allChecks {
		r, ok := results[name]
		switch {
		case !ok:
			t.Errorf("check %q did not run", name)
		case in(skipped, name):
			if !r.Skipped {
				t.Errorf("check %q = %+v, want skipped", name, r)
			}
		case in(failed, name):
			if r.Err == nil || r.Skipped {
				t.Errorf("check %q passed or was skipped, want a failure", name)
			}
		case !r.Passed():
			t.Errorf("check %q = %+v, want a pass", name, r)
		}
	}
}

func TestConformancePassesTheReferenceReceiver(t *testing.T) {
	assertChecks(t, runConformance(t, example.NewHandlerV2("", "")), nil, nil)
}

func TestConformanceFailsAProtocol1ReceiverAtTheHandshake(t *testing.T) {
	results := runConformance(t, example.NewHandler("", ""))
	assertChecks(t, results, []string{"handshake"},
		[]string{"create", "replay", "conflict", "owned-list", "delete", "owner-isolation", "concurrent-writers", "protocol-1-writes"})
	if got := results["handshake"].Err.Error(); !strings.Contains(got, "/capabilities") {
		t.Errorf("handshake failure %q does not name /capabilities", got)
	}
}

func TestConformanceFailsAReceiverThatForgetsItsKeys(t *testing.T) {
	results := runConformance(t, forgetsKeys())
	assertChecks(t, results, []string{"replay"}, []string{"conflict", "owned-list", "delete"})
	if got := results["replay"].Err.Error(); !strings.Contains(got, "answered 201, want 200") {
		t.Errorf("replay failure %q does not say what the receiver answered", got)
	}
}

// A receiver that checks for the member and writes it as two steps lets every
// concurrent writer in. The fake models that by answering 201 where the
// reference receiver answered 409, for the name the race check uses.
func TestConformanceFailsAReceiverThatLetsConcurrentWritersAllIn(t *testing.T) {
	letsAllIn := rewriteStatus(example.NewHandlerV2("", ""), func(r *http.Request, body string, status int) int {
		if r.URL.Path == "/create" && status == http.StatusConflict && strings.Contains(body, "-writers") {
			return http.StatusCreated
		}
		return status
	})
	results := runConformance(t, letsAllIn)
	assertChecks(t, results, []string{"concurrent-writers"}, nil)
	if got := results["concurrent-writers"].Err.Error(); !strings.Contains(got, "exactly 1") {
		t.Errorf("race failure %q does not say how many writers inserted", got)
	}
}

func TestConformanceFailsAReceiverThatListsAnotherInstancesMembers(t *testing.T) {
	shared := example.NewHandlerV2("", "")
	sharesList := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/owned" {
			r.URL.Path = "/list"
		}
		shared.ServeHTTP(w, r)
	})
	// A member that 3.x created belongs to no instance, so it must not be listed either.
	assertChecks(t, runConformance(t, sharesList), []string{"owner-isolation", "protocol-1-writes"}, nil)
}

// A receiver that insists on the protocol 2 headers stops dnsweaver 3.x from
// writing, both before the upgrade and after a rollback.
func TestConformanceFailsAReceiverThatRefuses3xWrites(t *testing.T) {
	reference := example.NewHandlerV2("", "")
	strict := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get(webhook.HeaderInstance) == "" {
			http.Error(w, "missing instance", http.StatusBadRequest)
			return
		}
		reference.ServeHTTP(w, r)
	})
	assertChecks(t, runConformance(t, strict), []string{"protocol-1-writes"}, nil)
}

// legacyWrite reports whether r is a write as 3.x sends it.
func legacyWrite(r *http.Request, method string) bool {
	return r.Method == method && r.Header.Get(webhook.HeaderInstance) == ""
}

// readBody returns the request body and leaves it readable.
func readBody(r *http.Request) string {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	return string(body)
}

// broken wraps the reference receiver and answers the requests that answer
// picks with its status, without passing them on. It returns the handler and
// the reference receiver behind it, whose store a test can read.
func broken(answer func(r *http.Request) int) (handler, reference http.Handler) {
	reference = example.NewHandlerV2("", "")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := answer(r); status != 0 {
			w.WriteHeader(status)
			return
		}
		reference.ServeHTTP(w, r)
	}), reference
}

func assertNoRecords(t *testing.T, receiver http.Handler) {
	t.Helper()
	rec := httptest.NewRecorder()
	receiver.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/list", nil))
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Errorf("receiver still holds %s", got)
	}
}

// refusesNamedDeleteOf3xRecords answers 409 when a delete that names an
// instance asks for a record that a request without one created.
func refusesNamedDeleteOf3xRecords() func(*http.Request) int {
	var legacy atomic.Bool
	return func(r *http.Request) int {
		if !strings.Contains(readBody(r), "-protocol-1") {
			return 0
		}
		if r.Method == http.MethodPost {
			legacy.Store(r.Header.Get(webhook.HeaderInstance) == "")
		}
		if r.Method == http.MethodDelete && r.Header.Get(webhook.HeaderInstance) != "" && legacy.Load() {
			return http.StatusConflict
		}
		return 0
	}
}

// refusesOwnDeleteOf3xRecords answers 409 when a delete without an instance
// asks for a record that a request without one created.
func refusesOwnDeleteOf3xRecords() func(*http.Request) int {
	var legacy atomic.Bool
	return func(r *http.Request) int {
		if !strings.Contains(readBody(r), "-protocol-1") {
			return 0
		}
		if r.Method == http.MethodPost {
			legacy.Store(r.Header.Get(webhook.HeaderInstance) == "")
		}
		if legacyWrite(r, http.MethodDelete) && legacy.Load() {
			return http.StatusConflict
		}
		return 0
	}
}

func TestConformanceFailsBroken3xWrites(t *testing.T) {
	answerLegacy := func(method string, status int) func(*http.Request) int {
		return func(r *http.Request) int {
			if legacyWrite(r, method) {
				return status
			}
			return 0
		}
	}
	for _, tc := range []struct {
		name, want string
		answer     func(r *http.Request) int
	}{
		{"create acknowledged but not stored", "does not list", answerLegacy(http.MethodPost, http.StatusCreated)},
		{"second create acknowledged but not stored", "again as 3.x does", dropsSecond3xCreate()},
		{"update refused", "updating", answerLegacy(http.MethodPut, http.StatusBadRequest)},
		{"update acknowledged but not applied", "after its update", answerLegacy(http.MethodPut, http.StatusNoContent)},
		{"named delete of a 3.x record refused", "deleting a member that 3.x created", refusesNamedDeleteOf3xRecords()},
		{"3.x delete of its own record refused", "as 3.x", refusesOwnDeleteOf3xRecords()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, reference := broken(tc.answer)

			results := runConformance(t, handler)

			assertChecks(t, results, []string{"protocol-1-writes"}, nil)
			if err := results["protocol-1-writes"].Err; err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("failure %q does not say %q", err, tc.want)
			}
			assertNoRecords(t, reference)
		})
	}
}

func TestConformanceNamesAProbeRecordItCouldNotRemove(t *testing.T) {
	var created atomic.Bool
	handler, _ := broken(func(r *http.Request) int {
		if !strings.Contains(readBody(r), "-protocol-1") {
			return 0
		}
		if r.Method == http.MethodPost {
			created.Store(true)
		}
		if r.Method == http.MethodDelete && created.Load() {
			return http.StatusInternalServerError
		}
		return 0
	})

	err := runConformance(t, handler)["protocol-1-writes"].Err

	const want = "could not remove probe record _dnsweaver-probe-protocol-1.invalid type A"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("failure = %v, want it to say %q", err, want)
	}
}

func TestConformanceAccepts200ForA3xCreate(t *testing.T) {
	older := rewriteStatus(example.NewHandlerV2("", ""), func(r *http.Request, _ string, status int) int {
		if legacyWrite(r, http.MethodPost) && status == http.StatusCreated {
			return http.StatusOK
		}
		return status
	})

	assertChecks(t, runConformance(t, older), nil, nil)
}

func dropsSecond3xCreate() func(*http.Request) int {
	var creates atomic.Int32
	return func(r *http.Request) int {
		if legacyWrite(r, http.MethodPost) && creates.Add(1) == 2 {
			return http.StatusCreated
		}
		return 0
	}
}
