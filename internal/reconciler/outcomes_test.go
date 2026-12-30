package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

const outcomeTestHost = "app.example.com"

// logLines runs one cycle and returns the level and explanation of each line
// about hostname, in order.
func logLines(t *testing.T, r *Reconciler, hostname string) []string {
	t.Helper()
	var log bytes.Buffer
	r.logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for line := range bytes.Lines(log.Bytes()) {
		var entry struct{ Level, Msg, Hostname, Provider, Type, Target, Error, Reason string }
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Hostname != hostname {
			continue
		}
		text := entry.Level + " " + entry.Msg
		if why := entry.Error + entry.Reason; why != "" {
			text += ": " + why
		}
		if entry.Target != "" && (entry.Provider != "dns" || entry.Type != "A" || entry.Target != "192.0.2.10") {
			t.Errorf("log line does not identify the record: %s", line)
		}
		lines = append(lines, text)
	}
	return lines
}

func wantLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("log lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("log lines = %q, want %q", got, want)
		}
	}
}

func outcomeReconciler(t *testing.T, dns provider.Provider, dryRun bool) (*Reconciler, *testMockSource) {
	t.Helper()
	src := newTestMockSource("native", *hintedA(outcomeTestHost, "192.0.2.10"))
	return ownershipReconciler(t, dns, "stable", src, dryRun, "legacy"), src
}

func TestFailedWriteIsLoggedWithItsReasonEveryCycle(t *testing.T) {
	dns := newTestMockProvider("dns")
	dns.createFn = func(context.Context, provider.Record) error { return errors.New("zone is read-only") }
	r, _ := outcomeReconciler(t, dns, false)

	for range 2 {
		wantLines(t, logLines(t, r, outcomeTestHost), "ERROR failed to create record: zone is read-only")
	}
}

// Two processes with one instance ID can both find the record missing. The one
// that loses the race gets an idempotent answer, which proves nothing about who
// inserted the record.
func TestUnconfirmedCreateIsLoggedWithItsReason(t *testing.T) {
	r, _ := outcomeReconciler(t, idempotentDockerBackend{newTestMockProvider("dns")}, false)

	wantLines(t, logLines(t, r, outcomeTestHost), "ERROR failed to create record: "+errInsertionUnconfirmed)
}

// Providers log their own writes. A second line here would count each one twice.
func TestAcceptedWritesAreLeftToTheProvider(t *testing.T) {
	r, src := outcomeReconciler(t, newTestMockProvider("dns"), false)

	for range 2 {
		wantLines(t, logLines(t, r, outcomeTestHost))
	}
	src.hostnames = nil
	wantLines(t, logLines(t, r, outcomeTestHost))
}

func TestDryRunLogsThePlannedWrite(t *testing.T) {
	r, _ := outcomeReconciler(t, newTestMockProvider("dns"), true)

	wantLines(t, logLines(t, r, outcomeTestHost), "INFO would create record (dry-run)")
}

func TestHeldChangeWarnsOnceUntilItClears(t *testing.T) {
	r, _ := outcomeReconciler(t, newTestMockProvider("dns"), false)
	held := NewResult(false)
	held.AddAction(Action{Type: ActionSkip, Status: StatusSkipped, Provider: "dns", Hostname: outcomeTestHost,
		RecordType: "A", Target: "192.0.2.10", Error: errRecordTypeConflict})
	warning := func(result *Result) string {
		var log bytes.Buffer
		r.logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
		r.logOutcomes(t.Context(), result)
		if log.Len() == 0 {
			return ""
		}
		var entry struct{ Msg, Reason string }
		if err := json.Unmarshal(log.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		return entry.Msg + ": " + entry.Reason
	}

	steps := []struct {
		result *Result
		want   string
	}{
		{held, "record change held: record type conflict"},
		{held, ""},
		{NewResult(false), ""},
		{held, "record change held: record type conflict"},
	}
	for i, step := range steps {
		if got := warning(step.result); got != step.want {
			t.Errorf("cycle %d warned %q, want %q", i+1, got, step.want)
		}
	}
}

func TestWholeNameAndMemberHoldsLogTheirScope(t *testing.T) {
	const nameReason = "Docker compatibility discovery cannot confirm insertion on this provider; retaining this name"
	const memberTarget = "192.0.2.10"
	var compiled desiredCompilation
	compiled.holdName("dns", replacementKey{Hostname: outcomeTestHost}, nameReason)
	held := NewResult(false)
	held.AddAction(compiled.Skipped[0])
	member := Action{Type: ActionSkip, Status: StatusSkipped, Provider: "dns", Hostname: outcomeTestHost,
		RecordType: "A", Target: memberTarget, Error: errVolatileDockerScope}
	held.AddAction(member)
	member.Target = "192.0.2.11"
	held.AddAction(member)

	var log bytes.Buffer
	r := &Reconciler{logger: slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	for _, level := range []string{"WARN", "DEBUG"} {
		log.Reset()
		r.logOutcomes(t.Context(), held)
		lines := bytes.Split(bytes.TrimSpace(log.Bytes()), []byte("\n"))
		if len(lines) != 2 {
			t.Fatalf("at %s got %d diagnostics, want one for each scope", level, len(lines))
		}
		for i, want := range []struct{ recordType, reason string }{{"all", nameReason}, {"A", errVolatileDockerScope}} {
			var entry struct {
				Level, Msg, Hostname, Provider, Type, Reason string
				Target                                       *string
			}
			if err := json.Unmarshal(lines[i], &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Level != level || entry.Msg != "record change held" || entry.Hostname != outcomeTestHost ||
				entry.Provider != "dns" || entry.Type != want.recordType || entry.Reason != want.reason || entry.Target != nil {
				t.Errorf("unexpected diagnostic at %s: %s", level, lines[i])
			}
		}
	}
	if held.Actions[0].RecordType != "" || held.Actions[1].Target != memberTarget {
		t.Error("logging changed the held actions")
	}
}

func TestPendingPublicationLogsEachHeldRecordType(t *testing.T) {
	const ipv4 = "192.0.2.10"
	const ipv6 = "2001:db8::10"
	const reason = "waiting for pending provider changes to publish"
	src := newTestMockSource("native", *hintedA(outcomeTestHost, ipv4), source.Hostname{
		Name: outcomeTestHost, Source: "native", RecordHints: &source.RecordHints{Type: "AAAA", Target: ipv6},
	})
	r, mock, registry := liveSetHarness(t, setTestCapabilities(false, false), src,
		[]workload.Workload{{ID: "one", Platform: workload.PlatformDocker}})
	instance, ok := registry.Get("dns")
	if !ok {
		t.Fatal("missing fixture provider")
	}
	publisher := &pendingPublishProvider{testMockProvider: mock, pending: true, err: errors.New("resolver reload refused")}
	instance.Provider = publisher
	var log bytes.Buffer
	r.logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))

	result := safetyReconcile(t, r)

	if publisher.retries != 1 || !publisher.PublishPending() || result.FailedCount() != 1 || len(result.Skipped()) != 2 {
		t.Fatalf("expected failed publication and two holds, got %+v", result.Actions)
	}
	if len(mock.GetCreated()) != 0 || len(mock.GetDeleted()) != 0 {
		t.Fatal("pending publication allowed record writes")
	}
	if bytes.Contains(log.Bytes(), []byte(ipv4)) || bytes.Contains(log.Bytes(), []byte(ipv6)) {
		t.Error("pending publication diagnostics exposed a record value")
	}
	want := map[string]bool{"A": true, "AAAA": true}
	for line := range bytes.Lines(log.Bytes()) {
		var entry struct {
			Level, Msg, Hostname, Provider, Type, Reason string
			Target                                       json.RawMessage
		}
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Msg != "record change held" {
			continue
		}
		if entry.Level != "WARN" || entry.Hostname != outcomeTestHost || entry.Provider != "dns" ||
			entry.Reason != reason || entry.Target != nil || !want[entry.Type] {
			t.Errorf("unexpected pending publication diagnostic: %s", line)
		}
		delete(want, entry.Type)
	}
	if len(want) != 0 {
		t.Errorf("missing pending publication diagnostics for %v", want)
	}
}

func TestUnverifiedTXTClaimWarnsOnceWithoutLoggingItsValue(t *testing.T) {
	const payload = "synthetic-txt-payload"
	text, changed := rowText(payload+`\suffix`), rowText("replacement")
	marker := safetyMarker(text)
	dns := newRowDNS(text, marker)
	src := newTestMockSource("native", routedTo("dns", changed))
	r := rowReconciler(t, contentDNS{dns}, src)
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: unverifiedDNS{contentDNS{dns}}})

	const reason = `ownership state is unavailable or ambiguous: a 3.x ownership record of instance "test-instance" at _dnsweaver.app.example.com names a TXT value with a backslash. ` +
		"The DNS server may have stored the answer for app.example.com without the backslash. " +
		"Compare the answer and ownership record before removing either. Follow 'TXT values with a backslash' in the 4.0 upgrade guide"
	checkHeldLogCycles(t.Context(), t, r, text.Hostname, "TXT", reason, payload)
	safetyRecords(t, dns.testMockProvider, text, marker)
}

// checkHeldLogCycles checks one warning, no repeat at the default level,
// and one repeat at debug, without exposing the record value. Optional payload
// fragments also check the full log for leaks in other fields or messages.
func checkHeldLogCycles(ctx context.Context, t *testing.T, r *Reconciler, hostname, recordType, reason string, hidden ...string) *Result {
	t.Helper()
	var first *Result
	for _, step := range []struct {
		level slog.Level
		want  string
	}{
		{slog.LevelInfo, "WARN"},
		{slog.LevelInfo, ""},
		{slog.LevelDebug, "DEBUG"},
	} {
		var log bytes.Buffer
		r.logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: step.level}))
		result, err := r.Reconcile(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = result
		}
		if result.HasErrors() || len(result.Skipped()) == 0 {
			t.Fatalf("wanted a hold without failures, got %+v", result.Actions)
		}
		for _, fragment := range hidden {
			if bytes.Contains(log.Bytes(), []byte(fragment)) {
				t.Errorf("at %s the log exposed a record value", step.level)
			}
		}
		count := 0
		for line := range bytes.Lines(log.Bytes()) {
			var entry struct {
				Level, Msg, Hostname, Provider, Type, Reason string
				Target                                       *string
			}
			if err := json.Unmarshal(line, &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Hostname != hostname {
				continue
			}
			count++
			if entry.Level != step.want || entry.Msg != "record change held" || entry.Provider != "dns" ||
				entry.Type != recordType || entry.Reason != reason || entry.Target != nil {
				t.Errorf("unexpected diagnostic at %s: %s", step.level, line)
			}
		}
		wantCount := 0
		if step.want != "" {
			wantCount = 1
		}
		if count != wantCount {
			t.Errorf("at %s got %d lines for %s, want %d", step.level, count, hostname, wantCount)
		}
	}
	return first
}

func TestUnownedRecordIsReportedOnce(t *testing.T) {
	dns := newTestMockProvider("dns")
	dns.AddRecord(provider.Record{Hostname: outcomeTestHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300})
	r, _ := outcomeReconciler(t, dns, false)

	wantLines(t, logLines(t, r, outcomeTestHost), "INFO existing unmanaged record found, skipping")
	wantLines(t, logLines(t, r, outcomeTestHost), "DEBUG existing unmanaged record found, skipping")
}

func TestNameWithoutAProviderIsDebugOnly(t *testing.T) {
	r, src := outcomeReconciler(t, newTestMockProvider("dns"), false)
	src.hostnames = append(src.hostnames[:0], *hintedA("app.example.net", "192.0.2.10"))

	wantLines(t, logLines(t, r, "app.example.net"), "DEBUG no matching providers for hostname")
}
