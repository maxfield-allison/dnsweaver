package reconciler

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// faultKind is what happens to one call of a backend.
type faultKind int

const (
	faultUnsent    faultKind = iota // it never leaves, or a read fails
	faultRefused                    // the backend answers no, or a read misses a record
	faultLost                       // it is not applied and no answer comes back
	faultLostAfter                  // it is applied and no answer comes back
	faultStored                     // it is applied and names the row, and a later step fails
)

func (k faultKind) String() string {
	return [...]string{"unsent", "refused", "lost", "lost after", "stored"}[k]
}

// faultPlan holds the calls of one cycle to fail, counted from one.
type faultPlan map[int]faultKind

// faultCall is one call: a list of the inventory, or a change of an answer, a
// claim, both as a pair, or a record of compact storage.
type faultCall struct {
	verb, what string
	target     string // of the answer the call is about
	record     provider.Record
	failed     bool
	kind       faultKind
}

func (c faultCall) String() string {
	name := strings.TrimSpace(c.verb + " " + c.what + " " + c.target)
	if c.failed {
		return fmt.Sprintf("[%s: %s]", name, c.kind)
	}
	return name
}

// unsettled reports a change after which nothing says whether it was made.
func (c faultCall) unsettled() bool {
	return c.failed && c.verb != "list" && c.kind >= faultLost
}

// faultBackend is a kind of backend, by what it knows about its records.
type faultBackend struct {
	name string
	// rows gives each record its own ID and, as for a proxied Cloudflare record,
	// lists another TTL than the requested one.
	rows bool
	// paired writes an answer and its claim in one change.
	paired bool
	// comment keeps the claim in the answer itself.
	comment bool
	// hostname starts with a claim for the whole name beside the exact ones, as
	// an early 3.x release wrote.
	hostname bool
	// first lists that claim before the exact ones.
	first bool
	// inexact starts without the exact ones.
	inexact bool
	// partly starts without the exact ones of the answers that stay.
	partly bool
}

var faultBackends = []faultBackend{
	{name: "record IDs", rows: true},
	{name: "record IDs, hostname claim", rows: true, hostname: true},
	{name: "record IDs, hostname claim first", rows: true, hostname: true, first: true},
	{name: "record IDs, only a hostname claim", rows: true, hostname: true, inexact: true},
	{name: "record IDs, a hostname claim for what stays", rows: true, hostname: true, partly: true},
	{name: "record IDs, paired", rows: true, paired: true},
	{name: "record IDs, paired, hostname claim", rows: true, paired: true, hostname: true},
	{name: "record IDs, comment", rows: true, comment: true},
	{name: "content"},
	{name: "content, hostname claim", hostname: true},
	{name: "content, hostname claim first", hostname: true, first: true},
	{name: "content, only a hostname claim", hostname: true, inexact: true},
	{name: "content, a hostname claim for what stays", hostname: true, partly: true},
	{name: "content, paired", paired: true},
	{name: "content, paired, hostname claim", paired: true, hostname: true},
	{name: "content, paired, a hostname claim for what stays", paired: true, hostname: true, partly: true},
}

// faultyDNS counts the calls of one cycle and fails the planned ones.
type faultyDNS struct {
	contentDNS
	kind  faultBackend
	armed bool
	plan  faultPlan
	calls []faultCall
	// marks holds the IDs of the rows whose comment names this instance. listed
	// holds those the last listing showed, and released those that lost it since.
	marks, listed, released map[string]bool
}

type (
	faultyRowDNS       struct{ *faultyDNS }
	faultyPairedDNS    struct{ *faultyDNS }
	faultyPairedRowDNS struct{ faultyPairedDNS }
	faultyCommentDNS   struct{ faultyRowDNS }
)

func (faultyRowDNS) IdentifiesRows()       {}
func (faultyPairedRowDNS) IdentifiesRows() {}

func newFaultyDNS(kind faultBackend) (*faultyDNS, provider.Provider) {
	dns := &faultyDNS{contentDNS: contentDNS{newRowDNS()}, kind: kind, marks: make(map[string]bool)}
	if kind.rows {
		dns.fixedTTL = 1
	}
	switch {
	case kind.comment:
		dns.capabilities = noTXTCapabilities()
		dns.provenance = provider.ProvenanceRow
		return dns, faultyCommentDNS{faultyRowDNS{dns}}
	case kind.paired && kind.rows:
		return dns, faultyPairedRowDNS{faultyPairedDNS{dns}}
	case kind.paired:
		return dns, faultyPairedDNS{dns}
	case kind.rows:
		return dns, faultyRowDNS{dns}
	default:
		return dns, dns
	}
}

func (*faultyDNS) ReportsWrites() {}

func (d *faultyDNS) call(ctx context.Context, call faultCall, apply func(context.Context) error) error {
	if d.armed {
		if call.what == "manifest" && call.verb != "delete" {
			call.target = d.publishes(call.record)
		}
		call.kind, call.failed = d.plan[len(d.calls)+1]
		d.calls = append(d.calls, call)
	}
	if call.verb == "list" {
		switch {
		case call.failed && call.kind == faultRefused:
			return fmt.Errorf("%w: a listed record is gone", provider.ErrNotFound)
		case call.failed:
			return errors.New("unreadable")
		}
		return apply(ctx)
	}
	if call.failed && call.kind == faultUnsent {
		return errRefusedConnection
	}
	provider.ReportWrite(ctx)
	switch {
	case !call.failed:
		return apply(ctx)
	case call.kind == faultRefused:
		return errors.New("refused")
	case call.kind == faultLostAfter && call.verb == "create":
		// The answer had the ID. An update knows it before.
		_ = apply(unreported(ctx))
	case call.kind == faultLostAfter:
		_ = apply(ctx)
	case call.kind == faultStored:
		_ = apply(ctx)
	}
	return provider.OutcomeUnknown(errors.New("no answer"))
}

func faultChange(verb string, record provider.Record) faultCall {
	call := faultCall{verb: verb, what: "answer", target: record.Target, record: record}
	switch {
	case provider.IsOwnershipStateRecord(record.Hostname):
		call.what, call.target = "page", ""
		if _, err := provider.DecodeOwnershipManifest(record.Target); err == nil {
			call.what = "manifest"
		}
	case provider.IsOwnershipRecord(record.Hostname):
		call.what, call.target = "claim", claimedTarget(record)
	}
	return call
}

// publishes returns the target whose claim a manifest of compact storage adds or
// removes. Storage publishes one claim at a time.
func (d *faultyDNS) publishes(manifest provider.Record) string {
	claims := func(records []provider.Record) map[string]bool {
		listed := make(map[string]bool)
		reader, err := provider.NewCompactOwnershipProvider(contentDNS{newRowDNS(records...)}, "test-instance", "example.com", quietLogger(), nil)
		if err != nil {
			panic(err)
		}
		rows, err := reader.List(context.Background())
		if err != nil {
			panic(fmt.Sprintf("the records cannot be read beside manifest %s: %v", manifest.Target, err))
		}
		for _, row := range rows {
			if target := claimedTarget(row); target != "" {
				listed[target] = true
			}
		}
		return listed
	}
	published := slices.DeleteFunc(slices.Clone(d.records), func(row provider.Record) bool {
		_, err := provider.DecodeOwnershipManifest(row.Target)
		return err == nil && row.Hostname == manifest.Hostname
	})
	before, after := claims(d.records), claims(append(published, manifest))
	for _, target := range slices.Sorted(maps.Keys(before)) {
		if !after[target] {
			return target
		}
	}
	for _, target := range slices.Sorted(maps.Keys(after)) {
		if !before[target] {
			return target
		}
	}
	return ""
}

func (d *faultyDNS) List(ctx context.Context) (records []provider.Record, err error) {
	err = d.call(ctx, faultCall{verb: "list"}, func(ctx context.Context) error {
		if d.kind.rows {
			records, err = d.rowDNS.List(ctx)
		} else {
			records, err = d.contentDNS.List(ctx)
		}
		return err
	})
	return records, err
}

func (d *faultyDNS) Create(ctx context.Context, record provider.Record) error {
	return d.call(ctx, faultChange("create", record), func(ctx context.Context) error {
		if !d.kind.rows {
			return d.contentDNS.Create(ctx, record)
		}
		err := d.rowDNS.Create(ctx, record)
		if err == nil && d.kind.comment {
			d.marks[d.records[len(d.records)-1].ProviderID] = true
		}
		return err
	})
}

func (d *faultyDNS) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	err := d.Create(ctx, record)
	return err == nil, err
}

func (d *faultyDNS) RestoreMember(ctx context.Context, record provider.Record) (bool, error) {
	return d.CreateWithOutcome(ctx, record)
}

func (d *faultyDNS) Update(ctx context.Context, existing, desired provider.Record) error {
	return d.call(ctx, faultChange("update", desired), func(ctx context.Context) error {
		if d.kind.rows {
			return d.rowDNS.Update(ctx, existing, desired)
		}
		return d.contentDNS.Update(ctx, existing, desired)
	})
}

func (d *faultyDNS) Delete(ctx context.Context, record provider.Record) error {
	return d.call(ctx, faultChange("delete", record), func(ctx context.Context) error {
		if !d.kind.rows {
			return d.contentDNS.Delete(ctx, record)
		}
		if row, ok := d.stored(record); ok && d.kind.comment && !d.marks[row.ProviderID] {
			return fmt.Errorf("%w: the comment names no owner", provider.ErrConflict)
		}
		return d.rowDNS.Delete(ctx, record)
	})
}

// stored returns the row that holds record.
func (d *faultyDNS) stored(record provider.Record) (provider.Record, bool) {
	index := slices.IndexFunc(d.records, func(row provider.Record) bool {
		return isRow(row, record) && (!d.kind.rows || record.ProviderID == "" || row.ProviderID == record.ProviderID)
	})
	if index < 0 {
		return provider.Record{}, false
	}
	return d.records[index], true
}

func (faultyPairedDNS) CanWritePairedMember(provider.RecordType) bool { return true }

func (d faultyPairedDNS) CreatePairedMember(ctx context.Context, member, claim provider.Record) (bool, error) {
	err := d.call(ctx, faultCall{verb: "create", what: "pair", target: member.Target}, func(ctx context.Context) error {
		if _, held := d.stored(member); held {
			return provider.ErrConflict
		}
		if _, held := d.stored(claim); !held {
			d.put(claim)
		}
		if row := d.put(member); d.kind.rows {
			provider.ReportRow(ctx, member, row.ProviderID)
		}
		return nil
	})
	return err == nil, err
}

func (d faultyPairedDNS) DeletePairedMember(ctx context.Context, member, claim provider.Record) error {
	return d.call(ctx, faultCall{verb: "delete", what: "pair", target: member.Target}, func(context.Context) error {
		row, held := d.stored(member)
		if _, claimed := d.stored(claim); !held || !claimed {
			return provider.ErrConflict
		}
		d.records = slices.DeleteFunc(d.records, func(record provider.Record) bool { return record.ProviderID == row.ProviderID })
		d.drop(claim)
		return nil
	})
}

func (d faultyPairedDNS) RetargetPairedMember(ctx context.Context, old, oldClaim, desired, claim provider.Record) error {
	return d.call(ctx, faultCall{verb: "update", what: "pair", target: desired.Target}, func(ctx context.Context) error {
		row, held := d.stored(old)
		if _, claimed := d.stored(oldClaim); !held || !claimed {
			return provider.ErrConflict
		}
		d.drop(oldClaim)
		d.put(claim)
		if !d.kind.rows {
			d.drop(old)
			d.put(desired)
			return nil
		}
		return d.rowDNS.Update(ctx, row, desired)
	})
}

func (d faultyCommentDNS) ListOwnedMembers(ctx context.Context) (owned []provider.Record, err error) {
	err = d.call(ctx, faultCall{verb: "list", what: "comments"}, func(context.Context) error {
		listed, released := make(map[string]bool), make(map[string]bool)
		for _, row := range d.records {
			id := row.ProviderID
			if d.marks[id] {
				owned = append(owned, row)
				listed[id] = true
			} else if d.listed[id] || d.released[id] {
				released[id] = true
			}
		}
		d.listed, d.released = listed, released
		return nil
	})
	return owned, err
}

func (d faultyCommentDNS) ReleasedMember(record provider.Record) bool {
	return d.released[record.ProviderID]
}

type faultScenario struct {
	name          string
	before, after []provider.Record
}

func (s faultScenario) keeps(target string) bool {
	held := func(record provider.Record) bool { return record.Target == target }
	return slices.ContainsFunc(s.before, held) && slices.ContainsFunc(s.after, held)
}

// faultRun is one name that changes from before to after.
type faultRun struct {
	dns   *faultyDNS
	r     *Reconciler
	src   *testMockSource
	calls []faultCall // of all faulty cycles
}

func faultHints(records []provider.Record) []source.Hostname {
	var hints []source.Hostname
	for _, record := range records {
		hint := *hintedA(record.Hostname, record.Target)
		hint.RecordHints.Type = string(record.Type)
		hints = append(hints, hint)
	}
	return hints
}

func newFaultRun(t *testing.T, kind faultBackend, storage string, s faultScenario) *faultRun {
	t.Helper()
	dns, backend := newFaultyDNS(kind)
	src := newTestMockSource("native", faultHints(s.before)...)
	run := &faultRun{dns: dns, src: src, r: ownershipReconciler(t, backend, "test-instance", src, false, storage)}
	safetyReconcile(t, run.r)
	if kind.hostname && len(s.before) != 0 {
		dns.records = slices.DeleteFunc(dns.records, func(row provider.Record) bool {
			return provider.IsOwnershipRecord(row.Hostname) && (kind.inexact || kind.partly && s.keeps(claimedTarget(row)))
		})
		claim := dns.put(provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil))
		if last := len(dns.records) - 1; kind.first {
			dns.records = slices.Insert(dns.records[:last:last], 0, claim)
		}
	}
	src.hostnames = faultHints(s.after)
	return run
}

// cycles runs one faulty cycle for each plan and returns the number of calls of
// the last one.
func (f *faultRun) cycles(t *testing.T, plans []faultPlan) int {
	t.Helper()
	calls := 0
	for _, plan := range plans {
		f.dns.plan, f.dns.armed, f.dns.calls = plan, true, nil
		// A cycle that cannot read its inventory may fail as a whole.
		_, _ = f.r.Reconcile(t.Context())
		f.dns.armed = false
		f.calls = append(f.calls, f.dns.calls...)
		calls = len(f.dns.calls)
	}
	return calls
}

func (f *faultRun) heal(t *testing.T) {
	t.Helper()
	for range 4 {
		safetyReconcile(t, f.r)
	}
}

func (f *faultRun) backend() provider.Provider {
	instance, _ := f.r.providers.Get("dns")
	return instance.Provider
}

func claimedTarget(record provider.Record) string {
	if _, _, member, _ := provider.ParseMemberOwnershipValue(record.Target); provider.IsOwnershipRecord(record.Hostname) && member != nil {
		return member.Target
	}
	return ""
}

func (f *faultRun) state(t *testing.T) (answers, claims []string) {
	t.Helper()
	records, err := f.backend().List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		switch {
		case provider.IsOwnershipStateRecord(record.Hostname):
		case provider.IsOwnershipRecord(record.Hostname):
			if target := claimedTarget(record); target != "" {
				claims = append(claims, target)
			}
		default:
			answers = append(answers, record.Target)
			if f.dns.marks[record.ProviderID] {
				claims = append(claims, record.Target)
			}
		}
	}
	slices.Sort(answers)
	slices.Sort(claims)
	return answers, claims
}

// release removes every claim that covers target, like an operator would.
func (f *faultRun) release(t *testing.T, target string) {
	t.Helper()
	records, err := f.backend().List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Target == target {
			delete(f.dns.marks, record.ProviderID)
		}
		if claimed := claimedTarget(record); claimed == target || claimed == "" && provider.IsOwnershipRecord(record.Hostname) {
			if err := f.backend().Delete(t.Context(), record); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// takeOver replaces everything at the name with a record of another writer, who
// also removes the claim for the whole name. It returns the ID of that record.
func (f *faultRun) takeOver(record provider.Record) string {
	f.dns.records = slices.DeleteFunc(f.dns.records, func(row provider.Record) bool {
		return row.Hostname == record.Hostname || provider.IsOwnershipRecord(row.Hostname) && claimedTarget(row) == ""
	})
	return f.dns.put(record).ProviderID
}

// unresolvedAnswers returns the targets of the answers that nothing shows the
// owner of. An answer whose creation was not confirmed can be another writer's,
// and so can one that still stands after its deletion got no answer, unless a
// record ID tells them apart. Such an answer is left alone.
func (f *faultRun) unresolvedAnswers() map[string]bool {
	unresolved := make(map[string]bool)
	for _, call := range f.calls {
		if call.unsettled() && call.what == "answer" && !f.dns.kind.comment && (call.verb == "create" || call.verb == "delete" && !f.dns.kind.rows) {
			unresolved[call.target] = true
		}
	}
	return unresolved
}

// unresolvedClaim reports a fault after which the claim for target can stand or
// be gone. A later cycle writes it if it is missing then, whoever removed it.
func (f *faultRun) unresolvedClaim(target string) bool {
	published := false
	for _, call := range f.calls {
		if call.unsettled() && (call.what == "manifest" || call.what == "claim") && call.target == target {
			return true
		}
		if call.verb != "list" {
			published = call.what == "manifest" && !call.failed && call.target == target
		} else if published && call.failed {
			return true // Compact storage could not confirm what it published.
		}
	}
	return false
}

func isCNAMETarget(target string) bool { return strings.HasSuffix(target, ".example.net") }

// waitsForSomebody reports a name that stays as it is until somebody looks at an
// unresolved answer there: a rollback could not confirm that it is gone, or
// nothing can stand beside it.
func (f *faultRun) waitsForSomebody(answers, claims []string, unresolved, want map[string]bool) bool {
	unconfirmed := false
	for _, recovery := range f.r.pendingReplacements {
		unconfirmed = unconfirmed || len(recovery.UncertainDeletes) != 0
	}
	for _, answer := range answers {
		if !unresolved[answer] {
			continue
		}
		if unconfirmed {
			return true
		}
		for target := range want {
			if target != answer && !slices.Contains(claims, answer) && (isCNAMETarget(target) || isCNAMETarget(answer)) {
				return true
			}
		}
	}
	return false
}

// converged reports what is wrong with the name once later cycles had the time
// to finish the change to wanted.
func (f *faultRun) converged(t *testing.T, wanted []provider.Record) string {
	t.Helper()
	answers, claims := f.state(t)
	unresolved := f.unresolvedAnswers()
	want := make(map[string]bool)
	for _, record := range wanted {
		want[record.Target] = true
	}
	waits := f.waitsForSomebody(answers, claims, unresolved, want)
	bad := !waits && len(f.r.pendingReplacements)+len(f.r.pendingMemberOwnership) != 0
	for target := range want {
		// An unresolved answer can stay unclaimed, but not absent.
		bad = bad || !waits && (!slices.Contains(answers, target) || !unresolved[target] && !slices.Contains(claims, target))
	}
	for _, answer := range answers {
		bad = bad || !waits && !unresolved[answer] && !want[answer]
	}
	for _, claim := range claims {
		bad = bad || !slices.Contains(answers, claim) || !waits && !unresolved[claim] && !want[claim]
	}
	bad = bad || len(answers) > 1 && slices.ContainsFunc(answers, isCNAMETarget)
	bad = bad || len(slices.Compact(slices.Clone(answers))) != len(answers) || len(slices.Compact(slices.Clone(claims))) != len(claims)
	if !bad {
		return ""
	}
	return fmt.Sprintf("answers = %v, claims = %v; want %v for both and nothing pending", answers, claims, slices.Sorted(maps.Keys(want)))
}

// checkFaults runs a change with the given faulty cycles and checks what later
// cycles make of it.
func checkFaults(t *testing.T, kind faultBackend, storage string, s faultScenario, plans []faultPlan) {
	t.Helper()
	fail := func(run *faultRun, format string, args ...any) {
		t.Errorf("%s, %s: %s\ncalls: %v", kind.name, s.name, fmt.Sprintf(format, args...), run.calls)
	}

	// The wanted answers are there and claimed, also when they change again.
	for _, wanted := range [][]provider.Record{s.after, s.before} {
		run := newFaultRun(t, kind, storage, s)
		run.cycles(t, plans)
		run.src.hostnames = faultHints(wanted)
		run.heal(t)
		if problem := run.converged(t, wanted); problem != "" {
			fail(run, "%s", problem)
		}
	}

	foreign := provider.Record{Hostname: rowFirstA.Hostname, Type: provider.RecordTypeA, Target: "192.0.2.99", TTL: 300}
	for done := 1; done <= len(plans); done++ {
		run := newFaultRun(t, kind, storage, s)
		run.cycles(t, plans[:done])
		answers, claims := run.state(t)

		// Whoever removes a standing claim releases its answer.
		for _, target := range claims {
			// Nothing had a reason to withdraw the claim of an answer that stays.
			if !slices.Contains(answers, target) || !s.keeps(target) && run.unresolvedClaim(target) {
				continue
			}
			released := newFaultRun(t, kind, storage, s)
			released.cycles(t, plans[:done])
			released.release(t, target)
			released.cycles(t, plans[done:])
			released.heal(t)
			left, claimed := released.state(t)
			if !slices.Contains(left, target) || slices.Contains(claimed, target) {
				fail(released, "released %s after cycle %d: answers = %v, claims = %v", target, done, left, claimed)
			}
		}

		// Another writer takes the name over. Without record IDs, nothing tells
		// its record from an identical one that was there before.
		taken := []provider.Record{foreign}
		if kind.rows {
			taken = slices.Concat(taken, s.before, s.after)
		}
		for _, record := range taken {
			if !kind.comment && slices.Contains(claims, record.Target) {
				continue // The claim covers it.
			}
			for _, wanted := range [][]provider.Record{s.after, {record}} {
				other := newFaultRun(t, kind, storage, s)
				other.cycles(t, plans[:done])
				id := other.takeOver(record)
				other.src.hostnames = faultHints(wanted)
				other.cycles(t, plans[done:])
				other.heal(t)
				_, claimed := other.state(t)
				if slices.Contains(claimed, record.Target) || !slices.ContainsFunc(other.dns.records, func(row provider.Record) bool {
					return row.ProviderID == id && row.Target == record.Target
				}) {
					fail(other, "%s written by somebody else after cycle %d, wanted %v: records = %+v", record.Target, done, wanted, other.dns.records)
				}
			}
		}
	}
}

// singleFaults returns every way to fail one of the calls after the first ones.
func singleFaults(calls []faultCall, after int) []faultPlan {
	var plans []faultPlan
	for step := after + 1; step <= len(calls); step++ {
		kinds := []faultKind{faultUnsent, faultRefused, faultLost, faultLostAfter, faultStored}
		switch calls[step-1].verb {
		case "list":
			kinds = kinds[:2]
		case "create":
		default:
			kinds = kinds[:4]
		}
		for _, kind := range kinds {
			plans = append(plans, faultPlan{step: kind})
		}
	}
	return plans
}

var (
	faultDepth   = flag.Int("faults", 1, "faults to combine in TestEveryFaultHeals, 1 or 2")
	faultStorage = flag.String("faultstorage", "legacy", `ownership storage in TestEveryFaultHeals; "compact" takes minutes, and hours with two faults`)
)

// Any call to a backend can fail, and a change can take a few dozen. This fails
// each of them in each way, in every kind of change, and checks that later
// cycles finish the change, respect a released answer and leave the records of
// other writers alone.
func TestEveryFaultHeals(t *testing.T) {
	scenarios := []faultScenario{
		{"create", nil, []provider.Record{rowFirstA}},
		{"delete", []provider.Record{rowFirstA}, nil},
		{"one address less", []provider.Record{rowFirstA, rowSecondA}, []provider.Record{rowFirstA}},
		{"one address less beside another type", []provider.Record{rowFirstA, rowSecondA, rowAAAA}, []provider.Record{rowFirstA, rowAAAA}},
		{"retarget", []provider.Record{rowOldCNAME}, []provider.Record{rowNewCNAME}},
		{"other address", []provider.Record{rowFirstA}, []provider.Record{rowSecondA}},
		{"CNAME to address", []provider.Record{rowOldCNAME}, []provider.Record{rowFirstA}},
		{"CNAME to addresses", []provider.Record{rowOldCNAME}, []provider.Record{rowFirstA, rowSecondA}},
		{"address to CNAME", []provider.Record{rowFirstA}, []provider.Record{rowNewCNAME}},
		{"addresses to CNAME", []provider.Record{rowFirstA, rowSecondA}, []provider.Record{rowNewCNAME}},
	}
	for _, kind := range faultBackends {
		if *faultStorage == "compact" && (kind.paired || kind.comment || kind.hostname) {
			continue // Compact storage has none of these.
		}
		for _, s := range scenarios {
			if kind.inexact && s.name != "retarget" {
				continue // Such a claim covers no deletion.
			}
			if kind.partly && !strings.HasPrefix(s.name, "one address less") {
				continue // Nothing stays.
			}
			t.Run(fmt.Sprintf("%s/%s/%s", *faultStorage, kind.name, s.name), func(t *testing.T) {
				t.Parallel()
				sweepFaults(t, kind, *faultStorage, s)
			})
		}
	}
}

func sweepFaults(t *testing.T, kind faultBackend, storage string, s faultScenario) {
	t.Helper()
	calls := func(plans ...faultPlan) []faultCall {
		run := newFaultRun(t, kind, storage, s)
		run.cycles(t, plans)
		return run.dns.calls
	}
	for _, first := range singleFaults(calls(nil), 0) {
		checkFaults(t, kind, storage, s, []faultPlan{first})
		if *faultDepth < 2 {
			continue
		}
		for step := range first {
			// The second fault comes later in the same cycle, or in the next one.
			for _, second := range singleFaults(calls(first), step) {
				maps.Copy(second, first)
				checkFaults(t, kind, storage, s, []faultPlan{second})
			}
		}
		for _, second := range singleFaults(calls(first, nil), 0) {
			checkFaults(t, kind, storage, s, []faultPlan{first, second})
		}
	}
}
