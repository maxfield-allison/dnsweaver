package webhook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// This file holds the checks a protocol 2 receiver must pass. The startup probe
// runs the short sequence at the front of the list before dnsweaver writes
// anything. The conformance command runs all of them and reports each.
//
// A probe checks what dnsweaver can see from outside: the status codes, the
// idempotent answer and the owned list. It cannot see how the receiver stores
// records, so a pass shows the receiver behaves, not that it is correct under
// every interleaving.

const (
	probeType  = "A"
	probeValue = "192.0.2.1" // TEST-NET-1 (RFC 5737): documentation only
	probeTTL   = 60
	// probeUpdatedValue is what the 3.x update check changes the probe record to.
	probeUpdatedValue = "192.0.2.2"

	// DefaultConformanceWriters is how many concurrent writers the conformance
	// command races on one name.
	DefaultConformanceWriters = 8

	// cleanupTimeout bounds the best-effort removal of a probe record after a failure.
	cleanupTimeout = 5 * time.Second

	otherOwner = "dnsweaver-conformance-other"
)

// CheckResult is the outcome of one conformance check.
type CheckResult struct {
	Name string
	// Err is nil when the check passed.
	Err error
	// Skipped is true when an earlier check failed and this one depends on it.
	Skipped bool
}

// Passed reports whether the check ran and passed.
func (r CheckResult) Passed() bool { return r.Err == nil && !r.Skipped }

// ProbeFailure names the startup probe check that failed.
type ProbeFailure struct {
	Check string
	Err   error
}

func (f *ProbeFailure) Error() string { return fmt.Sprintf("probe check %q: %v", f.Check, f.Err) }

func (f *ProbeFailure) Unwrap() error { return f.Err }

// ConformanceOptions selects what the conformance checks write.
type ConformanceOptions struct {
	// Owner is the instance ID the checks write under.
	Owner string
	// ProbeName is the hostname the checks write. The concurrency and isolation
	// checks use names derived from it.
	ProbeName string
	// Writers is the number of concurrent writers; DefaultConformanceWriters when zero.
	Writers int
}

type prober struct {
	client *Client
	owner  string
	name   string
	// key and otherKey are the two idempotency keys of the probe sequence.
	key, otherKey string
}

func newProber(c *Client, owner, name string) (*prober, error) {
	first, err := randomKey()
	if err != nil {
		return nil, err
	}
	second, err := randomKey()
	if err != nil {
		return nil, err
	}
	// A receiver is judged on its own answers, so a retry that hides a lost
	// reply behind a second answer would blur them.
	single := *c
	single.retries = 0
	single.logger = slog.New(slog.DiscardHandler) // the probe's traffic is not records
	return &prober{client: &single, owner: owner, name: name, key: first, otherKey: second}, nil
}

func randomKey() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generating probe key: %w", err)
	}
	return "dw2-probe-" + hex.EncodeToString(raw), nil
}

func (p *prober) request() RecordRequest {
	return RecordRequest{Hostname: p.name, Type: probeType, Value: probeValue, TTL: probeTTL}
}

// expectCreate sends a create and checks the status the contract requires.
func (p *prober) expectCreate(ctx context.Context, owner, key string, want int, meaning string) error {
	status, _, err := p.client.postCreate(ctx, call{owner: owner, key: key}, p.request())
	if err != nil {
		return err
	}
	if status != want {
		return fmt.Errorf("answered %d, want %d (%s)", status, want, meaning)
	}
	return nil
}

// remove deletes the probe member as owner. An absent member is not an error.
func (p *prober) remove(ctx context.Context, owner string) error {
	return p.removeValue(ctx, owner, probeValue)
}

// removeValue deletes the probe name's record with value. An empty owner sends
// no protocol 2 header.
func (p *prober) removeValue(ctx context.Context, owner, value string) error {
	var id call
	if owner != "" {
		id = call{owner: owner, key: memberKey(owner, "delete", p.name, probeType, value, nil)}
	}
	return p.client.deleteWith(ctx, id, p.name, probeType, value, nil)
}

// ownedHolds reports whether the owned list of owner holds the probe member.
func (p *prober) ownedHolds(ctx context.Context, owner string) (bool, error) {
	records, err := p.client.ListOwned(ctx, owner)
	if err != nil {
		return false, err
	}
	return holds(records, p.name), nil
}

func holds(records []RecordResponse, hostname string) bool {
	return holdsValue(records, hostname, probeValue)
}

func holdsValue(records []RecordResponse, hostname, value string) bool {
	for _, r := range records {
		if strings.EqualFold(r.Hostname, hostname) && r.Type == probeType && r.Value == value {
			return true
		}
	}
	return false
}

type probeStep struct {
	name string
	run  func(context.Context) error
}

// sequence is the startup probe: the five steps the contract names.
func (p *prober) sequence() []probeStep {
	return []probeStep{
		{"create", func(ctx context.Context) error {
			// A crash can leave the record of an earlier probe; clear it so the
			// create below is a true insert.
			if err := p.remove(ctx, p.owner); err != nil {
				return fmt.Errorf("clearing an earlier probe record: %w", err)
			}
			return p.expectCreate(ctx, p.owner, p.key, http.StatusCreated, "a new member must answer 201")
		}},
		{"replay", func(ctx context.Context) error {
			return p.expectCreate(ctx, p.owner, p.key, http.StatusOK, "the same key must answer that it already inserted the member")
		}},
		{"conflict", func(ctx context.Context) error {
			return p.expectCreate(ctx, p.owner, p.otherKey, http.StatusConflict, "a different key must not claim an existing member")
		}},
		{"owned-list", func(ctx context.Context) error {
			held, err := p.ownedHolds(ctx, p.owner)
			if err != nil {
				return err
			}
			if !held {
				return errors.New("GET /owned does not list the member this instance inserted")
			}
			return nil
		}},
		{"delete", func(ctx context.Context) error {
			if err := p.remove(ctx, p.owner); err != nil {
				return err
			}
			held, err := p.ownedHolds(ctx, p.owner)
			if err != nil {
				return err
			}
			if held {
				return errors.New("GET /owned still lists the member after its delete")
			}
			all, err := p.client.List(ctx)
			if err != nil {
				return err
			}
			if holds(all, p.name) {
				return errors.New("GET /list still lists the member after its delete")
			}
			return nil
		}},
	}
}

// StartupProbe runs the probe sequence against the receiver on its reserved
// name: create answers 201, the same key answers 200, a new key answers 409,
// the owned list holds the member, and a delete removes it. It returns a
// *ProbeFailure naming the first check that failed. After a failure it tries
// to remove what it wrote.
func (c *Client) StartupProbe(ctx context.Context, owner, name string) error {
	p, err := newProber(c, owner, name)
	if err != nil {
		return err
	}
	for _, step := range p.sequence() {
		if err := step.run(ctx); err != nil {
			p.cleanup(ctx, p.owner)
			return &ProbeFailure{Check: step.name, Err: err}
		}
	}
	return nil
}

// cleanup removes the probe member after a failure. It is best effort: the
// failure that led here is the one worth reporting.
func (p *prober) cleanup(ctx context.Context, owner string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	_ = p.remove(cleanupCtx, owner)
}

// Conformance runs every protocol 2 check against the receiver and reports each.
func (c *Client) Conformance(ctx context.Context, opts ConformanceOptions) []CheckResult {
	if opts.Writers <= 0 {
		opts.Writers = DefaultConformanceWriters
	}
	var results []CheckResult
	handshake := CheckResult{Name: "handshake", Err: c.checkHandshake(ctx)}
	results = append(results, handshake)

	var steps, independent []probeStep
	var base *prober
	if handshake.Err == nil {
		var err error
		base, err = newProber(c, opts.Owner, opts.ProbeName)
		if err != nil {
			return append(results, CheckResult{Name: "setup", Err: err})
		}
		steps = base.sequence()
		isolation, err := newProber(c, opts.Owner, derivedName(opts.ProbeName, "isolation"))
		if err != nil {
			return append(results, CheckResult{Name: "setup", Err: err})
		}
		writers, err := newProber(c, opts.Owner, derivedName(opts.ProbeName, "writers"))
		if err != nil {
			return append(results, CheckResult{Name: "setup", Err: err})
		}
		older, err := newProber(c, opts.Owner, derivedName(opts.ProbeName, "protocol-1"))
		if err != nil {
			return append(results, CheckResult{Name: "setup", Err: err})
		}
		independent = []probeStep{
			{"owner-isolation", isolation.checkIsolation},
			{"concurrent-writers", func(ctx context.Context) error { return writers.checkWriters(ctx, opts.Writers) }},
			{"protocol-1-writes", older.checkProtocol1Writes},
		}
	} else {
		steps = []probeStep{{"create", nil}, {"replay", nil}, {"conflict", nil}, {"owned-list", nil}, {"delete", nil}}
		independent = []probeStep{{"owner-isolation", nil}, {"concurrent-writers", nil}, {"protocol-1-writes", nil}}
	}

	failed := handshake.Err != nil
	for _, step := range steps {
		results = append(results, runCheck(ctx, step, failed))
		failed = failed || results[len(results)-1].Err != nil
	}
	if base != nil && failed {
		base.cleanup(ctx, base.owner)
	}
	for _, step := range independent {
		results = append(results, runCheck(ctx, step, handshake.Err != nil))
	}
	return results
}

func runCheck(ctx context.Context, step probeStep, skip bool) CheckResult {
	if skip || step.run == nil {
		return CheckResult{Name: step.name, Skipped: true}
	}
	return CheckResult{Name: step.name, Err: step.run(ctx)}
}

func (c *Client) checkHandshake(ctx context.Context) error {
	caps, err := c.Capabilities(ctx)
	if err != nil {
		return err
	}
	if caps == nil {
		return fmt.Errorf("%w: GET /capabilities is not offered", errNotDeclared)
	}
	if !caps.DeclaresInsertionProvenance() {
		return fmt.Errorf("%w: it declares protocol %d with capabilities %v", errNotDeclared, caps.Protocol, c.clean(fmt.Sprint(caps.Capabilities)))
	}
	return nil
}

// checkIsolation checks that one instance cannot see or remove another's member.
func (p *prober) checkIsolation(ctx context.Context) error {
	other := otherOwner
	if other == p.owner {
		other += "-2"
	}
	defer p.cleanup(ctx, p.owner)
	if err := p.remove(ctx, p.owner); err != nil {
		return fmt.Errorf("clearing an earlier record: %w", err)
	}
	if err := p.expectCreate(ctx, p.owner, p.key, http.StatusCreated, "a new member must answer 201"); err != nil {
		return err
	}
	held, err := p.ownedHolds(ctx, other)
	if err != nil {
		return err
	}
	if held {
		return errors.New("GET /owned lists a member that another instance inserted")
	}
	// The contract answers 409 and keeps the member. The status is the receiver's
	// to give; what dnsweaver relies on is that the member survives.
	id := call{owner: other, key: memberKey(other, "delete", p.name, probeType, probeValue, nil)}
	_ = p.client.deleteWith(ctx, id, p.name, probeType, probeValue, nil) // judged by the member surviving
	held, err = p.ownedHolds(ctx, p.owner)
	if err != nil {
		return err
	}
	if !held {
		return errors.New("a delete by another instance removed this instance's member")
	}
	return nil
}

// checkWriters races several writers, each with its own key, on one name.
// Exactly one may insert; the others must be told the member is not theirs.
func (p *prober) checkWriters(ctx context.Context, writers int) error {
	defer p.cleanup(ctx, p.owner)
	if err := p.remove(ctx, p.owner); err != nil {
		return fmt.Errorf("clearing an earlier record: %w", err)
	}
	keys := make([]string, writers)
	for i := range keys {
		key, err := randomKey()
		if err != nil {
			return err
		}
		keys[i] = key
	}

	statuses := make([]int, writers)
	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses[i], _, errs[i] = p.client.postCreate(ctx, call{owner: p.owner, key: keys[i]}, p.request())
		}()
	}
	close(start)
	wg.Wait()

	inserted, refused := 0, 0
	for i, status := range statuses {
		switch {
		case errs[i] != nil:
			return errs[i]
		case status == http.StatusCreated:
			inserted++
		case status == http.StatusConflict:
			refused++
		default:
			return fmt.Errorf("a writer was answered %d; want 201 for the one insert and 409 for the rest", status)
		}
	}
	if inserted != 1 {
		return fmt.Errorf("%d of %d writers with distinct keys were told they inserted the member; want exactly 1 (%d answered 409)", inserted, writers, refused)
	}
	return nil
}

// checkProtocol1Writes checks that dnsweaver 3.x, which sends neither protocol 2
// header, can create, update and delete before the upgrade and after a rollback,
// and that 4.0 can delete what 3.x created. Every write is read back from
// GET /list, so an acknowledgement alone does not pass.
func (p *prober) checkProtocol1Writes(ctx context.Context) error {
	if err := p.removeProtocol1Records(ctx); err != nil {
		return fmt.Errorf("clearing an earlier record: %w", err)
	}
	err := p.runProtocol1Writes(ctx)

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	switch left := p.removeProtocol1Records(cleanupCtx); {
	case left == nil:
		return err
	case err == nil:
		return left
	default:
		return fmt.Errorf("%w; %w", err, left)
	}
}

// runProtocol1Writes makes the writes of checkProtocol1Writes, which removes
// what they leave behind.
func (p *prober) runProtocol1Writes(ctx context.Context) error {
	// 3.x accepts 200, 201 and 204 for a create; older receivers answer 200.
	if err := p.createAsProtocol1(ctx); err != nil {
		return fmt.Errorf("creating a record as 3.x does: %w", err)
	}
	held, err := p.ownedHolds(ctx, p.owner)
	if err != nil {
		return err
	}
	if held {
		return errors.New("GET /owned lists a member that a request without an instance created")
	}
	if err = p.updateAsProtocol1(ctx); err != nil {
		return fmt.Errorf("updating a member that 3.x created: %w", err)
	}
	if err = p.removeAndCheck(ctx, p.owner, probeUpdatedValue); err != nil {
		return fmt.Errorf("deleting a member that 3.x created: %w", err)
	}
	// 3.x also deletes what it created itself.
	if err = p.createAsProtocol1(ctx); err != nil {
		return fmt.Errorf("creating a record again as 3.x does: %w", err)
	}
	if err = p.removeAndCheck(ctx, "", probeValue); err != nil {
		return fmt.Errorf("deleting a member that 3.x created, as 3.x: %w", err)
	}
	if err = p.expectCreate(ctx, p.owner, p.key, http.StatusCreated, "a new member must answer 201"); err != nil {
		return fmt.Errorf("creating a member for 3.x to update: %w", err)
	}
	if err = p.updateAsProtocol1(ctx); err != nil {
		return fmt.Errorf("updating a member as 3.x: %w", err)
	}
	owned, err := p.client.ListOwned(ctx, p.owner)
	if err != nil {
		return err
	}
	if !holdsValue(owned, p.name, probeUpdatedValue) {
		return errors.New("GET /owned no longer lists the member after an update from 3.x, which must keep its owner")
	}
	if err = p.removeAndCheck(ctx, "", probeUpdatedValue); err != nil {
		return fmt.Errorf("deleting a member as 3.x: %w", err)
	}
	return nil
}

// createAsProtocol1 creates the probe record as 3.x does and reads it back.
func (p *prober) createAsProtocol1(ctx context.Context) error {
	if _, err := p.client.create(ctx, p.request()); err != nil {
		return err
	}
	listed, err := p.listed(ctx, probeValue)
	if err == nil && !listed {
		err = errors.New("GET /list does not list the record that the create acknowledged")
	}
	return err
}

// updateAsProtocol1 changes the probe record's value as 3.x does and reads the
// change back.
func (p *prober) updateAsProtocol1(ctx context.Context) error {
	if err := p.client.updateWith(ctx, call{}, p.name, probeType, probeValue, probeUpdatedValue, probeTTL); err != nil {
		return err
	}
	all, err := p.client.List(ctx)
	if err != nil {
		return err
	}
	if !holdsValue(all, p.name, probeUpdatedValue) || holdsValue(all, p.name, probeValue) {
		return fmt.Errorf("GET /list does not show %s in place of %s after its update", probeUpdatedValue, probeValue)
	}
	return nil
}

// removeAndCheck deletes the probe record with value and reads the inventory back.
// An empty owner sends the request as 3.x does, without the protocol 2 headers.
func (p *prober) removeAndCheck(ctx context.Context, owner, value string) error {
	if err := p.removeValue(ctx, owner, value); err != nil {
		return err
	}
	listed, err := p.listed(ctx, value)
	if err != nil {
		return err
	}
	if listed {
		return errors.New("GET /list still lists the member after its delete")
	}
	return nil
}

// removeProtocol1Records removes both values the 3.x check writes, and names
// each record it could not remove.
func (p *prober) removeProtocol1Records(ctx context.Context) error {
	var left []error
	for _, value := range []string{probeValue, probeUpdatedValue} {
		namedErr := p.removeValue(ctx, p.owner, value)
		listed, err := p.listed(ctx, value)
		if namedErr == nil && err == nil && !listed {
			continue
		}
		// The record may have been created without headers by a receiver that
		// refuses a named delete of it, so delete it the way it was created.
		unnamedErr := p.removeValue(ctx, "", value)
		listed, err = p.listed(ctx, value)
		record := fmt.Sprintf("probe record %s type %s value %s", p.name, probeType, value)
		switch {
		case err != nil:
			left = append(left, fmt.Errorf("could not confirm removal of %s: %w", record, err))
		case listed && unnamedErr != nil:
			left = append(left, fmt.Errorf("could not remove %s: %w", record, unnamedErr))
		case listed:
			left = append(left, fmt.Errorf("could not remove %s", record))
		}
	}
	return errors.Join(left...)
}

// listed reports whether GET /list holds the probe name with value.
func (p *prober) listed(ctx context.Context, value string) (bool, error) {
	all, err := p.client.List(ctx)
	if err != nil {
		return false, err
	}
	return holdsValue(all, p.name, value), nil
}

// derivedName returns a sibling of name for a check that must not touch name:
// "_dnsweaver-probe.invalid" becomes "_dnsweaver-probe-writers.invalid".
func derivedName(name, suffix string) string {
	label, rest, found := strings.Cut(name, ".")
	if !found {
		return label + "-" + suffix
	}
	return label + "-" + suffix + "." + rest
}
