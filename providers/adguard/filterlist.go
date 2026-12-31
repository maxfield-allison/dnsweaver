package adguard

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// headerComment is the comment marker of an AdGuard filter list.
const headerComment = "!"

// listRecord is one record of the filter list this instance publishes.
type listRecord struct {
	Hostname string
	Type     provider.RecordType
	Target   string
}

// rulePattern matches the one rule shape dnsweaver writes:
// |hostname^$dnsrewrite=NOERROR;TYPE;value
var rulePattern = regexp.MustCompile(`^\|([^|^$\s]+)\^\$dnsrewrite=NOERROR;(A|AAAA|CNAME);(\S+)$`)

// formatRule renders a record as an AdGuard filter rule. The rule answers the
// exact host (and a wildcard host, when one is written) with one value; several
// rules for one host answer with all of their values.
func formatRule(record listRecord) (string, error) {
	if err := source.ValidateHostname(record.Hostname); err != nil {
		return "", fmt.Errorf("invalid record hostname: %w", err)
	}
	switch record.Type {
	case provider.RecordTypeA:
		if ip := net.ParseIP(record.Target); ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("record type A target must be an IPv4 address")
		}
	case provider.RecordTypeAAAA:
		if ip := net.ParseIP(record.Target); ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("record type AAAA target must be an IPv6 address")
		}
	case provider.RecordTypeCNAME:
		if record.Target == "*" || strings.HasPrefix(record.Target, "*.") {
			return "", fmt.Errorf("record type CNAME target must not be a wildcard")
		}
		if err := source.ValidateHostname(record.Target); err != nil {
			return "", fmt.Errorf("record type CNAME target must be a hostname: %w", err)
		}
	default:
		return "", fmt.Errorf("unsupported record type: %s", record.Type)
	}
	return fmt.Sprintf("|%s^$dnsrewrite=NOERROR;%s;%s", record.Hostname, record.Type, record.Target), nil
}

// parseRule reads a line written by formatRule. Any other line (a comment, a
// rule someone added by hand) is not a record and reports false.
func parseRule(line string) (listRecord, bool) {
	m := rulePattern.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return listRecord{}, false
	}
	return listRecord{Hostname: m[1], Type: provider.RecordType(m[2]), Target: m[3]}, true
}

// filterList is the file of rules this dnsweaver instance publishes to
// AdGuard Home. The file is a container only dnsweaver writes: its first line
// names the owning instance, writes hold a cross-process lock and replace the
// file atomically, and a file whose header is not ours is never written or
// read as ours.
type filterList struct {
	path   string
	dir    string
	owner  string
	zone   string
	logger *slog.Logger
	fs     ownedfile.FileSystem

	mu sync.Mutex
	// warnedUnowned remembers which not-ours state was last logged, so a file
	// that stays foreign logs once and not on every cycle.
	warnedUnowned atomic.Int32
}

func (l *filterList) header() string {
	return ownedfile.HeaderLine(headerComment, l.owner) + `
! Managed by dnsweaver - DO NOT EDIT MANUALLY
! AdGuard Home reads this file as a filter list. dnsweaver treats every rule in it as its own,
! so put rules of your own in another list.
! See https://github.com/maxfield-allison/dnsweaver for more information.
`
}

// parse reads the records out of file content, in file order, applying the zone.
func (l *filterList) parse(content []byte) []listRecord {
	var records []listRecord
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	for scanner.Scan() {
		record, ok := parseRule(scanner.Text())
		if !ok {
			continue
		}
		if l.zone != "" && !strings.HasSuffix(record.Hostname, "."+l.zone) && record.Hostname != l.zone {
			continue
		}
		records = append(records, record)
	}
	return records
}

// listOwned reads the records of the list when its header names this
// instance. An absent file has none. A file with another instance's header,
// with no header or with an edited header is not ours: nothing in it is listed
// and the reason is logged once. An unreadable file is an error, because
// ownership is then unknown.
func (l *filterList) listOwned(ctx context.Context) ([]listRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	content, err := l.fs.ReadFile(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading filter list: %w", err)
	}
	inspection := ownedfile.Inspect(content, headerComment, l.owner)
	switch inspection.Status {
	case ownedfile.Ours:
		l.warnedUnowned.Store(int32(ownedfile.Ours))
		return omitUpgradeWitness(content, l.parse(content)), nil
	case ownedfile.Absent:
		return nil, nil
	case ownedfile.Foreign, ownedfile.Unmarked:
	}
	if l.warnedUnowned.Swap(int32(inspection.Status)) != int32(inspection.Status) {
		l.logger.Warn("the filter list is not owned by this instance, so none of its rules are treated as dnsweaver's",
			slog.String("reason", inspection.Check(l.path, l.owner).Error()))
	}
	return nil, nil
}

// withOwnedFile keeps cooperating writers out between the ownership check
// and the request that makes AdGuard read the file.
func (l *filterList) withOwnedFile(ctx context.Context, publish func(context.Context) error) error {
	return l.withOwnedSnapshot(ctx, false, func(_ []byte) error { return publish(ctx) })
}

// withOwnedSnapshot keeps the same owned file locked until use finishes.
func (l *filterList) withOwnedSnapshot(ctx context.Context, requireRegular bool, use func([]byte) error) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return fmt.Errorf("locking filter list before refresh: %w", err)
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil && err == nil {
			err = fmt.Errorf("unlocking filter list after refresh: %w", unlockErr)
		}
	}()
	if requireRegular {
		info, statErr := os.Lstat(l.path)
		if statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("pending AdGuard filter must be a regular file")
		}
	}
	content, err := l.fs.ReadFile(l.path)
	if err != nil {
		return fmt.Errorf("reading filter list before refresh: %w", err)
	}
	if ownedfile.Inspect(content, headerComment, l.owner).Status != ownedfile.Ours {
		return fmt.Errorf("refusing to publish a filter list without this instance's ownership header")
	}
	return use(content)
}

// edit runs one locked read-modify-write of the list. change receives the
// current lines (header included, when present) and returns the new lines and
// whether they differ. The file is written only when they do, and the report
// says whether it was.
func (l *filterList) edit(ctx context.Context, change func(lines []string) (next []string, changed bool)) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := l.fs.MkdirAll(l.dir, 0o755); err != nil {
		return false, fmt.Errorf("creating filter list directory: %w", err)
	}
	unlock, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return false, fmt.Errorf("locking filter list: %w", err)
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			l.logger.Warn("could not release the filter list lock", slog.String("error", unlockErr.Error()))
		}
	}()

	content, err := l.fs.ReadFile(l.path)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("reading filter list: %w", err)
	}
	if checkErr := ownedfile.Inspect(content, headerComment, l.owner).Check(l.path, l.owner); checkErr != nil {
		return false, checkErr
	}

	var lines []string
	if len(content) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	}
	next, changed := change(lines)
	if !changed {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}

	var out strings.Builder
	if len(content) == 0 {
		out.WriteString(l.header())
	}
	for _, line := range next {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	provider.ReportWrite(ctx)
	if err := l.fs.WriteFileAtomic(l.path, []byte(out.String()), 0o644); err != nil {
		return false, fmt.Errorf("writing filter list: %w", err)
	}
	return true, nil
}

// add appends the record's rule. It reports false when the rule was already there.
func (l *filterList) add(ctx context.Context, record listRecord) (bool, error) {
	rule, err := formatRule(record)
	if err != nil {
		return false, fmt.Errorf("formatting record: %w", err)
	}
	return l.edit(ctx, func(lines []string) ([]string, bool) {
		for _, line := range lines {
			if strings.TrimSpace(line) == rule {
				return nil, false
			}
		}
		return append(lines, rule), true
	})
}

// remove deletes the record's rule. It reports false when the rule was not there.
func (l *filterList) remove(ctx context.Context, record listRecord) (bool, error) {
	rule, err := formatRule(record)
	if err != nil {
		return false, fmt.Errorf("formatting record: %w", err)
	}
	return l.edit(ctx, func(lines []string) ([]string, bool) {
		kept := make([]string, 0, len(lines))
		removed := false
		for _, line := range lines {
			if strings.TrimSpace(line) == rule {
				removed = true
				continue
			}
			kept = append(kept, line)
		}
		return kept, removed
	})
}

// replace swaps the rule of one record for another in one write. It reports an
// error when the first rule is not in the list, because only a record this
// instance wrote can be updated in place.
func (l *filterList) replace(ctx context.Context, from, to listRecord) error {
	fromRule, err := formatRule(from)
	if err != nil {
		return fmt.Errorf("formatting record: %w", err)
	}
	toRule, err := formatRule(to)
	if err != nil {
		return fmt.Errorf("formatting record: %w", err)
	}
	found := false
	_, err = l.edit(ctx, func(lines []string) ([]string, bool) {
		next := make([]string, 0, len(lines)+1)
		haveTo := false
		for _, line := range lines {
			switch strings.TrimSpace(line) {
			case fromRule:
				found = true
			case toRule:
				haveTo = true
				next = append(next, line)
			default:
				next = append(next, line)
			}
		}
		if !found {
			return nil, false
		}
		if !haveTo {
			next = append(next, toRule)
		}
		return next, true
	})
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%s %s -> %s is not in the filter list this instance owns", from.Type, from.Hostname, from.Target)
	}
	return nil
}
