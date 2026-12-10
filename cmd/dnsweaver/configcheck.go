package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/configcheck"
	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// Exit codes of "dnsweaver config check".
const (
	exitClean    = 0 // nothing reads differently in 4.0
	exitFindings = 1 // a value reads differently, or 4.0 would refuse it
	exitUsage    = 2 // bad arguments or an unreadable file
)

const configUsage = `Usage: dnsweaver config check [flags]

Checks the boolean DNSWEAVER_* settings that dnsweaver 4.0 will read
differently or refuse, and prints the value that keeps today's behavior.
It reads the current environment, plus any files you name.

An --env-file is read the way Docker Compose reads a .env file: quotes
around a value are removed and surrounding spaces are trimmed. "docker run
--env-file" does not do this; it passes the quotes through as part of the
value, so check such a file with that in mind.

--write changes a value only when it knows the whole assignment and its
decoded value for certain. It leaves values for review when they depend on
an unresolved substitution, are referenced through $NAME or ${NAME} anywhere
in the supplied files, or otherwise cannot be safely rewritten. Single-quoted
dotenv values are checked as literals. An uncertain dotenv quote boundary
prevents all rewrites in that file. Do not edit files concurrently with --write.

Exit status: 0 when no findings or reviews remain, 1 when findings or manual
review remain, 2 for a usage or file error, including a detected file change.

Flags:
`

// say writes to the terminal. A failed write has nowhere to be reported.
func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// pathList collects a flag that may repeat.
type pathList []string

func (p *pathList) String() string     { return strings.Join(*p, ",") }
func (p *pathList) Set(v string) error { *p = append(*p, v); return nil }

// runConfigCommand dispatches "dnsweaver config <command>" and returns the
// process exit code.
func runConfigCommand(args, environ []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		say(stderr, "Usage: dnsweaver config check [flags]\n")
		return exitUsage
	}
	return runConfigCheck(args[1:], environ, stdout, stderr)
}

func runConfigCheck(args, environ []string, stdout, stderr io.Writer) int {
	var envFiles, composeFiles pathList
	fs := flag.NewFlagSet("config check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&envFiles, "env-file", "Check this .env file, read with Docker Compose rules (quotes removed, spaces trimmed; `docker run --env-file` keeps quotes); may be repeated")
	fs.Var(&composeFiles, "compose", "Check the environment sections of this Docker Compose file; may be repeated")
	noEnv := fs.Bool("no-env", false, "Do not read the current environment, only the named files")
	write := fs.Bool("write", false, "Rewrite the named files so 4.0 reads them as 3.x does; saves a .bak copy first")
	fs.Usage = func() {
		say(stderr, "%s", configUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		say(stderr, "unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	if *write && len(envFiles)+len(composeFiles) == 0 {
		say(stderr, "--write needs --env-file or --compose: the process environment cannot be rewritten\n")
		return exitUsage
	}

	envFiles, err := distinctPaths(envFiles)
	if err != nil {
		say(stderr, "%v\n", err)
		return exitUsage
	}
	composeFiles, err = distinctPaths(composeFiles)
	if err != nil {
		say(stderr, "%v\n", err)
		return exitUsage
	}
	if both := sharedPath(envFiles, composeFiles); both != "" {
		say(stderr, "%s is named as both --env-file and --compose; it is one kind of file\n", both)
		return exitUsage
	}

	var blocks []configcheck.Block
	contents := map[string][]byte{}
	if !*noEnv {
		blocks = append(blocks, environmentBlock(environ))
	}
	for _, path := range envFiles {
		data, err := os.ReadFile(path) //nolint:gosec // the operator named this file on the command line
		if err != nil {
			say(stderr, "reading %s: %v\n", path, err)
			return exitUsage
		}
		contents[path] = data
		blocks = append(blocks, configcheck.ParseEnvFile(path, data))
	}
	for _, path := range composeFiles {
		data, err := os.ReadFile(path) //nolint:gosec // the operator named this file on the command line
		if err != nil {
			say(stderr, "reading %s: %v\n", path, err)
			return exitUsage
		}
		parsed, err := configcheck.ParseCompose(path, data)
		if err != nil {
			say(stderr, "%v\n", err)
			return exitUsage
		}
		contents[path] = data
		blocks = append(blocks, parsed...)
	}

	results, skipped := configcheck.Check(blocks)
	reportCheck(stdout, results, skipped)
	if len(results) == 0 {
		if len(skipped) > 0 {
			return exitFindings
		}
		return exitClean
	}

	if !*write {
		say(stdout, "\n%d setting(s) read differently in dnsweaver 4.0. See %s.\n", len(results), settings.GuideURL)
		if len(envFiles)+len(composeFiles) > 0 {
			say(stdout, "Run again with --write to rewrite the files you named; a .bak copy is kept.\n")
		}
		return exitFindings
	}
	code := writeCheckFixes(stdout, stderr, append(append([]string(nil), envFiles...), composeFiles...), contents, results)
	if code == exitClean && len(skipped) > 0 {
		return exitFindings
	}
	return code
}

// distinctPaths drops repeats of one file, however it was spelled, so a file
// named twice is read and rewritten once. The first spelling is kept.
func distinctPaths(paths []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolving %s: %w", p, err)
		}
		if !seen[abs] {
			seen[abs] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// sharedPath returns a path that appears in both lists, or "".
func sharedPath(a, b []string) string {
	inA := map[string]bool{}
	for _, p := range a {
		if abs, err := filepath.Abs(p); err == nil {
			inA[abs] = true
		}
	}
	for _, p := range b {
		if abs, err := filepath.Abs(p); err == nil && inA[abs] {
			return p
		}
	}
	return ""
}

// environmentBlock collects the DNSWEAVER_* variables of the process.
func environmentBlock(environ []string) configcheck.Block {
	// The process environment is already resolved: a "$" in a value is part of
	// the value, not a substitution still to come.
	block := configcheck.Block{Source: "environment", Resolved: true}
	for _, entry := range environ {
		name, value, found := strings.Cut(entry, "=")
		if found && strings.HasPrefix(name, "DNSWEAVER_") {
			block.Vars = append(block.Vars, configcheck.Var{Name: name, Value: value})
		}
	}
	return block
}

func reportCheck(w io.Writer, results []configcheck.Result, skipped []configcheck.Skipped) {
	if len(results) == 0 && len(skipped) == 0 {
		say(w, "No setting reads differently in dnsweaver 4.0.\n")
	}
	for i, r := range results {
		if i > 0 {
			say(w, "\n")
		}
		say(w, "%s", configcheck.Format(r))
	}
	for _, s := range skipped {
		where := s.Source
		if s.Line > 0 {
			where = fmt.Sprintf("%s:%d", s.Source, s.Line)
		}
		if s.Variable == "" {
			say(w, "review: %s  %s; no values in this file will be rewritten.\n", where, s.Reason)
			continue
		}
		if s.Reason != "" {
			say(w, "review: %s  %s %s.\n", where, s.Variable, s.Reason)
			continue
		}
		say(w, "review: %s  %s uses a variable substitution; check the value it resolves to.\n", where, s.Variable)
	}
}

// writeCheckFixes rewrites each named file and reports what it did. It returns
// the exit code: findings that no rewrite could fix keep it at exitFindings. A
// file that changed after it was read is left alone and reported, and the exit
// code is exitUsage, but the other files are still rewritten.
func writeCheckFixes(stdout, stderr io.Writer, paths []string, contents map[string][]byte, results []configcheck.Result) int {
	fixed := 0
	refused := false
	for _, path := range paths {
		updated, changed, err := configcheck.Rewrite(contents[path], path, results)
		if err != nil {
			say(stderr, "%v\n", err)
			return exitUsage
		}
		if changed == 0 {
			continue
		}
		backup, err := configcheck.ReplaceFile(path, contents[path], updated)
		if errors.Is(err, configcheck.ErrChangedSinceScan) {
			say(stderr, "%v\n", err)
			refused = true
			continue
		}
		if err != nil {
			say(stderr, "%v\n", err)
			return exitUsage
		}
		fixed += changed
		say(stdout, "\nrewrote %d value(s) in %s (original saved as %s)\n", changed, path, backup)
	}
	remaining := len(results) - fixed
	if remaining > 0 {
		say(stdout, "\n%d setting(s) still need a manual change: they are in the process environment, cannot be edited in place, are read by another setting or depend on a substitution, or need you to choose true or false. See %s.\n", remaining, settings.GuideURL)
	}
	switch {
	case refused:
		return exitUsage
	case remaining > 0:
		return exitFindings
	default:
		return exitClean
	}
}
