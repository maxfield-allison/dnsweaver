package configcheck

import (
	"fmt"
	"sort"
	"strings"
)

// edit replaces bytes [start, end) of one line.
type edit struct {
	line, start, end int
	text             string
}

// Rewrite applies the replacement of every rewritable result for source to
// data and returns the new content and how many values changed. Results for
// other sources are ignored. Nothing but the value text changes.
func Rewrite(data []byte, source string, results []Result) ([]byte, int, error) {
	var edits []edit
	seen := map[edit]bool{}
	for _, r := range results {
		if r.Source != source || !r.Rewritable() {
			continue
		}
		e := edit{line: r.Var.Line, start: r.Var.Start, end: r.Var.End, text: r.Finding.Replacement}
		// Two results can point at one value (a shared anchor, a file named
		// twice). Replacing it twice would corrupt the line.
		if !seen[e] {
			seen[e] = true
			edits = append(edits, e)
		}
	}
	if len(edits) == 0 {
		return data, 0, nil
	}

	lines := strings.SplitAfter(string(data), "\n")
	// Apply the rightmost edit on a line first so earlier offsets stay valid.
	sort.Slice(edits, func(i, j int) bool {
		if edits[i].line != edits[j].line {
			return edits[i].line < edits[j].line
		}
		return edits[i].start > edits[j].start
	})
	for _, e := range edits {
		if e.line < 1 || e.line > len(lines) || e.start < 0 || e.end < e.start || e.end > len(lines[e.line-1]) {
			return nil, 0, fmt.Errorf("%s:%d: value is out of range; the file changed after it was read", source, e.line)
		}
		line := lines[e.line-1]
		lines[e.line-1] = line[:e.start] + e.text + line[e.end:]
	}
	return []byte(strings.Join(lines, "")), len(edits), nil
}
