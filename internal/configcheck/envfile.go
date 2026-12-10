package configcheck

import (
	"regexp"
	"strings"
	"unicode"
)

// Compose dotenv accepts both delimiters, an optional export prefix, and
// names beyond shell identifiers (for example APP.banner and APP-NAME).
var dotenvLine = regexp.MustCompile(`^(?:export\s+)?([\p{L}\p{N}_.\[\]-]+)\s*[:=]`)

// ParseEnvFile reads a dotenv file the way Docker Compose reads a .env file
// and returns one block. Blank lines and comments are skipped.
//
//   - A single-quoted value is literal.
//   - A double-quoted value ends at the next double quote that no backslash
//     precedes, and its escapes \n, \r, \t, \\ and \" are decoded.
//   - A quoted value may span several lines. The lines inside it belong to that
//     value: a NAME=value line there is text, not an assignment.
//   - An unquoted value ends at the end of the line, or at a space followed by
//     "#".
//
// A Var is Editable only when the parser knows the whole assignment and its
// decoded value for certain: one line, no escape it cannot decode, and nothing
// but a comment after the closing quote. Anything else is still audited, using
// the text as written, but is reported for manual review and never rewritten.
func ParseEnvFile(source string, data []byte) Block {
	block := Block{Source: source}
	raw := string(data)
	withoutBOM := strings.TrimPrefix(raw, "\uFEFF")
	lines := strings.Split(withoutBOM, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := dotenvLine.FindStringSubmatchIndex(trimmed)
		if m == nil {
			if strings.ContainsAny(line, `"'`) {
				block.quoteBoundaryUncertain = true
			}
			continue
		}
		v := Var{Name: trimmed[m[2]:m[3]], Line: i + 1}
		// Compose skips Latin-1 whitespace after the delimiter before deciding
		// whether a value is quoted. Keep offsets in the original line for Rewrite.
		value := strings.TrimLeftFunc(trimmed[m[1]:], func(r rune) bool {
			return r <= unicode.MaxLatin1 && unicode.IsSpace(r)
		})
		from := len(line) - len(value)
		if startsDotenvQuote(value) {
			last, uncertain := parseQuoted(&v, lines, i, from)
			block.quoteBoundaryUncertain = block.quoteBoundaryUncertain || uncertain
			i = last
		} else {
			parseUnquoted(&v, line, from)
			if unpadded := strings.TrimLeftFunc(value, unicode.IsSpace); unpadded != value {
				v.Editable = false
				v.unresolvedValue = "has leading whitespace that dotenv loaders can read differently"
				block.quoteBoundaryUncertain = block.quoteBoundaryUncertain || startsDotenvQuote(unpadded)
			}
		}
		if v.Line == 1 {
			// Rewrite addresses the original bytes, including a UTF-8 BOM.
			bom := len(raw) - len(withoutBOM)
			v.Start += bom
			v.End += bom
		}
		block.Vars = append(block.Vars, v)
	}
	return block
}

func startsDotenvQuote(value string) bool {
	return value != "" && (value[0] == '"' || value[0] == '\'')
}

// parseUnquoted fills v from an unquoted value that starts at offset from.
func parseUnquoted(v *Var, line string, from int) {
	rest := line[from:]
	end := len(rest)
	// Compose cuts at the last literal space followed by '#'. A tab does
	// not introduce a comment, so references after a tab and '#' still count.
	comments := strings.Count(rest, " #")
	if i := strings.LastIndex(rest, " #"); i >= 0 {
		end = i
	}
	text := strings.TrimRightFunc(rest[:end], unicode.IsSpace)
	v.Value = text
	v.Start, v.End = from, from+len(text)
	// Multiple comment boundaries or a backslash can be read differently
	// by other loaders. Keep those values for manual review.
	v.Editable = comments <= 1 && !strings.Contains(text, `\`)
}

// parseQuoted fills v from a quoted value whose opening quote is at offset from
// on the line with index first. It returns the index of the last line the value
// uses and whether the quote boundary is uncertain.
func parseQuoted(v *Var, lines []string, first, from int) (last int, uncertain bool) {
	quote := lines[first][from]
	v.Literal = quote == '\''
	opening := lines[first][from+1:]
	body := opening
	for last = first; last < len(lines); last++ {
		if last != first {
			body = lines[last]
		}
		closing, escaped := closingQuote(body, quote)
		uncertain = uncertain || escaped
		if closing >= 0 {
			uncertain = uncertain || !onlyCommentFollows(body[closing+1:])
			raw := body[:closing]
			if last != first {
				parts := append([]string{opening}, lines[first+1:last]...)
				raw = strings.Join(append(parts, raw), "\n")
			}
			finishQuoted(v, raw, quote, from, last != first, uncertain)
			return last, uncertain
		}
	}
	// Compose refuses this file. Keep the opening value for the audit.
	v.Value = strings.TrimSuffix(lines[first][from:], "\r")
	return len(lines) - 1, true
}

// closingQuote returns the index of the quote that ends body, or -1. As Compose
// does, a quote right after a backslash does not end the value; escaped reports
// that this happened, which leaves the span uncertain.
func closingQuote(body string, quote byte) (closing int, escaped bool) {
	for i := 0; i < len(body); i++ {
		if body[i] != quote {
			continue
		}
		if i > 0 && body[i-1] == '\\' {
			escaped = true
			continue
		}
		return i, escaped
	}
	return -1, escaped
}

// finishQuoted decodes a quoted value and decides whether it can be edited.
// The editable span is the text between the quotes, on the opening line.
func finishQuoted(v *Var, raw string, quote byte, from int, multiline, uncertain bool) {
	value, certain := raw, true
	if quote == '"' {
		if decoded, ok := decodeDoubleQuoted(raw); ok {
			value = decoded
		} else {
			certain = false
		}
	}
	v.Value = value
	if multiline {
		return
	}
	v.Start, v.End = from+1, from+1+len(raw)
	v.Editable = certain && !uncertain
}

// onlyCommentFollows reports whether the text after a closing quote is empty or
// a comment set off by whitespace.
func onlyCommentFollows(tail string) bool {
	tail = strings.TrimSuffix(tail, "\r")
	trimmed := strings.TrimLeft(tail, " \t")
	return trimmed == "" || (trimmed != tail && trimmed[0] == '#')
}

// decodeDoubleQuoted decodes the Compose escapes of a double-quoted value. It
// reports false when the text holds a backslash sequence it does not decode, so
// the caller does not guess.
func decodeDoubleQuoted(raw string) (string, bool) {
	if !strings.Contains(raw, `\`) {
		return raw, true
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			continue
		}
		i++
		if i >= len(raw) {
			return "", false
		}
		switch raw[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '\\', '"':
			b.WriteByte(raw[i])
		default:
			return "", false
		}
	}
	return b.String(), true
}
