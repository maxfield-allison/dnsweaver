package configcheck

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ParseCompose reads a Docker Compose file and returns one block for every
// environment section it holds, in either form:
//
//	environment:
//	  - DNSWEAVER_DNS_USE_TCP=yes        # list form
//	environment:
//	  DNSWEAVER_DNS_USE_TCP: "yes"       # map form
//
// Sections are found anywhere in the document, so services, extension fields
// (x-...) and anchors are all covered. An alias such as "environment: *shared"
// or a merge key ("<<: *shared") is resolved, and its values keep the
// positions of the anchor, so a shared value is edited once, at its source.
// Positions are kept so a later Rewrite can replace a value in place. A block
// without assignments carries scalar references from the whole document.
func ParseCompose(source string, data []byte) ([]Block, error) {
	lines := strings.Split(string(data), "\n")
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	var blocks []Block
	references := Block{Source: source}
	for {
		var doc yaml.Node
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s as YAML: %w", source, err)
		}
		walkCompose(&doc, "Compose scalar", func(section *yaml.Node) {
			if block := environmentBlock(source, section, lines); len(block.Vars) > 0 {
				blocks = append(blocks, block)
			}
		}, func(scalar *yaml.Node, field string) {
			if names := referencedNames(scalar.Value); len(names) > 0 {
				references.references = append(references.references, reader{
					place: place{source: source, name: field, line: scalar.Line},
					names: names,
				})
			}
		})
	}
	if len(references.references) > 0 {
		blocks = append(blocks, references)
	}
	return blocks, nil
}

// walkCompose finds environment sections and scalars. Passing a nil
// environment visitor scans scalars without collecting more rewrite targets.
// Aliased scalars are visited at their declarations.
func walkCompose(n *yaml.Node, field string, environment func(*yaml.Node), scalar func(*yaml.Node, string)) {
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range n.Content {
			walkCompose(child, field, environment, scalar)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			walkCompose(key, "Compose key", nil, scalar)
			if key.Value == "environment" && environment != nil {
				environment(value)
				walkCompose(value, key.Value, nil, scalar)
				continue
			}
			valueField := key.Value
			if valueField == "" {
				valueField = field
			}
			walkCompose(value, valueField, environment, scalar)
		}
	case yaml.ScalarNode:
		scalar(n, field)
	case yaml.AliasNode:
		// Its declaration is visited separately.
	}
}

// maxAliasDepth bounds how far environment sections follow aliases and merge
// keys, so a self-referencing document cannot loop.
const maxAliasDepth = 8

const composePassThrough = "inherits its value through Compose. Check the resolved container environment"

// environmentBlock turns one environment section into a Block. An alias
// ("environment: *env") and merge keys ("<<: *env") are resolved, so the
// variables of a shared anchor are found; their positions are the anchor's
// own lines, which is where Rewrite must edit them.
func environmentBlock(source string, section *yaml.Node, lines []string) Block {
	block := Block{Source: source}
	section = resolveAlias(section)
	switch section.Kind {
	case yaml.MappingNode:
		for _, pair := range mappingPairs(section, 0) {
			value := resolveAlias(pair.value)
			if value.Kind != yaml.ScalarNode {
				continue
			}
			v := Var{Name: pair.key.Value, Value: value.Value, Line: value.Line}
			switch {
			case value.Tag == "!!null":
				v.Value, v.Line = "", pair.key.Line
				v.unresolvedValue = composePassThrough
			case composeScalarKeepsSpelling(value):
				v.Start, v.End, v.Editable = scalarSpan(value, lines, 0)
			default:
				v.unresolvedValue = "is a non-string YAML value that Compose may pass to the container with a different spelling"
			}
			block.Vars = append(block.Vars, v)
		}
	case yaml.SequenceNode:
		for _, item := range section.Content {
			item = resolveAlias(item)
			if item.Kind != yaml.ScalarNode {
				continue
			}
			name, value, found := strings.Cut(item.Value, "=")
			v := Var{Name: name, Value: value, Line: item.Line}
			if found {
				v.Start, v.End, v.Editable = scalarSpan(item, lines, len(name)+1)
			} else {
				v.unresolvedValue = composePassThrough
			}
			block.Vars = append(block.Vars, v)
		}
	default:
		// Anything else (for example "environment: null") sets no variables.
	}
	return block
}

// Compose can stringify a typed YAML value differently from its source
// spelling. Only strings and booleans already in canonical form are safe to
// audit as written. In particular, 01 can reach the container as 1.
func composeScalarKeepsSpelling(value *yaml.Node) bool {
	switch value.Tag {
	case "!!str":
		return true
	case "!!bool":
		var decoded bool
		return value.Decode(&decoded) == nil && strconv.FormatBool(decoded) == value.Value
	default:
		return false
	}
}

// resolveAlias follows an alias node to the node it points to.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n.Kind == yaml.AliasNode && n.Alias != nil && i < maxAliasDepth; i++ {
		n = n.Alias
	}
	return n
}

type pair struct{ key, value *yaml.Node }

// mappingPairs lists the key/value pairs a mapping holds once its merge keys
// are applied. A key set in the mapping itself wins over a merged one, and
// among several merged mappings the first listed wins, as YAML defines.
func mappingPairs(m *yaml.Node, depth int) []pair {
	var pairs []pair
	seen := map[string]bool{}
	var merged [][]pair
	for i := 0; i+1 < len(m.Content); i += 2 {
		key, value := m.Content[i], m.Content[i+1]
		if key.Tag != "!!merge" {
			seen[key.Value] = true
			pairs = append(pairs, pair{key, value})
			continue
		}
		if depth >= maxAliasDepth {
			continue
		}
		sources := []*yaml.Node{resolveAlias(value)}
		if sources[0].Kind == yaml.SequenceNode {
			sources = sources[0].Content
		}
		for _, src := range sources {
			if src = resolveAlias(src); src.Kind == yaml.MappingNode {
				merged = append(merged, mappingPairs(src, depth+1))
			}
		}
	}
	for _, group := range merged {
		for _, p := range group {
			if !seen[p.key.Value] {
				seen[p.key.Value] = true
				pairs = append(pairs, p)
			}
		}
	}
	return pairs
}

// scalarSpan returns the byte span, within the node's line, of the part of a
// scalar's text that follows its first skip bytes. The span is editable only
// for a single-line scalar whose raw text equals its parsed value, which rules
// out block scalars and quoted values that use escapes.
func scalarSpan(n *yaml.Node, lines []string, skip int) (start, end int, editable bool) {
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 || n.Line < 1 || n.Line > len(lines) {
		return 0, 0, false
	}
	line := lines[n.Line-1]
	offset := byteOffset(line, n.Column-1)
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0 {
		offset++
	}
	if offset < 0 || offset+len(n.Value) > len(line) || line[offset:offset+len(n.Value)] != n.Value {
		return 0, 0, false
	}
	return offset + skip, offset + len(n.Value), true
}

// byteOffset converts a count of characters into a byte offset in line.
// yaml.v3 reports columns in characters; Rewrite works in bytes.
func byteOffset(line string, chars int) int {
	offset := 0
	for i := 0; i < chars && offset < len(line); i++ {
		_, size := utf8.DecodeRuneInString(line[offset:])
		offset += size
	}
	return offset
}
