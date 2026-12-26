package upgradeevidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// InventoryObject decodes one object without permitting duplicate keys,
// including case aliases that encoding/json accepts for struct fields.
func InventoryObject(raw []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	open, openErr := decoder.Token()
	if openErr != nil || open != json.Delim('{') {
		return nil, errors.New("expected an inventory object")
	}
	seen := make(map[string]bool)
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, tokenErr := decoder.Token()
		key, ok := token.(string)
		if tokenErr != nil || !ok {
			return nil, errors.New("invalid inventory field")
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			return nil, errors.New("duplicate inventory field")
		}
		seen[folded] = true
		var value json.RawMessage
		if decodeErr := decoder.Decode(&value); decodeErr != nil {
			return nil, errors.New("invalid inventory value")
		}
		fields[key] = value
	}
	end, endErr := decoder.Token()
	if endErr != nil || end != json.Delim('}') {
		return nil, errors.New("invalid inventory object")
	}
	if _, trailingErr := decoder.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, errors.New("unexpected content after inventory object")
	}
	return fields, nil
}
