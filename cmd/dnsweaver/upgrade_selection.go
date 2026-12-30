package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

func selectionFromCandidates(candidates []upgradeevidence.Candidate) upgradeSelection {
	selection := upgradeSelection{Candidates: make([]upgradeSelectedRow, 0, len(candidates))}
	for _, candidate := range candidates {
		member := candidate.Member
		selection.Candidates = append(selection.Candidates, upgradeSelectedRow{
			Section: candidate.Section, Raw: string(candidate.Raw), Hostname: member.Hostname,
			Type: member.Type, Target: member.Target, TTL: member.TTL,
		})
	}
	return selection
}

func readUpgradeSelection(path string) ([]upgradeevidence.Candidate, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not read selected upgrade rows")
	}
	// Closing a read-only selection file cannot affect persisted evidence.
	defer func() { _ = file.Close() }()
	const maxSelectionBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxSelectionBytes+1))
	if err != nil || len(data) > maxSelectionBytes {
		return nil, errors.New("upgrade selection could not be read or exceeds 4 MiB")
	}
	return decodeUpgradeSelection(data)
}

func decodeUpgradeSelection(data []byte) ([]upgradeevidence.Candidate, error) {
	if err := uniqueUpgradeJSON(json.NewDecoder(bytes.NewReader(data))); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var selection upgradeSelection
	if err := decoder.Decode(&selection); err != nil {
		return nil, errors.New("upgrade selection must use the JSON fields from upgrade inspect")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || len(selection.Candidates) == 0 {
		return nil, errors.New("upgrade selection must contain one nonempty candidate list")
	}
	candidates := make([]upgradeevidence.Candidate, 0, len(selection.Candidates))
	for _, row := range selection.Candidates {
		candidates = append(candidates, upgradeevidence.Candidate{Section: row.Section, Raw: []byte(row.Raw),
			Member: provider.Record{Hostname: row.Hostname, Type: row.Type, Target: row.Target, TTL: row.TTL},
		})
	}
	return candidates, nil
}

// Selection files are edited by humans. Reject duplicate keys instead of
// quietly choosing one value that may differ from the row they reviewed.
func uniqueUpgradeJSON(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return errors.New("invalid upgrade selection JSON")
	}
	if token == nil {
		return errors.New("null fields are not valid upgrade selections")
	}
	delim, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	seen := map[string]bool{}
	for decoder.More() {
		if delim == '{' {
			keyToken, tokenErr := decoder.Token()
			key, ok := keyToken.(string)
			if tokenErr != nil || !ok || seen[key] || key != strings.ToLower(key) {
				return errors.New("duplicate or invalid key in upgrade selection")
			}
			seen[key] = true
		}
		if valueErr := uniqueUpgradeJSON(decoder); valueErr != nil {
			return valueErr
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("incomplete upgrade selection JSON")
	}
	return nil
}
