package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

// UpgradeEvidenceConfig returns the state directory for legacy rewrite capture.
func (p *Provider) UpgradeEvidenceConfig() (string, bool, error) {
	return p.stateDir, true, nil
}

// UpgradeCandidates reads the raw rewrite list and retains only unique,
// enabled matches for the routed desired members.
func (p *Provider) UpgradeCandidates(ctx context.Context, desired []provider.Record) ([]upgradeevidence.Candidate, error) {
	body, err := p.client.rewriteList(ctx, true)
	if err != nil {
		// Upstream errors may contain response bodies. Log only the failed operation.
		return nil, errors.New("could not read the AdGuard Home rewrite list")
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(body, &rows); err != nil || rows == nil {
		return nil, errors.New("AdGuard Home rewrite list did not contain a complete array")
	}

	var candidates []upgradeevidence.Candidate
	for _, raw := range rows {
		var row rewriteEntry
		if err := json.Unmarshal(raw, &row); err != nil || !validCaptureRewrite(raw) {
			return nil, errors.New("AdGuard Home rewrite list contains an ambiguous row")
		}
		candidate := upgradeevidence.Candidate{Section: "rewrite/list", Member: provider.Record{
			Hostname: row.Domain, Target: row.Answer, Type: classifyAnswer(row.Answer),
		}}
		if (row.Enabled == nil || *row.Enabled) && row.Answer != string(provider.RecordTypeA) && row.Answer != string(provider.RecordTypeAAAA) {
			candidate.Raw = raw
		}
		candidates = append(candidates, candidate)
	}
	return upgradeevidence.MatchCandidates(desired, candidates)
}

// JSON decoding accepts duplicate keys and case-insensitive field names. An
// ambiguous domain, answer or enabled value cannot identify a unique raw row.
func validCaptureRewrite(raw []byte) bool {
	fields, err := upgradeevidence.InventoryObject(raw)
	if err != nil || len(fields["domain"]) == 0 || len(fields["answer"]) == 0 {
		return false
	}
	for key, value := range fields {
		switch key {
		case "domain", "answer":
			if value[0] != '"' {
				return false
			}
		case "enabled":
			if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
