package upgradeevidence

import (
	"errors"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Filename is the v1 ledger name inside a provider instance's state directory.
const Filename = "upgrade-evidence-v1.json"

// MatchCandidates selects exactly one eligible raw row per desired DNS member.
// An ineligible row with no raw bytes still makes other rows for the same
// member ambiguous. For CNAMEs, any second CNAME at the same alias is
// ambiguous, even when its target differs. The evidence pairs the exact raw
// row with the routed DNS member, including its TTL. Duplicate desired
// members prevent capture because their TTLs may disagree.
func MatchCandidates(desired []provider.Record, rows []Candidate) ([]Candidate, error) {
	byName := make(map[string][]Candidate)
	for _, row := range rows {
		key := captureHostname(row.Member.Hostname)
		byName[key] = append(byName[key], row)
	}
	desiredByName := make(map[string][]provider.Record)
	var matches []Candidate
	for _, member := range desired {
		name := captureHostname(member.Hostname)
		if slices.ContainsFunc(desiredByName[name], func(prior provider.Record) bool {
			return provider.SameRecordMember(member, prior)
		}) {
			return nil, errors.New("resolve duplicate desired DNS members before capturing upgrade evidence")
		}
		desiredByName[name] = append(desiredByName[name], member)
		var match Candidate
		count := 0
		for _, row := range byName[name] {
			if provider.SameRecordMember(member, row.Member) {
				match = row
				count++
			} else if member.Type == provider.RecordTypeCNAME && row.Member.Type == provider.RecordTypeCNAME {
				count++
			}
		}
		if count == 1 && len(match.Raw) != 0 {
			match.Member = provider.Record{
				Hostname: member.Hostname, Type: member.Type, Target: member.Target, TTL: member.TTL,
				SRV: member.SRV, HTTPS: member.HTTPS, MX: member.MX,
			}
			matches = append(matches, match)
		}
	}
	return matches, nil
}

func captureHostname(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
