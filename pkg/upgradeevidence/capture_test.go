package upgradeevidence

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestMatchCandidatesRejectsDuplicateDesiredMembers(t *testing.T) {
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "target.example.com", TTL: 42}
	duplicate := member
	duplicate.Hostname = "App.Example.Com."
	duplicate.TTL = 300
	rows := []Candidate{{Section: "dns.cnameRecords", Member: member, Raw: []byte("app.example.com,target.example.com,42")}}
	if candidates, err := MatchCandidates([]provider.Record{member, duplicate}, rows); err == nil || len(candidates) != 0 {
		t.Fatalf("conflicting desired TTLs produced a capture: %+v, error %v", candidates, err)
	}
}
