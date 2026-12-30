package reconciler

import (
	"log/slog"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestRecordCache_GetExistingRecords(t *testing.T) {
	tests := []struct {
		name         string
		records      map[string]map[string][]provider.Record
		providerName string
		hostname     string
		wantRecords  int
		wantCached   bool
	}{
		{
			name:         "returns A and CNAME records",
			providerName: "test-provider",
			hostname:     "app.example.com",
			records: map[string]map[string][]provider.Record{
				"test-provider": {
					"app.example.com": {
						{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "host.example.com"},
						{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1"},
					},
				},
			},
			wantRecords: 2,
			wantCached:  true,
		},
		{
			name:         "filters out TXT records",
			providerName: "test-provider",
			hostname:     "app.example.com",
			records: map[string]map[string][]provider.Record{
				"test-provider": {
					"app.example.com": {
						{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "host.example.com"},
						{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "some-txt-value"},
					},
				},
			},
			wantRecords: 1,
			wantCached:  true,
		},
		{
			name:         "provider not cached returns false",
			providerName: "missing-provider",
			hostname:     "app.example.com",
			records:      map[string]map[string][]provider.Record{},
			wantRecords:  0,
			wantCached:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := &recordCache{
				records: tt.records,
				logger:  slog.Default(),
			}

			records, cached := cache.getExistingRecords(tt.providerName, tt.hostname)
			if cached != tt.wantCached {
				t.Errorf("getExistingRecords cached = %v, want %v", cached, tt.wantCached)
			}
			if len(records) != tt.wantRecords {
				t.Errorf("getExistingRecords returned %d records, want %d", len(records), tt.wantRecords)
			}
		})
	}
}

func TestRecordCache_DistinguishesMemberAndLegacyOwnership(t *testing.T) {
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	memberMarker := provider.MemberOwnershipRecord(member.Hostname, 300, "instance-a", member, map[string]string{"source": "native"})
	legacyMarker := provider.OwnershipRecord(member.Hostname, 300, "instance-a", nil)
	cache := &recordCache{
		records: map[string]map[string][]provider.Record{
			"dns": {
				"_dnsweaver.app.example.com": {memberMarker, legacyMarker},
			},
		},
		logger: slog.Default(),
	}

	gotMember, found := cache.memberOwnershipRecord("dns", member, "instance-a")
	if !found || gotMember.Target != memberMarker.Target {
		t.Fatalf("member marker = %+v, %v", gotMember, found)
	}
	gotLegacy, found := cache.legacyOwnershipRecord("dns", member.Hostname, "instance-a")
	if !found || gotLegacy.Target != legacyMarker.Target {
		t.Fatalf("legacy marker = %+v, %v", gotLegacy, found)
	}
	if _, found := cache.memberOwnershipRecord("dns", provider.Record{Hostname: member.Hostname, Type: member.Type, Target: "192.0.2.11"}, "instance-a"); found {
		t.Fatal("member marker matched another target")
	}
}
