package dnsupdate

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestAbsoluteName(t *testing.T) {
	for _, tc := range []struct {
		name, zone, host, want string
	}{
		{"relative host is placed below the zone", "example.com.", "app", "app.example.com."},
		{"host already ending in the zone gains a dot", "example.com.", "app.example.com", "app.example.com."},
		{"zone given without a dot", "example.com", "app", "app.example.com."},
		{"the apex itself", "example.com.", "example.com", "example.com."},
		{"mixed-case suffix", "example.com.", "_sip._tcp.Example.COM", "_sip._tcp.Example.COM."},
		{"mixed-case apex", "Example.com.", "example.COM", "example.COM."},
		{"a name that is already absolute is kept", "example.com.", "other.test.", "other.test."},
		{"text that only ends like the zone is placed below it", "example.com.", "myexample.com", "myexample.com.example.com."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AbsoluteName(tc.zone, tc.host); got != tc.want {
				t.Errorf("AbsoluteName(%q, %q) = %q, want %q", tc.zone, tc.host, got, tc.want)
			}
		})
	}
}

func TestCreateRejectsPartialZoneSuffix(t *testing.T) {
	client, requests := serveCatalog(t, 1, func(req *dns.Msg, _ int) *dns.Msg { return catalogAnswer(req) })
	err := client.Create(t.Context(), NewARecord("othercatalog.test.", "192.0.2.1", 300))
	if err == nil || requests.Load() != 0 {
		t.Errorf("error = %v, requests = %d; want a zone error before writing", err, requests.Load())
	}
}

func TestClampTTL(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want uint32
	}{{-5, 0}, {0, 0}, {300, 300}, {1 << 40, 4294967295}} {
		if got := ClampTTL(tc.in); got != tc.want {
			t.Errorf("ClampTTL(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestWireRecordConvertsEachSupportedType(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record provider.Record
		want   Record
	}{
		{"A takes the default TTL", provider.Record{Hostname: "app", Type: provider.RecordTypeA, Target: "192.0.2.1"},
			Record{Name: "app.example.com.", Type: dns.TypeA, TTL: 120, RData: "192.0.2.1"}},
		{"AAAA keeps its own TTL", provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeAAAA, Target: "2001:db8::1", TTL: 60},
			Record{Name: "app.example.com.", Type: dns.TypeAAAA, TTL: 60, RData: "2001:db8::1"}},
		{"CNAME target becomes absolute", provider.Record{Hostname: "www", Type: provider.RecordTypeCNAME, Target: "app.example.com", TTL: 60},
			Record{Name: "www.example.com.", Type: dns.TypeCNAME, TTL: 60, RData: "app.example.com."}},
		{"TXT keeps its text", provider.Record{Hostname: "_dnsweaver.app", Type: provider.RecordTypeTXT, Target: "claim", TTL: 60},
			Record{Name: "_dnsweaver.app.example.com.", Type: dns.TypeTXT, TTL: 60, RData: "claim"}},
		{"SRV carries priority weight and port", provider.Record{
			Hostname: "_s._tcp", Type: provider.RecordTypeSRV, Target: "app.example.com", TTL: 60,
			SRV: &provider.SRVData{Priority: 1, Weight: 2, Port: 3},
		}, Record{Name: "_s._tcp.example.com.", Type: dns.TypeSRV, TTL: 60, RData: "app.example.com.", Priority: 1, Weight: 2, Port: 3}},
		{"HTTPS carries its priority, target and ALPN", provider.Record{
			Hostname: "app", Type: provider.RecordTypeHTTPS, Target: ".", TTL: 60,
			HTTPS: &provider.HTTPSData{Priority: 1, TargetName: ".", ALPN: "h2"},
		}, Record{Name: "app.example.com.", Type: dns.TypeHTTPS, TTL: 60, RData: ".", Priority: 1, Params: "alpn=h2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := WireRecord(tc.record, "example.com.", 120)
			if err != nil {
				t.Fatalf("WireRecord: %v", err)
			}
			if got != tc.want {
				t.Errorf("WireRecord = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestWireRecordRefusesWhatItCannotEncode(t *testing.T) {
	for name, record := range map[string]provider.Record{
		"SRV without data":    {Hostname: "x", Type: provider.RecordTypeSRV, Target: "t"},
		"HTTPS without data":  {Hostname: "x", Type: provider.RecordTypeHTTPS, Target: "t"},
		"an unsupported type": {Hostname: "x", Type: provider.RecordType("MX"), Target: "t"},
	} {
		if _, err := WireRecord(record, "example.com.", 60); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func claimFixture() (provider.Record, provider.Record) {
	member := provider.Record{Hostname: "paired.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	return member, provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
}

func TestClaimsForMemberRecognizesAnyOwnersClaimForTheSameAnswer(t *testing.T) {
	member, claim := claimFixture()
	covers := ClaimsForMember(member, claim)

	other := provider.Record{Hostname: member.Hostname, Type: provider.RecordTypeA, Target: "192.0.2.11", TTL: 300}
	for _, tc := range []struct {
		name  string
		claim string
		want  bool
	}{
		{"our own claim", claim.Target, true},
		{"another owner's claim for the same answer", provider.MakeMemberOwnershipValue("writer-b", member, nil), true},
		{"another owner's claim for a sibling answer", provider.MakeMemberOwnershipValue("writer-b", other, nil), false},
		{"a claim for the same target with another record type", provider.MakeMemberOwnershipValue("writer-b", provider.Record{Type: provider.RecordTypeAAAA, Target: "192.0.2.10"}, nil), false},
		{"a legacy hostname marker names no member", "dnsweaver-owned instance=writer-b", false},
		{"text that is no claim", "v=spf1 -all", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := covers(tc.claim); got != tc.want {
				t.Errorf("covers(%q) = %t, want %t", tc.claim, got, tc.want)
			}
		})
	}
}

func TestClaimsHoldingMemberCountsWhatItCannotRead(t *testing.T) {
	member, claim := claimFixture()
	holds := ClaimsHoldingMember(member, claim)
	name := provider.OwnershipRecord(member.Hostname, 300, "writer-a", nil).Target
	for _, tc := range []struct {
		name  string
		claim string
		want  bool
	}{
		{"our own claim for the name", name, false},
		{"our own damaged claim", name + ",record-version=2,record-type=A", true},
		{"another owner's claim for the name", provider.OwnershipRecord(member.Hostname, 300, "writer-b", nil).Target, true},
		{"text that is no claim", "v=spf1 -all", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := holds(tc.claim); got != tc.want {
				t.Errorf("holds(%q) = %t, want %t", tc.claim, got, tc.want)
			}
		})
	}
}
