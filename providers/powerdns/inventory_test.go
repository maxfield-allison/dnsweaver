package powerdns

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestMalformedActiveInventoryPreventsReadsAndWrites(t *testing.T) {
	const host = "app.example.com."
	tests := []struct {
		name    string
		record  provider.Record
		good    string
		invalid string
	}{
		{"A contains IPv6", provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.1"}, "192.0.2.1", "2001:db8::1"},
		{"AAAA contains IPv4", provider.Record{Type: provider.RecordTypeAAAA, Target: "2001:db8::1"}, "2001:db8::1", "192.0.2.1"},
		{"AAAA contains zone", provider.Record{Type: provider.RecordTypeAAAA, Target: "2001:db8::1"}, "2001:db8::1", "fe80::1%eth0"},
		{"CNAME contains empty label", provider.Record{Type: provider.RecordTypeCNAME, Target: "target.example.com."}, "target.example.com.", "bad..example.com."},
		{"CNAME contains trailing data", provider.Record{Type: provider.RecordTypeCNAME, Target: "target.example.com."}, "target.example.com.", "target.example.com. ; not a DNS name"},
		{"SRV contains invalid port", provider.Record{Type: provider.RecordTypeSRV, Target: "target.example.com.", SRV: &provider.SRVData{Port: 443}}, "0 0 443 target.example.com.", "0 0 65536 target.example.com."},
		{"SRV contains invalid target", provider.Record{Type: provider.RecordTypeSRV, Target: "target.example.com.", SRV: &provider.SRVData{Port: 443}}, "0 0 443 target.example.com.", "0 0 443 bad..example.com."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakePDNS(t)
			record := tt.record
			record.Hostname, record.TTL = host, 300
			f.seed(host, string(record.Type), record.TTL, tt.good, false)
			zone := zoneResponse{Name: f.zone, RRsets: []rrset{{
				Name: host, Type: string(record.Type), TTL: 300,
				Records: []apiRecord{{Content: tt.good}, {Content: tt.invalid}},
			}}}
			p := withWriteInventory(t, f, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected method: %s", r.Method)
				}
				_ = json.NewEncoder(w).Encode(zone)
			})
			f.mu.Lock()
			before := f.updateCalls
			f.mu.Unlock()

			t.Run("list", func(t *testing.T) {
				if records, err := p.List(t.Context()); err == nil || records != nil {
					t.Errorf("List() = %+v, %v, want error and no partial inventory", records, err)
				}
			})
			t.Run("delete", func(t *testing.T) {
				if err := p.Delete(t.Context(), record); err == nil || errors.Is(err, provider.ErrInsertionUnsupported) {
					t.Errorf("Delete() = %v, want an inventory error", err)
				}
			})
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.updateCalls != before {
				t.Errorf("incomplete inventory allowed %d DNS UPDATE requests", f.updateCalls-before)
			}
		})
	}
}

func TestCompleteActiveInventoryPreservesRecordPresentation(t *testing.T) {
	const zone = `{"name":"example.com.","rrsets":[
		{"name":"ipv4.example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.1","disabled":false},{"content":"ignored","disabled":true}]},
		{"name":"ipv6.example.com.","type":"AAAA","ttl":300,"records":[{"content":"2001:0DB8:0:0::1","disabled":false}]},
		{"name":"alias.example.com.","type":"CNAME","ttl":300,"records":[{"content":"Mixed\\.Label.Example.","disabled":false}]},
		{"name":"_none._tcp.example.com.","type":"SRV","ttl":300,"records":[{"content":"0 0 0 .","disabled":false}]},
		{"name":"_app._tcp.example.com.","type":"SRV","ttl":300,"records":[{"content":"0 10 443 nice\\032name.example.","disabled":false}]},
		{"name":"_other._tcp.example.com.","type":"SRV","ttl":300,"records":[{"content":"0 10 443 nice\\ name.example.","disabled":false}]},
		{"name":"text.example.com.","type":"TXT","ttl":300,"records":[{"content":"bare text","disabled":false},{"content":"\"split\" \" text\"","disabled":false}]},
		{"name":"comment.example.com.","type":"A","ttl":0,"records":[],"comments":[{"content":"Reserved"}]},
		{"name":"foreign.example.com.","type":"LOC","ttl":300,"records":[{"content":"54 39 10.000 N 25 14 11.000 E 123.00m 1.00m 10000.00m 10.00m","disabled":false}]}
	]}`
	f := newFakePDNS(t)
	p := withWriteInventory(t, f, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(zone)) })
	want := []provider.Record{
		{Hostname: "ipv4.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300, ProviderID: "ipv4.example.com|A"},
		{Hostname: "ipv6.example.com", Type: provider.RecordTypeAAAA, Target: "2001:0DB8:0:0::1", TTL: 300, ProviderID: "ipv6.example.com|AAAA"},
		{Hostname: "alias.example.com", Type: provider.RecordTypeCNAME, Target: `Mixed\.Label.Example`, TTL: 300, ProviderID: "alias.example.com|CNAME"},
		{Hostname: "_none._tcp.example.com", Type: provider.RecordTypeSRV, TTL: 300, ProviderID: "_none._tcp.example.com|SRV", SRV: &provider.SRVData{}},
		{Hostname: "_app._tcp.example.com", Type: provider.RecordTypeSRV, Target: `nice\032name.example`, TTL: 300, ProviderID: "_app._tcp.example.com|SRV", SRV: &provider.SRVData{Weight: 10, Port: 443}},
		{Hostname: "_other._tcp.example.com", Type: provider.RecordTypeSRV, Target: `nice\ name.example`, TTL: 300, ProviderID: "_other._tcp.example.com|SRV", SRV: &provider.SRVData{Weight: 10, Port: 443}},
		{Hostname: "text.example.com", Type: provider.RecordTypeTXT, Target: "bare text", TTL: 300, ProviderID: "text.example.com|TXT"},
		{Hostname: "text.example.com", Type: provider.RecordTypeTXT, Target: "split text", TTL: 300, ProviderID: "text.example.com|TXT"},
	}
	if records, err := p.List(t.Context()); err != nil || !reflect.DeepEqual(records, want) {
		t.Errorf("List() = %+v, %v, want %+v", records, err, want)
	}
}

func TestWriteValidatesOnlyAffectedRecordSets(t *testing.T) {
	const zone = `{"name":"example.com.","rrsets":[
		{"name":"other.example.com.","type":"A","ttl":300,"records":[{"content":"invalid","disabled":false}]},
		{"name":"app.example.com.","type":"A","ttl":0,"records":[],"comments":[{"content":"Reserved"}]}
	]}`
	f := newFakePDNS(t)
	p := withWriteInventory(t, f, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(zone)) })

	if inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1")); err != nil || !inserted {
		t.Errorf("CreateWithOutcome() = %t, %v, want insertion in the comment-only record set", inserted, err)
	}
}
