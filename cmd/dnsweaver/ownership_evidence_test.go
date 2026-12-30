package main

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestOwnershipPreviewHoldsAmbiguousClaims(t *testing.T) {
	answer := provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.10"}
	local := provider.MakeMemberOwnershipValue(ownershipFixtureOwner, answer, nil)
	tests := []struct {
		name    string
		values  []string
		addFile bool
		want    string
	}{
		{name: "hostname marker", values: []string{provider.OwnershipValue}, want: "Hostname-level or malformed member marker."},
		{name: "duplicate owner first", values: []string{strings.Replace(local, "instance=", "instance=foreign,instance=", 1)}, want: "Malformed or duplicate ownership fields."},
		{name: "duplicate owner last", values: []string{local + ",instance=foreign"}, want: "Malformed or duplicate ownership fields."},
		{name: "foreign owner", values: []string{provider.MakeMemberOwnershipValue("foreign", answer, nil)}, want: "Marker belongs to a different owner."},
		{name: "empty explicit owner", values: []string{strings.Replace(local, "instance="+ownershipFixtureOwner, "instance=", 1)}, want: "Malformed or duplicate ownership fields."},
		{name: "invalid type-specific field", values: []string{local + ",record-srv-port=80"}, want: "Malformed or duplicate ownership fields."},
		{name: "hostname sibling", values: []string{local, provider.OwnershipValue}, want: "Another marker could claim this member."},
		{name: "foreign member sibling", values: []string{local, provider.MakeMemberOwnershipValue("foreign", answer, nil)}, want: "Another marker could claim this member."},
		{name: "non Docker contributor", values: []string{local}, addFile: true, want: "A non-Docker source also declares this name for the provider."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			owner := ownershipFixtureOwner
			if tt.name == "empty explicit owner" {
				owner = ""
			}
			p := newOwnershipPreview("internal", "rfc2136", ownershipFixtureHost, owner)
			p.DNSStatus, p.DiscoveryStatus = stateComplete, stateComplete
			p.Docker = &ownershipDockerScope{ID: "v1-fixture"}
			p.RRsets = []ownershipRRset{{
				Name: dns.Fqdn(ownershipFixtureHost), Type: "A", Status: stateComplete,
				Records: []ownershipRR{describeOwnershipRR(&dns.A{
					Hdr: ownershipFixtureHeader(dns.Fqdn(ownershipFixtureHost), dns.TypeA, 111), A: net.ParseIP("192.0.2.10"),
				})},
			}}
			p.Contributors = []reconciler.OwnershipContributor{{
				Source: "dnsweaver", WorkloadID: "fixture-container", WorkloadKey: "fixture-key",
				Platform: workload.PlatformDocker, Type: answer.Type, Target: answer.Target, Record: answer,
			}}
			if tt.addFile {
				p.Contributors = append(p.Contributors, reconciler.OwnershipContributor{
					Source: "traefik", Type: answer.Type, Target: answer.Target, Record: answer,
				})
			}
			for _, value := range tt.values {
				rr := ownershipRR{Record: value, Strings: []string{value}}
				marker, found := parsePreviewMarker(rr)
				if !found {
					t.Fatalf("failed to recognize ownership marker %q", value)
				}
				p.Markers = append(p.Markers, marker)
			}
			p.evaluate()

			for _, marker := range p.Markers {
				if marker.Selection != "" || marker.ProposedTXT != "" {
					t.Fatalf("held marker offered a selection: %+v", marker)
				}
				if marker.RR.Record == tt.values[0] && marker.Reason != tt.want {
					t.Errorf("hold reason = %q, want %q", marker.Reason, tt.want)
				}
			}
		})
	}
}

func TestOwnershipPreviewHoldsAmbiguousCNAME(t *testing.T) {
	const target = "target.example.test."
	for _, tc := range []struct {
		name        string
		wanted      string
		observed    []string
		conflicting string
		reason      string
	}{
		{name: "self reference", wanted: "APP.EXAMPLE.TEST.", observed: []string{"app.example.test."}, reason: "A self-referential CNAME cannot be selected."},
		{name: "padded marker self reference", wanted: " app.example.test. ", observed: []string{"app.example.test."}, reason: "A self-referential CNAME cannot be selected."},
		{name: "two answers", wanted: target, observed: []string{target, "other.example.test."}, reason: "The observed CNAME RRset contains multiple members."},
		{name: "two targets", wanted: target, observed: []string{target}, conflicting: "other.example.test.", reason: "Docker sources request multiple CNAME targets at this name."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newOwnershipPreview("internal", "rfc2136", ownershipFixtureHost, ownershipFixtureOwner)
			p.DNSStatus, p.DiscoveryStatus = stateComplete, stateComplete
			p.Docker = &ownershipDockerScope{ID: "v1-fixture"}
			desired := provider.Record{Type: provider.RecordTypeCNAME, Target: tc.wanted}
			name := dns.Fqdn(ownershipFixtureHost)
			set := ownershipRRset{Name: name, Type: "CNAME", Status: stateComplete}
			for _, target := range tc.observed {
				set.Records = append(set.Records, describeOwnershipRR(&dns.CNAME{
					Hdr: ownershipFixtureHeader(name, dns.TypeCNAME, 120), Target: target,
				}))
			}
			p.RRsets = []ownershipRRset{set}
			current := provider.Record{Type: desired.Type, Target: strings.TrimSpace(desired.Target)}
			p.Contributors = []reconciler.OwnershipContributor{previewCNAMEContributor(current)}
			if tc.conflicting != "" {
				p.Contributors = append(p.Contributors, previewCNAMEContributor(provider.Record{Type: provider.RecordTypeCNAME, Target: tc.conflicting}))
			}
			markerTXT := provider.MakeMemberOwnershipValue(ownershipFixtureOwner, desired, nil)
			marker, _ := parsePreviewMarker(ownershipRR{Record: markerTXT, Strings: []string{markerTXT}})
			p.Markers = []ownershipPreviewMarker{marker}

			p.evaluate()
			if got := p.Markers[0]; got.Reason != tc.reason || got.Selection != "" {
				t.Fatalf("ambiguous CNAME should be held with %q: %+v", tc.reason, got)
			}
		})
	}
}

func previewCNAMEContributor(record provider.Record) reconciler.OwnershipContributor {
	return reconciler.OwnershipContributor{
		Source: "dnsweaver", WorkloadID: "fixture-container", WorkloadKey: "fixture-key",
		Platform: workload.PlatformDocker, Type: record.Type, Target: record.Target, Record: record,
	}
}
