package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/docker"
	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

const (
	stateUninspected        = "uninspected"
	stateComplete           = "complete"
	stateIncomplete         = "incomplete"
	stateUnavailable        = "unavailable"
	previewVersion          = 3
	provisionalMarkerNotice = "The queried TXT may be synthesized by a wildcard. Physical ownership is unverified. Binding requires the authoritative server to atomically verify the exact RRsets at their physical owners."
)

type ownershipPreview struct {
	Version         int                               `json:"version"`
	ConfigPath      string                            `json:"config_path"`
	Hostname        string                            `json:"hostname"`
	Provider        string                            `json:"provider"`
	ProviderType    string                            `json:"provider_type"`
	Endpoint        string                            `json:"endpoint,omitempty"`
	Zone            string                            `json:"zone,omitempty"`
	Owner           string                            `json:"owner"`
	DNSStatus       string                            `json:"dns_status"`
	DiscoveryStatus string                            `json:"discovery_status"`
	Docker          *ownershipDockerScope             `json:"docker,omitempty"`
	Contributors    []reconciler.OwnershipContributor `json:"contributors"`
	RRsets          []ownershipRRset                  `json:"rrsets"`
	Markers         []ownershipPreviewMarker          `json:"markers"`
	Holds           []string                          `json:"holds"`
}

type ownershipDockerScope struct {
	ID      string           `json:"scope_id"`
	Daemon  string           `json:"daemon_id"`
	Node    string           `json:"node_id,omitempty"`
	Cluster string           `json:"cluster_id,omitempty"`
	Role    docker.SwarmRole `json:"role"`
}

type ownershipRRset struct {
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	Status  string        `json:"status"`
	Records []ownershipRR `json:"records"`
}

type ownershipRR struct {
	TTL     uint32   `json:"ttl"`
	Record  string   `json:"record"`
	Strings []string `json:"txt_strings,omitempty"`

	raw dns.RR
}

type ownershipPreviewMarker struct {
	RR           ownershipRR         `json:"rr"`
	Owner        string              `json:"owner"`
	Type         provider.RecordType `json:"type,omitempty"`
	Target       string              `json:"target,omitempty"`
	Reason       string              `json:"reason,omitempty"`
	Selection    string              `json:"provisional_selection,omitempty"`
	Verification string              `json:"verification,omitempty"`
	ProposedTXT  string              `json:"proposed_txt,omitempty"`

	member *provider.Record
	fields map[string]string
	broad  bool
}

func newOwnershipPreview(name, typ, hostname, owner string) ownershipPreview {
	return ownershipPreview{
		Version: previewVersion, Hostname: hostname, Provider: name, ProviderType: typ, Owner: owner,
		DNSStatus: stateUninspected, DiscoveryStatus: stateUninspected,
		Contributors: []reconciler.OwnershipContributor{}, RRsets: []ownershipRRset{},
		Markers: []ownershipPreviewMarker{}, Holds: []string{},
	}
}

type authoritativeReader interface {
	ReadLegacyCatalogMembership(context.Context, string) ([]dnsupdate.ObservedRRset, bool, error)
	ReadAuthoritativeRRset(context.Context, string, uint16) ([]dns.RR, error)
}

func (p *ownershipPreview) inspectDNS(ctx context.Context, reader authoritativeReader) {
	p.DNSStatus = stateComplete
	manifest := provider.OwnershipManifestName(p.Zone)
	anchor := p.readRRset(ctx, reader, manifest, dns.TypeTXT)
	alias := p.readRRset(ctx, reader, manifest, dns.TypeCNAME)
	if len(anchor) != 0 || len(alias) != 0 {
		p.Holds = append(p.Holds, "A compact ownership manifest is present at the zone's discovery name.")
	}
	markers := p.readRRset(ctx, reader, provider.OwnershipRecordName(p.Hostname), dns.TypeTXT)
	for _, rr := range markers {
		value := describeOwnershipRR(rr)
		if marker, found := parsePreviewMarker(value); found {
			p.Markers = append(p.Markers, marker)
		}
	}

	if len(p.Markers) != 0 {
		sets, matched, err := reader.ReadLegacyCatalogMembership(ctx, p.Hostname)
		switch {
		case err != nil:
			p.DNSStatus = stateUnavailable
			p.Holds = append(p.Holds, "Could not verify legacy catalog membership.")
		default:
			if !matched {
				p.Holds = append(p.Holds, "The legacy catalog does not list this hostname.")
			}
			for _, set := range sets {
				p.addRRset(set.Name, set.Type, set.Records, nil)
			}
		}
	}

	// A positive CNAME establishes that no other data can coexist at the
	// answer owner. Asking other types can follow the alias outside the zone.
	if len(p.readRRset(ctx, reader, p.Hostname, dns.TypeCNAME)) == 0 {
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeSRV, dns.TypeMX, dns.TypeNS, dns.TypeHTTPS} {
			p.readRRset(ctx, reader, p.Hostname, typ)
		}
	}
}

func (p *ownershipPreview) readRRset(ctx context.Context, reader authoritativeReader, hostname string, typ uint16) []dns.RR {
	fqdn := dns.Fqdn(hostname)
	records, err := reader.ReadAuthoritativeRRset(ctx, fqdn, typ)
	p.addRRset(fqdn, typ, records, err)
	return records
}

func (p *ownershipPreview) addRRset(fqdn string, typ uint16, records []dns.RR, err error) {
	set := ownershipRRset{Name: fqdn, Type: dns.TypeToString[typ], Records: []ownershipRR{}, Status: stateComplete}
	if err != nil {
		p.DNSStatus, set.Status = stateUnavailable, stateUnavailable
		p.Holds = append(p.Holds, fmt.Sprintf("Could not establish the authoritative %s RRset at %s.", set.Type, fqdn))
	}
	for _, rr := range records {
		set.Records = append(set.Records, describeOwnershipRR(rr))
	}
	slices.SortFunc(set.Records, compareOwnershipRR)
	p.RRsets = append(p.RRsets, set)
}

func compareOwnershipRR(a, b ownershipRR) int { return strings.Compare(a.Record, b.Record) }

func describeOwnershipRR(rr dns.RR) ownershipRR {
	result := ownershipRR{TTL: rr.Header().Ttl, Record: rr.String(), raw: dns.Copy(rr)}
	if txt, ok := rr.(*dns.TXT); ok {
		// miekg/dns keeps each character-string in reversible DNS
		// presentation form, including escaped octets and quotes.
		result.Strings = slices.Clone(txt.Txt)
	}
	return result
}

func parsePreviewMarker(rr ownershipRR) (ownershipPreviewMarker, bool) {
	var decoded strings.Builder
	for _, part := range rr.Strings {
		payload, ok := provider.DecodeTXTStrings("\"" + part + "\"")
		if !ok {
			return ownershipPreviewMarker{RR: rr, Reason: "Ambiguous TXT character strings.", broad: true}, true
		}
		decoded.WriteString(payload)
	}
	value := decoded.String()
	if !strings.Contains(value, provider.OwnershipValue) {
		return ownershipPreviewMarker{}, false
	}

	owned, owner, member, fields := provider.ParseMemberOwnershipValue(value)
	m := ownershipPreviewMarker{RR: rr, Owner: owner, member: member, fields: fields, broad: true}
	var typ provider.RecordType
	if member != nil {
		typ = member.Type
	}
	if !owned || !unambiguousMarkerFields(value, typ) {
		m.Owner = ""
		m.Reason = "Malformed or duplicate ownership fields."
		return m, true
	}
	if member == nil {
		m.Reason = "Hostname-level or malformed member marker."
		return m, true
	}
	m.Type, m.Target, m.broad = member.Type, member.Target, false
	if _, ok := fields["docker-scope"]; ok {
		m.Reason = "Marker already has Docker scope information."
	} else if _, ok := fields["docker-ids"]; ok {
		m.Reason = "Marker already has Docker contributor information."
	}
	return m, true
}

func unambiguousMarkerFields(value string, typ provider.RecordType) bool {
	seen := make(map[string]bool)
	for field := range strings.SplitSeq(value, ",") {
		key, content, found := strings.Cut(field, "=")
		if !found || key == "" || seen[key] || strings.TrimSpace(key) != key ||
			(key == "instance" && content == "") || !appliesToPreviewMarker(key, typ) {
			return false
		}
		for _, character := range field {
			if character < ' ' || character > '~' {
				return false
			}
		}
		seen[key] = true
	}
	return true
}

func appliesToPreviewMarker(key string, typ provider.RecordType) bool {
	if !strings.HasPrefix(key, "record-") {
		return true
	}
	switch key {
	case "record-version", "record-type", "record-target":
		return true
	case "record-srv-priority", "record-srv-weight", "record-srv-port":
		return typ == provider.RecordTypeSRV
	case "record-mx-preference":
		return typ == provider.RecordTypeMX
	case "record-https-priority", "record-https-target-name", "record-https-alpn":
		return typ == provider.RecordTypeHTTPS
	default:
		return false
	}
}

func (p *ownershipPreview) evaluate() {
	slices.SortFunc(p.Markers, func(a, b ownershipPreviewMarker) int { return strings.Compare(a.RR.Record, b.RR.Record) })
	sortContributors(p.Contributors)
	for i := range p.Markers {
		marker := &p.Markers[i]
		if marker.Reason == "" {
			p.evaluateMarker(i)
		}
	}
}

func (p *ownershipPreview) evaluateMarker(i int) {
	m := &p.Markers[i]
	if m.Owner != p.Owner {
		m.Reason = "Marker belongs to a different owner."
		return
	}
	if p.DNSStatus != stateComplete || p.DiscoveryStatus != stateComplete || p.Docker == nil || p.Docker.ID == "" || len(p.Holds) != 0 {
		m.Reason = "One or more preview requirements are held."
		return
	}
	for j, other := range p.Markers {
		if j != i && (other.broad || other.member != nil && provider.SameRecordMember(*m.member, *other.member)) {
			m.Reason = "Another marker could claim this member."
			return
		}
	}
	if m.Type != provider.RecordTypeA && m.Type != provider.RecordTypeAAAA && m.Type != provider.RecordTypeCNAME {
		m.Reason = "This record type is outside the initial binding scope."
		return
	}
	count, rrsetSize := p.memberCount(*m.member)
	if m.Type == provider.RecordTypeCNAME {
		self := provider.Record{Type: provider.RecordTypeCNAME, Target: p.Hostname}
		switch {
		case provider.SameRecordMember(*m.member, self):
			m.Reason = "A self-referential CNAME cannot be selected."
			return
		case rrsetSize > 1:
			m.Reason = "The observed CNAME RRset contains multiple members."
			return
		}
	}
	if count != 1 {
		m.Reason = "The marker does not identify exactly one observed answer."
		return
	}

	contributor, reason := matchOwnershipContributor(*m.member, p.Contributors)
	if reason != "" {
		m.Reason = reason
		return
	}
	fields := maps.Clone(m.fields)
	if fields == nil {
		fields = make(map[string]string)
	}
	fields["docker-scope"] = p.Docker.ID
	fields["docker-ids"] = contributor.WorkloadKey
	m.ProposedTXT = provider.MakeMemberOwnershipValue(m.Owner, *m.member, fields)

	// Include all available evidence in the selection identity. Copy the
	// report with derived selections omitted so order does not affect it.
	plan := *p
	plan.Markers = slices.Clone(plan.Markers)
	for j := range plan.Markers {
		plan.Markers[j].Selection, plan.Markers[j].ProposedTXT, plan.Markers[j].Reason, plan.Markers[j].Verification = "", "", "", ""
	}
	evidence, err := json.Marshal(struct {
		Plan     ownershipPreview `json:"preview"`
		Marker   ownershipRR      `json:"selected_marker"`
		Proposed string           `json:"proposed_txt"`
	}{plan, m.RR, m.ProposedTXT})
	if err != nil {
		m.Reason, m.ProposedTXT = "Could not identify the selected evidence.", ""
		return
	}
	digest := sha256.Sum256(evidence)
	m.Selection = hex.EncodeToString(digest[:])
	m.Verification = provisionalMarkerNotice
}

func (p *ownershipPreview) memberCount(member provider.Record) (matching, total int) {
	for _, set := range p.RRsets {
		if set.Name != dns.Fqdn(p.Hostname) || set.Type != string(member.Type) {
			continue
		}
		total += len(set.Records)
		for _, row := range set.Records {
			var target string
			switch rr := row.raw.(type) {
			case *dns.A:
				target = rr.A.String()
			case *dns.AAAA:
				target = rr.AAAA.String()
			case *dns.CNAME:
				target = rr.Target
			}
			if target != "" && provider.SameRecordMember(member, provider.Record{Type: member.Type, Target: target}) {
				matching++
			}
		}
	}
	return matching, total
}

func matchOwnershipContributor(member provider.Record, contributors []reconciler.OwnershipContributor) (reconciler.OwnershipContributor, string) {
	var match reconciler.OwnershipContributor
	for _, contributor := range contributors {
		if contributor.Platform != workload.PlatformDocker {
			return match, "A non-Docker source also declares this name for the provider."
		}
		if contributor.Type != member.Type && (contributor.Type == provider.RecordTypeCNAME || member.Type == provider.RecordTypeCNAME) {
			return match, "Docker sources request incompatible types at this name."
		}
		if !provider.SameRecordMember(member, contributor.Record) {
			if member.Type == provider.RecordTypeCNAME && contributor.Type == provider.RecordTypeCNAME {
				return match, "Docker sources request multiple CNAME targets at this name."
			}
			continue
		}
		if match.WorkloadID != "" && (match.WorkloadID != contributor.WorkloadID || match.Kind != contributor.Kind || match.TTL != contributor.TTL ||
			!maps.Equal(match.Record.Metadata, contributor.Record.Metadata)) {
			return match, "More than one Docker workload or conflicting declarations request this member."
		}
		match = contributor
	}
	if match.WorkloadKey == "" {
		return match, "No verified Docker workload declares this answer member."
	}
	return match, ""
}

func sortContributors(contributors []reconciler.OwnershipContributor) {
	slices.SortFunc(contributors, func(a, b reconciler.OwnershipContributor) int {
		return cmp.Or(cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.WorkloadID, b.WorkloadID), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Router, b.Router),
			cmp.Compare(a.Type, b.Type), cmp.Compare(a.Target, b.Target), cmp.Compare(a.TTL, b.TTL))
	})
}

func writeOwnershipPreview(w io.Writer, p ownershipPreview) error {
	var s strings.Builder
	fmt.Fprintf(&s, "Ownership preview for %q\nProvider: %q (%q)  Endpoint: %q  Zone: %q\nOwner: %q\nDNS reads: %s  Discovery: %s\n",
		p.Hostname, p.Provider, p.ProviderType, p.Endpoint, p.Zone, p.Owner, p.DNSStatus, p.DiscoveryStatus)
	if p.ConfigPath == "" {
		fmt.Fprintln(&s, "Configuration: environment only")
	} else {
		fmt.Fprintf(&s, "Configuration file: %q\n", p.ConfigPath)
	}
	if p.Docker != nil {
		fmt.Fprintf(&s, "Docker: daemon %q, role %q, node %q, cluster %q, scope %q\n",
			p.Docker.Daemon, p.Docker.Role, p.Docker.Node, p.Docker.Cluster, p.Docker.ID)
	}
	for _, hold := range p.Holds {
		fmt.Fprintf(&s, "Hold: %s\n", hold)
	}
	for _, set := range p.RRsets {
		fmt.Fprintf(&s, "%s %s: %s\n", set.Name, set.Type, set.Status)
		if set.Status == stateComplete && len(set.Records) == 0 {
			fmt.Fprintln(&s, "  (empty)")
		}
		for _, rr := range set.Records {
			fmt.Fprintf(&s, "  %q\n", rr.Record)
		}
	}
	for _, item := range p.Contributors {
		fmt.Fprintf(&s, "Source %q router %q: platform %q kind %q workload %q (%q) requests %s %q TTL %d\n",
			item.Source, item.Router, item.Platform, item.Kind, item.Workload, item.WorkloadID, item.Type, item.Target, item.TTL)
		for _, declaration := range item.Declarations {
			if declaration.Source != item.Source || declaration.Router != item.Router {
				fmt.Fprintf(&s, "  Also declared by source %q router %q\n", declaration.Source, declaration.Router)
			}
		}
	}
	for _, marker := range p.Markers {
		fmt.Fprintf(&s, "Marker %q owner %q, member %s %q\n", marker.RR.Record, marker.Owner, marker.Type, marker.Target)
		if marker.Selection == "" {
			fmt.Fprintf(&s, "  Hold: %s\n", marker.Reason)
		} else {
			fmt.Fprintf(&s, "  Provisional selection: %s\n  %s\n  Proposed TXT: %q\n", marker.Selection, marker.Verification, marker.ProposedTXT)
		}
	}
	_, err := io.WriteString(w, s.String())
	return err
}
