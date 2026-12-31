package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func bindOwnershipSelection(ctx context.Context, plan ownershipPreview, client *dnsupdate.Client, selection string, stdout, stderr io.Writer) int {
	old, proposed, sets, err := selectedOwnershipReplacement(plan, selection)
	if err != nil || client == nil {
		_, _ = fmt.Fprintln(stderr, "Selection is stale or held. Run ownership preview again and review the current evidence.")
		return 1
	}
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintln(stderr, "Binding canceled before the DNS update.")
		return 1
	}
	if err := client.ReplaceTXTIfCurrent(ctx, old, proposed, sets); err != nil {
		if errors.Is(err, dnsupdate.ErrTXTReplacementPrecondition) {
			_, _ = fmt.Fprintln(stderr, "Physical DNS records did not match the preview. No records were changed by this attempt. Run ownership preview again.")
		} else {
			_, _ = fmt.Fprintf(stderr, "Could not confirm ownership binding: %v. No update was retried.\n", err)
		}
		return 1
	}
	if _, err := fmt.Fprintf(stdout, "Bound ownership for %q on provider %q. The server acknowledged the update and readback matched the expected marker and answers.\n", plan.Hostname, plan.Provider); err != nil {
		_, _ = fmt.Fprintln(stderr, "Ownership binding succeeded, but the result could not be written.")
		return 1
	}
	return 0
}

func selectedOwnershipReplacement(plan ownershipPreview, selection string) (*dns.TXT, *dns.TXT, []dnsupdate.ObservedRRset, error) {
	if selection == "" || plan.DNSStatus != stateComplete || plan.DiscoveryStatus != stateComplete || len(plan.Holds) != 0 {
		return nil, nil, nil, fmt.Errorf("binding evidence is incomplete")
	}
	for _, marker := range plan.Markers {
		if marker.Selection != selection {
			continue
		}
		old, ok := marker.RR.raw.(*dns.TXT)
		if !ok || marker.member == nil || marker.ProposedTXT == "" {
			break
		}
		sets, err := bindingRRsets(plan, marker)
		if err != nil {
			return nil, nil, nil, err
		}
		record, err := (dnsupdate.Record{
			Name: old.Hdr.Name, Type: dns.TypeTXT, TTL: old.Hdr.Ttl, RData: marker.ProposedTXT,
		}).ToRR()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("constructing the scoped marker: %w", err)
		}
		proposed, ok := record.(*dns.TXT)
		if !ok {
			break
		}
		// miekg/dns interprets TXT segments as DNS presentation strings.
		// Escape literal backslashes and quotes after splitting the payload.
		escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
		for i, segment := range proposed.Txt {
			proposed.Txt[i] = escape.Replace(segment)
		}
		return old, proposed, sets, nil
	}
	return nil, nil, nil, fmt.Errorf("selection does not match a provisional marker")
}

func bindingRRsets(plan ownershipPreview, marker ownershipPreviewMarker) ([]dnsupdate.ObservedRRset, error) {
	sets := make([]dnsupdate.ObservedRRset, 0, len(plan.RRsets))
	var foundAnswer, foundMarker, foundManifest, foundCatalog bool
	host := dns.Fqdn(plan.Hostname)
	markerName := dns.Fqdn(provider.OwnershipRecordName(plan.Hostname))
	manifest := dns.Fqdn(provider.OwnershipManifestName(plan.Zone))
	catalogEnd := false
	for _, row := range plan.RRsets {
		typ, ok := dns.StringToType[row.Type]
		if row.Status != stateComplete || !ok {
			return nil, fmt.Errorf("unavailable binding prerequisite")
		}
		switch {
		case row.Name == host && row.Type == string(marker.Type):
			foundAnswer = len(row.Records) != 0
		case row.Name == markerName && typ == dns.TypeTXT:
			foundMarker = len(row.Records) != 0
		case strings.EqualFold(row.Name, manifest) && typ == dns.TypeTXT:
			foundManifest = len(row.Records) == 0
		case strings.HasPrefix(strings.ToLower(row.Name), dnsupdate.CatalogPrefix) && typ == dns.TypeTXT:
			foundCatalog = foundCatalog || len(row.Records) != 0
			catalogEnd = len(row.Records) == 0
		}
		set := dnsupdate.ObservedRRset{Name: row.Name, Type: typ}
		for _, rr := range row.Records {
			set.Records = append(set.Records, rr.raw)
		}
		sets = append(sets, set)
	}
	if !foundAnswer || !foundMarker || !foundManifest || !foundCatalog || !catalogEnd {
		return nil, fmt.Errorf("required answer, marker or storage evidence is missing")
	}
	return sets, nil
}
