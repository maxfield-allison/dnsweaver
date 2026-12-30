package rfc2136

import "github.com/maxfield-allison/dnsweaver/pkg/provider"

// CanConfirmCNAMEUpdate opts a signed configured stream into the exact-old
// RRset check performed by Client.Update for a same-name CNAME replacement.
func (p *Provider) CanConfirmCNAMEUpdate() bool {
	return p.CanConfirmInsertionFor(provider.RecordTypeCNAME)
}
