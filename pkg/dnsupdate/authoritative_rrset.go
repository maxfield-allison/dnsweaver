package dnsupdate

import (
	"context"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// QueryInventory returns records at the managed owner over the configured
// transport. Preserve an alias at that owner, never its target's records.
// An empty answer must establish absence in the configured zone.
func (c *Client) QueryInventory(ctx context.Context, name string, rrtype uint16) ([]Record, error) {
	owner := c.ensureFQDN(name)
	reply, err := c.queryMessage(ctx, owner, rrtype)
	if err != nil {
		return nil, err
	}
	question := dns.Question{Name: owner, Qtype: rrtype, Qclass: dns.ClassINET}
	zone := dns.Fqdn(c.config.Zone)
	set, err := insertionRRset(inventoryReply(reply, owner), question, zone)
	if err != nil {
		return nil, fmt.Errorf("validating inventory: %w", err)
	}
	if len(set) == 0 && !zoneNegativeAnswer(reply, zone) {
		for _, rr := range reply.Answer {
			if alias, ok := rr.(*dns.CNAME); ok && strings.EqualFold(alias.Hdr.Name, owner) {
				set = append(set, alias)
			}
		}
		if len(set) != 1 {
			return nil, fmt.Errorf("inventory response does not establish absence")
		}
	}
	records := make([]Record, 0, len(set))
	for _, rr := range set {
		record, err := RecordFromRR(rr)
		if err != nil {
			return nil, fmt.Errorf("reading inventory record: %w", err)
		}
		records = append(records, record)
	}
	return records, nil
}

// With an alias at the owner, a response may include a referral further
// along the CNAME chain. Only delegations covering the owner affect whether
// its answer is authoritative. Leave all other response checks in place.
func inventoryReply(reply *dns.Msg, owner string) *dns.Msg {
	if !hasAuthoritativeOwnerAlias(reply, owner) {
		return reply
	}
	result := *reply
	result.Ns = nil
	for _, authority := range reply.Ns {
		h := authority.Header()
		if h.Rrtype == dns.TypeNS && h.Class == dns.ClassINET && !dns.IsSubDomain(h.Name, owner) {
			continue
		}
		result.Ns = append(result.Ns, authority)
	}
	return &result
}

// ReadAuthoritativeRRset reads the configured server over a reliable transport,
// preserving the DNS RDATA, including every TXT character-string boundary.
// An empty result requires a negative answer for the configured zone. A
// CNAME or referral at a different owner never establishes absence. A
// positive answer may be wildcard-synthesized, even when authenticated. Use
// an exact DNS UPDATE prerequisite to establish physical owner membership.
func (c *Client) ReadAuthoritativeRRset(ctx context.Context, fqdn string, rrtype uint16) ([]dns.RR, error) {
	return c.readAuthoritativeRRset(ctx, fqdn, rrtype, false)
}

// ReadOwnershipInventoryTXT treats an authoritative alias as a TXT inventory
// terminator. It does not distinguish an exact alias from a wildcard alias and
// must not be used to authorize a write to that owner.
func (c *Client) ReadOwnershipInventoryTXT(ctx context.Context, fqdn string) ([]dns.RR, error) {
	return c.readAuthoritativeRRset(ctx, fqdn, dns.TypeTXT, true)
}

func (c *Client) readAuthoritativeRRset(ctx context.Context, fqdn string, rrtype uint16, allowAlias bool) ([]dns.RR, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	fqdn = dns.Fqdn(fqdn)
	zone := dns.Fqdn(c.config.Zone)
	if _, valid := dns.IsDomainName(fqdn); !valid || !dns.IsSubDomain(zone, fqdn) || rrtype == dns.TypeANY || rrtype == dns.TypeAXFR || rrtype == dns.TypeIXFR {
		return nil, fmt.Errorf("invalid authoritative RRset question")
	}

	query := new(dns.Msg).SetQuestion(fqdn, rrtype)
	query.RecursionDesired = false
	c.tsig.ApplyToMessage(query)
	tcp := *c.dnsClient
	if tcp.Net == transportUDP {
		tcp.Net = transportTCP
	}
	reply, _, err := exchangeDNS(ctx, &tcp, query, c.config.GetServer())
	if err != nil {
		return nil, fmt.Errorf("reading authoritative RRset: %w", err)
	}
	if c.tsig != nil && reply.IsTsig() == nil {
		return nil, fmt.Errorf("%w: unsigned authoritative RRset response", ErrAuthenticationFailed)
	}
	if reply.Truncated {
		return nil, fmt.Errorf("truncated authoritative RRset response")
	}
	records, err := insertionRRset(reply, query.Question[0], zone)
	if err != nil {
		return nil, fmt.Errorf("validating authoritative RRset: %w", err)
	}
	if len(records) == 0 && !zoneNegativeAnswer(reply, zone) && (!allowAlias || !hasAuthoritativeOwnerAlias(reply, fqdn)) {
		return nil, fmt.Errorf("authoritative RRset response does not establish absence")
	}
	return records, nil
}

func hasAuthoritativeOwnerAlias(reply *dns.Msg, owner string) bool {
	for _, rr := range reply.Answer {
		if alias, ok := rr.(*dns.CNAME); ok && alias.Hdr.Class == dns.ClassINET && strings.EqualFold(alias.Hdr.Name, owner) {
			return true
		}
	}
	return false
}

func zoneNegativeAnswer(reply *dns.Msg, zone string) bool {
	if len(reply.Answer) != 0 {
		return false
	}
	for _, rr := range reply.Ns {
		h := rr.Header()
		if h.Rrtype == dns.TypeSOA && h.Class == dns.ClassINET && strings.EqualFold(h.Name, zone) {
			return true
		}
	}
	return false
}

// ObservedRRset identifies an authoritative DNS question and its raw answers.
// An empty Records slice represents an observed absence.
type ObservedRRset struct {
	Name    string
	Type    uint16
	Records []dns.RR
}

// catalogChunkProofs proves each owner involved in a cross-chunk repeat once
// per scan, using the exact TXT records that yielded the membership.
type catalogChunkProofs map[string]struct{}

func (proven catalogChunkProofs) confirm(ctx context.Context, c *Client, sets ...ObservedRRset) error {
	for _, set := range sets {
		if _, ok := proven[set.Name]; ok {
			continue
		}
		proof, err := c.physicalTXTPrerequisites(set.Name, set.Records)
		if err != nil {
			return err
		}
		if proof.Len() > dns.MaxMsgSize-txtReplacementTSIGReserve {
			return fmt.Errorf("legacy catalog chunk proof exceeds DNS message size limit")
		}
		if err := c.sendPhysicalTXTUpdate(ctx, proof); err != nil {
			return fmt.Errorf("proving repeated member's physical catalog chunk at %s: %w", set.Name, err)
		}
		proven[set.Name] = struct{}{}
	}
	return nil
}

// ReadLegacyCatalogMembership reads through the first absent chunk or the
// last representable owner. The returned RRsets can guard membership and
// uniqueness.
func (c *Client) ReadLegacyCatalogMembership(ctx context.Context, hostname string) ([]ObservedRRset, bool, error) {
	hostname, err := canonicalCatalogHostname(hostname)
	if err != nil {
		return nil, false, err
	}
	read := func(ctx context.Context, owner string) ([]dns.RR, error) {
		return c.ReadAuthoritativeRRset(ctx, owner, dns.TypeTXT)
	}
	sets, names, err := c.readAuthoritativeLegacyCatalog(ctx, read)
	if err != nil {
		return nil, false, err
	}
	for _, name := range names {
		if name == hostname {
			return sets, true, nil
		}
	}
	return sets, false, nil
}

// ReadAuthoritativeLegacyCatalog classifies the legacy ownership inventory.
// An empty chunk or alias is a terminator only if no literal TXT follows it.
func (c *Client) ReadAuthoritativeLegacyCatalog(ctx context.Context) ([]string, error) {
	return c.readLegacyCatalogWithTailProof(ctx, c.ReadOwnershipInventoryTXT)
}

// ReadPhysicalLegacyCatalog proves each observed catalog chunk at its literal
// owner and rules out a live chunk behind the first gap.
func (c *Client) ReadPhysicalLegacyCatalog(ctx context.Context) ([]string, error) {
	return c.readLegacyCatalogWithTailProof(ctx, c.ReadPhysicalTXT)
}

func (c *Client) readLegacyCatalogWithTailProof(ctx context.Context, read func(context.Context, string) ([]dns.RR, error)) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogLoadTimeout)
	defer cancel()
	chunks, names, err := c.readAuthoritativeLegacyCatalog(ctx, read)
	if err != nil {
		return nil, err
	}
	if err := c.verifyPhysicalCatalogTailAbsent(ctx, c.config.Zone, len(chunks)); err != nil {
		return nil, err
	}
	return names, nil
}

func (c *Client) verifyPhysicalCatalogTailAbsent(ctx context.Context, zone string, from int) error {
	zone = dns.Fqdn(zone)
	limit, err := catalogChunkScanLimit(zone)
	if err != nil {
		return err
	}
	if from >= limit {
		return nil
	}
	// Size batches against the longest representable owner and reserve space
	// for TSIG. In a typical zone, the entire tail fits in one TCP message.
	longest := fmt.Sprintf("%s%d.%s", CatalogPrefix, limit-1, zone)
	template := new(dns.Msg).SetUpdate(zone)
	last := &dns.RFC3597{Hdr: dns.RR_Header{Name: longest, Rrtype: dns.TypeTXT}}
	chunkCheckBatch := (dns.MaxMsgSize - txtReplacementTSIGReserve - template.Len()) / dns.Len(last)
	if chunkCheckBatch < 1 {
		return fmt.Errorf("legacy catalog tail prerequisite exceeds DNS message limit")
	}
	for start := from; start < limit; start += chunkCheckBatch {
		stop := min(start+chunkCheckBatch, limit)
		update := new(dns.Msg).SetUpdate(zone)
		for chunk := start; chunk < stop; chunk++ {
			name := fmt.Sprintf("%s%d.%s", CatalogPrefix, chunk, zone)
			addReplacementPrerequisite(update, ObservedRRset{Name: name, Type: dns.TypeTXT})
		}
		if err := c.sendPhysicalTXTUpdate(ctx, update); err != nil {
			return fmt.Errorf("checking for catalog chunks %d through %d after a gap: %w", start, stop-1, err)
		}
	}
	return nil
}

func (c *Client) readAuthoritativeLegacyCatalog(ctx context.Context, read func(context.Context, string) ([]dns.RR, error)) ([]ObservedRRset, []string, error) {
	limit, err := catalogChunkScanLimit(c.config.Zone)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, catalogLoadTimeout)
	defer cancel()

	var sets []ObservedRRset
	var hostnames []string
	seen := make(map[string]int)
	proofs := make(catalogChunkProofs)
	for i := range limit {
		owner := dns.Fqdn(fmt.Sprintf("%s%d.%s", CatalogPrefix, i, c.config.Zone))
		records, readErr := read(ctx, owner)
		if readErr != nil {
			return nil, nil, fmt.Errorf("reading legacy catalog chunk %d: %w", i, readErr)
		}
		sets = append(sets, ObservedRRset{Name: owner, Type: dns.TypeTXT, Records: records})
		if len(records) == 0 {
			return sets, hostnames, nil
		}
		txt := make([]*dns.TXT, 0, len(records))
		for _, record := range records {
			value, ok := record.(*dns.TXT)
			if !ok {
				return nil, nil, fmt.Errorf("unexpected record in legacy catalog")
			}
			txt = append(txt, value)
		}
		names, decodeErr := decodeCatalogTXT(txt)
		if decodeErr != nil {
			return nil, nil, fmt.Errorf("decoding legacy catalog chunk %d: %w", i, decodeErr)
		}
		for _, name := range names {
			if chunk, exists := seen[name]; exists {
				if chunk != i {
					if err := proofs.confirm(ctx, c, sets[chunk], sets[i]); err != nil {
						return nil, nil, err
					}
				}
				continue
			}
			seen[name] = i
			hostnames = append(hostnames, name)
		}
	}
	if limit == catalogQueryLimit {
		return nil, nil, fmt.Errorf("legacy catalog at or above its query limit")
	}
	return sets, hostnames, nil
}
