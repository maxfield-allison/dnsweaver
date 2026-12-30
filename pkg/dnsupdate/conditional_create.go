package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ErrCreatePrecondition is returned when the server cannot insert a record
// without changing an existing record or writing against a stale RRset.
var ErrCreatePrecondition = errors.New("DNS insertion precondition failed")

// errNameNotInUse is the server's answer that no record is held at a name.
var errNameNotInUse = fmt.Errorf("%w: the name is not in use", ErrCreatePrecondition)

// InsertMember adds a record only if the entire observed RRset is still current
// and the new member can coexist with the records at its name. An existing
// identical member returns false without performing an update.
// The configured server must accept DNS over TCP or the configured TLS connection.
// WithCompanion adds the companion record in the same update when its RRset is
// empty.
func (c *Client) InsertMember(ctx context.Context, record Record, options ...ClaimOption) (bool, error) {
	if err := c.validateRecord(record); err != nil {
		return false, err
	}
	rr, err := record.ToRR()
	if err != nil {
		return false, fmt.Errorf("converting insertion record: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// An insertion result establishes ownership for subsequent cleanup. RFC
	// 2136 section 7.8 requires TCP for a reliable prerequisite result.
	tcp := *c.dnsClient
	useReliableTransport(&tcp)
	observed, err := c.readLiteralRRset(ctx, &tcp, rr.Header())
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(observed, func(existing dns.RR) bool { return sameInsertionMember(rr, existing) }) {
		return false, nil
	}
	update, err := conditionalInsert(c.config.Zone, rr, observed)
	if err != nil {
		return false, err
	}
	addition, err := c.companionAdditionFor(ctx, &tcp, rr, newClaimOptions(options))
	if err != nil {
		return false, err
	}
	addCompanion(update, addition)
	if err := c.confirmInsertion(ctx, &tcp, update); err != nil {
		return false, err
	}
	return true, nil
}

// Two TXT RRs with different wire chunks can carry the same logical value.
// Use this comparison to choose the observed record, keeping its wire RDATA
// for prerequisites and deletion.
func sameInsertionMember(want, existing dns.RR) bool {
	if dns.IsDuplicate(want, existing) {
		return true
	}
	wantedTXT, ok := want.(*dns.TXT)
	if !ok {
		return false
	}
	existingTXT, ok := existing.(*dns.TXT)
	if !ok {
		return false
	}
	wantText, wantErr := txtPayload(wantedTXT.Txt)
	existingText, existingErr := txtPayload(existingTXT.Txt)
	return wantErr == nil && existingErr == nil && wantText == existingText
}

func observedMemberIndex(want dns.RR, records []dns.RR) (int, error) {
	index := -1
	for i, existing := range records {
		if !sameInsertionMember(want, existing) {
			continue
		}
		if index >= 0 {
			return -1, fmt.Errorf("%w: multiple DNS records at %s match the same member", ErrDeletePrecondition, want.Header().Name)
		}
		index = i
	}
	return index, nil
}

func conditionalInsert(zone string, rr dns.RR, observed []dns.RR) (*dns.Msg, error) {
	update := new(dns.Msg).SetUpdate(zone)
	if err := addInsertionPrerequisites(update, rr, observed); err != nil {
		return nil, err
	}
	update.Insert([]dns.RR{withObservedTTL(rr, observed)})
	return update, nil
}

// addInsertionPrerequisites guards one insertion: the name must hold no
// conflicting CNAME, and the RRset must still equal what was read.
func addInsertionPrerequisites(update *dns.Msg, rr dns.RR, observed []dns.RR) error {
	if rr.Header().Rrtype == dns.TypeCNAME {
		if len(observed) != 0 {
			return fmt.Errorf("%w: another CNAME already exists", ErrCreatePrecondition)
		}
		// NOERROR alone can mean that the server ignored a conflicting
		// CNAME addition. Require absence of every RR at this name.
		update.NameNotUsed([]dns.RR{rr})
	} else {
		// A CNAME added since the read must also make the update fail.
		alias := &dns.CNAME{Hdr: dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeCNAME}}
		update.RRsetNotUsed([]dns.RR{alias})
	}
	if len(observed) == 0 {
		update.RRsetNotUsed([]dns.RR{rr})
		return nil
	}
	// Msg.Used rewrites the class and TTL of what it is given. Pass copies
	// so the caller's observation stays intact.
	copies := make([]dns.RR, 0, len(observed))
	for _, existing := range observed {
		copies = append(copies, dns.Copy(existing))
	}
	update.Used(copies)
	return nil
}

// withObservedTTL returns a copy of rr that carries the TTL of the RRset it
// joins. A DNS prerequisite cannot compare TTLs, and a server that keeps one
// TTL per RRset applies the TTL of an added record to the whole set. Adding a
// member with its own TTL could therefore change records dnsweaver did not
// create. With no observed RRset the record keeps its own TTL. If the
// observed members disagree, the lowest TTL is the value such a server would
// already have settled on, so it is used.
func withObservedTTL(rr dns.RR, observed []dns.RR) dns.RR {
	inserted := dns.Copy(rr)
	if len(observed) == 0 {
		return inserted
	}
	ttl := observed[0].Header().Ttl
	for _, existing := range observed[1:] {
		ttl = min(ttl, existing.Header().Ttl)
	}
	inserted.Header().Ttl = ttl
	return inserted
}

// readLiteralRRset reads the RRset held at the exact name. A wildcard answers
// for names that do not exist, and its records look like records of that name.
// Guarding an insertion with them makes the server refuse it, and taking one for
// the wanted record leaves the name without a record of its own.
func (c *Client) readLiteralRRset(ctx context.Context, tcp *dns.Client, record *dns.RR_Header) ([]dns.RR, error) {
	observed, err := c.readInsertionRRset(ctx, tcp, record)
	if err != nil || len(observed) == 0 {
		return nil, err
	}
	exists, err := c.nameExists(ctx, tcp, record.Name)
	if err != nil || !exists {
		return nil, err
	}
	return observed, nil
}

// NameExists asks the server whether any record is held at the exact name. A
// query cannot tell: a wildcard answers for a name that does not exist, and only
// for such a name (RFC 4592 section 2.2.1). The question is a DNS UPDATE with one
// prerequisite and no change, over TCP or the configured TLS connection.
func (c *Client) NameExists(ctx context.Context, name string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	useReliableTransport(&tcp)
	return c.nameExists(ctx, &tcp, c.ensureFQDN(name))
}

func (c *Client) nameExists(ctx context.Context, tcp *dns.Client, name string) (bool, error) {
	question := new(dns.Msg).SetUpdate(dns.Fqdn(c.config.Zone))
	question.NameUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: name}}})
	err := c.confirmInsertion(ctx, tcp, question)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, errNameNotInUse):
		return false, nil
	case errors.Is(err, ErrCreatePrecondition):
		// NXDOMAIN is the only refusal of this prerequisite (RFC 2136 section
		// 2.4.4). Any other one says nothing about the name.
		return false, fmt.Errorf("checking whether %s exists: %w: the answer belongs to another prerequisite", name, ErrUpdateFailed)
	default:
		return false, fmt.Errorf("checking whether %s exists: %w", name, err)
	}
}

func (c *Client) readInsertionRRset(ctx context.Context, tcp *dns.Client, record *dns.RR_Header) ([]dns.RR, error) {
	query := new(dns.Msg).SetQuestion(record.Name, record.Rrtype)
	query.RecursionDesired = false
	c.tsig.ApplyToMessage(query)
	resp, _, err := exchangeDNS(ctx, tcp, query, c.config.GetServer())
	if err != nil {
		return nil, fmt.Errorf("reading RRset over TCP before insertion: %w", err)
	}
	if c.tsig != nil && resp.IsTsig() == nil {
		return nil, fmt.Errorf("%w: unsigned DNS insertion query response", ErrAuthenticationFailed)
	}
	return insertionRRset(resp, query.Question[0], dns.Fqdn(c.config.Zone))
}

func insertionRRset(resp *dns.Msg, question dns.Question, zone string) ([]dns.RR, error) {
	if !resp.Response || !resp.Authoritative || resp.Truncated || resp.Opcode != dns.OpcodeQuery || len(resp.Question) != 1 {
		return nil, fmt.Errorf("DNS insertion requires a complete authoritative RRset response")
	}
	if !sameDNSQuestion(resp.Question[0], question) {
		return nil, fmt.Errorf("DNS insertion query response does not match the question")
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("DNS insertion query returned %s", dns.RcodeToString[resp.Rcode])
	}
	// With recursion disabled BIND includes the apex nameservers even in
	// a positive answer. A delegation or an empty NS-only response cannot
	// establish the exact owner, even when the responding server sets AA.
	for _, rr := range resp.Ns {
		h := rr.Header()
		if h.Rrtype == dns.TypeNS && (h.Class != question.Qclass || !strings.EqualFold(h.Name, zone) || len(resp.Answer) == 0 && isReferral(resp.Ns)) {
			return nil, fmt.Errorf("DNS insertion query returned a referral")
		}
	}
	var records []dns.RR
	var alias, aliasSignature, requestedSignature, offOwner bool
	for _, rr := range resp.Answer {
		h := rr.Header()
		if !strings.EqualFold(h.Name, question.Name) {
			offOwner = true
			continue
		}
		if h.Class != question.Qclass {
			return nil, fmt.Errorf("DNS insertion query returned a mismatched class")
		}
		switch value := rr.(type) {
		case *dns.RRSIG:
			if signatureCoversAlias(value, question) {
				aliasSignature = true
				continue
			}
			if value.TypeCovered == question.Qtype && int(value.Labels) == dns.CountLabel(question.Name) {
				requestedSignature = true
				continue
			}
		case *dns.CNAME:
			if question.Qtype != dns.TypeCNAME {
				if _, valid := dns.IsDomainName(value.Target); alias || !valid {
					return nil, fmt.Errorf("invalid CNAME in DNS insertion query")
				}
				alias = true
				continue
			}
		}
		if h.Rrtype != question.Qtype {
			return nil, fmt.Errorf("DNS insertion query returned an unexpected record type")
		}
		// Keep the wire RDATA for value-dependent comparison, including
		// TXT string boundaries and SRV weight and port.
		records = append(records, dns.Copy(rr))
	}
	if alias && len(records) == 0 && !requestedSignature {
		// An alias excludes the requested type at its owner. The response
		// alone cannot distinguish a wildcard alias from an exact one.
		// The update checks both RRsets independently at the exact owner.
		return nil, nil
	}
	if alias || aliasSignature || offOwner || (requestedSignature && len(records) == 0) ||
		(resp.Rcode == dns.RcodeNameError && len(records) != 0) {
		return nil, fmt.Errorf("DNS insertion query did not establish a complete exact RRset")
	}
	return records, nil
}

func signatureCoversAlias(signature *dns.RRSIG, question dns.Question) bool {
	return question.Qtype != dns.TypeCNAME && signature.TypeCovered == dns.TypeCNAME &&
		int(signature.Labels) <= dns.CountLabel(question.Name)
}

func (c *Client) confirmInsertion(ctx context.Context, tcp *dns.Client, update *dns.Msg) error {
	c.tsig.ApplyToMessage(update)
	resp, _, err := exchangeDNS(ctx, tcp, update, c.config.GetServer())
	if err != nil {
		// A transport error can follow an applied update. Never replay it
		// or report confirmed insertion based on later presence.
		return fmt.Errorf("%w: %w", ErrUpdateFailed, err)
	}
	if !validUpdateResponse(update, resp) {
		return unanswered(update, fmt.Errorf("%w: invalid insertion response", ErrUpdateFailed))
	}
	switch resp.Rcode {
	case dns.RcodeNameError:
		return errNameNotInUse
	case dns.RcodeYXDomain, dns.RcodeYXRrset, dns.RcodeNXRrset:
		return ErrCreatePrecondition
	}
	if err := c.checkResponse(resp); err != nil {
		return err
	}
	if len(update.Ns) != 0 {
		c.lastUpdate = time.Now()
	}
	return nil
}

func sameDNSQuestion(a, b dns.Question) bool {
	return a.Qclass == b.Qclass && a.Qtype == b.Qtype && strings.EqualFold(a.Name, b.Name)
}
