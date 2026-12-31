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

// ErrTXTReplacementPrecondition means the server rejected a stale or
// synthesized observation before changing any records.
var ErrTXTReplacementPrecondition = errors.New("DNS replacement precondition failed")

const (
	txtReplacementReadbackTimeout = 15 * time.Second
	// Reserve space for a maximal TSIG key name, algorithm and signature.
	txtReplacementTSIGReserve = 512
)

// SupportsSignedStreamUpdates reports whether updates use TSIG and a stream
// transport (plain TCP or certificate-verified TLS).
func (c *Client) SupportsSignedStreamUpdates() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tsig != nil && (c.dnsClient.Net == transportTCP || c.dnsClient.Net == networkTLS)
}

// ReplaceTXTIfCurrent sends at most one signed UPDATE over TCP or TLS. It requires exact
// RDATA equality for every observed RRset and replaces only the selected
// physical TXT record. Keep the answer, catalog and competing owners among
// the observations when they affect the caller's decision. RFC 2136 does
// not compare TTLs in prerequisites. The caller should collect fresh reads
// immediately before invoking this method.
//
// The method reports success only after a signed acknowledgement and an
// exact readback. After an uncertain acknowledgement the error describes
// the observed state without attributing a change to this request.
func (c *Client) ReplaceTXTIfCurrent(ctx context.Context, old, replacement *dns.TXT, observed []ObservedRRset) error {
	if !c.SupportsSignedStreamUpdates() {
		return fmt.Errorf("conditional TXT replacement requires TCP or TLS and TSIG")
	}
	update, after, err := conditionalTXTReplacement(c.config.Zone, old, replacement, observed)
	if err != nil {
		return err
	}
	sendCtx, cancel := context.WithTimeout(ctx, c.config.GetTimeout())
	sendErr := c.sendTXTReplacement(sendCtx, update)
	cancel()
	if errors.Is(sendErr, ErrTXTReplacementPrecondition) {
		return sendErr
	}

	// The send has its own deadline, leaving time for a separate readback
	// unless the operator canceled the whole command. Never replay the UPDATE.
	readCtx, stop := context.WithTimeout(ctx, txtReplacementReadbackTimeout)
	defer stop()
	beforeMatch, afterMatch, readErr := c.readTXTReplacement(readCtx, observed, after)
	if sendErr == nil && readErr == nil && afterMatch {
		return nil
	}
	if sendErr == nil {
		return fmt.Errorf("server acknowledged the update but the expected state could not be verified; inspect DNS and run a fresh preview")
	}
	switch {
	case readErr != nil:
		return fmt.Errorf("update acknowledgement is uncertain and readback was unavailable; inspect DNS before another attempt: %w", sendErr)
	case afterMatch:
		return fmt.Errorf("update acknowledgement is uncertain; the expected post-update DNS state was observed, but the writer is unverified: %w", sendErr)
	case beforeMatch:
		return fmt.Errorf("update acknowledgement is uncertain; no change was observed at readback, so run a fresh preview before another attempt: %w", sendErr)
	default:
		return fmt.Errorf("update acknowledgement is uncertain and DNS differs from both expected states; inspect DNS before another attempt: %w", sendErr)
	}
}

func conditionalTXTReplacement(zone string, old, replacement *dns.TXT, observed []ObservedRRset) (*dns.Msg, []ObservedRRset, error) {
	if old == nil || replacement == nil || old.Hdr.Rrtype != dns.TypeTXT || replacement.Hdr.Rrtype != dns.TypeTXT ||
		old.Hdr.Class != dns.ClassINET || replacement.Hdr.Class != dns.ClassINET ||
		!strings.EqualFold(old.Hdr.Name, replacement.Hdr.Name) ||
		old.Hdr.Ttl != replacement.Hdr.Ttl || dns.IsDuplicate(old, replacement) {
		return nil, nil, fmt.Errorf("replacement must change one TXT at the same owner and TTL")
	}
	update := new(dns.Msg).SetUpdate(zone)
	after := slices.Clone(observed)
	type questionKey struct {
		name string
		typ  uint16
	}
	seen := make(map[questionKey]bool, len(observed))
	found := false
	for i, set := range observed {
		key := questionKey{strings.ToLower(set.Name), set.Type}
		if seen[key] || !validReplacementRRset(zone, set) {
			return nil, nil, fmt.Errorf("invalid or repeated observed RRset")
		}
		seen[key] = true
		addReplacementPrerequisite(update, set)
		if set.Type == dns.TypeTXT && strings.EqualFold(set.Name, old.Hdr.Name) {
			expected, err := replacedTXTSet(set.Records, old, replacement)
			if err != nil {
				return nil, nil, err
			}
			found = true
			after[i].Records = expected
		}
	}
	if !found {
		return nil, nil, fmt.Errorf("missing the selected TXT RRset observation")
	}

	// Msg.Used, Remove and Insert mutate their arguments' headers. Keep
	// separate copies for every section and leave the observations intact.
	update.Remove([]dns.RR{dns.Copy(old)})
	update.Insert([]dns.RR{dns.Copy(replacement)})
	if update.Len() > dns.MaxMsgSize-txtReplacementTSIGReserve {
		return nil, nil, fmt.Errorf("the observed RRsets do not fit in one signed DNS update")
	}
	return update, after, nil
}

func validReplacementRRset(zone string, set ObservedRRset) bool {
	if _, valid := dns.IsDomainName(set.Name); !valid || !dns.IsFqdn(set.Name) || !dns.IsSubDomain(zone, set.Name) {
		return false
	}
	switch set.Type {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeSRV, dns.TypeMX, dns.TypeNS, dns.TypeHTTPS:
	default:
		return false
	}
	for i, rr := range set.Records {
		if rr == nil {
			return false
		}
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Rrtype != set.Type || !strings.EqualFold(h.Name, set.Name) ||
			slices.ContainsFunc(set.Records[:i], func(other dns.RR) bool { return dns.IsDuplicate(other, rr) }) {
			return false
		}
	}
	return true
}

func addReplacementPrerequisite(update *dns.Msg, set ObservedRRset) {
	if len(set.Records) == 0 {
		empty := &dns.RFC3597{Hdr: dns.RR_Header{Name: set.Name, Rrtype: set.Type}}
		update.RRsetNotUsed([]dns.RR{empty})
		return
	}
	copies := make([]dns.RR, 0, len(set.Records))
	for _, rr := range set.Records {
		copies = append(copies, dns.Copy(rr))
	}
	update.Used(copies)
}

func replacedTXTSet(records []dns.RR, old, replacement *dns.TXT) ([]dns.RR, error) {
	result := slices.Clone(records)
	index := -1
	for i, rr := range result {
		switch {
		case rr.Header().Ttl != old.Hdr.Ttl:
			return nil, fmt.Errorf("observed TXT siblings have different TTLs")
		case dns.IsDuplicate(rr, replacement):
			return nil, fmt.Errorf("replacement TXT is already present")
		case dns.IsDuplicate(rr, old):
			index = i
		}
	}
	if index < 0 {
		return nil, fmt.Errorf("selected TXT missing from the observed RRset")
	}
	result[index] = replacement
	return result, nil
}

func (c *Client) sendTXTReplacement(ctx context.Context, update *dns.Msg) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tsig == nil {
		return fmt.Errorf("%w: conditional TXT replacement requires TSIG", ErrAuthenticationFailed)
	}
	c.tsig.ApplyToMessage(update)
	reply, _, err := exchangeDNS(ctx, c.dnsClient, update, c.config.GetServer())
	if err != nil {
		return fmt.Errorf("sending conditional DNS update: %w", err)
	}
	switch reply.Rcode {
	case dns.RcodeNameError, dns.RcodeYXDomain, dns.RcodeYXRrset, dns.RcodeNXRrset:
		return fmt.Errorf("%w: %s", ErrTXTReplacementPrecondition, dns.RcodeToString[reply.Rcode])
	}
	if err := c.checkResponse(reply); err != nil {
		return err
	}
	c.lastUpdate = time.Now()
	return nil
}

func (c *Client) readTXTReplacement(ctx context.Context, before, after []ObservedRRset) (beforeMatch, afterMatch bool, err error) {
	beforeMatch, afterMatch = true, true
	for i, set := range before {
		observed, readErr := c.ReadAuthoritativeRRset(ctx, set.Name, set.Type)
		if readErr != nil {
			return false, false, readErr
		}
		beforeMatch = beforeMatch && matchesObservedRRset(set.Records, observed)
		afterMatch = afterMatch && matchesObservedRRset(after[i].Records, observed)
	}
	return beforeMatch, afterMatch, nil
}

func matchesObservedRRset(expected, actual []dns.RR) bool {
	if len(expected) != len(actual) {
		return false
	}
	for _, rr := range expected {
		if !slices.ContainsFunc(actual, func(got dns.RR) bool {
			return got.Header().Ttl == rr.Header().Ttl && dns.IsDuplicate(rr, got)
		}) {
			return false
		}
	}
	return true
}
