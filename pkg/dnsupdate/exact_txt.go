package dnsupdate

import (
	"context"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// QueryExactTXT returns TXT records at name only. A CNAME at that owner
// excludes TXT data there, even when the response includes its target's TXT.
func (c *Client) QueryExactTXT(ctx context.Context, name string) ([]Record, error) {
	owner := c.ensureFQDN(name)
	reply, err := c.queryMessage(ctx, owner, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	txt, err := exactTXTAnswer(reply, owner)
	if err != nil {
		return nil, err
	}
	records := make([]Record, 0, len(txt))
	for _, rr := range txt {
		record, err := RecordFromRR(rr)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func exactTXTAnswer(reply *dns.Msg, owner string) ([]*dns.TXT, error) {
	if !reply.Response || reply.Opcode != dns.OpcodeQuery || len(reply.Question) != 1 {
		return nil, fmt.Errorf("invalid exact TXT DNS response")
	}
	question := reply.Question[0]
	if question.Qtype != dns.TypeTXT || question.Qclass != dns.ClassINET || !strings.EqualFold(question.Name, owner) {
		return nil, fmt.Errorf("exact TXT DNS response question does not match")
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("exact TXT DNS query returned %s", dns.RcodeToString[reply.Rcode])
	}

	var txtRecords []*dns.TXT
	hasAlias := false
	unexpected := false
	for _, record := range reply.Answer {
		header := record.Header()
		atOwner := header.Class == dns.ClassINET && strings.EqualFold(header.Name, owner)
		switch rr := record.(type) {
		case *dns.CNAME:
			if atOwner {
				if hasAlias || rr.Target == "" {
					return nil, fmt.Errorf("invalid alias at exact TXT owner")
				}
				hasAlias = true
			} else {
				unexpected = true
			}
		case *dns.TXT:
			if atOwner {
				txtRecords = append(txtRecords, rr)
			} else {
				unexpected = true
			}
		case *dns.RRSIG:
			if atOwner && rr.TypeCovered == dns.TypeTXT && int(rr.Labels) != dns.CountLabel(owner) {
				return nil, fmt.Errorf("exact TXT TXT signature has a mismatched label count")
			}
		default:
			unexpected = true
		}
	}

	if hasAlias && len(txtRecords) == 0 {
		// The owner is an alias, so every target TXT belongs to a different RRset.
		return nil, nil
	}
	if hasAlias || unexpected || (reply.Rcode == dns.RcodeNameError && len(txtRecords) != 0) {
		return nil, fmt.Errorf("unexpected records in exact TXT answer")
	}
	if len(txtRecords) == 0 {
		if len(reply.Answer) != 0 {
			return nil, fmt.Errorf("exact TXT answer has no TXT or alias at the queried owner")
		}
		if reply.Rcode == dns.RcodeSuccess && isReferral(reply.Ns) {
			return nil, fmt.Errorf("exact TXT query returned a DNS referral")
		}
		return nil, nil
	}

	return txtRecords, nil
}

func isReferral(authority []dns.RR) bool {
	hasNS := false
	for _, rr := range authority {
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			return false
		case dns.TypeNS:
			hasNS = true
		}
	}
	return hasNS
}
