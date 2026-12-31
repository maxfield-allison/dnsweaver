package dnsupdate

import (
	"context"
	"errors"
	"fmt"

	"github.com/miekg/dns"
)

// ReadPhysicalTXT proves the observed TXT and absent CNAME RRsets at the
// exact owner using a prerequisite-only UPDATE. Wildcard-expanded positives
// cannot pass its value-dependent prerequisite.
func (c *Client) ReadPhysicalTXT(ctx context.Context, name string) ([]dns.RR, error) {
	name = dns.Fqdn(name)
	observed, err := c.ReadOwnershipInventoryTXT(ctx, name)
	if err != nil {
		return nil, err
	}
	update, err := c.physicalTXTPrerequisites(name, observed)
	if err != nil {
		return nil, err
	}
	if sendErr := c.sendPhysicalTXTUpdate(ctx, update); sendErr != nil {
		// A wildcard can synthesize the just-deleted value. Reject a failed
		// positive proof unless the server independently confirms both literal
		// TXT and CNAME RRsets absent. A stale, still-present member fails both.
		if len(observed) != 0 && errors.Is(sendErr, ErrCreatePrecondition) {
			absent, absentErr := c.physicalTXTPrerequisites(name, nil)
			if absentErr == nil {
				absentErr = c.sendPhysicalTXTUpdate(ctx, absent)
			}
			if absentErr == nil {
				return nil, nil
			}
			sendErr = errors.Join(sendErr, fmt.Errorf("checking literal absence: %w", absentErr))
		}
		return nil, fmt.Errorf("proving physical TXT at %s: %w", name, sendErr)
	}
	return observed, nil
}

// DeletePhysicalTXT deletes exactly one observed wire member and then proves
// its logical text absent. Different wire rows with the same text are ambiguous.
func (c *Client) DeletePhysicalTXT(ctx context.Context, name, value string) error {
	name = dns.Fqdn(name)
	observed, err := c.ReadPhysicalTXT(ctx, name)
	if err != nil {
		return err
	}
	var member dns.RR
	for _, rr := range observed {
		if text, ok := claimText(rr); ok && text == value {
			if member != nil {
				return fmt.Errorf("multiple physical TXT members have the requested ownership value")
			}
			member = rr
		}
	}
	if member == nil {
		return nil
	}
	update, err := c.physicalTXTPrerequisites(name, observed)
	if err != nil {
		return err
	}
	update.Remove([]dns.RR{dns.Copy(member)})
	if sendErr := c.sendPhysicalTXTUpdate(ctx, update); sendErr != nil {
		return sendErr
	}
	remaining, err := c.ReadPhysicalTXT(ctx, name)
	if err != nil {
		return fmt.Errorf("verifying physical TXT deletion: %w", err)
	}
	for _, rr := range remaining {
		if text, ok := claimText(rr); ok && text == value {
			return fmt.Errorf("deleted ownership value is still present at %s", name)
		}
	}
	return nil
}

func (c *Client) physicalTXTPrerequisites(name string, observed []dns.RR) (*dns.Msg, error) {
	set := ObservedRRset{Name: name, Type: dns.TypeTXT, Records: observed}
	zone := dns.Fqdn(c.config.Zone)
	if !validReplacementRRset(zone, set) {
		return nil, fmt.Errorf("invalid physical TXT RRset at %s", name)
	}
	update := new(dns.Msg).SetUpdate(zone)
	addReplacementPrerequisite(update, set)
	addReplacementPrerequisite(update, ObservedRRset{Name: name, Type: dns.TypeCNAME})
	return update, nil
}

func (c *Client) sendPhysicalTXTUpdate(ctx context.Context, update *dns.Msg) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	if tcp.Net == transportUDP {
		tcp.Net = transportTCP
	}
	return c.confirmInsertion(ctx, &tcp, update)
}
