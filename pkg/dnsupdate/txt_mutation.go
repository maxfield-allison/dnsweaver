package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// changeObservedTXT removes a text record as the server lists it, because the
// server can store the value in other chunks than it was sent. Removing a value
// that is already gone succeeds; replacing one does not. The caller holds the
// client lock.
func (c *Client) changeObservedTXT(ctx context.Context, old, replacement dns.RR) error {
	tcp := *c.dnsClient
	useReliableTransport(&tcp)
	observed, err := c.readInsertionRRset(ctx, &tcp, old.Header())
	if err != nil {
		return err
	}
	index, err := observedMemberIndex(old, observed)
	if err != nil {
		return err
	}
	if index < 0 && replacement == nil {
		return nil
	}
	if index < 0 {
		return fmt.Errorf("%w: no matching TXT record at %s", ErrRecordNotFound, old.Header().Name)
	}

	update := new(dns.Msg).SetUpdate(c.config.Zone)
	update.Remove([]dns.RR{dns.Copy(observed[index])})
	if replacement != nil {
		update.Used(copyRRs(observed))
		if err := c.addTXTReplacement(ctx, &tcp, update, replacement, observed, index); err != nil {
			return err
		}
	}
	if err := fitsSignedUpdate(update); err != nil {
		return err
	}
	if err := c.confirmInsertion(ctx, &tcp, update); err != nil {
		if errors.Is(err, ErrCreatePrecondition) {
			return fmt.Errorf("%w: DNS changed before the TXT update at %s", ErrDeletePrecondition, old.Header().Name)
		}
		return err
	}
	return nil
}

func (c *Client) addTXTReplacement(ctx context.Context, tcp *dns.Client, update *dns.Msg, replacement dns.RR, observed []dns.RR, index int) error {
	old := observed[index]
	header := replacement.Header()
	if header.Rrtype != dns.TypeTXT || !strings.EqualFold(header.Name, old.Header().Name) {
		destination, err := c.readLiteralRRset(ctx, tcp, header)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(destination, func(rr dns.RR) bool { return sameInsertionMember(replacement, rr) }) {
			return fmt.Errorf("%w: replacement record already exists at %s", ErrCreatePrecondition, header.Name)
		}
		if err := addInsertionPrerequisites(update, replacement, destination); err != nil {
			return err
		}
		update.Insert([]dns.RR{withObservedTTL(replacement, destination)})
		return nil
	}

	match, err := observedMemberIndex(replacement, observed)
	if err != nil {
		return err
	}
	switch {
	case match == index:
		replacement = dns.Copy(old)
		replacement.Header().Ttl = header.Ttl
	case match >= 0:
		return fmt.Errorf("%w: replacement TXT already exists at %s", ErrCreatePrecondition, header.Name)
	}
	siblings := slices.Delete(slices.Clone(observed), index, index+1)
	update.Insert([]dns.RR{withObservedTTL(replacement, siblings)})
	return nil
}
