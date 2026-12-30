package route53

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	pageSize     = 300
	maxPages     = 1000
	maxRecordTTL = 1<<31 - 1
)

type cursor struct {
	name, identifier string
	rrType           types.RRType
}

func (p *Provider) listPage(ctx context.Context, start cursor, size int32) (*sdk.ListResourceRecordSetsOutput, error) {
	input := &sdk.ListResourceRecordSetsInput{HostedZoneId: aws.String(p.zoneID), MaxItems: aws.Int32(size), StartRecordType: start.rrType}
	if start.name != "" {
		input.StartRecordName = aws.String(start.name)
	}
	if start.identifier != "" {
		input.StartRecordIdentifier = aws.String(start.identifier)
	}
	page, err := p.client.ListResourceRecordSets(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("%w: listing Route 53 resource record sets: %w", ErrInventory, err)
	}
	if page == nil || page.MaxItems == nil || *page.MaxItems != size ||
		page.ResourceRecordSets == nil || len(page.ResourceRecordSets) > int(size) {
		return nil, fmt.Errorf("%w: invalid Route 53 list response", ErrInventory)
	}
	return page, nil
}

func listedKey(set types.ResourceRecordSet) (cursor, error) {
	key := cursor{aws.ToString(set.Name), aws.ToString(set.SetIdentifier), set.Type}
	if !validWireKey(key) || (set.SetIdentifier != nil && key.identifier == "") {
		return cursor{}, fmt.Errorf("%w: invalid RRset key", ErrInventory)
	}
	return key, nil
}

func nextPage(page *sdk.ListResourceRecordSetsOutput) (cursor, error) {
	key := cursor{aws.ToString(page.NextRecordName), aws.ToString(page.NextRecordIdentifier), page.NextRecordType}
	if !page.IsTruncated {
		if page.NextRecordName != nil || page.NextRecordIdentifier != nil || key.rrType != "" {
			return cursor{}, fmt.Errorf("%w: unexpected Route 53 continuation", ErrInventory)
		}
		return cursor{}, nil
	}
	if len(page.ResourceRecordSets) == 0 || !validWireKey(key) ||
		(page.NextRecordIdentifier != nil && key.identifier == "") {
		return cursor{}, fmt.Errorf("%w: invalid Route 53 continuation", ErrInventory)
	}
	last, err := listedKey(page.ResourceRecordSets[len(page.ResourceRecordSets)-1])
	if err != nil {
		return cursor{}, err
	}
	if compareNames(key.name, last.name) < 0 || (sameWireName(key.name, last.name) &&
		key.rrType == last.rrType && (key.identifier == "" || key.identifier == last.identifier)) {
		return cursor{}, fmt.Errorf("%w: Route 53 continuation does not advance", ErrInventory)
	}
	return key, nil
}

func validWireKey(key cursor) bool {
	name := strings.TrimSuffix(key.name, ".")
	if name == "" || len(key.name) > 1024 || len(key.identifier) > 128 || !knownType(key.rrType) {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validWireLabel(label) {
			return false
		}
	}
	return true
}

func validWireLabel(label string) bool {
	length := 0
	for i := 0; i < len(label); i++ {
		switch b := label[i]; {
		case b == '\\':
			if i+3 >= len(label) || label[i+1] < '0' || label[i+1] > '3' || !octal(label[i+2]) || !octal(label[i+3]) {
				return false
			}
			i += 3
		case b <= ' ' || b >= 0x7f:
			return false
		}
		length++
	}
	return length > 0 && length <= 63
}

func knownType(rrType types.RRType) bool {
	return slices.Contains(rrType.Values(), rrType)
}

func wireName(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

func sameWireName(a, b string) bool { return wireName(a) == wireName(b) }

func compareNames(a, b string) int { return strings.Compare(nameOrderKey(a), nameOrderKey(b)) }

func nameOrderKey(name string) string {
	labels := strings.Split(wireName(name), ".")
	slices.Reverse(labels)
	for i, label := range labels {
		labels[i] = labelOrderKey(label)
	}
	return strings.Join(labels, ".") + "."
}

// Route 53 can print a byte such as '*' as an octal escape in a record name.
// Cursor ordering uses the DNS label bytes, not the printed backslash.
func labelOrderKey(label string) string {
	if !strings.ContainsRune(label, '\\') {
		return label
	}
	var key strings.Builder
	for i := 0; i < len(label); i++ {
		b := label[i]
		if b == '\\' {
			if decoded, end, err := txtEscape(label, i); err == nil {
				b, i = decoded, end
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
			}
		}
		key.WriteByte(b)
	}
	return key.String()
}

func (key cursor) normalized() cursor {
	key.name = wireName(key.name)
	return key
}

// scan reads complete pages, or the complete run of RRsets for one requested
// name. A cursor is inclusive. If its first row disappears or changes between
// pages, the caller must treat the result as uncertain. This is still not a
// snapshot across pages. Mutations must check their physical preimages in AWS.
func (p *Provider) scan(ctx context.Context, name string, visit func(types.ResourceRecordSet) error) error {
	start := cursor{name: name}
	seen := make(map[cursor]bool)
	for range maxPages {
		page, err := p.listPage(ctx, start, pageSize)
		if err != nil {
			return err
		}
		previousName := start.name
		for i, set := range page.ResourceRecordSets {
			key, keyErr := listedKey(set)
			if keyErr != nil {
				return keyErr
			}
			if !p.containsName(key.name) {
				return fmt.Errorf("%w: Route 53 inventory contains a name outside the hosted zone", ErrInventory)
			}
			if (i == 0 && start.rrType != "" && start.normalized() != key.normalized()) ||
				(previousName != "" && compareNames(key.name, previousName) < 0) || seen[key.normalized()] {
				return fmt.Errorf("%w: inconsistent Route 53 page", ErrInventory)
			}
			previousName = key.name
			seen[key.normalized()] = true
			if name == "" || sameWireName(name, key.name) {
				if visitErr := visit(set); visitErr != nil {
					return visitErr
				}
			}
		}
		if len(page.ResourceRecordSets) == 0 && start.rrType != "" {
			return fmt.Errorf("%w: Route 53 continuation returned no records", ErrInventory)
		}
		next, err := nextPage(page)
		if err != nil {
			return err
		}
		if next.name != "" && !p.containsName(next.name) {
			return fmt.Errorf("%w: Route 53 continuation points outside the hosted zone", ErrInventory)
		}
		if next.name == "" || (name != "" && !sameWireName(name, next.name)) {
			return nil
		}
		if seen[next.normalized()] {
			return fmt.Errorf("%w: Route 53 continuation repeated", ErrInventory)
		}
		start = next
	}
	return fmt.Errorf("%w: too many Route 53 pages", ErrInventory)
}

// List reports simple managed data and per-member ownership TXT. It fails
// closed on ambiguous managed rows. Unrelated TXT, wildcard names and policy
// data are outside this inventory. Exact mutation reads still see raw RRsets.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	var records []provider.Record
	if err := p.walkLegacyInventory(ctx, func(record provider.Record) {
		records = append(records, record)
	}); err != nil {
		return nil, err
	}
	return records, nil
}

// walkLegacyInventory observes all pages before a legacy write. Route 53 can
// guard the exact data and claim RRsets, but cannot atomically assert that no
// other names in the zone changed. The zone must exclude concurrent compact
// ownership writers through its operational write boundary.
func (p *Provider) walkLegacyInventory(ctx context.Context, emit func(provider.Record)) error {
	if err := p.verifyZone(ctx); err != nil {
		return err
	}
	return p.scan(ctx, "", func(raw types.ResourceRecordSet) error {
		name := wireName(aws.ToString(raw.Name))
		if provider.IsOwnershipStateRecord(name) {
			return fmt.Errorf("%w: compact ownership is unsupported", provider.ErrOwnershipState)
		}
		ownership := raw.Type == types.RRTypeTxt && provider.IsOwnershipRecord(name)
		if !ownership && !isLegacyDataSet(raw, name) {
			return nil
		}
		set, err := decodeSet(raw)
		if err != nil {
			return err
		}
		for _, value := range set.values {
			if ownership && isCompactOwnershipValue(value) {
				return fmt.Errorf("%w: compact ownership is unsupported", provider.ErrOwnershipState)
			}
			if ownership && provider.IsDnsweaverOwned(value) {
				if _, err := parseClaim(value); err != nil {
					return err
				}
			}
			if emit != nil {
				emit(provider.Record{Hostname: name, Type: provider.RecordType(raw.Type), Target: value, TTL: int(*raw.TTL)})
			}
		}
		return nil
	})
}

func isLegacyDataSet(raw types.ResourceRecordSet, name string) bool {
	if !dataType(raw.Type) || hasPolicy(raw) {
		return false
	}
	// Route 53 can list names outside the provider's managed syntax, such as wildcards.
	_, err := recordName(name)
	return err == nil
}

func (p *Provider) containsName(name string) bool {
	name = wireName(name)
	return name == p.zone || strings.HasSuffix(name, "."+p.zone)
}

func (p *Provider) exactSet(ctx context.Context, name string, rrType types.RRType) (*recordSet, error) {
	return p.exactSetExcept(ctx, name, rrType, "")
}

// except is another type scheduled for a guarded removal in the same batch.
func (p *Provider) exactSetExcept(ctx context.Context, name string, rrType, except types.RRType) (*recordSet, error) {
	var found *recordSet
	err := p.scan(ctx, name, func(raw types.ResourceRecordSet) error {
		if raw.Type != rrType {
			if raw.Type != except && (rrType == types.RRTypeCname || raw.Type == types.RRTypeCname) {
				return fmt.Errorf("%w: CNAME conflicts with another type at the same name", ErrInventory)
			}
			return nil
		}
		if found != nil {
			return fmt.Errorf("%w: more than one RRset has the requested name and type", ErrInventory)
		}
		var err error
		found, err = decodeSet(raw)
		return err
	})
	return found, err
}
