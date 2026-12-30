package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Cloudflare applies a batch in one database transaction: if any change in it
// fails, none is made. A record and its ownership claim therefore appear
// together and disappear together, and an interruption cannot leave a record
// that dnsweaver created and no longer recognizes.

var _ provider.PairedRetargeter = (*Provider)(nil)

// EnableLegacyOwnership is called when claims are stored as per-host TXT
// records. Only that layout puts one record and its claim into one batch.
func (p *Provider) EnableLegacyOwnership() { p.legacyWrites = true }

// CanWritePairedMember reports whether a record of this type and its claim can
// go out as one batch. Compact storage keeps many claims in shared pages and
// uses the two-step write.
func (p *Provider) CanWritePairedMember(recordType provider.RecordType) bool {
	return p.legacyWrites && p.CanConfirmInsertionFor(recordType)
}

// CreatePairedMember creates the record and its claim together and reports
// whether this call created the record. When the batch is refused or its reply
// is lost, what the zone holds decides:
//
//   - both, the record with this instance's comment: the batch was applied;
//   - the claim alone: the record is added while the claim still exists;
//   - the record in any other state: it belongs to someone else.
func (p *Provider) CreatePairedMember(ctx context.Context, member, claim provider.Record) (bool, error) {
	if !p.CanWritePairedMember(member.Type) {
		return false, provider.ErrInsertionUnsupported
	}
	memberRequest, err := p.createRequest(member)
	if err != nil {
		return false, err
	}
	claimRequest, err := p.createRequest(claim)
	if err != nil {
		return false, err
	}
	claimRequest.Comment = ""
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return false, fmt.Errorf("getting zone ID: %w", err)
	}

	created, cause := p.createInBatch(ctx, zoneID, member, batchRequest{Posts: []createRecordRequest{memberRequest, claimRequest}})
	if cause != nil {
		cause = fmt.Errorf("creating %s record with its ownership claim: %w", member.Type, cause)
		pair, err := p.findPair(ctx, zoneID, member, claim)
		if err != nil {
			return false, fmt.Errorf("%w; reading the zone back also failed: %w", cause, err)
		}
		switch {
		case pair.member != nil && pair.claim != nil && pair.member.Comment == memberRequest.Comment:
			created = *pair.member
			p.logger.Info("found the record and claim a create did not confirm",
				slog.String("provider", p.name),
				slog.String("hostname", member.Hostname),
				slog.String("type", string(member.Type)),
				slog.String("reason", cause.Error()),
			)
		case pair.member != nil:
			return false, fmt.Errorf("%w: %w", provider.ErrConflict, cause)
		case pair.claim != nil:
			// The patch changes nothing. It makes the batch fail if the claim is gone.
			created, err = p.createInBatch(ctx, zoneID, member, batchRequest{
				Patches: []batchPatch{{ID: pair.claim.ID, Content: pair.claim.Content}},
				Posts:   []createRecordRequest{memberRequest},
			})
			if err != nil {
				return false, fmt.Errorf("creating the %s record missing beside its ownership claim: %w", member.Type, err)
			}
		default:
			return false, cause
		}
	}

	provider.ReportRow(ctx, member, created.ID)
	p.logger.Info("created record and ownership claim",
		slog.String("provider", p.name),
		slog.String("hostname", member.Hostname),
		slog.String("type", string(member.Type)),
		slog.String("target", member.Target),
	)
	return true, nil
}

// createInBatch sends a batch that creates member and returns its row. A reply
// that does not describe that row counts as lost.
func (p *Provider) createInBatch(ctx context.Context, zoneID string, member provider.Record, request batchRequest) (dnsRecord, error) {
	created, err := p.client.batch(ctx, zoneID, request)
	if err != nil {
		return dnsRecord{}, err
	}
	index := slices.IndexFunc(created, func(row dnsRecord) bool { return isStoredRecord(row, member) })
	if index < 0 {
		return dnsRecord{}, errors.New("the batch reply does not describe the created record")
	}
	return created[index], nil
}

// DeletePairedMember removes the record and its exact claim together. It
// refuses with provider.ErrConflict when only one of them is left, and keeps
// the record when another dnsweaver instance also claims it.
func (p *Provider) DeletePairedMember(ctx context.Context, member, claim provider.Record) error {
	if !p.CanWritePairedMember(member.Type) {
		return provider.ErrInsertionUnsupported
	}
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return fmt.Errorf("getting zone ID: %w", err)
	}
	pair, err := p.findPair(ctx, zoneID, member, claim)
	if err != nil {
		return err
	}
	if pair.member == nil && pair.claim == nil {
		return nil
	}
	if pair.member == nil || pair.claim == nil {
		return fmt.Errorf("deleting %s record: %w: the record or its ownership claim changed since it was read", member.Type, provider.ErrConflict)
	}
	if pair.unreadable {
		return fmt.Errorf("deleting %s record: %w: an ownership record at %s cannot be read, so it is unknown whether it covers the record", member.Type, provider.ErrConflict, claim.Hostname)
	}
	deletes := []batchDelete{{ID: pair.claim.ID}}
	if !pair.shared {
		deletes = append(deletes, batchDelete{ID: pair.member.ID})
	}
	if _, cause := p.client.batch(ctx, zoneID, batchRequest{Deletes: deletes}); cause != nil {
		cause = fmt.Errorf("deleting %s record with its ownership claim: %w", member.Type, cause)
		left, err := p.findPair(ctx, zoneID, member, claim)
		if err != nil {
			return fmt.Errorf("%w; reading the zone back also failed: %w", cause, err)
		}
		if left.claim != nil || (left.member != nil && !pair.shared) {
			return cause
		}
	}
	p.logger.Info("deleted ownership claim",
		slog.String("provider", p.name),
		slog.String("hostname", member.Hostname),
		slog.String("type", string(member.Type)),
		slog.String("target", member.Target),
		slog.Bool("record_kept_for_another_owner", pair.shared),
	)
	return nil
}

// CanConfirmCNAMEUpdate reports that a CNAME target change reads the exact old
// record back before it writes. Cloudflare has no conditional write, so a change
// someone makes in the moment between the two is replaced, as it is for a delete.
func (p *Provider) CanConfirmCNAMEUpdate() bool { return true }

// RetargetPairedMember changes a CNAME target in place, which keeps the note in
// its comment, and replaces its ownership claim in the same batch.
func (p *Provider) RetargetPairedMember(ctx context.Context, old, oldClaim, desired, claim provider.Record) error {
	if !p.CanWritePairedMember(desired.Type) {
		return provider.ErrInsertionUnsupported
	}
	request, err := p.createRequest(desired)
	if err != nil {
		return err
	}
	claimRequest, err := p.createRequest(claim)
	if err != nil {
		return err
	}
	claimRequest.Comment = ""
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return fmt.Errorf("getting zone ID: %w", err)
	}
	pair, err := p.findPair(ctx, zoneID, old, oldClaim)
	if err != nil {
		return err
	}
	if pair.member == nil || pair.claim == nil || pair.shared || pair.unreadable {
		return fmt.Errorf("updating %s record: %w: the record or its ownership changed since it was read", old.Type, provider.ErrConflict)
	}
	_, cause := p.client.batch(ctx, zoneID, batchRequest{
		Deletes: []batchDelete{{ID: pair.claim.ID}},
		Patches: []batchPatch{{ID: pair.member.ID, Content: request.Content, TTL: request.TTL, Proxied: &request.Proxied}},
		Posts:   []createRecordRequest{claimRequest},
	})
	if cause != nil {
		cause = fmt.Errorf("updating %s record with its ownership claim: %w", old.Type, cause)
		stored, err := p.findPair(ctx, zoneID, desired, claim)
		if err != nil {
			return fmt.Errorf("%w; reading the zone back also failed: %w", cause, err)
		}
		if stored.member == nil || stored.claim == nil {
			return cause
		}
	}
	p.logger.Info("updated record and ownership claim",
		slog.String("provider", p.name),
		slog.String("hostname", desired.Hostname),
		slog.String("type", string(desired.Type)),
		slog.String("old_target", old.Target),
		slog.String("target", desired.Target),
	)
	return nil
}

// storedPair is what the zone holds for one record and its claim.
type storedPair struct {
	member, claim *dnsRecord
	shared        bool // another owner's claim or comment also covers the record
	unreadable    bool // a damaged claim can cover the record
}

func (p *Provider) findPair(ctx context.Context, zoneID string, member, claim provider.Record) (storedPair, error) {
	var pair storedPair
	members, err := p.client.FindRecords(ctx, zoneID, string(member.Type), strings.TrimSuffix(member.Hostname, "."))
	if err != nil {
		return pair, err
	}
	recreated := false
	for i := range members {
		switch {
		case !isStoredRecord(members[i], member):
		case member.ProviderID != "" && members[i].ID != member.ProviderID:
			recreated = true
		default:
			pair.member = &members[i]
			owner, _ := commentOwner(members[i].Comment)
			pair.shared = owner != "" && owner != p.instanceID
		}
	}
	if recreated && pair.member == nil {
		return pair, fmt.Errorf("%w: %s record %s was created again since it was read", provider.ErrConflict, member.Type, member.Hostname)
	}
	claims, err := p.client.FindRecords(ctx, zoneID, string(claim.Type), strings.TrimSuffix(claim.Hostname, "."))
	if err != nil {
		return pair, err
	}
	holdsMember := dnsupdate.ClaimsHoldingMember(member, claim)
	for i := range claims {
		content, err := listedTXTContent(claims[i].Name, claims[i].Content)
		if err != nil {
			return pair, err
		}
		switch {
		case content == claim.Target:
			pair.claim = &claims[i]
		case damagedClaim(content):
			pair.unreadable = true
		case holdsMember(content):
			pair.shared = true
		}
	}
	return pair, nil
}

// damagedClaim reports whether content is an ownership record that names neither
// one record nor, as the old format does, a whole hostname.
func damagedClaim(content string) bool {
	_, owner, member, _ := provider.ParseMemberOwnershipValue(content)
	return provider.IsDnsweaverOwned(content) && member == nil && !provider.MatchesLegacyOwnership(content, owner)
}

// batchRequest lists changes Cloudflare makes together, in this order.
type batchRequest struct {
	Deletes []batchDelete         `json:"deletes,omitempty"`
	Patches []batchPatch          `json:"patches,omitempty"`
	Posts   []createRecordRequest `json:"posts,omitempty"`
}

type batchDelete struct {
	ID string `json:"id"`
}

type batchPatch struct {
	ID      string `json:"id"`
	Content string `json:"content,omitempty"`
	Comment string `json:"comment,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
	Proxied *bool  `json:"proxied,omitempty"`
}

// batch applies every change or none. An error does not say which happened when
// the reply was lost, so callers read the zone back.
//
// It returns the records the batch created.
func (c *Client) batch(ctx context.Context, zoneID string, request batchRequest) ([]dnsRecord, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}
	path := fmt.Sprintf("/zones/%s/dns_records/batch", zoneID)
	resp, err := c.doRequest(ctx, http.MethodPost, path, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	var result struct {
		Deletes []dnsRecord `json:"deletes"`
		Posts   []dnsRecord `json:"posts"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return nil, fmt.Errorf("parsing batch response: %w", err)
	}
	if len(result.Deletes) != len(request.Deletes) || len(result.Posts) != len(request.Posts) {
		return nil, errors.New("the batch reply does not list every requested change")
	}
	return result.Posts, nil
}
