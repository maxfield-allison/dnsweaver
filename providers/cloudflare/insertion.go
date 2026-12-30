package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Cloudflare's create never changes an existing record. It refuses an identical
// one with error 81058, so a create that returns a record ID proves that this
// call wrote the record.
//
// The reply can be lost after Cloudflare has stored the record. dnsweaver
// therefore writes its instance ID into the record's comment in the same
// request, and looks for that comment when it cannot trust the reply.
//
// By default the comment answers only that one question. The TXT claim stays the
// authority for every later change, as in 3.x, so editing or clearing a comment
// in the Cloudflare dashboard does not change ownership. Where one batch can
// write the record together with its claim, dnsweaver does that instead (see
// paired.go). OWNERSHIP_MARKER=comment makes the comment the authority (see
// comment.go).

// CanConfirmInsertionFor reports whether a create of this type reports whether
// it inserted the record. It is the same endpoint and reply for every type.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	return p.Capabilities().SupportsRecordType(recordType)
}

// InsertionProvenanceFor names the proof Cloudflare offers: the create itself
// inserts or refuses, and an owner mark in the comment proves the record later.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	switch {
	case !p.CanConfirmInsertionFor(recordType):
		return provider.ProvenanceNone
	case p.ownsByComment:
		return provider.ProvenanceRow
	default:
		return provider.ProvenanceConditional
	}
}

// CreateWithOutcome creates a data record and reports whether this call
// inserted it. An existing record returns provider.ErrConflict and is not
// touched, whoever wrote it.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if provider.IsOwnershipRecord(record.Hostname) || provider.IsOwnershipStateRecord(record.Hostname) {
		return false, fmt.Errorf("confirmed insertion requires a DNS data record")
	}
	request, err := p.createRequest(record)
	if err != nil {
		return false, err
	}
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return false, fmt.Errorf("getting zone ID: %w", err)
	}

	stored, err := p.client.createMarkedRecord(ctx, zoneID, request)
	if errors.Is(err, provider.ErrConflict) || errors.Is(err, provider.ErrTypeConflict) {
		return false, fmt.Errorf("creating %s record: %w", record.Type, err)
	}
	if err == nil && !isStoredRecord(stored, record) {
		err = errors.New("the reply did not describe the requested record")
	}
	if err != nil {
		stored, err = p.recoverCreate(ctx, zoneID, request, record, err)
		if err != nil {
			return false, err
		}
	}

	provider.ReportRow(ctx, record, stored.ID)
	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
		slog.Int("ttl", stored.TTL),
		slog.Bool("proxied", stored.Proxied),
	)
	return true, nil
}

// recoverCreate looks for the record after a create whose reply cannot be
// trusted. Only a record with this instance's comment counts as created.
func (p *Provider) recoverCreate(ctx context.Context, zoneID string, request createRecordRequest, record provider.Record, cause error) (dnsRecord, error) {
	name := strings.TrimSuffix(record.Hostname, ".")
	rows, err := p.client.FindRecords(ctx, zoneID, string(record.Type), name)
	if err != nil {
		return dnsRecord{}, fmt.Errorf("creating %s record: %w; the record may exist without an ownership claim, because reading it back failed: %w",
			record.Type, cause, err)
	}
	for _, row := range rows {
		if row.Comment == request.Comment && isStoredRecord(row, record) {
			p.logger.Info("found the record a create did not confirm",
				slog.String("provider", p.name),
				slog.String("hostname", record.Hostname),
				slog.String("type", string(record.Type)),
				slog.String("reason", cause.Error()),
			)
			return row, nil
		}
	}
	return dnsRecord{}, fmt.Errorf("creating %s record: %w", record.Type, cause)
}

// isStoredRecord reports whether row is record as Cloudflare stored it. TTL and
// proxy state are left out because Cloudflare may store other values.
func isStoredRecord(row dnsRecord, record provider.Record) bool {
	return row.ID != "" && cloudflareRecordMatches(row, record)
}

// createRequest builds the create body for a data record, with the owner
// comment. SRV and MX carry structured data beyond the target.
func (p *Provider) createRequest(record provider.Record) (createRecordRequest, error) {
	ttl := record.TTL
	if ttl <= 0 {
		ttl = p.ttl
	}
	proxied := p.resolveProxied(record)
	// Cloudflare uses TTL=1 for "automatic" (when proxied)
	if proxied && ttl < 60 {
		ttl = 1
	}
	request := createRecordRequest{
		Type:    string(record.Type),
		Name:    record.Hostname,
		Content: apiContent(record),
		TTL:     ttl,
		Proxied: proxied,
		Comment: p.comment,
	}
	switch record.Type {
	case provider.RecordTypeSRV:
		if record.SRV == nil {
			return createRecordRequest{}, fmt.Errorf("creating SRV record: SRV data is required")
		}
		request.Content = ""
		request.Data = &srvRecordData{
			Priority: record.SRV.Priority,
			Weight:   record.SRV.Weight,
			Port:     record.SRV.Port,
			Target:   record.Target,
		}
	case provider.RecordTypeMX:
		if record.MX == nil {
			return createRecordRequest{}, fmt.Errorf("creating MX record: MX data is required")
		}
		request.Priority = &record.MX.Preference
	default:
		// Every other type is content-only.
	}
	return request, nil
}

// createMarkedRecord creates a record and returns it as Cloudflare stored it.
func (c *Client) createMarkedRecord(ctx context.Context, zoneID string, request createRecordRequest) (dnsRecord, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return dnsRecord{}, fmt.Errorf("marshaling request: %w", err)
	}
	path := fmt.Sprintf("/zones/%s/dns_records", zoneID)
	resp, err := c.doRequest(ctx, http.MethodPost, path, strings.NewReader(string(body)))
	if err != nil {
		return dnsRecord{}, err
	}
	var stored dnsRecord
	if err := json.Unmarshal(resp.Result, &stored); err != nil {
		return dnsRecord{}, fmt.Errorf("parsing created record response: %w", err)
	}
	return stored, nil
}
