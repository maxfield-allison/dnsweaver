package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// dnsweaver can keep ownership in one of two places (OWNERSHIP_MARKER):
//
//   - txt, the default: a TXT claim beside each record. The record's comment
//     only says which instance created it, and grants nothing.
//   - comment: the record's own comment. No TXT record is written, which
//     halves what dnsweaver uses of the zone's record quota.
//
// The two comments differ, so a record always says by itself which rule covers
// it. A comment written under txt never turns into ownership when the setting
// changes; MoveOwnershipProof moves the proof instead.
const (
	OwnershipMarkerTXT     = "txt"
	OwnershipMarkerComment = "comment"
)

// The longest instance ID has 63 characters, so either mark stays under the 100
// characters every Cloudflare plan accepts in a comment.
const (
	createdMark = "dnsweaver-created=v1"
	ownerMark   = "dnsweaver-owner=v1"
)

var markPattern = regexp.MustCompile(`(?:^|\s)(dnsweaver-(?:created|owner)=v1) instance=(\S+)`)

func commentMark(kind, instanceID string) string {
	if instanceID == "" {
		instanceID = ownedfile.DefaultOwner
	}
	return kind + " instance=" + instanceID
}

// commentOwner returns the instance a comment names as the record's owner. A
// comment that names two is nobody's: ok is false and owner is not empty.
func commentOwner(comment string) (owner string, ok bool) {
	for _, mark := range markPattern.FindAllStringSubmatch(comment, -1) {
		if mark[1] != ownerMark {
			continue
		}
		if owner != "" && owner != mark[2] {
			return owner + " and " + mark[2], false
		}
		owner = mark[2]
	}
	return owner, owner != ""
}

// withMark replaces dnsweaver's part of a comment and keeps what a person wrote.
func withMark(comment, mark string) string {
	note := strings.TrimSpace(markPattern.ReplaceAllString(comment, ""))
	return strings.TrimSpace(note + " " + mark)
}

// ParseOwnershipMarker reads an OWNERSHIP_MARKER value. Empty means txt.
func ParseOwnershipMarker(value string) (string, error) {
	switch marker := strings.ToLower(strings.TrimSpace(value)); marker {
	case "":
		return OwnershipMarkerTXT, nil
	case OwnershipMarkerTXT, OwnershipMarkerComment:
		return marker, nil
	default:
		return "", errors.New("OWNERSHIP_MARKER must be txt or comment")
	}
}

func (p *Provider) ownsRow(row dnsRecord) bool {
	owner, ok := commentOwner(row.Comment)
	return ok && owner == p.instanceID
}

// ListOwnedMembers returns the records whose comment names this instance as the
// owner. Under txt the claims answer that question and the list is empty.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	if !p.ownsByComment {
		return nil, nil
	}
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting zone ID: %w", err)
	}
	rows, err := p.client.ListRecords(ctx, zoneID, "")
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	// Another writer can publish compact claims at any time, so every listing
	// is checked, not only the one that moved the proof.
	if err := p.refuseCompactClaims(ctx, rows); err != nil {
		return nil, err
	}
	return p.readMarks(rows)
}

// readMarks returns the records a complete listing shows with this instance's
// owner mark. It also notes each record that carried the mark in an earlier
// listing and no longer does: someone took it back. A mark that was never
// listed, such as one whose write failed, releases nothing. A record that left
// the zone is forgotten.
func (p *Provider) readMarks(rows []dnsRecord) ([]provider.Record, error) {
	p.marksMu.Lock()
	defer p.marksMu.Unlock()
	var owned []provider.Record
	marked, released := memberSet{}, memberSet{}
	for _, row := range rows {
		if !p.isDataRow(row) {
			continue
		}
		record, err := listedRecord(row)
		if err != nil {
			return nil, err
		}
		switch {
		case p.ownsRow(row):
			owned = append(owned, record)
			marked.add(record)
		case p.released.has(record):
			released.add(record)
		case p.marked.has(record):
			released.add(record)
			p.logger.Info("record released: its comment no longer names this instance as the owner",
				slog.String("provider", p.name),
				slog.String("hostname", record.Hostname),
				slog.String("type", string(record.Type)),
				slog.String("target", record.Target),
			)
		}
	}
	p.marked, p.released = marked, released
	return owned, nil
}

// ReleasedMember reports whether this process listed the record with its owner
// mark and then without it. Nothing may then write the mark back, change the
// record or remove it.
func (p *Provider) ReleasedMember(record provider.Record) bool {
	p.marksMu.Lock()
	defer p.marksMu.Unlock()
	return p.released.has(record)
}

// releaseIfMarked releases a record that the last listing showed with the owner
// mark. The caller has just read it without one.
func (p *Provider) releaseIfMarked(record provider.Record) bool {
	p.marksMu.Lock()
	defer p.marksMu.Unlock()
	if !p.marked.has(record) {
		return false
	}
	p.released.add(record)
	return true
}

// memberSet holds records by hostname. A record that was deleted and created
// again has another ID and is another record.
type memberSet map[string][]provider.Record

func (s memberSet) add(record provider.Record) {
	host := strings.ToLower(strings.TrimSuffix(record.Hostname, "."))
	s[host] = append(s[host], record)
}

func (s memberSet) has(record provider.Record) bool {
	host := strings.ToLower(strings.TrimSuffix(record.Hostname, "."))
	return slices.ContainsFunc(s[host], func(member provider.Record) bool {
		return provider.SameRecordMember(member, record) &&
			(member.ProviderID == "" || record.ProviderID == "" || member.ProviderID == record.ProviderID)
	})
}

func (p *Provider) isDataRow(row dnsRecord) bool {
	return p.Capabilities().SupportsRecordType(provider.RecordType(row.Type)) &&
		!provider.IsOwnershipRecord(row.Name) && !provider.IsOwnershipStateRecord(row.Name)
}

// AdoptOwnedMember writes this instance's owner mark into the comment of a
// record the caller may manage. It keeps any note already there, and refuses a
// record whose comment names another owner.
func (p *Provider) AdoptOwnedMember(ctx context.Context, record provider.Record) error {
	if !p.ownsByComment {
		return nil
	}
	if p.ReleasedMember(record) {
		return fmt.Errorf("%w: %s record %s was released when its owner mark was removed from the comment", provider.ErrConflict, record.Type, record.Hostname)
	}
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return fmt.Errorf("getting zone ID: %w", err)
	}
	row, err := p.storedRow(ctx, zoneID, record)
	if err != nil || row == nil || p.ownsRow(*row) {
		return err
	}
	if p.releaseIfMarked(record) {
		return fmt.Errorf("%w: the owner mark was removed from the comment on %s record %s since it was read", provider.ErrConflict, record.Type, record.Hostname)
	}
	if owner, _ := commentOwner(row.Comment); owner != "" {
		return fmt.Errorf("%w: the comment on %s record %s names %s as its owner", provider.ErrConflict, record.Type, record.Hostname, owner)
	}
	comment := withMark(row.Comment, commentMark(ownerMark, p.instanceID))
	if _, err := p.client.batch(ctx, zoneID, batchRequest{Patches: []batchPatch{{ID: row.ID, Comment: comment}}}); err != nil {
		return fmt.Errorf("writing the owner mark into the comment on %s record %s: %w", record.Type, record.Hostname, err)
	}
	return nil
}

// storedRow reads one member back. It returns nil when the zone no longer holds
// it, and provider.ErrConflict when the row the record was listed as now holds
// something else.
func (p *Provider) storedRow(ctx context.Context, zoneID string, record provider.Record) (*dnsRecord, error) {
	rows, err := p.client.FindRecords(ctx, zoneID, string(record.Type), strings.TrimSuffix(record.Hostname, "."))
	if err != nil {
		return nil, err
	}
	for i := range rows {
		switch same := isStoredRecord(rows[i], record); {
		case same && (record.ProviderID == "" || rows[i].ID == record.ProviderID):
			return &rows[i], nil
		case !same && record.ProviderID != "" && rows[i].ID == record.ProviderID:
			return nil, fmt.Errorf("%w: %s record %s changed since it was read", provider.ErrConflict, record.Type, record.Hostname)
		}
	}
	return nil, nil
}

// movesPerBatch keeps a batch of moves under the 200 records the Free plan
// accepts: a move removes at most a few claims and changes one record.
const movesPerBatch = 50

// maxMoveBatches bounds the requests one reconciliation spends on moving proof.
const maxMoveBatches = 200

// proofMove is one record's change from one kind of proof to the other.
type proofMove struct {
	name   string
	claims []string // values of the TXT claims it removes
	change batchRequest
}

// MoveOwnershipProof moves this instance's proof to the place OWNERSHIP_MARKER
// names. Each record's TXT claim and comment change in one batch, so the record
// is never without an owner and never has two kinds of proof.
func (p *Provider) MoveOwnershipProof(ctx context.Context, hold func(claim string) bool, apply bool) (provider.OwnershipProofMove, error) {
	var result provider.OwnershipProofMove
	if p.proofSettled.Load() {
		return result, nil
	}
	zoneID, err := p.ZoneID(ctx)
	if err != nil {
		return result, fmt.Errorf("getting zone ID: %w", err)
	}
	rows, err := p.client.ListRecords(ctx, zoneID, "")
	if err != nil {
		return result, fmt.Errorf("listing ownership proof: %w", err)
	}
	plan := p.planMoveToTXT
	if p.ownsByComment {
		plan = p.planMoveToComment
	}
	moves, waiting, err := plan(ctx, rows)
	if err != nil {
		return result, err
	}
	if len(moves) == 0 {
		// Only a restart changes the setting, so nothing new can need moving.
		p.proofSettled.Store(waiting == 0)
		return result, nil
	}
	result.Pending = len(moves)
	for _, move := range moves {
		for _, claim := range move.claims {
			result.Blocked = result.Blocked || (hold != nil && hold(claim))
		}
	}
	if !apply || result.Blocked {
		return result, nil
	}
	budget := maxMoveBatches
	result.Pending = 0
	for start := 0; start < len(moves); start += movesPerBatch {
		result.Pending += p.applyMoves(ctx, zoneID, moves[start:min(start+movesPerBatch, len(moves))], &budget)
	}
	p.logger.Info("moved ownership proof",
		slog.String("provider", p.name),
		slog.String("to", p.markerName()),
		slog.Int("moved", len(moves)-result.Pending),
		slog.Int("remaining", result.Pending),
	)
	return result, nil
}

func (p *Provider) markerName() string {
	if p.ownsByComment {
		return OwnershipMarkerComment
	}
	return OwnershipMarkerTXT
}

// applyMoves makes the moves in one batch, and halves the batch when Cloudflare
// refuses it, so one record it will not change does not hold back the others.
// It returns how many moves were not confirmed. Those keep the proof they had.
func (p *Provider) applyMoves(ctx context.Context, zoneID string, moves []proofMove, budget *int) int {
	if len(moves) == 0 {
		return 0
	}
	if *budget == 0 || ctx.Err() != nil {
		return len(moves)
	}
	*budget--
	var request batchRequest
	for _, move := range moves {
		request.Deletes = append(request.Deletes, move.change.Deletes...)
		request.Patches = append(request.Patches, move.change.Patches...)
		request.Posts = append(request.Posts, move.change.Posts...)
	}
	_, err := p.client.batch(ctx, zoneID, request)
	if err == nil {
		return 0
	}
	if len(moves) == 1 {
		p.logger.Warn("could not move a record's ownership proof; it keeps the proof it has",
			slog.String("provider", p.name),
			slog.String("hostname", moves[0].name),
			slog.String("to", p.markerName()),
			slog.String("error", err.Error()),
		)
		return 1
	}
	half := len(moves) / 2
	return p.applyMoves(ctx, zoneID, moves[:half], budget) + p.applyMoves(ctx, zoneID, moves[half:], budget)
}

// storedClaim is one TXT claim that names an exact record.
type storedClaim struct {
	id, value, owner string
	member           provider.Record
}

// storedClaims returns the exact claims by hostname. Claims for a whole hostname,
// which early 3.x releases wrote, stay with the reconciler: it replaces them
// once it has seen every record they cover.
func storedClaims(rows []dnsRecord) (map[string][]storedClaim, error) {
	claims := make(map[string][]storedClaim)
	for _, row := range rows {
		if row.Type != string(provider.RecordTypeTXT) || !provider.IsOwnershipRecord(row.Name) {
			continue
		}
		value, err := listedTXTContent(row.Name, row.Content)
		if err != nil {
			return nil, err
		}
		owned, owner, member, _ := provider.ParseMemberOwnershipValue(value)
		if !owned || member == nil {
			continue
		}
		member.Hostname = provider.ExtractHostnameFromOwnership(row.Name)
		host := strings.ToLower(member.Hostname)
		claims[host] = append(claims[host], storedClaim{row.ID, value, owner, *member})
	}
	return claims, nil
}

// planMoveToComment turns each of this instance's claims into the owner mark on
// its record. A claim whose record is gone is removed. A record another
// instance also claims, or whose comment names another owner, keeps its claim
// and is counted as waiting: a comment holds one owner.
func (p *Provider) planMoveToComment(ctx context.Context, rows []dnsRecord) (moves []proofMove, waiting int, err error) {
	err = p.refuseCompactClaims(ctx, rows)
	if err != nil {
		return nil, 0, err
	}
	claims, err := storedClaims(rows)
	if err != nil {
		return nil, 0, err
	}
	data := make(map[string][]dnsRecord)
	for _, row := range rows {
		if p.isDataRow(row) {
			host := strings.ToLower(row.Name)
			data[host] = append(data[host], row)
		}
	}
	planned := make(map[string]int) // record ID to its index in moves
	for _, row := range rows {      // rows keep the plan's order stable
		if !provider.IsOwnershipRecord(row.Name) {
			continue
		}
		host := strings.ToLower(provider.ExtractHostnameFromOwnership(row.Name))
		for _, claim := range claims[host] {
			if claim.id != row.ID || claim.owner != p.instanceID {
				continue
			}
			move := proofMove{name: claim.member.Hostname, claims: []string{claim.value}}
			move.change.Deletes = []batchDelete{{ID: claim.id}}
			target := rowFor(data[host], claim.member)
			switch {
			case target == nil || p.ownsRow(*target):
			case claimedByAnother(claims[host], claim):
				waiting++
				continue
			default:
				if owner, _ := commentOwner(target.Comment); owner != "" {
					waiting++
					p.logger.Warn("a record's comment names another owner; keeping this instance's TXT claim",
						slog.String("provider", p.name), slog.String("hostname", target.Name), slog.String("owner", owner))
					continue
				}
				if i, ok := planned[target.ID]; ok {
					moves[i].claims = append(moves[i].claims, claim.value)
					moves[i].change.Deletes = append(moves[i].change.Deletes, batchDelete{ID: claim.id})
					continue
				}
				planned[target.ID] = len(moves)
				move.change.Patches = []batchPatch{{ID: target.ID, Comment: withMark(target.Comment, commentMark(ownerMark, p.instanceID))}}
			}
			moves = append(moves, move)
		}
	}
	return moves, waiting, nil
}

// planMoveToTXT writes a claim for each record whose comment names this
// instance as the owner, and turns the comment into the one that grants nothing.
func (p *Provider) planMoveToTXT(ctx context.Context, rows []dnsRecord) (moves []proofMove, waiting int, err error) {
	claims, err := storedClaims(rows)
	if err != nil {
		return nil, 0, err
	}
	for _, row := range rows {
		if !p.isDataRow(row) || !p.ownsRow(row) {
			continue
		}
		if !p.legacyWrites {
			return nil, 0, errors.New("records in this zone are owned by their comments; to leave that mode, first run with OWNERSHIP_MARKER=txt and DNSWEAVER_OWNERSHIP_STORAGE=legacy")
		}
		member, err := listedRecord(row)
		if err != nil {
			return nil, 0, err
		}
		move := proofMove{name: row.Name}
		move.change.Patches = []batchPatch{{ID: row.ID, Comment: withMark(row.Comment, commentMark(createdMark, p.instanceID))}}
		claimed := false
		for _, claim := range claims[strings.ToLower(row.Name)] {
			claimed = claimed || claim.owner == p.instanceID && provider.SameRecordMember(claim.member, member)
		}
		if !claimed {
			request, err := p.createRequest(provider.MemberOwnershipRecord(row.Name, p.ttl, p.instanceID, member, nil))
			if err != nil {
				return nil, 0, err
			}
			request.Comment = ""
			move.change.Posts = []createRecordRequest{request}
		}
		moves = append(moves, move)
	}
	// With nothing to move, compact claims are the configured storage's own.
	if len(moves) > 0 {
		if err := p.refuseCompactClaims(ctx, rows); err != nil {
			return nil, 0, err
		}
	}
	return moves, 0, nil
}

func rowFor(rows []dnsRecord, member provider.Record) *dnsRecord {
	for i := range rows {
		if record, err := listedRecord(rows[i]); err == nil && provider.SameRecordMember(record, member) {
			return &rows[i]
		}
	}
	return nil
}

func claimedByAnother(claims []storedClaim, own storedClaim) bool {
	for _, claim := range claims {
		if claim.owner != own.owner && provider.SameRecordMember(claim.member, own.member) {
			return true
		}
	}
	return false
}

// refuseCompactClaims stops the comment mode, and the move out of it, in a zone
// where compact pages still hold claims. Neither reads them, so either could
// give away or remove a record another instance owns.
func (p *Provider) refuseCompactClaims(ctx context.Context, rows []dnsRecord) error {
	var state []provider.Record
	for _, row := range rows {
		if row.Type != string(provider.RecordTypeTXT) || !provider.IsOwnershipStateRecord(row.Name) {
			continue
		}
		record, err := listedRecord(row)
		if err != nil {
			return err
		}
		state = append(state, record)
	}
	if len(state) == 0 {
		return nil
	}
	zone, err := p.OwnershipZone(ctx)
	if err != nil {
		return fmt.Errorf("reading compact ownership: %w", err)
	}
	claims, err := provider.ExpandOwnershipState(zone, state)
	if err != nil {
		return fmt.Errorf("reading compact ownership: %w", err)
	}
	if len(claims) != 0 {
		return fmt.Errorf("compact ownership pages in this zone still hold %d claims, which comment ownership cannot account for; first run every writer with OWNERSHIP_MARKER=txt and DNSWEAVER_OWNERSHIP_STORAGE=legacy", len(claims))
	}
	return nil
}

var (
	_ provider.OwnedMemberLister   = (*Provider)(nil)
	_ provider.OwnedMemberAdopter  = (*Provider)(nil)
	_ provider.OwnershipProofMover = (*Provider)(nil)
)
