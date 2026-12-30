package route53

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// CreateOwnedMember conditionally inserts a new member and its exact owner
// marker in the same guarded Route 53 batch. The supplied marker must already
// use the canonical target. An existing pair yields no new insertion receipt.
func (p *Provider) CreateOwnedMember(ctx context.Context, record, marker provider.Record) (bool, error) {
	member, claim, err := p.validateProspectivePair(record, marker)
	if err != nil {
		return false, err
	}
	state, err := p.readOwnedState(ctx, member, claim)
	if err != nil {
		return false, err
	}
	if state.dataIndex >= 0 && state.claimIndex >= 0 {
		return false, nil
	}
	if state.dataIndex >= 0 || state.claimIndex >= 0 {
		return false, fmt.Errorf("%w: data and claim must both be absent before insertion", provider.ErrOwnershipState)
	}
	if state.member.rrType == types.RRTypeCname && state.dataSet != nil {
		return false, fmt.Errorf("%w: an existing CNAME has a different target", provider.ErrOwnershipState)
	}
	changes := append(insertChanges(state.dataSet, state.member), insertChanges(state.claimSet, state.claim)...)
	if err := p.submit(ctx, changes); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteOwnedMember withdraws only an exact, unambiguous owned pair. The batch
// guards both physical RRsets and their siblings. A preexisting marker with
// noncanonical target spelling must be passed as observed in inventory.
func (p *Provider) DeleteOwnedMember(ctx context.Context, record, marker provider.Record) error {
	member, claim, err := p.validatePair(record, marker)
	if err != nil {
		return err
	}
	state, err := p.readOwnedState(ctx, member, claim)
	if err != nil {
		return err
	}
	if state.dataIndex < 0 && state.claimIndex < 0 {
		return nil
	}
	if state.dataIndex < 0 || state.claimIndex < 0 {
		return fmt.Errorf("%w: data and exact claim must both be present before withdrawal", provider.ErrOwnershipState)
	}
	changes := append(removeChanges(state.dataSet, state.dataIndex), removeChanges(state.claimSet, state.claimIndex)...)
	return p.submit(ctx, changes)
}

type ownedState struct {
	member, claim         changeMember
	dataSet, claimSet     *recordSet
	dataIndex, claimIndex int
}

func (p *Provider) readOwnedState(ctx context.Context, member, claim changeMember) (ownedState, error) {
	if err := p.walkLegacyInventory(ctx, nil); err != nil {
		return ownedState{}, err
	}
	dataSet, err := p.exactSet(ctx, member.name, member.rrType)
	if err != nil {
		return ownedState{}, err
	}
	claimSet, err := p.exactSet(ctx, claim.name, claim.rrType)
	if err != nil {
		return ownedState{}, err
	}
	claimIndex, err := findClaim(claimSet, claim, member, "")
	if err != nil {
		return ownedState{}, err
	}
	return ownedState{
		member: member, claim: claim, dataSet: dataSet, claimSet: claimSet,
		dataIndex: dataSet.index(member.value), claimIndex: claimIndex,
	}, nil
}

func (p *Provider) validatePair(record, marker provider.Record) (changeMember, changeMember, error) {
	member, err := newChangeMember(record)
	if err != nil {
		return changeMember{}, changeMember{}, err
	}
	name := wireName(member.name)
	if !dataType(member.rrType) || provider.IsOwnershipRecord(name) || provider.IsOwnershipStateRecord(name) ||
		!p.containsName(name) {
		return changeMember{}, changeMember{}, fmt.Errorf("%w: expected a supported data record within the configured zone", provider.ErrOwnershipState)
	}
	// Source metadata can accompany a desired member. Only the separately
	// validated marker carries ownership metadata onto the wire.
	claim, err := newChangeMember(marker)
	if err != nil {
		return changeMember{}, changeMember{}, err
	}
	if claim.rrType != types.RRTypeTxt || claim.name != provider.OwnershipRecordName(member.name) || len(marker.Metadata) != 0 {
		return changeMember{}, changeMember{}, fmt.Errorf("%w: claim must be TXT at the member's ownership name", provider.ErrOwnershipState)
	}
	proof, err := parseClaim(claim.value)
	if err != nil || proof.owner != p.instanceID || proof.member.rrType != member.rrType || proof.member.value != member.value {
		return changeMember{}, changeMember{}, fmt.Errorf("%w: claim requires the configured owner and exact logical member", provider.ErrOwnershipState)
	}
	return member, claim, nil
}

// CanonicalizeOwnedMember supplies the stable target spelling for a newly
// constructed claim. It leaves observations of persisted claims untouched.
func (p *Provider) CanonicalizeOwnedMember(record provider.Record) (provider.Record, error) {
	if !dataType(types.RRType(record.Type)) {
		return provider.Record{}, fmt.Errorf("%w: route53 ownership requires a supported data record", provider.ErrOwnershipState)
	}
	member, err := newChangeMember(record)
	if err != nil {
		return provider.Record{}, err
	}
	record.Target = member.value
	return record, nil
}

// ValidateProspectiveOwnedMember applies the same local pair checks as creation
// and replacement without contacting Route 53.
func (p *Provider) ValidateProspectiveOwnedMember(record, marker provider.Record) error {
	_, _, err := p.validateProspectivePair(record, marker)
	return err
}

func (p *Provider) validateProspectivePair(record, marker provider.Record) (changeMember, changeMember, error) {
	member, claim, err := p.validatePair(record, marker)
	if err != nil {
		return changeMember{}, changeMember{}, err
	}
	proof, err := parseClaim(claim.value)
	if err != nil {
		return changeMember{}, changeMember{}, err
	}
	canonical := provider.Record{Type: provider.RecordType(member.rrType), Target: member.value}
	if claim.value != provider.MakeMemberOwnershipValue(proof.owner, canonical, proof.metadata) {
		return changeMember{}, changeMember{}, fmt.Errorf("%w: prospective claim must use the canonical record target", provider.ErrOwnershipState)
	}
	return member, claim, nil
}

const (
	dockerScopeKey = "docker-scope"
	dockerIDsKey   = "docker-ids"
	noDockerScope  = "none"
)

type claimProof struct {
	owner    string
	member   changeMember
	metadata map[string]string
}

func parseClaim(value string) (claimProof, error) {
	owned, owner, record, metadata := provider.ParseMemberOwnershipValue(value)
	if _, emptyKey := metadata[""]; emptyKey {
		return claimProof{}, fmt.Errorf("%w: empty ownership metadata key", provider.ErrOwnershipState)
	}
	if !owned || !validOwner(owner) || record == nil || !dataType(types.RRType(record.Type)) ||
		value != provider.MakeMemberOwnershipValue(owner, *record, metadata) || !validDockerProof(metadata) {
		return claimProof{}, fmt.Errorf("%w: legacy or ambiguous ownership marker", provider.ErrOwnershipState)
	}
	rrType := types.RRType(record.Type)
	member, err := decodeValue(rrType, record.Target)
	if err != nil {
		return claimProof{}, fmt.Errorf("%w: malformed ownership target", provider.ErrOwnershipState)
	}
	return claimProof{owner: owner, member: changeMember{rrType: rrType, value: member}, metadata: metadata}, nil
}

// Validate the persisted Docker proof shape. Only reconciliation can verify
// that the proof corresponds to the current discovery inventory.
func validDockerProof(metadata map[string]string) bool {
	scope, scoped := metadata[dockerScopeKey]
	ids, hasIDs := metadata[dockerIDsKey]
	if !scoped || scope == noDockerScope {
		return !hasIDs
	}
	digest := strings.TrimPrefix(strings.TrimPrefix(scope, "legacy-"), "v1-")
	if (!strings.HasPrefix(scope, "v1-") && !strings.HasPrefix(scope, "legacy-v1-")) || !lowerHex(digest, 32) || !hasIDs {
		return false
	}
	if ids == "many" {
		return true
	}
	parts := strings.Split(ids, ".")
	if len(parts) > 3 {
		return false
	}
	for i, id := range parts {
		if !lowerHex(id, 16) || i > 0 && parts[i-1] >= id {
			return false
		}
	}
	return true
}

func lowerHex(value string, length int) bool {
	if len(value) != length || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func findClaim(set *recordSet, expected, member changeMember, removed string) (int, error) {
	if set == nil {
		return -1, nil
	}
	index := -1
	for i, value := range set.values {
		if isCompactOwnershipValue(value) {
			return -1, fmt.Errorf("%w: compact ownership is unsupported", provider.ErrOwnershipState)
		}
		if !provider.IsDnsweaverOwned(value) || (removed != "" && value == removed) {
			continue
		}
		proof, err := parseClaim(value)
		if err != nil {
			return -1, err
		}
		if exactMember(proof.member, member) {
			if value != expected.value {
				return -1, fmt.Errorf("%w: another or changed claim exists for the member", provider.ErrOwnershipState)
			}
			index = i
			continue
		}
		if proof.member.rrType == types.RRTypeCname || member.rrType == types.RRTypeCname {
			return -1, fmt.Errorf("%w: a conflicting CNAME claim exists at the member name", provider.ErrOwnershipState)
		}
	}
	return index, nil
}

func isCompactOwnershipValue(value string) bool {
	return strings.HasPrefix(value, "dnsweaver-state=") || strings.HasPrefix(value, "dnsweaver-page=")
}

func exactMember(a, b changeMember) bool { return a.rrType == b.rrType && a.value == b.value }

// ReplaceOwnedMember replaces an exact owned member and its marker at one name
// in one guarded transaction. If the member is unchanged, only its contributor
// IDs in the verified Docker scope may change.
func (p *Provider) ReplaceOwnedMember(ctx context.Context, record, marker, desiredRecord, desiredMarker provider.Record) error {
	member, claim, err := p.validateProspectivePair(desiredRecord, desiredMarker)
	if err != nil {
		return err
	}
	currentMember, currentClaim, err := p.validatePair(record, marker)
	if err != nil {
		return err
	}
	state, err := p.readOwnedState(ctx, currentMember, currentClaim)
	if err != nil {
		return err
	}
	if state.dataIndex < 0 || state.claimIndex < 0 || state.member.name != member.name {
		return fmt.Errorf("%w: replacement requires the exact owned pair and the same DNS name", provider.ErrOwnershipState)
	}
	if scopeErr := validateReplacementScope(state, member, claim); scopeErr != nil {
		return scopeErr
	}
	if exactMember(state.member, member) && state.claim.value == claim.value {
		return nil
	}
	index, err := findClaim(state.claimSet, claim, member, state.claim.value)
	if err != nil {
		return err
	}
	if index >= 0 {
		return fmt.Errorf("%w: replacement already has a claim", provider.ErrOwnershipState)
	}
	changes, err := p.replacementChanges(ctx, state, member)
	if err != nil {
		return err
	}
	changes = append(changes, replaceMemberValue(state.claimSet, state.claimIndex, claim.wire)...)
	return p.submit(ctx, changes)
}

func validateReplacementScope(state ownedState, member, claim changeMember) error {
	before, err := parseClaim(state.claim.value)
	if err != nil {
		return err
	}
	after, err := parseClaim(claim.value)
	if err != nil {
		return err
	}
	scope := before.metadata[dockerScopeKey]
	if scope != after.metadata[dockerScopeKey] {
		return fmt.Errorf("%w: replacement cannot change Docker discovery scope", provider.ErrOwnershipState)
	}
	if !exactMember(state.member, member) || state.claim.value == claim.value {
		return nil
	}
	if scope == "" || scope == noDockerScope || !maps.Equal(withoutDockerIDs(before.metadata), withoutDockerIDs(after.metadata)) {
		return fmt.Errorf("%w: claim-only replacement may update only Docker contributor IDs", provider.ErrOwnershipState)
	}
	return nil
}

func withoutDockerIDs(metadata map[string]string) map[string]string {
	filtered := maps.Clone(metadata)
	delete(filtered, dockerIDsKey)
	return filtered
}

func (p *Provider) replacementChanges(ctx context.Context, state ownedState, member changeMember) ([]types.Change, error) {
	if exactMember(state.member, member) {
		// Recreate precisely what was read to guard the data while the claim changes.
		return replaceSet(state.dataSet, state.dataSet.raw), nil
	}
	if state.member.rrType == member.rrType {
		if state.dataSet.index(member.value) >= 0 {
			return nil, fmt.Errorf("%w: replacement data already exists", provider.ErrOwnershipState)
		}
		return replaceMemberValue(state.dataSet, state.dataIndex, member.wire), nil
	}
	if member.rrType == types.RRTypeCname && len(state.dataSet.values) != 1 {
		return nil, fmt.Errorf("%w: cannot replace a data member with a CNAME while siblings remain", provider.ErrOwnershipState)
	}
	newSet, err := p.exactSetExcept(ctx, member.name, member.rrType, state.member.rrType)
	if err != nil {
		return nil, err
	}
	if newSet.index(member.value) >= 0 || (member.rrType == types.RRTypeCname && newSet != nil) {
		return nil, fmt.Errorf("%w: replacement data already exists or conflicts with a CNAME", provider.ErrOwnershipState)
	}
	return append(removeChanges(state.dataSet, state.dataIndex), insertChanges(newSet, member)...), nil
}
