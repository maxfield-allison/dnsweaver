// Package route53 implements a Route 53 adapter for guarded owned-member operations.
package route53

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/smithy-go"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	providerType           = "route53"
	legacyOwnershipStorage = "legacy"
)

var (
	// ErrAtomicOwnershipRequired rejects mutation without an exact ownership claim.
	ErrAtomicOwnershipRequired = errors.New("route53 mutation requires atomic member ownership")
	// ErrMutationUncertain means Route 53 may have applied the transaction. Callers
	// must keep ownership unresolved and reconcile live state before another write.
	ErrMutationUncertain = errors.New("route53 transaction outcome is unconfirmed")
	// ErrChangeRejected means Route 53 rejected the entire batch.
	ErrChangeRejected = errors.New("route53 rejected the guarded change batch")
	// ErrInventory means the physical RRset state is incomplete or unsupported.
	ErrInventory = errors.New("route53 RRset inventory is incomplete or unsupported")
)

// API is the AWS SDK v2 client surface used by the adapter.
type API interface {
	GetHostedZone(context.Context, *sdk.GetHostedZoneInput, ...func(*sdk.Options)) (*sdk.GetHostedZoneOutput, error)
	ListResourceRecordSets(context.Context, *sdk.ListResourceRecordSetsInput, ...func(*sdk.Options)) (*sdk.ListResourceRecordSetsOutput, error)
	ChangeResourceRecordSets(context.Context, *sdk.ChangeResourceRecordSetsInput, ...func(*sdk.Options)) (*sdk.ChangeResourceRecordSetsOutput, error)
	GetChange(context.Context, *sdk.GetChangeInput, ...func(*sdk.Options)) (*sdk.GetChangeOutput, error)
}

var _ API = (*sdk.Client)(nil)
var _ provider.Provider = (*Provider)(nil)
var _ provider.Identifiable = (*Provider)(nil)
var _ provider.OwnedMemberCanonicalizer = (*Provider)(nil)
var _ provider.AtomicInsertionCapability = (*Provider)(nil)

// Provider binds guarded writes to a single explicitly chosen hosted zone and owner.
type Provider struct {
	name         string
	zoneID       string
	zone         string
	instanceID   string
	client       API
	zoneVerified atomic.Bool
}

// New constructs a legacy-TXT adapter with an injected SDK client. The
// configured DNS zone name must describe the supplied hosted zone ID. Each
// active writer must have its own stable, nonempty instance ID.
func New(name, hostedZoneID, zone, instanceID, ownershipStorage string, client API) (*Provider, error) {
	p, err := configuredProvider(name, hostedZoneID, zone, instanceID, ownershipStorage)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("route53 requires an SDK client")
	}
	if value := reflect.ValueOf(client); value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, errors.New("route53 SDK client is nil")
	}
	p.client = client
	return p, nil
}

func configuredProvider(name, hostedZoneID, zone, instanceID, ownershipStorage string) (*Provider, error) {
	if err := ValidateHostedZoneID(hostedZoneID); err != nil {
		return nil, err
	}
	zoneName, err := validatedZoneName(zone)
	if err != nil {
		return nil, err
	}
	zoneID := strings.TrimPrefix(hostedZoneID, "/hostedzone/")
	if ownershipStorage != legacyOwnershipStorage {
		return nil, fmt.Errorf("%w: route53 requires explicit legacy ownership storage", provider.ErrOwnershipState)
	}
	if name == "" || strings.TrimSpace(name) != name || !validOwner(instanceID) {
		return nil, errors.New("route53 requires a provider name and stable instance ID")
	}
	return &Provider{name: name, zoneID: zoneID, zone: wireName(zoneName), instanceID: instanceID}, nil
}

// ValidateHostedZoneID applies the same static zone ID rule as the runtime factory.
func ValidateHostedZoneID(hostedZoneID string) error {
	zoneID := strings.TrimPrefix(hostedZoneID, "/hostedzone/")
	if len(zoneID) < 2 || zoneID[0] != 'Z' || !validAWSID(zoneID, 32) {
		return errors.New("route53 requires an explicit hosted zone ID")
	}
	return nil
}

// ValidateZoneName applies the same static apex rule as the runtime factory.
func ValidateZoneName(zone string) error {
	_, err := validatedZoneName(zone)
	return err
}

func validatedZoneName(zone string) (string, error) {
	name, err := recordName(zone)
	if err != nil {
		return "", errors.New("route53 requires the DNS name of the hosted zone")
	}
	return name, nil
}

func validAWSID(id string, maxLength int) bool {
	if len(id) == 0 || len(id) > maxLength {
		return false
	}
	for i := range len(id) {
		if (id[i] < 'A' || id[i] > 'Z') && (id[i] < '0' || id[i] > '9') {
			return false
		}
	}
	return true
}

func validOwner(owner string) bool {
	if len(owner) == 0 || len(owner) > 63 || !asciiAlphanumeric(owner[0]) {
		return false
	}
	for i := 1; i < len(owner); i++ {
		b := owner[i]
		if !asciiAlphanumeric(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// Name returns the instance name.
func (p *Provider) Name() string { return p.name }

// Type returns the provider type.
func (p *Provider) Type() string { return providerType }

// Identity identifies the physical hosted zone even when its DNS name is shared.
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{Type: providerType, Endpoint: p.zoneID}
}

// Capabilities reports supported data types and TXT ownership for paired writes.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: true,
		SupportedRecordTypes: []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME},
	}
}

// CanConfirmOwnedInsertionFor reports whether the adapter can confirm an
// atomic insertion for this owner and data type.
func (p *Provider) CanConfirmOwnedInsertionFor(owner string, recordType provider.RecordType) bool {
	return validOwner(owner) && p.instanceID == owner && dataType(types.RRType(recordType))
}

// Ping checks that the client can read the explicit hosted zone.
func (p *Provider) Ping(ctx context.Context) error {
	if err := p.verifyZone(ctx); err != nil {
		return err
	}
	_, err := p.listPage(ctx, cursor{}, 1)
	return err
}

func (p *Provider) verifyZone(ctx context.Context) error {
	if p.zoneVerified.Load() {
		return nil
	}
	result, err := p.client.GetHostedZone(ctx, &sdk.GetHostedZoneInput{Id: aws.String(p.zoneID)})
	if err != nil {
		return fmt.Errorf("%w: GetHostedZone failed while verifying the configured zone", ErrInventory)
	}
	if result == nil || result.HostedZone == nil ||
		strings.TrimPrefix(aws.ToString(result.HostedZone.Id), "/hostedzone/") != p.zoneID ||
		wireName(aws.ToString(result.HostedZone.Name)) != p.zone {
		return fmt.Errorf("%w: configured DNS zone does not match the hosted zone ID", ErrInventory)
	}
	// A hosted zone ID has an immutable apex and is never shared by two zones.
	p.zoneVerified.Store(true)
	return nil
}

// Create rejects generic writes that would bypass atomic ownership.
func (p *Provider) Create(context.Context, provider.Record) error { return ErrAtomicOwnershipRequired }

// Delete rejects generic writes that would bypass atomic ownership.
func (p *Provider) Delete(context.Context, provider.Record) error { return ErrAtomicOwnershipRequired }

// Update rejects generic writes that would bypass atomic ownership.
func (p *Provider) Update(context.Context, provider.Record, provider.Record) error {
	return ErrAtomicOwnershipRequired
}

func (p *Provider) submit(ctx context.Context, changes []types.Change) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	result, err := p.client.ChangeResourceRecordSets(ctx, &sdk.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(p.zoneID),
		ChangeBatch:  &types.ChangeBatch{Changes: changes},
	}, func(options *sdk.Options) {
		// A transport error can follow a committed transaction. The SDK's normal
		// retry policy must never turn that outcome into a second submission.
		options.Retryer = aws.NopRetryer{}
		options.RetryMaxAttempts = 1
	})
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) {
			switch apiErr.ErrorCode() {
			case "InvalidChangeBatch", "InvalidInput", "PriorRequestNotComplete", "NoSuchHostedZone", "AccessDenied", "Throttling":
				return fmt.Errorf("%w (%s)", ErrChangeRejected, apiErr.ErrorCode())
			}
		}
		return fmt.Errorf("%w: submission did not yield a Route 53 acknowledgement", ErrMutationUncertain)
	}
	if result == nil || !validChangeInfo(result.ChangeInfo) {
		return fmt.Errorf("%w: invalid Route 53 acknowledgement", ErrMutationUncertain)
	}

	status, err := p.client.GetChange(ctx, &sdk.GetChangeInput{Id: aws.String(changeID(result.ChangeInfo))})
	if err != nil || status == nil || !validChangeInfo(status.ChangeInfo) ||
		changeID(status.ChangeInfo) != changeID(result.ChangeInfo) {
		return fmt.Errorf("%w: could not verify change acknowledgement", ErrMutationUncertain)
	}
	// PENDING confirms acceptance of the transaction. It does not prove DNS propagation.
	return nil
}

func changeID(info *types.ChangeInfo) string {
	return strings.TrimPrefix(aws.ToString(info.Id), "/change/")
}

func validChangeInfo(info *types.ChangeInfo) bool {
	return info != nil && validAWSID(changeID(info), 6500) &&
		(info.Status == types.ChangeStatusPending || info.Status == types.ChangeStatusInsync)
}
