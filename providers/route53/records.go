package route53

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const maxTXTStringBytes = 255

type recordSet struct {
	// The DELETE preimage must retain the API's exact values, spelling and TTL.
	raw    types.ResourceRecordSet
	values []string
}

func supportedType(rrType types.RRType) bool {
	return dataType(rrType) || rrType == types.RRTypeTxt
}

func dataType(rrType types.RRType) bool {
	return rrType == types.RRTypeA || rrType == types.RRTypeAaaa || rrType == types.RRTypeCname
}

func hasPolicy(raw types.ResourceRecordSet) bool {
	return raw.AliasTarget != nil || raw.AZAffinity != nil || raw.CidrRoutingConfig != nil || raw.Failover != "" ||
		raw.GeoLocation != nil || raw.GeoProximityLocation != nil || raw.HealthCheckId != nil ||
		aws.ToBool(raw.MultiValueAnswer) || raw.Region != "" || raw.SetIdentifier != nil ||
		raw.TrafficPolicyInstanceId != nil || raw.Weight != nil
}

func decodeSet(raw types.ResourceRecordSet) (*recordSet, error) {
	if hasPolicy(raw) {
		return nil, fmt.Errorf("%w: alias, health check and policy RRsets are unsupported", ErrInventory)
	}
	if _, err := recordName(aws.ToString(raw.Name)); err != nil {
		return nil, fmt.Errorf("%w: malformed or unsupported RRset name", ErrInventory)
	}
	if raw.TTL == nil || *raw.TTL < 0 || *raw.TTL > maxRecordTTL || len(raw.ResourceRecords) == 0 ||
		(raw.Type == types.RRTypeCname && len(raw.ResourceRecords) != 1) {
		return nil, fmt.Errorf("%w: malformed simple RRset", ErrInventory)
	}
	values := make([]string, 0, len(raw.ResourceRecords))
	seen := make(map[string]bool, len(raw.ResourceRecords))
	for _, member := range raw.ResourceRecords {
		if member.Value == nil {
			return nil, fmt.Errorf("%w: missing resource record value", ErrInventory)
		}
		value, err := decodeValue(raw.Type, *member.Value)
		if err != nil || seen[value] {
			return nil, fmt.Errorf("%w: malformed or ambiguous resource record value", ErrInventory)
		}
		seen[value] = true
		values = append(values, value)
	}
	return &recordSet{raw: raw, values: values}, nil
}

func recordName(name string) (string, error) {
	if strings.TrimSuffix(name, ".") == "" || len(strings.TrimSuffix(name, ".")) > 253 {
		return "", errors.New("invalid DNS name length")
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		for i := range len(label) {
			if !nameByte(label[i]) {
				return "", errors.New("unsupported DNS label character")
			}
		}
	}
	return wireName(name) + ".", nil
}

func nameByte(b byte) bool {
	return b == '-' || b == '_' || asciiAlphanumeric(b)
}

func asciiAlphanumeric(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func decodeValue(rrType types.RRType, value string) (string, error) {
	switch rrType {
	case types.RRTypeA, types.RRTypeAaaa:
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" || address.Is4In6() || (rrType == types.RRTypeA) != address.Is4() {
			return "", errors.New("invalid IP address for RRset type")
		}
		return address.String(), nil
	case types.RRTypeCname:
		name, err := recordName(value)
		return strings.TrimSuffix(name, "."), err
	case types.RRTypeTxt:
		return decodeTXT(value)
	default:
		return "", errors.New("unsupported RRset type")
	}
}

// TXT accepts one physical character-string. Distinct layouts with multiple
// strings can concatenate to the same ownership text and remain unsupported.
func decodeTXT(value string) (string, error) {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", errors.New("TXT value must be double quoted")
	}
	value = value[1 : len(value)-1]
	var decoded strings.Builder
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch b {
		case '"':
			return "", errors.New("multiple TXT strings or unescaped quote")
		case '\\':
			var err error
			b, i, err = txtEscape(value, i)
			if err != nil {
				return "", err
			}
		default:
			if b < ' ' || b >= 0x7f {
				return "", errors.New("TXT bytes outside printable ASCII require an octal escape")
			}
		}
		decoded.WriteByte(b)
		if decoded.Len() > maxTXTStringBytes {
			return "", errors.New("TXT string exceeds 255 bytes")
		}
	}
	return decoded.String(), nil
}

func octal(b byte) bool { return b >= '0' && b <= '7' }

func txtEscape(value string, i int) (byte, int, error) {
	if i+1 < len(value) && (value[i+1] == '\\' || value[i+1] == '"') {
		return value[i+1], i + 1, nil
	}
	if i+3 < len(value) && value[i+1] >= '0' && value[i+1] <= '3' && octal(value[i+2]) && octal(value[i+3]) {
		return (value[i+1]-'0')<<6 | (value[i+2]-'0')<<3 | (value[i+3] - '0'), i + 3, nil
	}
	return 0, i, errors.New("unsupported TXT escape")
}

func encodeTXT(value string) (string, error) {
	if len(value) > maxTXTStringBytes {
		return "", errors.New("chunked TXT claims are unsupported")
	}
	var encoded strings.Builder
	encoded.WriteByte('"')
	for i := range len(value) {
		switch b := value[i]; {
		case b == '"' || b == '\\':
			encoded.WriteByte('\\')
			encoded.WriteByte(b)
		case b <= ' ' || b >= 0x7f:
			encoded.WriteByte('\\')
			encoded.WriteByte('0' + (b >> 6))
			encoded.WriteByte('0' + ((b >> 3) & 7))
			encoded.WriteByte('0' + (b & 7))
		default:
			encoded.WriteByte(b)
		}
	}
	encoded.WriteByte('"')
	return encoded.String(), nil
}

type changeMember struct {
	name        string
	rrType      types.RRType
	value, wire string
	ttl         int64
}

func newChangeMember(r provider.Record) (changeMember, error) {
	rrType := types.RRType(r.Type)
	if !supportedType(rrType) || r.TTL < 0 || r.TTL > maxRecordTTL || r.SRV != nil || r.HTTPS != nil || r.MX != nil {
		return changeMember{}, errors.New("route53 record has an unsupported type, TTL or fields")
	}
	name, err := recordName(r.Hostname)
	if err != nil {
		return changeMember{}, fmt.Errorf("route53 record name: %w", err)
	}
	member := changeMember{name: name, rrType: rrType, ttl: int64(r.TTL)}
	switch rrType {
	case types.RRTypeTxt:
		member.value = r.Target
		member.wire, err = encodeTXT(r.Target)
	case types.RRTypeCname:
		member.value, err = decodeValue(rrType, r.Target)
		member.wire = member.value + "."
		if member.wire == name {
			return changeMember{}, errors.New("route53 CNAME cannot target its own name")
		}
	default:
		member.value, err = decodeValue(rrType, r.Target)
		member.wire = member.value
	}
	if err != nil {
		return changeMember{}, fmt.Errorf("route53 record target: %w", err)
	}
	return member, nil
}

func (set *recordSet) index(value string) int {
	if set == nil {
		return -1
	}
	return slices.Index(set.values, value)
}

func insertChanges(set *recordSet, member changeMember) []types.Change {
	newSet := types.ResourceRecordSet{Name: aws.String(member.name), Type: member.rrType, TTL: aws.Int64(member.ttl)}
	if set != nil {
		newSet = set.raw
		newSet.ResourceRecords = slices.Clone(set.raw.ResourceRecords)
	}
	newSet.ResourceRecords = append(newSet.ResourceRecords, types.ResourceRecord{Value: aws.String(member.wire)})
	if set == nil {
		return []types.Change{{Action: types.ChangeActionCreate, ResourceRecordSet: &newSet}}
	}
	return replaceSet(set, newSet)
}

func removeChanges(set *recordSet, index int) []types.Change {
	newSet := set.raw
	newSet.ResourceRecords = slices.Delete(slices.Clone(set.raw.ResourceRecords), index, index+1)
	return replaceSet(set, newSet)
}

func replaceMemberValue(set *recordSet, index int, wire string) []types.Change {
	newSet := set.raw
	newSet.ResourceRecords = slices.Clone(set.raw.ResourceRecords)
	newSet.ResourceRecords[index] = types.ResourceRecord{Value: aws.String(wire)}
	return replaceSet(set, newSet)
}

func replaceSet(set *recordSet, replacement types.ResourceRecordSet) []types.Change {
	changes := []types.Change{{Action: types.ChangeActionDelete, ResourceRecordSet: &set.raw}}
	if len(replacement.ResourceRecords) != 0 {
		changes = append(changes, types.Change{Action: types.ChangeActionCreate, ResourceRecordSet: &replacement})
	}
	return changes
}
