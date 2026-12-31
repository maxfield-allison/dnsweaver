package webhook

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Pointer fields distinguish missing values from valid empty and zero values.
type inventoryMember struct {
	Hostname string              `json:"hostname"`
	Type     provider.RecordType `json:"type"`
	Value    *string             `json:"value"`
	TTL      *int                `json:"ttl"`
	ID       string              `json:"id"`
	SRV      *inventorySRV       `json:"srv"`
}

type inventorySRV struct {
	Priority *uint16 `json:"priority"`
	Weight   *uint16 `json:"weight"`
	Port     *uint16 `json:"port"`
}

func decodeInventory(body []byte) ([]RecordResponse, error) {
	var members []inventoryMember
	if err := json.Unmarshal(body, &members); err != nil {
		return nil, err
	}
	if members == nil {
		return nil, fmt.Errorf("expected a record array, received null")
	}

	supported := supportedRecordTypes()
	records := make([]RecordResponse, 0, len(members))
	for index, member := range members {
		record, err := member.record(supported)
		if err != nil {
			return nil, fmt.Errorf("record at index %d: %w", index, err)
		}
		records = append(records, record)
	}
	return records, nil
}

func (m inventoryMember) record(supported []provider.RecordType) (RecordResponse, error) {
	if strings.TrimSpace(m.Hostname) == "" {
		return RecordResponse{}, fmt.Errorf("hostname is required")
	}
	if !slices.Contains(supported, m.Type) {
		return RecordResponse{}, fmt.Errorf("type is missing or unsupported")
	}
	if m.Value == nil {
		return RecordResponse{}, fmt.Errorf("value is required")
	}
	if m.Type != provider.RecordTypeTXT && strings.TrimSpace(*m.Value) == "" {
		return RecordResponse{}, fmt.Errorf("value must be nonempty for this type")
	}
	record := RecordResponse{Hostname: m.Hostname, Type: string(m.Type), Value: *m.Value, ID: m.ID, ttlUnknown: m.TTL == nil}
	if m.TTL != nil {
		if *m.TTL < 0 {
			return RecordResponse{}, fmt.Errorf("ttl must be nonnegative")
		}
		record.TTL = *m.TTL
	}
	if m.Type == provider.RecordTypeSRV {
		if m.SRV == nil || m.SRV.Priority == nil || m.SRV.Weight == nil || m.SRV.Port == nil {
			return RecordResponse{}, fmt.Errorf("srv requires priority, weight, and port")
		}
		record.SRV = &SRVData{Priority: *m.SRV.Priority, Weight: *m.SRV.Weight, Port: *m.SRV.Port}
	}
	return record, nil
}
