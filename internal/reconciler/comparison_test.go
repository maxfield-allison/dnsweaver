package reconciler

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestCompareRecordSets_Empty(t *testing.T) {
	diff := CompareRecordSets(nil, nil)

	if diff.HasChanges() {
		t.Error("expected no changes for empty sets")
	}
	if len(diff.ToCreate) != 0 {
		t.Errorf("expected 0 ToCreate, got %d", len(diff.ToCreate))
	}
	if len(diff.ToUpdate) != 0 {
		t.Errorf("expected 0 ToUpdate, got %d", len(diff.ToUpdate))
	}
	if len(diff.ToDelete) != 0 {
		t.Errorf("expected 0 ToDelete, got %d", len(diff.ToDelete))
	}
	if len(diff.Unchanged) != 0 {
		t.Errorf("expected 0 Unchanged, got %d", len(diff.Unchanged))
	}
}

func TestCompareRecordSets_AllNew(t *testing.T) {
	desired := []provider.Record{
		{Hostname: "app1.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
		{Hostname: "app2.example.com", Type: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300},
	}

	diff := CompareRecordSets(nil, desired)

	if !diff.HasChanges() {
		t.Error("expected changes")
	}
	if len(diff.ToCreate) != 2 {
		t.Errorf("expected 2 ToCreate, got %d", len(diff.ToCreate))
	}
	if len(diff.ToDelete) != 0 {
		t.Errorf("expected 0 ToDelete, got %d", len(diff.ToDelete))
	}
	if diff.TotalChanges() != 2 {
		t.Errorf("expected 2 total changes, got %d", diff.TotalChanges())
	}
}

func TestCompareRecordSets_AllDelete(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "app1.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
		{Hostname: "app2.example.com", Type: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300},
	}

	diff := CompareRecordSets(existing, nil)

	if !diff.HasChanges() {
		t.Error("expected changes")
	}
	if len(diff.ToCreate) != 0 {
		t.Errorf("expected 0 ToCreate, got %d", len(diff.ToCreate))
	}
	if len(diff.ToDelete) != 2 {
		t.Errorf("expected 2 ToDelete, got %d", len(diff.ToDelete))
	}
}

func TestCompareRecordSets_AllUnchanged(t *testing.T) {
	records := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
	}

	diff := CompareRecordSets(records, records)

	if diff.HasChanges() {
		t.Error("expected no changes")
	}
	if len(diff.Unchanged) != 1 {
		t.Errorf("expected 1 Unchanged, got %d", len(diff.Unchanged))
	}
}

func TestCompareRecordSets_TTLChange(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
	}
	desired := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 600},
	}

	diff := CompareRecordSets(existing, desired)

	if !diff.HasChanges() {
		t.Error("expected changes for TTL difference")
	}
	if len(diff.ToUpdate) != 1 {
		t.Errorf("expected 1 ToUpdate, got %d", len(diff.ToUpdate))
	}
	if diff.ToUpdate[0].Existing.TTL != 300 {
		t.Error("expected existing TTL to be 300")
	}
	if diff.ToUpdate[0].Desired.TTL != 600 {
		t.Error("expected desired TTL to be 600")
	}
}

func TestCompareRecordSets_TargetChange(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
	}
	desired := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300},
	}

	diff := CompareRecordSets(existing, desired)

	if !diff.HasChanges() {
		t.Error("expected changes for target difference")
	}
	// Target change means old is deleted, new is created
	if len(diff.ToCreate) != 1 {
		t.Errorf("expected 1 ToCreate (new target), got %d", len(diff.ToCreate))
	}
	if len(diff.ToDelete) != 1 {
		t.Errorf("expected 1 ToDelete (old target), got %d", len(diff.ToDelete))
	}
}

func TestCompareRecordSets_MixedOperations(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "keep.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
		{Hostname: "delete.example.com", Type: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300},
		{Hostname: "update.example.com", Type: provider.RecordTypeA, Target: "10.0.0.3", TTL: 300},
	}
	desired := []provider.Record{
		{Hostname: "keep.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
		{Hostname: "create.example.com", Type: provider.RecordTypeA, Target: "10.0.0.4", TTL: 300},
		{Hostname: "update.example.com", Type: provider.RecordTypeA, Target: "10.0.0.3", TTL: 600}, // TTL changed
	}

	diff := CompareRecordSets(existing, desired)

	if !diff.HasChanges() {
		t.Error("expected changes")
	}
	if len(diff.Unchanged) != 1 {
		t.Errorf("expected 1 Unchanged, got %d", len(diff.Unchanged))
	}
	if len(diff.ToCreate) != 1 {
		t.Errorf("expected 1 ToCreate, got %d", len(diff.ToCreate))
	}
	if len(diff.ToDelete) != 1 {
		t.Errorf("expected 1 ToDelete, got %d", len(diff.ToDelete))
	}
	if len(diff.ToUpdate) != 1 {
		t.Errorf("expected 1 ToUpdate, got %d", len(diff.ToUpdate))
	}
}

func TestCompareRecordSets_CaseInsensitive(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "APP.EXAMPLE.COM", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
	}
	desired := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
	}

	diff := CompareRecordSets(existing, desired)

	// Should match case-insensitively
	if diff.HasChanges() {
		t.Error("expected no changes - hostnames should match case-insensitively")
	}
	if len(diff.Unchanged) != 1 {
		t.Errorf("expected 1 Unchanged, got %d", len(diff.Unchanged))
	}
}

func TestCompareRecordSets_SRVRecords(t *testing.T) {
	existing := []provider.Record{
		{
			Hostname: "_http._tcp.example.com",
			Type:     provider.RecordTypeSRV,
			Target:   "server.example.com",
			TTL:      300,
			SRV:      &provider.SRVData{Priority: 10, Weight: 5, Port: 80},
		},
	}
	desired := []provider.Record{
		{
			Hostname: "_http._tcp.example.com",
			Type:     provider.RecordTypeSRV,
			Target:   "server.example.com",
			TTL:      300,
			SRV:      &provider.SRVData{Priority: 10, Weight: 5, Port: 80},
		},
	}

	diff := CompareRecordSets(existing, desired)

	if diff.HasChanges() {
		t.Error("expected no changes for identical SRV records")
	}
}

func TestCompareRecordSets_SRVPriorityChange(t *testing.T) {
	existing := []provider.Record{
		{
			Hostname: "_http._tcp.example.com",
			Type:     provider.RecordTypeSRV,
			Target:   "server.example.com",
			TTL:      300,
			SRV:      &provider.SRVData{Priority: 10, Weight: 5, Port: 80},
		},
	}
	desired := []provider.Record{
		{
			Hostname: "_http._tcp.example.com",
			Type:     provider.RecordTypeSRV,
			Target:   "server.example.com",
			TTL:      300,
			SRV:      &provider.SRVData{Priority: 20, Weight: 5, Port: 80}, // Priority changed
		},
	}

	diff := CompareRecordSets(existing, desired)

	if !diff.HasChanges() {
		t.Error("expected changes for SRV priority difference")
	}
	// Different priority = different record key, so create new + delete old
	if len(diff.ToCreate) != 1 {
		t.Errorf("expected 1 ToCreate, got %d", len(diff.ToCreate))
	}
	if len(diff.ToDelete) != 1 {
		t.Errorf("expected 1 ToDelete, got %d", len(diff.ToDelete))
	}
}

func TestRecordNeedsUpdate_MXPreference(t *testing.T) {
	mxRecord := func(preference uint16, ttl int) provider.Record {
		return provider.Record{
			Hostname: "example.com",
			Type:     provider.RecordTypeMX,
			Target:   "mail.protonmail.ch",
			TTL:      ttl,
			MX:       &provider.MXData{Preference: preference},
		}
	}

	tests := []struct {
		name     string
		existing provider.Record
		desired  provider.Record
		want     bool
	}{
		{
			name:     "identical MX records need no update",
			existing: mxRecord(10, 3600),
			desired:  mxRecord(10, 3600),
			want:     false,
		},
		{
			name:     "changed preference needs an update",
			existing: mxRecord(10, 3600),
			desired:  mxRecord(20, 3600),
			want:     true,
		},
		{
			name:     "changed TTL needs an update",
			existing: mxRecord(10, 3600),
			desired:  mxRecord(10, 300),
			want:     true,
		},
		{
			name:     "missing MX data on one side needs an update",
			existing: provider.Record{Hostname: "example.com", Type: provider.RecordTypeMX, Target: "mail.protonmail.ch", TTL: 3600},
			desired:  mxRecord(10, 3600),
			want:     true,
		},
		{
			name:     "NS records compare on the generic fields only",
			existing: provider.Record{Hostname: "sub.example.com", Type: provider.RecordTypeNS, Target: "ns1.example.net", TTL: 3600},
			desired:  provider.Record{Hostname: "sub.example.com", Type: provider.RecordTypeNS, Target: "ns1.example.net", TTL: 3600},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := recordNeedsUpdate(tt.existing, tt.desired, nil); got != tt.want {
				t.Errorf("recordNeedsUpdate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCompareRecordSets_MXPreferenceChange(t *testing.T) {
	existing := []provider.Record{{
		Hostname: "example.com",
		Type:     provider.RecordTypeMX,
		Target:   "mail.protonmail.ch",
		TTL:      3600,
		MX:       &provider.MXData{Preference: 10},
	}}
	desired := []provider.Record{{
		Hostname: "example.com",
		Type:     provider.RecordTypeMX,
		Target:   "mail.protonmail.ch",
		TTL:      3600,
		MX:       &provider.MXData{Preference: 20},
	}}

	diff := CompareRecordSets(existing, desired)

	// Same hostname, type and target, so the record is rewritten in place
	// rather than deleted and recreated the way a changed SRV would be.
	if len(diff.ToUpdate) != 1 {
		t.Fatalf("expected 1 ToUpdate, got %d", len(diff.ToUpdate))
	}
	if len(diff.ToCreate) != 0 || len(diff.ToDelete) != 0 {
		t.Errorf("expected no create/delete, got %d create and %d delete", len(diff.ToCreate), len(diff.ToDelete))
	}
	if diff.ToUpdate[0].Desired.MX.Preference != 20 {
		t.Errorf("desired preference = %d, want 20", diff.ToUpdate[0].Desired.MX.Preference)
	}
}

func TestCompareForHostname_FiltersCorrectly(t *testing.T) {
	existing := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300},
		{Hostname: "other.example.com", Type: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300},
	}
	desired := []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 600},
		{Hostname: "new.example.com", Type: provider.RecordTypeA, Target: "10.0.0.3", TTL: 300},
	}

	diff := CompareForHostname(existing, desired, "app.example.com")

	// Should only consider records for app.example.com
	if len(diff.ToUpdate) != 1 {
		t.Errorf("expected 1 ToUpdate for app.example.com, got %d", len(diff.ToUpdate))
	}
	// other.example.com and new.example.com should not be in the diff
	if len(diff.ToDelete) != 0 {
		t.Errorf("expected 0 ToDelete (other.example.com filtered out), got %d", len(diff.ToDelete))
	}
	if len(diff.ToCreate) != 0 {
		t.Errorf("expected 0 ToCreate (new.example.com filtered out), got %d", len(diff.ToCreate))
	}
}

func TestRecordDiff_HasChanges(t *testing.T) {
	tests := []struct {
		name       string
		diff       RecordDiff
		hasChanges bool
	}{
		{"empty", RecordDiff{}, false},
		{"has create", RecordDiff{ToCreate: []provider.Record{{}}}, true},
		{"has update", RecordDiff{ToUpdate: []RecordPair{{}}}, true},
		{"has delete", RecordDiff{ToDelete: []provider.Record{{}}}, true},
		{"only unchanged", RecordDiff{Unchanged: []provider.Record{{}}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.diff.HasChanges(); got != tt.hasChanges {
				t.Errorf("HasChanges() = %v, want %v", got, tt.hasChanges)
			}
		})
	}
}

// fixedComparer is a provider.RecordComparer with a fixed answer.
type fixedComparer struct{ needsUpdate bool }

func (f fixedComparer) RecordNeedsUpdate(_, _ provider.Record) bool { return f.needsUpdate }

func TestRecordNeedsUpdate(t *testing.T) {
	base := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300}
	ttl600 := base
	ttl600.TTL = 600
	srv10 := provider.Record{Hostname: "_http._tcp.example.com", Type: provider.RecordTypeSRV, Target: "server.example.com", TTL: 300, SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 80}}
	srv20 := srv10
	srv20.SRV = &provider.SRVData{Priority: 20, Weight: 5, Port: 80}

	tests := []struct {
		name     string
		existing provider.Record
		desired  provider.Record
		cmp      provider.RecordComparer
		want     bool
	}{
		{"identical without comparer", base, base, nil, false},
		{"TTL differs without comparer", base, ttl600, nil, true},
		{"SRV data differs without comparer", srv10, srv20, nil, true},
		{"identical, comparer sees no change", base, base, fixedComparer{false}, false},
		{"identical, comparer sees a change", base, base, fixedComparer{true}, true},
		{"TTL differs, comparer sees no change", base, ttl600, fixedComparer{false}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := recordNeedsUpdate(tt.existing, tt.desired, tt.cmp); got != tt.want {
				t.Errorf("recordNeedsUpdate() = %v, want %v", got, tt.want)
			}
		})
	}
}
