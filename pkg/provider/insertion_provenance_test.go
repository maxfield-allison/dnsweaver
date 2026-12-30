package provider

import (
	"context"
	"testing"
)

// provenanceTestBackend declares one provenance for every record type and
// lets a test set whether it claims it can confirm insertion.
type provenanceTestBackend struct {
	*mockProvider
	confirms   bool
	provenance InsertionProvenance
}

func (b *provenanceTestBackend) CanConfirmInsertionFor(RecordType) bool { return b.confirms }

func (b *provenanceTestBackend) InsertionProvenanceFor(RecordType) InsertionProvenance {
	return b.provenance
}

func (b *provenanceTestBackend) CreateWithOutcome(ctx context.Context, record Record) (bool, error) {
	return true, b.Create(ctx, record)
}

func TestInsertionProvenanceProvesOwnership(t *testing.T) {
	for _, tc := range []struct {
		kind InsertionProvenance
		name string
		want bool
	}{
		{ProvenanceNone, "none", false},
		{ProvenanceConditional, "conditional", false},
		{ProvenanceRow, "row", true},
		{ProvenanceContainer, "container", true},
	} {
		if got := tc.kind.ProvesOwnership(); got != tc.want {
			t.Errorf("%s ProvesOwnership() = %v, want %v", tc.kind, got, tc.want)
		}
		if got := tc.kind.String(); got != tc.name {
			t.Errorf("String() = %q, want %q", got, tc.name)
		}
	}
}

func TestInstanceReportsDeclaredProvenanceOnlyWhenConfirming(t *testing.T) {
	record := Record{Hostname: "app.example.test", Type: RecordTypeA}
	for _, tc := range []struct {
		name         string
		confirms     bool
		provenance   InsertionProvenance
		wantKind     InsertionProvenance
		wantConfirms bool
	}{
		{"row backend", true, ProvenanceRow, ProvenanceRow, true},
		{"container backend", true, ProvenanceContainer, ProvenanceContainer, true},
		{"confirming without a declared proof is held", true, ProvenanceNone, ProvenanceNone, false},
		{"declared proof without confirmation is held", false, ProvenanceRow, ProvenanceNone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &provenanceTestBackend{
				mockProvider: &mockProvider{name: "backend", typeName: "test"},
				confirms:     tc.confirms,
				provenance:   tc.provenance,
			}
			instance := &ProviderInstance{Provider: backend}
			if got := instance.InsertionProvenanceFor(record); got != tc.wantKind {
				t.Errorf("InsertionProvenanceFor() = %s, want %s", got, tc.wantKind)
			}
			if got := instance.CanConfirmInsertionFor(record); got != tc.wantConfirms {
				t.Errorf("CanConfirmInsertionFor() = %v, want %v", got, tc.wantConfirms)
			}
		})
	}
}

func TestInstanceHoldsMixedCaseStateNames(t *testing.T) {
	backend := &provenanceTestBackend{mockProvider: &mockProvider{}, confirms: true, provenance: ProvenanceRow}
	instance := &ProviderInstance{Provider: backend}
	for _, name := range []string{"_DNSWEAVER.app.example.test", "_DNSWEAVER-STATE.example.test", "_DW-P.owner.example.test", "_DNSWEAVER", "_DNSWEAVER-STATE"} {
		t.Run(name, func(t *testing.T) {
			record := Record{Hostname: name, Type: RecordTypeTXT, Target: "workload text"}
			if inserted, err := instance.CreateMember(t.Context(), record, true); inserted || err == nil {
				t.Errorf("inserted = %v, error = %v; want refusal", inserted, err)
			}
		})
	}
}
