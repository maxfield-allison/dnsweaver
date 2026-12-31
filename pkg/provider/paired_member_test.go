package provider

import (
	"context"
	"errors"
	"testing"
)

// pairedTestDNS records the pairs it is asked to write and writes nothing else.
type pairedTestDNS struct {
	*stateTestDNS
	creates, deletes int
	member, claim    Record
	err              error
}

func (d *pairedTestDNS) CanWritePairedMember(recordType RecordType) bool {
	return recordType == RecordTypeA
}

func (d *pairedTestDNS) CreatePairedMember(_ context.Context, member, claim Record) (bool, error) {
	d.creates++
	d.member, d.claim = member, claim
	return d.err == nil, d.err
}

func (d *pairedTestDNS) DeletePairedMember(_ context.Context, member, claim Record) error {
	d.deletes++
	d.member, d.claim = member, claim
	return d.err
}

type retargetTestDNS struct {
	*pairedTestDNS
	retargets int
}

func (*retargetTestDNS) CanWritePairedMember(recordType RecordType) bool {
	return recordType == RecordTypeCNAME
}

func (d *retargetTestDNS) RetargetPairedMember(context.Context, Record, Record, Record, Record) error {
	d.retargets++
	return nil
}

func TestPairedRetargetChecksOwnershipBeforeTheBackend(t *testing.T) {
	old := Record{Hostname: "app.example.com", Type: RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next, address := old, old
	next.Target = "new.example.com"
	address.Type, address.Target = RecordTypeA, "192.0.2.10"
	tests := []struct {
		name     string
		oldClaim Record
		desired  Record
		foreign  []Record
		want     int
		wantErr  error
	}{
		{name: "own claim", oldClaim: stateTestMarker("stable", old), desired: next, want: 1},
		{name: "another owner's claim", oldClaim: stateTestMarker("foreign", old), desired: next, wantErr: ErrInsertionUnsupported},
		{name: "another type", oldClaim: stateTestMarker("stable", old), desired: address, wantErr: ErrInsertionUnsupported},
		{name: "shared with another owner", oldClaim: stateTestMarker("stable", old), desired: next,
			foreign: []Record{stateTestMarker("foreign", old)}, wantErr: ErrConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &retargetTestDNS{pairedTestDNS: &pairedTestDNS{stateTestDNS: &stateTestDNS{}}}
			backend.records = append([]Record{old, tt.oldClaim}, tt.foreign...)
			wrapped, err := NewCompactOwnershipProvider(backend, "stable", "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wrapped.legacy = true
			instance := &ProviderInstance{Provider: wrapped, InstanceID: "stable", TTL: 300}

			err = instance.RetargetMemberPaired(t.Context(), old, tt.oldClaim, tt.desired, stateTestMarker("stable", tt.desired))
			if !errors.Is(err, tt.wantErr) || backend.retargets != tt.want {
				t.Fatalf("retarget = %v after %d backend calls, want %v after %d", err, backend.retargets, tt.wantErr, tt.want)
			}
		})
	}
}

func TestCompactOwnershipForwardsPairedMembersOnlyInLegacyMode(t *testing.T) {
	tests := []struct {
		name         string
		legacy       bool
		instanceID   string
		foreignClaim bool
		backendErr   error
		wantErr      error
		wantCalls    int
	}{
		{name: "legacy forwards", legacy: true, instanceID: "stable", wantCalls: 1},
		{name: "compact storage keeps the two-step write", instanceID: "stable", wantErr: ErrInsertionUnsupported},
		{name: "a different owner is rejected", legacy: true, instanceID: "foreign", wantErr: ErrOwnershipState},
		{name: "a foreign claim on the whole name holds the pair", legacy: true, instanceID: "stable", foreignClaim: true, wantErr: ErrConflict},
		{name: "a backend conflict is reported", legacy: true, instanceID: "stable", backendErr: ErrConflict, wantErr: ErrConflict, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			member := stateTestMember(1)
			backend := &pairedTestDNS{stateTestDNS: &stateTestDNS{}, err: tt.backendErr}
			if tt.foreignClaim {
				backend.records = []Record{OwnershipRecord(member.Hostname, 300, "foreign", nil)}
			}
			wrapped, err := NewCompactOwnershipProvider(backend, "stable", "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wrapped.legacy = tt.legacy
			instance := &ProviderInstance{Provider: wrapped, InstanceID: tt.instanceID, TTL: 300}
			metadata := map[string]string{"proxied": "true"}

			claim, ok := instance.PairedClaim(member, metadata)
			if canWrite := instance.CanWritePaired(member); canWrite != tt.legacy {
				t.Fatalf("CanWritePaired() = %v, want %v", canWrite, tt.legacy)
			}
			if !tt.legacy {
				if ok {
					t.Fatalf("PairedClaim() offered a claim for compact storage: %+v", claim)
				}
				claim = MemberOwnershipRecord(member.Hostname, 300, tt.instanceID, member, metadata)
			} else if !ok {
				t.Fatalf("PairedClaim() declined a canonical claim")
			}

			inserted, createErr := instance.CreateMemberPaired(t.Context(), member, claim)
			if inserted != (tt.wantErr == nil) || !errors.Is(createErr, tt.wantErr) || backend.creates != tt.wantCalls {
				t.Errorf("CreateMemberPaired() = (%v, %v) after %d backend calls, want (%v, %v) after %d",
					inserted, createErr, backend.creates, tt.wantErr == nil, tt.wantErr, tt.wantCalls)
			}
			if tt.wantCalls > 0 && (!SameRecordMember(backend.member, member) || backend.claim.Target != claim.Target) {
				t.Errorf("forwarded member %+v and claim %+v, want %+v and %+v", backend.member, backend.claim, member, claim)
			}
			if backend.writes != 0 {
				t.Errorf("made %d separate writes, want the pair to be the only write", backend.writes)
			}

			if deleteErr := instance.DeleteMemberPaired(t.Context(), member, claim); !errors.Is(deleteErr, tt.wantErr) {
				t.Errorf("DeleteMemberPaired() = %v, want %v", deleteErr, tt.wantErr)
			}
		})
	}
}

func TestPairedWritesDeclineWhatTheyCannotExpress(t *testing.T) {
	backend := &pairedTestDNS{stateTestDNS: &stateTestDNS{}}
	wrapped, err := NewCompactOwnershipProvider(backend, "stable", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped.legacy = true
	instance := &ProviderInstance{Provider: wrapped, InstanceID: "stable", TTL: 300}
	member := stateTestMember(1)

	t.Run("a type the backend cannot pair", func(t *testing.T) {
		srv := Record{Hostname: member.Hostname, Type: RecordTypeSRV, Target: "target.example.com"}
		if instance.CanWritePaired(srv) {
			t.Error("CanWritePaired() accepted an SRV record")
		}
	})
	t.Run("an ownership record", func(t *testing.T) {
		marker := stateTestMarker("stable", member)
		if instance.CanWritePaired(marker) {
			t.Error("CanWritePaired() accepted an ownership record")
		}
	})
	t.Run("an instance with no stable ID", func(t *testing.T) {
		anonymous := &ProviderInstance{Provider: wrapped, TTL: 300}
		if anonymous.CanWritePaired(member) {
			t.Error("CanWritePaired() accepted an instance with no owner")
		}
	})
	t.Run("a claim in another owner's form is withdrawn by the generic path", func(t *testing.T) {
		if instance.CanDeletePaired(member, stateTestMarker("foreign", member)) {
			t.Error("CanDeletePaired() accepted another owner's claim")
		}
		if err := instance.DeleteMemberPaired(t.Context(), member, stateTestMarker("foreign", member)); !errors.Is(err, ErrInsertionUnsupported) || backend.deletes != 0 {
			t.Errorf("DeleteMemberPaired() = %v after %d backend calls, want a hold before any write", err, backend.deletes)
		}
	})
}
