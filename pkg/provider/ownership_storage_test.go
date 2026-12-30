package provider

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
)

// stateTestDNS models exact RR insertion/deletion and disposable process state.
type stateTestDNS struct {
	mu            sync.Mutex
	records       []Record
	createFailure func(Record) error
	deleteFailure func(Record) error
	limit         int
	writes        int
}

func (*stateTestDNS) Name() string               { return "dns" }
func (*stateTestDNS) Type() string               { return "test" }
func (*stateTestDNS) Ping(context.Context) error { return nil }
func (*stateTestDNS) Capabilities() Capabilities {
	return Capabilities{SupportsOwnershipTXT: true, SupportedRecordTypes: []RecordType{RecordTypeA, RecordTypeCNAME, RecordTypeTXT, RecordTypeSRV, RecordTypeHTTPS}}
}
func (d *stateTestDNS) List(context.Context) ([]Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.records), nil
}
func (d *stateTestDNS) Create(_ context.Context, r Record) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writes++
	if d.createFailure != nil {
		if err := d.createFailure(r); err != nil {
			return err
		}
	}
	if exactOwnershipRecordPresent(d.records, r) {
		return ErrConflict
	}
	if d.limit > 0 && len(d.records) >= d.limit {
		return fmt.Errorf("zone quota exhausted")
	}
	d.records = append(d.records, r)
	return nil
}
func (d *stateTestDNS) Delete(_ context.Context, r Record) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writes++
	if d.deleteFailure != nil {
		if err := d.deleteFailure(r); err != nil {
			return err
		}
	}
	for i, existing := range d.records {
		if normalizeOwnershipName(existing.Hostname) == normalizeOwnershipName(r.Hostname) && SameRecordMember(existing, r) {
			d.records = slices.Delete(d.records, i, i+1)
			return nil
		}
	}
	return ErrNotFound
}

func stateTestProvider(t *testing.T, dns *stateTestDNS, owner string) *CompactOwnershipProvider {
	t.Helper()
	p, err := NewCompactOwnershipProvider(dns, owner, "example.com", slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func stateTestMember(i int) Record {
	return Record{Hostname: fmt.Sprintf("app-%03d.example.com", i), Type: RecordTypeA, Target: fmt.Sprintf("192.0.2.%d", i%254+1), TTL: 300}
}
func stateTestMarker(owner string, r Record) Record {
	return MemberOwnershipRecord(r.Hostname, 300, owner, r, map[string]string{"proxied": "true", "note": "preserve"})
}

func TestCompactOwnershipForwardsAtomicMembersOnlyInLegacyMode(t *testing.T) {
	tests := []struct {
		name          string
		legacy        bool
		atomicBackend bool
		instanceID    string
		foreignClaim  bool
		backendErr    error
		wantErr       error
		wantCalls     int
	}{
		{name: "legacy forwards", legacy: true, atomicBackend: true, instanceID: "stable", wantCalls: 1},
		{name: "compact mode holds", atomicBackend: true, instanceID: "stable", wantErr: ErrAtomicOwnershipUnsupported},
		{name: "legacy requires an atomic backend", legacy: true, instanceID: "stable", wantErr: ErrAtomicOwnershipUnsupported},
		{name: "legacy rejects a different owner", legacy: true, atomicBackend: true, instanceID: "foreign", wantErr: ErrOwnershipState},
		{name: "legacy holds a foreign claim", legacy: true, atomicBackend: true, instanceID: "stable", foreignClaim: true, wantErr: ErrConflict},
		{name: "legacy propagates backend conflict", legacy: true, atomicBackend: true, instanceID: "stable", backendErr: ErrConflict, wantErr: ErrConflict, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			member := stateTestMember(1)
			dns := &atomicOwnedMemberTestDNS{stateTestDNS: &stateTestDNS{}, inserted: true, err: tt.backendErr}
			if tt.foreignClaim {
				dns.records = []Record{stateTestMarker("foreign", member)}
			}
			var backend Provider = dns.stateTestDNS
			if tt.atomicBackend {
				backend = dns
			}
			wrapped, err := NewCompactOwnershipProvider(backend, "stable", "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wrapped.legacy = tt.legacy
			instance := &ProviderInstance{Provider: wrapped, InstanceID: tt.instanceID, TTL: 300}
			ctx := context.Background()
			metadata := map[string]string{"proxied": "true", "note": "preserve"}
			expectedClaim := stateTestMarker(tt.instanceID, member)
			assertForwarded := func(operation string, calls int) {
				t.Helper()
				if calls != tt.wantCalls || dns.writes != 0 {
					t.Fatalf("%s made %d atomic calls and %d separate writes, want %d and 0", operation, calls, dns.writes, tt.wantCalls)
				}
				if calls > 0 && (dns.claim.Hostname != expectedClaim.Hostname || dns.claim.Type != expectedClaim.Type ||
					dns.claim.Target != expectedClaim.Target || dns.claim.TTL != expectedClaim.TTL ||
					dns.member.Hostname != member.Hostname || !SameRecordMember(dns.member, member)) {
					t.Fatalf("%s forwarded member %+v and claim %+v, want %+v and %+v", operation, dns.member, dns.claim, member, expectedClaim)
				}
			}

			if inserted, err := instance.CreateOwnedMember(ctx, member, metadata); inserted != (tt.wantErr == nil) || !errors.Is(err, tt.wantErr) {
				t.Errorf("CreateOwnedMember() = (%v, %v), want (%v, %v)", inserted, err, tt.wantErr == nil, tt.wantErr)
			}
			assertForwarded("create", dns.creates)
			dns.member, dns.claim = Record{}, Record{}

			if err := instance.DeleteOwnedMember(ctx, member, metadata); !errors.Is(err, tt.wantErr) {
				t.Errorf("DeleteOwnedMember() = %v, want %v", err, tt.wantErr)
			}
			assertForwarded("delete", dns.deletes)
		})
	}
}

func TestCompactOwnershipForwardsAtomicReplacementOnlyInLegacyMode(t *testing.T) {
	oldMember := stateTestMember(1)
	newMember := oldMember
	newMember.Target = "192.0.2.99"
	oldClaim := stateTestMarker("stable", oldMember)
	newClaim := stateTestMarker("stable", newMember)
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			backend := &atomicOwnedMemberTestDNS{stateTestDNS: &stateTestDNS{}}
			wrapped, err := NewCompactOwnershipProvider(backend, "stable", "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wrapped.legacy = legacy
			err = wrapped.ReplaceOwnedMember(t.Context(), oldMember, oldClaim, newMember, newClaim)
			if !legacy {
				if !errors.Is(err, ErrAtomicOwnershipUnsupported) || backend.replaces != 0 {
					t.Fatalf("compact replacement = %v, calls=%d; want unsupported and no call", err, backend.replaces)
				}
				return
			}
			if err != nil || backend.replaces != 1 || backend.writes != 0 ||
				!SameRecordMember(backend.oldMember, oldMember) || backend.oldClaim.Target != oldClaim.Target ||
				!SameRecordMember(backend.member, newMember) || backend.claim.Target != newClaim.Target {
				t.Fatalf("legacy replacement = %v, calls=%d, separate writes=%d, old=%+v, new=%+v", err,
					backend.replaces, backend.writes, backend.oldMember, backend.member)
			}
		})
	}
}

type limitedStateTestDNS struct {
	*stateTestDNS
	valueBytes int
}

type migrationReadTestDNS struct {
	*stateTestDNS
	failName string
	err      error
}

type migrationTXTOnlyStateDNS struct{ *stateTestDNS }

func (d migrationTXTOnlyStateDNS) ListOwnershipState(ctx context.Context) ([]Record, error) {
	records, err := d.List(ctx)
	return slices.DeleteFunc(records, func(record Record) bool { return record.Type != RecordTypeTXT }), err
}

func (d *migrationReadTestDNS) ReadOwnershipMigrationRecord(ctx context.Context, name string) ([]Record, error) {
	if name == d.failName {
		return nil, d.err
	}
	records, err := d.List(ctx)
	return slices.DeleteFunc(records, func(record Record) bool { return record.Hostname != name }), err
}

func TestMigrationChecksAllCompactDestinationsBeforeFirstWrite(t *testing.T) {
	for _, destination := range []string{"later page", "manifest", "occupied page", "alias omitted from TXT snapshot"} {
		t.Run(destination, func(t *testing.T) {
			const owner = "local"
			ctx := t.Context()
			backend := &migrationReadTestDNS{stateTestDNS: &stateTestDNS{}, err: errors.New("destination read failed")}
			entries := make([]OwnershipEntry, 0, 20)
			for i := range 20 {
				var opaque strings.Builder
				for part := range 8 {
					fmt.Fprintf(&opaque, "%x", sha256.Sum256(fmt.Appendf(nil, "member-%d-part-%d", i, part)))
				}
				member := stateTestMember(i)
				marker := MemberOwnershipRecord(member.Hostname, 300, owner, member, map[string]string{"opaque": opaque.String()})
				backend.records = append(backend.records, marker)
				entries = append(entries, OwnershipEntry{Name: marker.Hostname, Value: marker.Target})
			}
			var adapter Provider = backend
			if destination == "alias omitted from TXT snapshot" {
				adapter = migrationTXTOnlyStateDNS{backend.stateTestDNS}
			}
			p, err := NewCompactOwnershipProvider(adapter, owner, "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := p.snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := p.planPublication(ctx, snapshot, entries)
			if err != nil || len(plan.pages) < 2 {
				t.Fatalf("fixture must plan multiple pages, got %d, %v", len(plan.pages), err)
			}
			backend.failName = plan.manifest.Hostname
			wantErr := backend.err
			if destination == "later page" {
				backend.failName = plan.pages[1].Hostname
			}
			if destination == "occupied page" || destination == "alias omitted from TXT snapshot" {
				backend.failName = ""
				conflict := Record{Hostname: plan.pages[1].Hostname, Type: RecordTypeTXT, Target: "different payload", TTL: 300}
				if destination == "alias omitted from TXT snapshot" {
					conflict.Type = RecordTypeCNAME
					conflict.Target = "keep.example.com"
				}
				backend.records = append(backend.records, conflict)
				wantErr = ErrOwnershipState
			}
			before := slices.Clone(backend.records)
			for _, apply := range []bool{false, true} {
				held, err := p.PrepareOwnershipMigration(ctx, nil, apply)
				if held || !errors.Is(err, wantErr) || backend.writes != 0 || !slices.EqualFunc(backend.records, before, RecordEquals) {
					t.Fatalf("apply=%t migration got held=%t err=%v writes=%d records=%d", apply, held, err, backend.writes, len(backend.records))
				}
			}
			backend.failName = ""
			backend.records = backend.records[:len(entries)]
			if err := p.MigrateOwnership(ctx); err != nil || backend.writes == 0 {
				t.Fatalf("available destinations did not allow migration: %v, writes=%d", err, backend.writes)
			}
		})
	}
}

func (d *limitedStateTestDNS) OwnershipTXTValueBytes() int { return d.valueBytes }

func TestOwnershipProviderValueBoundKeepsExistingPagesReadable(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	var markers []Record
	for i := range 20 {
		var opaque strings.Builder
		for part := range 8 {
			fmt.Fprintf(&opaque, "%x", sha256.Sum256(fmt.Appendf(nil, "member-%d-part-%d", i, part)))
		}
		member := stateTestMember(i)
		markers = append(markers, MemberOwnershipRecord(member.Hostname, 300, "limited", member, map[string]string{"opaque": opaque.String()}))
	}
	dns.records = slices.Clone(markers)
	if err := stateTestProvider(t, dns, "limited").MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	large := slices.ContainsFunc(dns.records, func(record Record) bool { return len(record.Target) > 2000 })
	if !large {
		t.Fatal("fixture did not persist a page above the new write bound")
	}
	limited, err := NewCompactOwnershipProvider(&limitedStateTestDNS{dns, 2000}, "limited", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	logical, err := limited.List(ctx)
	if err != nil || len(logical) != len(markers) {
		t.Fatal("lower write bound made existing v1 pages unreadable", err)
	}
	dns.createFailure = func(record Record) error {
		if IsOwnershipStateRecord(record.Hostname) && len(record.Target) > 2000 {
			return fmt.Errorf("backend value limit exceeded")
		}
		return nil
	}
	added := stateTestMarker("limited", stateTestMember(21))
	if err := limited.Create(ctx, added); err != nil {
		t.Fatal(err)
	}
	for _, record := range dns.records {
		if IsOwnershipStateRecord(record.Hostname) && len(record.Target) > 2000 {
			t.Fatal("publication retained an oversized active value")
		}
	}
	logical, err = limited.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range append(markers, added) {
		if !exactOwnershipRecordPresent(logical, marker) {
			t.Fatal("smaller-page publication lost an exact claim or its metadata")
		}
	}
}

func TestOwnershipProviderManifestValueBoundPrecedesWrites(t *testing.T) {
	dns := &stateTestDNS{}
	for i := range 20 {
		dns.records = append(dns.records, stateTestMarker("limited", stateTestMember(i)))
	}
	p, err := NewCompactOwnershipProvider(&limitedStateTestDNS{dns, 256}, "limited", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = p.MigrateOwnership(context.Background())
	if !errors.Is(err, ErrOwnershipState) || !strings.Contains(err.Error(), "manifest exceeds") || dns.writes != 0 {
		t.Fatalf("oversized manifest must preserve legacy claims before mutation: writes=%d err=%v", dns.writes, err)
	}
	if _, err := NewCompactOwnershipProvider(&limitedStateTestDNS{dns, 255}, "limited", "example.com", nil, nil); err == nil {
		t.Fatal("accepted an unusably small ownership value bound")
	}
}

func TestCompactOwnershipMigrationAndDisposableRestart(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	for i := range 80 {
		member := stateTestMember(i)
		dns.records = append(dns.records, member, stateTestMarker("cluster", member))
	}
	foreign := stateTestMarker("docker", stateTestMember(90))
	user := Record{Hostname: "example.com", Type: RecordTypeTXT, Target: "v=spf1 -all"}
	dns.records = append(dns.records, foreign, user)
	p := stateTestProvider(t, dns, "cluster")
	if err := p.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _ := dns.List(ctx)
	stateCount := 0
	for _, r := range raw {
		if IsOwnershipStateRecord(r.Hostname) {
			stateCount++
		}
		if IsOwnershipRecord(r.Hostname) && MatchesOwnership(r.Target, "cluster") {
			t.Fatalf("legacy marker retained: %+v", r)
		}
	}
	if stateCount != 2 {
		t.Fatalf("80 claims use %d physical TXT records, want one page plus manifest", stateCount)
	}
	if !exactOwnershipRecordPresent(raw, foreign) || !exactOwnershipRecordPresent(raw, user) {
		t.Fatal("migration changed foreign or user TXT")
	}
	// No process cache, local files or original decorator survive this restart.
	restarted := stateTestProvider(t, dns, "cluster")
	logical, err := restarted.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 80 {
		if !exactOwnershipRecordPresent(logical, stateTestMarker("cluster", stateTestMember(i))) {
			t.Fatalf("missing recovered member %d or metadata", i)
		}
	}
	if err := restarted.Delete(ctx, stateTestMarker("cluster", stateTestMember(5))); err != nil {
		t.Fatal(err)
	}
	logical, err = restarted.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if exactOwnershipRecordPresent(logical, stateTestMarker("cluster", stateTestMember(5))) {
		t.Fatal("removed claim recovered")
	}
	if !exactOwnershipRecordPresent(logical, stateTestMarker("cluster", stateTestMember(6))) {
		t.Fatal("sibling claim lost")
	}
}

func TestCompactOwnershipConcurrentIndependentOwners(t *testing.T) {
	dns := &stateTestDNS{}
	ctx := context.Background()
	var wg sync.WaitGroup
	for owner := range 4 {
		wg.Go(func() {
			p := stateTestProvider(t, dns, fmt.Sprintf("owner-%d", owner))
			for member := range 5 {
				marker := stateTestMarker(p.owner, stateTestMember(owner*10+member))
				for attempt := range 100 {
					err := p.Create(ctx, marker)
					if err == nil {
						break
					}
					if !errors.Is(err, ErrOwnershipState) || attempt == 99 {
						t.Errorf("concurrent owner write: %v", err)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	logical, err := stateTestProvider(t, dns, "replacement").List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for owner := range 4 {
		for member := range 5 {
			if !exactOwnershipRecordPresent(logical, stateTestMarker(fmt.Sprintf("owner-%d", owner), stateTestMember(owner*10+member))) {
				t.Fatalf("owner %d member %d lost", owner, member)
			}
		}
	}
}

func TestCompactOwnershipSharedReleaseAndForeignProtection(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	a, b := stateTestProvider(t, dns, "a"), stateTestProvider(t, dns, "b")
	member := stateTestMember(1)
	if err := a.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*CompactOwnershipProvider{a, b} {
		if err := p.Create(ctx, stateTestMarker(p.owner, member)); err != nil {
			t.Fatal(err)
		}
	}
	if shared, err := b.CanShareOwnership(ctx, member, member); err != nil || !shared {
		t.Fatalf("compatible shared claim = %v, %v", shared, err)
	}
	if err := a.Delete(ctx, member); !errors.Is(err, ErrConflict) {
		t.Fatalf("foreign claimed delete = %v", err)
	}
	if released, err := a.ReleaseSharedOwnership(ctx, member); err != nil || !released {
		t.Fatalf("release = %v, %v", released, err)
	}
	raw, _ := dns.List(ctx)
	if !exactOwnershipRecordPresent(raw, member) {
		t.Fatal("shared DNS answer deleted")
	}
	logical, err := a.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if exactOwnershipRecordPresent(logical, stateTestMarker("a", member)) || !exactOwnershipRecordPresent(logical, stateTestMarker("b", member)) {
		t.Fatal("withdrawal did not preserve exactly the other claim")
	}
	if released, err := b.ReleaseSharedOwnership(ctx, member); err != nil || released {
		t.Fatalf("last claim must delete normally: %v, %v", released, err)
	}
	if err := b.Delete(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, stateTestMarker("b", member)); err != nil {
		t.Fatal(err)
	}
}

type sharedReleaseTestDNS struct {
	*stateTestDNS
	own, peer             Record
	withdrawPeer          bool
	withdrawn             bool
	readError, writeError error
	restoreAttempts       int
}

func (d *sharedReleaseTestDNS) List(ctx context.Context) ([]Record, error) {
	if d.withdrawn && d.readError != nil {
		return nil, d.readError
	}
	return d.stateTestDNS.List(ctx)
}

func (d *sharedReleaseTestDNS) Create(ctx context.Context, record Record) error {
	if d.withdrawn {
		d.restoreAttempts++
		if d.writeError != nil {
			return d.writeError
		}
	}
	return d.stateTestDNS.Create(ctx, record)
}

func (d *sharedReleaseTestDNS) Delete(ctx context.Context, record Record) error {
	if err := d.stateTestDNS.Delete(ctx, record); err != nil {
		return err
	}
	if record.Target != d.own.Target {
		return nil
	}
	d.withdrawn = true
	if d.withdrawPeer {
		return d.stateTestDNS.Delete(ctx, d.peer)
	}
	return nil
}

func TestSharedReleaseRechecksLegacyMarkersAfterWithdrawal(t *testing.T) {
	readError := errors.New("ownership read failed")
	writeError := errors.New("ownership publication failed")
	for _, tc := range []struct {
		name          string
		hostnameClaim bool
		withdrawPeer  bool
		readError     error
		writeError    error
		wantError     error
		wantAttempts  int
	}{
		{name: "remaining member claim"},
		{name: "remaining hostname claim", hostnameClaim: true},
		{name: "loss of last claim", withdrawPeer: true, wantAttempts: 1},
		{name: "second snapshot fails", withdrawPeer: true, readError: readError, wantError: readError},
		{name: "republication fails", withdrawPeer: true, writeError: writeError, wantError: writeError, wantAttempts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			member := stateTestMember(1)
			own := stateTestMarker("a", member)
			own.TTL = 120
			peer := stateTestMarker("b", member)
			if tc.hostnameClaim {
				peer = OwnershipRecord(member.Hostname, 300, "b", nil)
			}
			dns := &sharedReleaseTestDNS{
				stateTestDNS: &stateTestDNS{records: []Record{member, own, peer}},
				own:          own, peer: peer, withdrawPeer: tc.withdrawPeer,
				readError: tc.readError, writeError: tc.writeError,
			}
			p, err := NewCompactOwnershipProvider(dns, "a", "example.com", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			p.legacy = true

			retained, err := p.ReleaseSharedOwnership(ctx, member)
			if retained != !tc.withdrawPeer || !errors.Is(err, tc.wantError) {
				t.Fatalf("retained = %v, err = %v; want %v, %v", retained, err, !tc.withdrawPeer, tc.wantError)
			}
			if err != nil && (!strings.Contains(err.Error(), member.Hostname) || !strings.Contains(err.Error(), "may be left without an owner")) {
				t.Fatalf("error did not identify the record and possible ownership loss: %v", err)
			}
			if dns.restoreAttempts != tc.wantAttempts {
				t.Fatalf("restoration writes = %d; want %d", dns.restoreAttempts, tc.wantAttempts)
			}
			records, _ := dns.stateTestDNS.List(ctx)
			want := []Record{member}
			switch {
			case !tc.withdrawPeer:
				want = append(want, peer)
			case tc.wantError == nil:
				want = append(want, own)
			}
			if !slices.EqualFunc(records, want, func(a, b Record) bool {
				return a.Hostname == b.Hostname && SameRecordMember(a, b) && a.TTL == b.TTL
			}) {
				t.Fatalf("records = %v; want %v", records, want)
			}
		})
	}
}

func TestCompactOwnershipQuotaAndInterruptedMigrationPreserveLegacy(t *testing.T) {
	for _, failure := range []string{"page", "manifest", "quota"} {
		t.Run(failure, func(t *testing.T) {
			ctx := context.Background()
			marker := stateTestMarker("a", stateTestMember(1))
			dns := &stateTestDNS{records: []Record{marker}}
			if failure == "quota" {
				dns.limit = 1
			} else {
				dns.createFailure = func(r Record) error {
					if (failure == "page" && strings.HasPrefix(r.Hostname, "_dw-p.")) || (failure == "manifest" && strings.HasPrefix(r.Hostname, "_dnsweaver-state.")) {
						return fmt.Errorf("interrupted write")
					}
					return nil
				}
			}
			p := stateTestProvider(t, dns, "a")
			if err := p.MigrateOwnership(ctx); err == nil {
				t.Fatal("migration unexpectedly succeeded")
			}
			raw, _ := dns.List(ctx)
			if !exactOwnershipRecordPresent(raw, marker) {
				t.Fatal("failed migration deleted legacy marker")
			}
			dns.createFailure = nil
			dns.limit = 0
			if err := stateTestProvider(t, dns, "a").MigrateOwnership(ctx); err != nil {
				t.Fatalf("restart migration: %v", err)
			}
		})
	}
}

func TestCompactOwnershipPublicationUsesReadbackAfterAmbiguousWrite(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			ctx := context.Background()
			dns := &stateTestDNS{}
			p := stateTestProvider(t, dns, "a")
			dns.createFailure = func(record Record) error {
				if committed {
					dns.records = append(dns.records, record)
					return context.DeadlineExceeded
				}
				return ErrConflict
			}
			marker := stateTestMarker("a", stateTestMember(1))
			err := p.Create(ctx, marker)
			if !committed {
				if !errors.Is(err, ErrOwnershipState) || errors.Is(err, ErrConflict) {
					t.Fatalf("unverified conflict must not look successful to the legacy consumer: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal("matching committed readback did not resolve write timeout", err)
			}
			logical, err := p.List(ctx)
			if err != nil || !exactOwnershipRecordPresent(logical, marker) {
				t.Fatal("committed claim not recoverable", err)
			}
		})
	}
}

type rrsetReplacingTestDNS struct{ *stateTestDNS }

func (*rrsetReplacingTestDNS) OwnershipReplacesRRset() bool { return true }

func TestCompactOwnershipWholeRRsetAPIRejectsObservedForeignSiblingMutations(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	a := stateTestProvider(t, dns, "a")
	foreign := stateTestMember(1)
	if err := a.Create(ctx, stateTestMarker("a", foreign)); err != nil {
		t.Fatal(err)
	}
	b, err := NewCompactOwnershipProvider(&rrsetReplacingTestDNS{dns}, "b", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sibling := foreign
	sibling.Target = "192.0.2.240"
	writes := dns.writes
	if err := b.Create(ctx, sibling); !errors.Is(err, ErrConflict) {
		t.Fatal("whole-RRset API allowed a foreign sibling mutation", err)
	}
	if writes != dns.writes {
		t.Fatal("unsafe data mutation reached backend")
	}
	// A compatible claim changes only b's isolated ownership namespace.
	if err := b.Create(ctx, stateTestMarker("b", foreign)); err != nil {
		t.Fatal(err)
	}
}

func TestCompactOwnershipCleanupRetryRetainsDurableQueue(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	p := stateTestProvider(t, dns, "a")
	if err := p.Create(ctx, stateTestMarker("a", stateTestMember(1))); err != nil {
		t.Fatal(err)
	}
	dns.deleteFailure = func(r Record) error {
		if IsOwnershipStateRecord(r.Hostname) {
			return fmt.Errorf("cleanup unavailable")
		}
		return nil
	}
	if err := p.Create(ctx, stateTestMarker("a", stateTestMember(2))); err != nil {
		t.Fatal(err)
	}
	if _, err := p.List(ctx); err != nil {
		t.Fatal("cleanup failure invalidated selected snapshot", err)
	}
	dns.deleteFailure = nil
	if err := stateTestProvider(t, dns, "a").MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _ := dns.List(ctx)
	if len(raw) != 2 {
		t.Fatalf("cleanup retry left %d records, want page plus manifest", len(raw))
	}
}

func TestCompactOwnershipReverseMigrationPreservesClaimsOnQuotaFailure(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	p := stateTestProvider(t, dns, "a")
	for i := range 3 {
		if err := p.Create(ctx, stateTestMarker("a", stateTestMember(i))); err != nil {
			t.Fatal(err)
		}
	}
	legacy := stateTestProvider(t, dns, "a")
	legacy.legacy = true
	dns.limit = len(dns.records) + 1
	if err := legacy.MigrateOwnership(ctx); err == nil {
		t.Fatal("quota-limited reverse migration succeeded")
	}
	logical, err := p.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if !exactOwnershipRecordPresent(logical, stateTestMarker("a", stateTestMember(i))) {
			t.Fatal("partial reverse migration lost compact claim")
		}
	}
	dns.limit = 0
	if err := legacy.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _ := dns.List(ctx)
	for i := range 3 {
		if !exactOwnershipRecordPresent(raw, stateTestMarker("a", stateTestMember(i))) {
			t.Fatal("reverse migration did not restore legacy marker")
		}
	}
	for _, r := range raw {
		if strings.HasPrefix(r.Hostname, "_dw-p.") {
			t.Fatal("reverse migration retained compact pages")
		}
	}
}

func TestCompactOwnershipMigrationAt200RecordQuota(t *testing.T) {
	for _, free := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("free-%d", free), func(t *testing.T) {
			ctx := context.Background()
			dns := &stateTestDNS{limit: 200}
			for i := range 80 {
				dns.records = append(dns.records, stateTestMember(i), stateTestMarker("a", stateTestMember(i)))
			}
			for i := range 40 - free {
				dns.records = append(dns.records, Record{Hostname: fmt.Sprintf("user-%d.example.com", i), Type: RecordTypeTXT, Target: "operator-data"})
			}
			p := stateTestProvider(t, dns, "a")
			err := p.MigrateOwnership(ctx)
			if free < 2 && err == nil || free == 2 && err != nil {
				t.Fatalf("migration with %d free slots: %v", free, err)
			}
			logical, err := stateTestProvider(t, dns, "a").List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 80 {
				if !exactOwnershipRecordPresent(logical, stateTestMarker("a", stateTestMember(i))) || !exactOwnershipRecordPresent(logical, stateTestMember(i)) {
					t.Fatal("migration lost a claim or answer")
				}
			}
			if free < 2 {
				for i := range 80 {
					if !exactOwnershipRecordPresent(dns.records, stateTestMarker("a", stateTestMember(i))) {
						t.Fatal("quota failure removed a legacy marker")
					}
				}
				return
			}
			if len(dns.records) != 120 {
				t.Fatalf("post-migration count=%d, want 120", len(dns.records))
			}
			legacy := stateTestProvider(t, dns, "a")
			legacy.legacy = true
			// All 80 legacy markers fit, but the retirement manifest needs one
			// more slot before obsolete compact records can be removed safely.
			if err := legacy.MigrateOwnership(ctx); err == nil {
				t.Fatal("rollback completed without retirement-manifest headroom")
			}
			snapshot, err := stateTestProvider(t, dns, "a").snapshot(ctx)
			if err != nil || len(snapshot.entries["a"]) != 80 {
				t.Fatal("failed rollback retired compact claims", err)
			}
			dns.limit = 201
			if err := legacy.MigrateOwnership(ctx); err != nil {
				t.Fatal(err)
			}
			if len(dns.records) != 199 {
				t.Fatalf("rollback count=%d, want 198 original records plus empty manifest", len(dns.records))
			}
		})
	}
}

func TestCompactOwnershipCorruptOrForkedStatePreventsDataMutations(t *testing.T) {
	for _, failure := range []string{"missing-page", "corrupt-page", "fork", "unknown-version"} {
		t.Run(failure, func(t *testing.T) {
			ctx := context.Background()
			dns := &stateTestDNS{}
			p := stateTestProvider(t, dns, "a")
			member := stateTestMember(1)
			if err := p.Create(ctx, stateTestMarker("a", member)); err != nil {
				t.Fatal(err)
			}
			snapshot, err := p.snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "missing-page":
				dns.records = slices.DeleteFunc(dns.records, func(r Record) bool { return strings.HasPrefix(r.Hostname, "_dw-p.") })
			case "corrupt-page":
				for i := range dns.records {
					if strings.HasPrefix(dns.records[i].Hostname, "_dw-p.") {
						dns.records[i].Target = "corrupt"
					}
				}
			case "unknown-version":
				dns.records = append(dns.records, Record{Hostname: OwnershipManifestName("example.com"), Type: RecordTypeTXT, Target: "dnsweaver-state=v99:e30"})
			case "fork":
				head := snapshot.heads["a"]
				for _, count := range []int{0, 1} {
					m := head.manifest
					m.Revision++
					m.Previous = head.token
					if count == 0 {
						m.Pages = []string{}
						m.Entries = 0
					}
					value, err := encodeOwnershipManifest(m)
					if err != nil {
						t.Fatal(err)
					}
					dns.records = append(dns.records, Record{Hostname: OwnershipManifestName("example.com"), Type: RecordTypeTXT, Target: value})
				}
			}
			writes := dns.writes
			if _, err := p.List(ctx); !errors.Is(err, ErrOwnershipState) {
				t.Fatalf("corrupt listing = %v", err)
			}
			if err := p.Create(ctx, member); !errors.Is(err, ErrOwnershipState) {
				t.Fatalf("corrupt create = %v", err)
			}
			if err := p.Delete(ctx, member); !errors.Is(err, ErrOwnershipState) {
				t.Fatalf("corrupt delete = %v", err)
			}
			if writes != dns.writes {
				t.Fatal("mutated DNS using ambiguous state")
			}
		})
	}
}

// Two claims for one answer are the supported shared state, and they are also
// what an uncertain verification can leave behind: a writer whose read-back
// failed keeps its claim beside the other writer's. This pins why that is safe
// in the per-host (legacy) layout a paired write uses: each owner can withdraw
// only its own claim, the answer stays while the other claim covers it, and the
// last claim's withdrawal lets the answer go.
func TestTwoLegacyClaimsForOneAnswerAreWithdrawnOneAtATime(t *testing.T) {
	ctx := context.Background()
	dns := &stateTestDNS{}
	a, b := stateTestProvider(t, dns, "a"), stateTestProvider(t, dns, "b")
	a.legacy, b.legacy = true, true
	member := stateTestMember(1)
	if err := a.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*CompactOwnershipProvider{a, b} {
		if err := p.Create(ctx, stateTestMarker(p.owner, member)); err != nil {
			t.Fatal(err)
		}
	}

	if released, err := a.ReleaseSharedOwnership(ctx, member); err != nil || !released {
		t.Fatalf("first owner's release = %v, %v; want the answer retained for the second", released, err)
	}
	raw, _ := dns.List(ctx)
	if !exactOwnershipRecordPresent(raw, member) || !exactOwnershipRecordPresent(raw, stateTestMarker("b", member)) {
		t.Fatalf("records after the first release = %+v; want the answer and the second owner's claim", raw)
	}
	if exactOwnershipRecordPresent(raw, stateTestMarker("a", member)) {
		t.Error("the first owner's claim survived its own release")
	}
	if released, err := b.ReleaseSharedOwnership(ctx, member); err != nil || released {
		t.Fatalf("last owner's release = %v, %v; want no retention, so the caller deletes the answer", released, err)
	}
}

// unreadableStateDNS fails at the write that stop matches, or stops answering
// after it once reads more reads are done.
type unreadableStateDNS struct {
	*stateTestDNS
	stop            func(Record) bool
	unsent, refused bool
	stopped         bool
	reads           int
}

func (*unreadableStateDNS) ReportsWrites() {}

func (d *unreadableStateDNS) Create(ctx context.Context, record Record) error {
	if d.stop != nil && d.stop(record) {
		d.stopped = true
	}
	if d.stopped && d.unsent {
		return errors.New("connection refused")
	}
	ReportWrite(ctx)
	if d.stopped && d.refused {
		return errors.New("refused")
	}
	return d.stateTestDNS.Create(ctx, record)
}

func (d *unreadableStateDNS) List(ctx context.Context) ([]Record, error) {
	if d.stopped {
		if d.reads == 0 {
			return nil, fmt.Errorf("%w: page unreadable: %w", ErrOwnershipState, ErrNotFound)
		}
		d.reads--
	}
	return d.stateTestDNS.List(ctx)
}

// Claims change with the manifest. The error of a failed withdrawal says which
// side of that it happened on.
func TestCompactOwnershipWithdrawalErrorsSayWhetherItCounts(t *testing.T) {
	manifest := func(record Record) bool {
		_, err := DecodeOwnershipManifest(record.Target)
		return err == nil
	}
	for _, tc := range []struct {
		name        string
		dns         unreadableStateDNS
		sent, known bool
	}{
		{"page unreadable", unreadableStateDNS{stop: func(record Record) bool { return !manifest(record) }}, false, true},
		{"manifest never sent", unreadableStateDNS{stop: manifest, unsent: true}, false, true},
		{"manifest refused", unreadableStateDNS{stop: manifest, refused: true}, false, false},
		{"manifest unreadable", unreadableStateDNS{stop: manifest}, true, true},
		{"new state unreadable", unreadableStateDNS{stop: manifest, reads: 1}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := &tc.dns
			dns.stateTestDNS = &stateTestDNS{}
			stop := dns.stop
			dns.stop = nil
			p, err := NewCompactOwnershipProvider(dns, "a", "example.com", slog.New(slog.DiscardHandler), nil)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				if err = p.Create(t.Context(), stateTestMarker("a", stateTestMember(i))); err != nil {
					t.Fatal(err)
				}
			}
			dns.stop = stop

			err = p.Delete(t.Context(), stateTestMarker("a", stateTestMember(0)))

			if sent, known := WriteSent(err); err == nil || !dns.stopped || sent != tc.sent || known != tc.known {
				t.Fatalf("%v: sent = %t, known = %t; want %t, %t", err, sent, known, tc.sent, tc.known)
			}
			if errors.Is(err, ErrNotFound) {
				t.Fatalf("%v: a page that was not found says nothing about the claim", err)
			}
		})
	}
}
