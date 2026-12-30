package reconciler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// rowDNS is a zone that gives every record its own ID, as Cloudflare does.
type rowDNS struct {
	*testMockProvider
	last int
	// fixedTTL is listed for every data record when set, as for a proxied one.
	fixedTTL int
	// updateErr is returned after the update was applied.
	updateErr error
	// beforeUpdate can refuse an update, and afterCreate can fail one that was
	// already stored.
	beforeUpdate func() error
	beforeCreate func() error
	beforeList   func() error
	afterCreate  func(provider.Record) error
}

func newRowDNS(records ...provider.Record) *rowDNS {
	dns := &rowDNS{testMockProvider: newTestMockProvider("dns")}
	for _, record := range records {
		dns.put(record)
	}
	return dns
}

func (d *rowDNS) IdentifiesRows() {}

func (d *rowDNS) CanConfirmCNAMEUpdate() bool { return true }

func (d *rowDNS) identified(record provider.Record) provider.Record {
	d.last++
	record.ProviderID = fmt.Sprintf("row-%d", d.last)
	if d.fixedTTL != 0 && record.Type != provider.RecordTypeTXT {
		record.TTL = d.fixedTTL
	}
	return record
}

// put stores a record without a lock, for use inside createFn and deleteFn, and
// outside a cycle.
func (d *rowDNS) put(record provider.Record) provider.Record {
	record = d.identified(record)
	d.records = append(d.records, record)
	return record
}

// drop removes a record in the same way.
func (d *rowDNS) drop(record provider.Record) {
	d.records = slices.DeleteFunc(d.records, func(row provider.Record) bool {
		return row.Hostname == record.Hostname && provider.SameRecordMember(row, record)
	})
}

// recreate stands for another writer that deletes a record and creates an
// identical one.
func (d *rowDNS) recreate(record provider.Record) provider.Record {
	d.drop(record)
	return d.put(record)
}

func (d *rowDNS) row(t *testing.T, record provider.Record) provider.Record {
	t.Helper()
	for _, row := range d.records {
		if row.Hostname == record.Hostname && provider.SameRecordMember(row, record) {
			return row
		}
	}
	t.Fatalf("%s %s %s is not listed", record.Hostname, record.Type, record.Target)
	return provider.Record{}
}

func (d *rowDNS) List(ctx context.Context) ([]provider.Record, error) {
	if d.beforeList != nil {
		if err := d.beforeList(); err != nil {
			return nil, err
		}
	}
	return d.testMockProvider.List(ctx)
}

func (d *rowDNS) Create(ctx context.Context, record provider.Record) error {
	if d.beforeCreate != nil {
		if err := d.beforeCreate(); err != nil {
			return err
		}
	}
	stored := d.identified(record)
	if err := d.testMockProvider.Create(ctx, stored); err != nil {
		return err
	}
	provider.ReportRow(ctx, record, stored.ProviderID)
	if d.afterCreate != nil {
		return d.afterCreate(record)
	}
	return nil
}

func (d *rowDNS) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	err := d.Create(ctx, record)
	return err == nil, err
}

func (d *rowDNS) Update(ctx context.Context, existing, desired provider.Record) error {
	if d.beforeUpdate != nil {
		if err := d.beforeUpdate(); err != nil {
			return err
		}
	}
	for i, row := range d.records {
		if row.ProviderID == existing.ProviderID {
			provider.ReportRow(ctx, desired, row.ProviderID)
			desired.ProviderID = row.ProviderID
			if d.fixedTTL != 0 {
				desired.TTL = d.fixedTTL
			}
			d.records[i] = desired
			return d.updateErr
		}
	}
	return provider.ErrNotFound
}

func (d *rowDNS) Delete(ctx context.Context, record provider.Record) error {
	if d.deleteFn != nil {
		if err := d.deleteFn(ctx, record); err != nil {
			return err
		}
	}
	index := slices.IndexFunc(d.records, func(row provider.Record) bool {
		return row.Hostname == record.Hostname && provider.SameRecordMember(row, record) &&
			(record.ProviderID == "" || row.ProviderID == record.ProviderID)
	})
	if index < 0 {
		return provider.ErrNotFound
	}
	d.deleted = append(d.deleted, record)
	d.records = slices.Delete(d.records, index, index+1)
	return nil
}

// ownedRowDNS proves ownership by the row ID instead of a TXT record.
type ownedRowDNS struct {
	*rowDNS
	owned map[string]bool
}

func newOwnedRowDNS(owned ...provider.Record) *ownedRowDNS {
	dns := &ownedRowDNS{newRowDNS(), make(map[string]bool)}
	dns.capabilities = noTXTCapabilities()
	dns.provenance = provider.ProvenanceRow
	for _, record := range owned {
		dns.owned[dns.put(record).ProviderID] = true
	}
	return dns
}

func (d *ownedRowDNS) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if err := d.Create(ctx, record); err != nil {
		return false, err
	}
	d.owned[d.records[len(d.records)-1].ProviderID] = true
	return true, nil
}

func (d *ownedRowDNS) ListOwnedMembers(context.Context) ([]provider.Record, error) {
	return slices.DeleteFunc(slices.Clone(d.records), func(row provider.Record) bool { return !d.owned[row.ProviderID] }), nil
}

func isRow(record, want provider.Record) bool {
	return record.Hostname == want.Hostname && provider.SameRecordMember(record, want)
}

var (
	rowOldCNAME = provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	rowNewCNAME = provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "new.example.net", TTL: 300}
	rowFirstA   = provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	rowSecondA  = provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300}
	rowAAAA     = provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: 300}
)

func rowReconciler(t *testing.T, dns provider.Provider, src *testMockSource) *Reconciler {
	t.Helper()
	return ownershipReconciler(t, dns, "test-instance", src, false, "legacy")
}

// The first new address is replaced by another writer before the second one
// fails. The rollback must leave that writer's record alone.
func TestRollbackLeavesARecordCreatedAgainAlone(t *testing.T) {
	for _, listingFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("listing fails=%t", listingFails), func(t *testing.T) {
			dns := newOwnedRowDNS(rowOldCNAME)
			src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
			r := rowReconciler(t, dns, src)
			var foreign provider.Record
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, rowSecondA) {
					return nil
				}
				if foreign.ProviderID == "" {
					foreign = dns.recreate(rowFirstA)
				}
				if listingFails {
					dns.listErr = errors.New("unavailable")
				}
				return errors.New("quota exceeded")
			}

			safetyReconcile(t, r)
			dns.listErr = nil
			safetyReconcile(t, r)

			if got := dns.row(t, rowFirstA); got.ProviderID != foreign.ProviderID {
				t.Fatalf("records = %+v; want the other writer's %s kept", dns.records, foreign.ProviderID)
			}
			if dns.owned[foreign.ProviderID] || slices.ContainsFunc(dns.records, func(row provider.Record) bool { return isRow(row, rowOldCNAME) }) {
				t.Fatalf("records = %+v, owned = %v; want the name left to the other writer", dns.records, dns.owned)
			}
		})
	}
}

// One restored address has its claim back, the other waits for it. What others
// do with the finished one meanwhile is theirs.
func TestDeferredRollbackIsDoneWithAFinishedAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		between func(*rowDNS)
		want    []provider.Record
	}{
		{"created again by another writer", func(dns *rowDNS) {
			dns.drop(safetyMarker(rowFirstA))
			dns.recreate(rowFirstA)
		}, []provider.Record{rowFirstA, rowSecondA, safetyMarker(rowSecondA)}},
		{"removed by another writer", func(dns *rowDNS) {
			dns.drop(safetyMarker(rowFirstA))
			dns.drop(rowFirstA)
		}, []provider.Record{rowSecondA, safetyMarker(rowSecondA)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS(rowFirstA, rowSecondA, safetyMarker(rowFirstA), safetyMarker(rowSecondA))
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowNewCNAME) || isRow(record, safetyMarker(rowSecondA)) {
					return errors.New("refused")
				}
				return nil
			}
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA, safetyMarker(rowFirstA))

			tc.between(dns)
			dns.createFn = nil
			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, tc.want...)
		})
	}
}

// The claim fails, and another writer replaces the answer before anything else
// is read. Its record must not get the claim.
func TestFailedClaimIsRepairedOnlyOnTheWrittenRow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		before   []provider.Record
		recreate bool
		fixedTTL int
		want     []string
	}{
		{"update, same row", []provider.Record{rowOldCNAME, safetyMarker(rowOldCNAME)}, false, 0, []string{"test-instance"}},
		{"update, same row with a fixed TTL", []provider.Record{rowOldCNAME, safetyMarker(rowOldCNAME)}, false, 1, []string{"test-instance"}},
		{"update, created again", []provider.Record{rowOldCNAME, safetyMarker(rowOldCNAME)}, true, 0, nil},
		{"create, same row", nil, false, 0, []string{"test-instance"}},
		{"create, created again", nil, true, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS()
			dns.fixedTTL = tc.fixedTTL
			for _, record := range tc.before {
				dns.put(record)
			}
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, safetyMarker(rowNewCNAME)) {
					return nil
				}
				if tc.recreate {
					dns.recreate(rowNewCNAME)
				}
				if tc.fixedTTL != 0 {
					dns.listErr = errors.New("unavailable")
				}
				return errors.New("refused")
			}
			safetyReconcile(t, r)
			dns.createFn, dns.listErr = nil, nil

			safetyReconcile(t, r)

			assertClaimOwners(t, r, tc.want...)
			dns.row(t, rowNewCNAME)
		})
	}
}

// contentDNS derives the listed ID from the content, as Technitium and RFC 2136
// do. An update therefore changes it.
type contentDNS struct{ *rowDNS }

// IdentifiesRows hides the method of rowDNS. With an argument it does not
// implement provider.RowIdentifier.
func (contentDNS) IdentifiesRows(struct{}) {}

func (d contentDNS) List(ctx context.Context) ([]provider.Record, error) {
	records, err := d.rowDNS.List(ctx)
	for i := range records {
		records[i].ProviderID = recordKey(records[i])
	}
	return records, err
}

// unreported hides the row IDs that rowDNS reports from the caller.
func unreported(ctx context.Context) context.Context {
	ctx, _ = provider.TrackRow(ctx, provider.Record{})
	return ctx
}

func (d contentDNS) Create(ctx context.Context, record provider.Record) error {
	return d.rowDNS.Create(unreported(ctx), record)
}

func (d contentDNS) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	return d.rowDNS.CreateWithOutcome(unreported(ctx), record)
}

func (d contentDNS) Update(ctx context.Context, existing, desired provider.Record) error {
	existing.ProviderID = d.idOf(existing)
	return d.rowDNS.Update(unreported(ctx), existing, desired)
}

func (d contentDNS) Delete(ctx context.Context, record provider.Record) error {
	record.ProviderID = ""
	return d.rowDNS.Delete(ctx, record)
}

func (d contentDNS) idOf(record provider.Record) string {
	for _, row := range d.records {
		if isRow(row, record) {
			return row.ProviderID
		}
	}
	return "none"
}

// The update was applied and its reply lost. The answer must get a claim from
// a later listing.
func TestAppliedUpdateWithALostReplyKeepsItsOwner(t *testing.T) {
	for _, content := range []bool{false, true} {
		t.Run(fmt.Sprintf("content IDs=%t", content), func(t *testing.T) {
			// A claim for the new target staged earlier rules out a paired write.
			rows := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			rows.updateErr = io.ErrUnexpectedEOF
			var dns provider.Provider = rows
			if content {
				dns = contentDNS{rows}
			}
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))
			if got := r.providers.All()[0].IdentifiesRows(); got == content {
				t.Fatalf("IdentifiesRows() = %t", got)
			}

			safetyReconcile(t, r)
			rows.updateErr = nil
			safetyReconcile(t, r)

			safetyRecords(t, rows.testMockProvider, rowNewCNAME, safetyMarker(rowNewCNAME))
		})
	}
}

// Another writer sets the wanted target first, so the server refuses the update.
// This instance did not write that answer.
func TestRefusedUpdateLeavesAnotherWritersTarget(t *testing.T) {
	for _, backend := range rowBackends {
		for _, refusal := range []error{fmt.Errorf("changed since: %w", provider.ErrConflict), errors.New("server failure")} {
			t.Run(fmt.Sprintf("%s, %v", backend.name, refusal), func(t *testing.T) {
				dns, rows := backend.dns()
				rows.put(rowOldCNAME)
				rows.put(safetyMarker(rowOldCNAME))
				rows.beforeUpdate = func() error {
					rows.drop(rowOldCNAME)
					rows.put(rowNewCNAME)
					return refusal
				}
				r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))

				safetyReconcile(t, r)
				rows.beforeUpdate = nil
				safetyReconcile(t, r)

				safetyRecords(t, rows.testMockProvider, rowNewCNAME)
			})
		}
	}
}

// The answer is gone although the reply was lost, and another writer creates it
// again before anything is read. That record must not get the old claim.
func TestLostReplyToADeletionLeavesARecordCreatedAgain(t *testing.T) {
	for _, backend := range rowBackends {
		for _, next := range []string{"", rowNewCNAME.Target} {
			t.Run(fmt.Sprintf("%s, next=%q", backend.name, next), func(t *testing.T) {
				dns, rows := backend.dns()
				rows.put(rowFirstA)
				rows.put(safetyMarker(rowFirstA))
				src := newTestMockSource("native")
				if next != "" {
					src.hostnames = append(src.hostnames, *hintedCNAME(rowFirstA.Hostname, next))
				}
				r := rowReconciler(t, dns, src)
				rows.deleteFn = func(_ context.Context, record provider.Record) error {
					if !isRow(record, rowFirstA) {
						return nil
					}
					rows.recreate(rowFirstA)
					return io.ErrUnexpectedEOF
				}

				safetyReconcile(t, r)
				rows.deleteFn = nil
				safetyReconcile(t, r)

				safetyRecords(t, rows.testMockProvider, rowFirstA)
			})
		}
	}
}

// claimListedDNS looks up the names its claims mention and lists nothing else,
// as RFC 2136 does with compact storage.
type claimListedDNS struct{ contentDNS }

func (d claimListedDNS) List(ctx context.Context) ([]provider.Record, error) {
	records, err := d.contentDNS.List(ctx)
	names := provider.NamesToList(ctx)
	for _, record := range records {
		if provider.IsOwnershipRecord(record.Hostname) {
			names = append(names, provider.ExtractHostnameFromOwnership(record.Hostname))
		}
	}
	return slices.DeleteFunc(records, func(record provider.Record) bool {
		return !provider.IsOwnershipRecord(record.Hostname) && !slices.Contains(names, record.Hostname)
	}), err
}

// Without its claim, the backend does not list the answer by itself. Recovery
// must not take that for an answer that is gone.
func TestRecoveryFindsAnAnswerThatHasNoClaim(t *testing.T) {
	first, second := safetyMarker(rowFirstA), safetyMarker(rowNewCNAME)
	for _, tc := range []struct {
		name   string
		before []provider.Record
		source *testMockSource
		fail   func(*rowDNS)
		want   []provider.Record
	}{
		{"applied update with a lost reply", []provider.Record{rowOldCNAME, safetyMarker(rowOldCNAME)},
			newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)),
			func(dns *rowDNS) { dns.updateErr = io.ErrUnexpectedEOF },
			[]provider.Record{rowNewCNAME, second}},
		{"withdrawn claim with a lost reply", []provider.Record{rowFirstA, first},
			newTestMockSource("native"),
			func(dns *rowDNS) {
				dns.deleteFn = func(context.Context, provider.Record) error {
					dns.drop(first)
					return io.ErrUnexpectedEOF
				}
			},
			nil}, // The claim is back, and then the removal goes on.
		{"new answer whose claim failed", nil,
			newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)),
			func(dns *rowDNS) {
				dns.createFn = func(_ context.Context, record provider.Record) error {
					if isRow(record, second) {
						return errors.New("refused")
					}
					return nil
				}
			},
			[]provider.Record{rowNewCNAME, second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS(tc.before...)
			r := rowReconciler(t, claimListedDNS{contentDNS{dns}}, tc.source)
			tc.fail(dns)

			safetyReconcile(t, r)
			dns.updateErr, dns.deleteFn, dns.createFn = nil, nil, nil
			safetyReconcile(t, r)
			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, tc.want...)
		})
	}
}

// Recovery makes the backend list a name that nothing claims. Authoritative mode
// writes over what it lists, and must not count that name.
func TestRecoveryDoesNotExposeAnAnswerToAuthoritativeMode(t *testing.T) {
	for _, wanted := range []bool{false, true} {
		t.Run(fmt.Sprintf("name still wanted=%t", wanted), func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			src := newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target))
			r := rowReconciler(t, claimListedDNS{contentDNS{dns}}, src)
			r.providers.All()[0].Mode = provider.ModeAuthoritative
			dns.updateErr = io.ErrUnexpectedEOF
			safetyReconcile(t, r)
			manual := rowNewCNAME
			manual.Target = "manual.example.net"
			dns.drop(rowNewCNAME)
			dns.put(manual)
			dns.updateErr = nil
			if !wanted {
				src.hostnames = nil
			}

			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, manual)
		})
	}
}

// The claim is gone, but the reply to its deletion was lost. The answer it
// belonged to is untouched and must get it back.
func TestLostReplyToAClaimDeletionStrandsNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		next string // the desired CNAME target, or none
	}{
		{"type replacement", rowNewCNAME.Target},
		{"plain delete", ""},
	} {
		for _, listingFails := range []bool{false, true} {
			for _, recreated := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, listing fails=%t, created again=%t", tc.name, listingFails, recreated), func(t *testing.T) {
					marker := safetyMarker(rowFirstA)
					dns := newRowDNS(rowFirstA, marker)
					src := newTestMockSource("native")
					if tc.next != "" {
						src.hostnames = append(src.hostnames, *hintedCNAME(rowFirstA.Hostname, tc.next))
					}
					r := rowReconciler(t, dns, src)
					lost := false
					dns.deleteFn = func(_ context.Context, record provider.Record) error {
						if lost || !isRow(record, marker) {
							return nil
						}
						lost = true
						dns.drop(marker)
						if listingFails {
							dns.listErr = errors.New("unavailable")
						}
						return io.ErrUnexpectedEOF
					}
					safetyReconcile(t, r)
					dns.listErr = nil
					if recreated {
						dns.recreate(rowFirstA)
					}
					// Refuse the removal itself, so that only the claim changes.
					dns.deleteFn = func(context.Context, provider.Record) error { return errors.New("refused") }

					safetyReconcile(t, r)

					if recreated {
						safetyRecords(t, dns.testMockProvider, rowFirstA)
					} else {
						safetyRecords(t, dns.testMockProvider, rowFirstA, marker)
					}
				})
			}
		}
	}
}

func TestRefusedDeleteKeepsItsClaimWhenTheListingFails(t *testing.T) {
	marker := safetyMarker(rowFirstA)
	for _, tc := range []struct {
		name  string
		dns   func() (provider.Provider, *rowDNS)
		cause error
		want  []provider.Record
	}{
		{"row IDs, refused", rowsByID, errors.New("too many requests"), []provider.Record{rowFirstA, marker}},
		{"row IDs, reply lost", rowsByID, io.ErrUnexpectedEOF, []provider.Record{rowFirstA, marker}},
		{"content IDs, refused", rowsByContent, errors.New("too many requests"), []provider.Record{rowFirstA, marker}},
		// Nothing would tell the answer from one that somebody creates again.
		{"content IDs, reply lost", rowsByContent, io.ErrUnexpectedEOF, []provider.Record{rowFirstA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend, dns := tc.dns()
			dns.put(rowFirstA)
			dns.put(marker)
			r := rowReconciler(t, backend, newTestMockSource("native"))
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, rowFirstA) {
					return nil
				}
				dns.listErr = errors.New("unavailable")
				return tc.cause
			}
			safetyReconcile(t, r)
			dns.listErr = nil
			dns.deleteFn = func(context.Context, provider.Record) error { return errors.New("refused") }

			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, tc.want...)
		})
	}
}

// The reply to the first withdrawal is lost, so the second claim, which covers
// the whole name, was never touched. Somebody who then removes it releases the
// name, and it must not come back.
func TestLostReplyDoesNotBringBackAClaimThatWasNeverWithdrawn(t *testing.T) {
	for _, backend := range rowBackends {
		t.Run(backend.name, func(t *testing.T) {
			dns, rows := backend.dns()
			wholeName := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
			for _, record := range []provider.Record{rowFirstA, safetyMarker(rowFirstA), wholeName} {
				rows.put(record)
			}
			src := newTestMockSource("native")
			r := rowReconciler(t, dns, src)
			rows.deleteFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, safetyMarker(rowFirstA)) {
					return errors.New("refused")
				}
				rows.drop(record)
				return io.ErrUnexpectedEOF
			}
			safetyReconcile(t, r)
			safetyRecords(t, rows.testMockProvider, rowFirstA, wholeName)

			rows.drop(wholeName)
			rows.put(rowSecondA) // by another writer
			src.hostnames = append(src.hostnames, *hintedA(rowSecondA.Hostname, rowSecondA.Target))
			rows.deleteFn = nil
			for range 3 {
				safetyReconcile(t, r)
			}

			safetyRecords(t, rows.testMockProvider, rowSecondA)
		})
	}
}

// The rollback withdraws the claim of the first new address and then cannot read
// whether it is gone. The listing shows another TTL than the requested one.
func TestRollbackReturnsTheClaimOfAProxiedAnswer(t *testing.T) {
	for _, backend := range rowBackends {
		t.Run(backend.name, func(t *testing.T) {
			dns, rows := backend.dns()
			rows.fixedTTL = 1
			rows.put(rowOldCNAME)
			rows.put(safetyMarker(rowOldCNAME))
			src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
			r := rowReconciler(t, dns, src)
			rows.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowSecondA) {
					return errors.New("quota exceeded")
				}
				return nil
			}
			rows.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, safetyMarker(rowFirstA)) {
					rows.listErr = errors.New("unavailable")
				}
				return nil
			}
			safetyReconcile(t, r)
			if rows.listErr == nil {
				t.Fatal("the rollback did not get to the claim of the first address")
			}
			rows.listErr, rows.createFn, rows.deleteFn = nil, nil, nil
			for range 3 {
				safetyReconcile(t, r)
			}

			want := []provider.Record{rowFirstA, rowSecondA, safetyMarker(rowFirstA), safetyMarker(rowSecondA)}
			want[0].TTL, want[1].TTL = 1, 1
			safetyRecords(t, rows.testMockProvider, want...)
		})
	}
}

// Somebody removes the ownership comment of an address that a rollback still
// has to remove. That address is theirs from then on, and the name goes on.
func TestReleasedCommentDoesNotBlockTheName(t *testing.T) {
	dns, backend := newFaultyDNS(faultBackend{rows: true, comment: true})
	src := newTestMockSource("native", *hintedCNAME(rowOldCNAME.Hostname, rowOldCNAME.Target))
	r := rowReconciler(t, backend, src)
	safetyReconcile(t, r)
	src.hostnames = []source.Hostname{*hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target)}
	refusing := true
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if refusing && !isRow(record, rowFirstA) {
			return errors.New("quota exceeded")
		}
		return nil
	}
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		if refusing && isRow(record, rowFirstA) {
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	first := dns.row(t, rowFirstA)
	if !dns.marks[first.ProviderID] {
		t.Fatal("the first address has no comment")
	}

	delete(dns.marks, first.ProviderID)
	refusing = false
	for range 3 {
		safetyReconcile(t, r)
	}

	if got := dns.row(t, rowFirstA); got.ProviderID != first.ProviderID || dns.marks[got.ProviderID] {
		t.Fatalf("records = %+v, marks = %v; want the released address left alone", dns.records, dns.marks)
	}
	if second := dns.row(t, rowSecondA); !dns.marks[second.ProviderID] {
		t.Fatalf("records = %+v, marks = %v; want the second address managed", dns.records, dns.marks)
	}
}

var rowBackends = []struct {
	name string
	dns  func() (provider.Provider, *rowDNS)
}{{"row IDs", rowsByID}, {"content IDs", rowsByContent}}

func rowsByID() (provider.Provider, *rowDNS) {
	dns := newRowDNS()
	return dns, dns
}

func rowsByContent() (provider.Provider, *rowDNS) {
	dns := newRowDNS()
	return contentDNS{dns}, dns
}

// swappedDNS calls listed after each listing.
type swappedDNS struct {
	*rowDNS
	listed *func()
}

func (d swappedDNS) List(ctx context.Context) ([]provider.Record, error) {
	records, err := d.rowDNS.List(ctx)
	(*d.listed)()
	return records, err
}

// The third listing is the snapshot, and the two after it look for foreign
// claims.
func TestAPendingClaimIsNotWrittenForAReplacedRow(t *testing.T) {
	for run := range 10 {
		replacedAfter, withID := run/2+1, run%2 == 0
		t.Run(fmt.Sprintf("listing %d, with ID %t", replacedAfter, withID), func(t *testing.T) {
			listed := func() {}
			dns := newRowDNS()
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, safetyMarker(rowFirstA)) {
					return errors.New("refused")
				}
				return nil
			}
			r := rowReconciler(t, swappedDNS{dns, &listed}, newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target)))
			safetyReconcile(t, r)
			dns.createFn = nil

			listings := 0
			listed = func() {
				if listings++; listings != replacedAfter {
					return
				}
				dns.recreate(rowFirstA)
				if !withID {
					dns.records[len(dns.records)-1].ProviderID = ""
				}
			}
			for range 2 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				safetyRecords(t, dns.testMockProvider, rowFirstA)
			}
		})
	}
}
