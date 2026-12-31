package reconciler

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// errRefusedConnection is what a client returns when nothing listens. By its
// type alone it could also be a lost reply.
var errRefusedConnection = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

func TestProviderDecidesWhetherAReplyWasLost(t *testing.T) {
	for _, tc := range []struct {
		name            string
		err             error
		lost, uncertain bool
	}{
		{"unmarked connection error", errRefusedConnection, true, false},
		{"never sent", provider.NotSent(errRefusedConnection), false, false},
		{"never sent before the deadline", provider.NotSent(context.DeadlineExceeded), false, false},
		{"unusable reply", provider.OutcomeUnknown(errors.New("unsigned")), true, false},
		{"refusal", errors.New("refused"), false, false},
		{"deadline", context.DeadlineExceeded, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("writing: %w", tc.err)
			if lost, uncertain := replyLost(err), deliveryUncertain(err); lost != tc.lost || uncertain != tc.uncertain {
				t.Fatalf("replyLost = %t, deliveryUncertain = %t; want %t, %t", lost, uncertain, tc.lost, tc.uncertain)
			}
		})
	}
}

// The update never left, and another writer sets the wanted target before the
// next cycle. This instance did not write that answer.
func TestUnsentUpdateLeavesAnotherWritersTarget(t *testing.T) {
	for _, backend := range rowBackends {
		t.Run(backend.name, func(t *testing.T) {
			dns, rows := backend.dns()
			rows.put(rowOldCNAME)
			rows.put(safetyMarker(rowOldCNAME))
			rows.beforeUpdate = func() error { return provider.NotSent(errRefusedConnection) }
			// The claim cannot go back at once, so a later cycle decides.
			rows.createFn = func(context.Context, provider.Record) error { return errors.New("refused") }
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))

			safetyReconcile(t, r)
			safetyRecords(t, rows.testMockProvider, rowOldCNAME)
			rows.drop(rowOldCNAME)
			rows.put(rowNewCNAME)
			rows.beforeUpdate, rows.createFn = nil, nil
			safetyReconcile(t, r)

			safetyRecords(t, rows.testMockProvider, rowNewCNAME)
		})
	}
}

// The claim is withdrawn and the deletion of its answer never leaves. Nothing
// changed, so the answer needs its claim, or no later cycle finds it.
func TestUnsentDeletionIsTriedAgain(t *testing.T) {
	for _, claimFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("claim fails=%t", claimFails), func(t *testing.T) {
			marker := safetyMarker(rowFirstA)
			dns := newRowDNS(rowFirstA, marker)
			r := rowReconciler(t, claimListedDNS{contentDNS{dns}}, newTestMockSource("native"))
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowFirstA) {
					return provider.NotSent(errRefusedConnection)
				}
				return nil
			}
			if claimFails {
				dns.createFn = func(context.Context, provider.Record) error { return errors.New("refused") }
			}

			safetyReconcile(t, r)
			if !claimFails {
				safetyRecords(t, dns.testMockProvider, rowFirstA, marker)
			}
			dns.createFn = nil
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowFirstA, marker)

			dns.deleteFn = nil
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider)
		})
	}
}

// The new answer was stored, but neither its claim nor the listing that recovery
// needs came through. The name must not stay blocked.
func TestDeferredRollbackClaimsTheAnswerItCannotRemove(t *testing.T) {
	for _, tc := range []struct {
		name   string
		listed bool // whether the backend lists only names with a claim
	}{{"whole zone", false}, {"claimed names", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			var backend provider.Provider = contentDNS{dns}
			if tc.listed {
				backend = claimListedDNS{contentDNS{dns}}
			}
			src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target))
			r := rowReconciler(t, backend, src)
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, safetyMarker(rowFirstA)) {
					return nil
				}
				dns.listErr = errors.New("unavailable")
				return errors.New("refused")
			}
			safetyReconcile(t, r)
			dns.createFn, dns.listErr = nil, nil
			safetyRecords(t, dns.testMockProvider, rowFirstA)

			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))

			// The name takes the next change like any other.
			src.hostnames = newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)).hostnames
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowNewCNAME, safetyMarker(rowNewCNAME))
		})
	}
}

// The second address fails and the rollback of the first is refused after its
// claim is gone. The first one is still this instance's.
func TestRefusedRollbackKeepsTheAnswerClaimed(t *testing.T) {
	for _, cause := range []error{errors.New("refused"), provider.NotSent(errRefusedConnection)} {
		t.Run(cause.Error(), func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
			r := rowReconciler(t, contentDNS{dns}, src)
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowSecondA) {
					return errors.New("quota exceeded")
				}
				return nil
			}
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowFirstA) {
					return cause
				}
				return nil
			}
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
			dns.createFn, dns.deleteFn = nil, nil

			safetyReconcile(t, r)
			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA, safetyMarker(rowFirstA), safetyMarker(rowSecondA))
		})
	}
}

// The rollback is refused twice, and the claim cannot go back in between. The
// address then gets the very claim it had, not one made from what is known now.
func TestTwiceRefusedRollbackKeepsTheSameClaim(t *testing.T) {
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
	r := rowReconciler(t, dns, src)
	var claim provider.Record
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		switch {
		case isRow(record, rowFirstA):
			return errors.New("refused")
		case claimedTarget(record) == rowFirstA.Target:
			claim = record
		}
		return nil
	}
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, rowSecondA) || claim.Target != "" {
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA)
	dns.createFn = nil
	r.dockerScope = "host-a" // A new claim would name it.

	safetyReconcile(t, r)

	dns.row(t, claim)
}

// The claim of a refused deletion is back. An operator who removes it afterwards
// releases the record, and recovery must not claim it again.
func TestRecoveryDoesNotRepeatARestoredClaim(t *testing.T) {
	for _, backend := range rowBackends {
		t.Run(backend.name, func(t *testing.T) {
			marker := safetyMarker(rowFirstA)
			dns, rows := backend.dns()
			rows.put(rowFirstA)
			rows.put(marker)
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))
			rows.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowFirstA) {
					return errors.New("refused")
				}
				return nil
			}
			safetyReconcile(t, r)
			safetyRecords(t, rows.testMockProvider, rowFirstA, marker)

			rows.drop(marker)
			rows.deleteFn = nil
			safetyReconcile(t, r)
			safetyReconcile(t, r)

			safetyRecords(t, rows.testMockProvider, rowFirstA)
		})
	}
}

// reportingDNS is a backend that reports each change it sends.
type reportingDNS struct{ claimListedDNS }

func (reportingDNS) ReportsWrites() {}

func (d reportingDNS) Update(ctx context.Context, existing, desired provider.Record) error {
	provider.ReportWrite(ctx)
	return d.claimListedDNS.Update(ctx, existing, desired)
}

func (d reportingDNS) Delete(ctx context.Context, record provider.Record) error {
	provider.ReportWrite(ctx)
	return d.claimListedDNS.Delete(ctx, record)
}

// The listing that checks for other owners fails after the claim is withdrawn.
// The error looks like a lost reply, but the change was never sent.
func TestFailedOwnerCheckIsNotALostReply(t *testing.T) {
	for _, wanted := range []bool{false, true} {
		t.Run(fmt.Sprintf("name still wanted=%t", wanted), func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			src := newTestMockSource("native")
			if wanted {
				src.hostnames = append(src.hostnames, *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target))
			}
			r := rowReconciler(t, reportingDNS{claimListedDNS{contentDNS{dns}}}, src)
			withdrawn, listings := false, 0
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				withdrawn = withdrawn || isRow(record, safetyMarker(rowOldCNAME))
				return nil
			}
			dns.beforeList = func() error {
				if withdrawn {
					listings++
				}
				// The first three confirm the withdrawal. The owner check is next.
				if listings == 4 {
					dns.beforeCreate = func() error { return errors.New("refused") }
					return errRefusedConnection
				}
				return nil
			}
			result, err := r.Reconcile(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(result.Actions, func(action Action) bool { return strings.Contains(action.Error, "ownership retired") }) {
				t.Fatalf("actions = %+v; want a failure after the withdrawal", result.Actions)
			}
			safetyRecords(t, dns.testMockProvider, rowOldCNAME)
			dns.beforeCreate, dns.beforeList = nil, nil
			if wanted {
				dns.drop(rowOldCNAME)
				dns.put(rowNewCNAME) // another writer's
				safetyReconcile(t, r)
				safetyRecords(t, dns.testMockProvider, rowNewCNAME)
				return
			}
			safetyReconcile(t, r)
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider)
		})
	}
}

// uncheckedDNS replaces a CNAME by a deletion and an insertion, and cannot be
// asked whether it accepts the insertion.
type uncheckedDNS struct{ reportingDNS }

func (uncheckedDNS) CanUpdateInPlace(provider.RecordType) bool { return false }

func (uncheckedDNS) CheckInsertion(context.Context, provider.Record) error {
	return errRefusedConnection
}

func (d uncheckedDNS) RestoreMember(ctx context.Context, record provider.Record) (bool, error) {
	return d.CreateWithOutcome(ctx, record)
}

func TestFailedInsertionCheckIsNotALostReply(t *testing.T) {
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	instance := &provider.ProviderInstance{Provider: uncheckedDNS{reportingDNS{claimListedDNS{contentDNS{dns}}}}}
	r := rowReconciler(t, instance.Provider, newTestMockSource("native"))

	_, err := r.updateMember(t.Context(), instance, rowOldCNAME, rowNewCNAME)

	if sent, known := provider.WriteSent(err); !errors.Is(err, errRefusedConnection) || sent || !known {
		t.Fatalf("%v: sent = %t, known = %t; want nothing sent", err, sent, known)
	}
	safetyRecords(t, dns.testMockProvider, rowOldCNAME, safetyMarker(rowOldCNAME))
}

// The withdrawal of a claim fails and the claim still stands. Somebody who then
// removes it releases the record.
func TestStandingClaimIsNotWrittenAgain(t *testing.T) {
	first := []provider.Record{rowFirstA, safetyMarker(rowFirstA)}
	old := []provider.Record{rowOldCNAME, safetyMarker(rowOldCNAME)}
	for _, tc := range []struct {
		name   string
		before []provider.Record
		source *testMockSource
	}{
		{"delete", first, newTestMockSource("native")},
		{"update", old, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target))},
		{"replacement", first, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target))},
		{"rollback", old, newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))},
	} {
		for cause, fail := range map[string]func(*rowDNS, provider.Record) error{
			"never sent": func(dns *rowDNS, _ provider.Record) error {
				dns.listErr = errRefusedConnection
				return provider.NotSent(errRefusedConnection)
			},
			"refused": func(*rowDNS, provider.Record) error { return errors.New("refused") },
			"refused, then unreadable": func(dns *rowDNS, _ provider.Record) error {
				dns.listErr = errors.New("unavailable")
				return errors.New("refused")
			},
			"removed by somebody else": func(dns *rowDNS, claim provider.Record) error {
				dns.drop(claim)
				return provider.ErrNotFound
			},
		} {
			t.Run(tc.name+"/"+cause, func(t *testing.T) {
				dns := newRowDNS(tc.before...)
				r := rowReconciler(t, contentDNS{dns}, tc.source)
				answer := tc.before[0]
				if tc.name == "rollback" {
					answer = rowFirstA
				}
				failed := false
				dns.createFn = func(_ context.Context, record provider.Record) error {
					if tc.name == "rollback" && isRow(record, rowSecondA) {
						return errors.New("quota exceeded")
					}
					return nil
				}
				dns.deleteFn = func(_ context.Context, record provider.Record) error {
					if !isRow(record, safetyMarker(answer)) {
						return nil
					}
					failed = true
					return fail(dns, safetyMarker(answer))
				}
				safetyReconcile(t, r)
				if !failed {
					t.Fatal("the claim was not withdrawn")
				}
				dns.createFn, dns.deleteFn, dns.listErr = nil, nil, nil
				dns.drop(safetyMarker(answer))

				safetyReconcile(t, r)
				safetyReconcile(t, r)

				for _, row := range dns.records {
					if isRow(row, safetyMarker(answer)) {
						t.Fatalf("records = %+v; want no new claim for %s", dns.records, answer.Target)
					}
				}
				dns.row(t, answer)
			})
		}
	}
}

// Two claims cover the answer. The first is gone when the second cannot be
// withdrawn. The answer keeps its own claim, or gets it back. The one for the
// whole name stays only if it was not withdrawn, since it covers more than that.
func TestConfirmedWithdrawalIsUndoneWhenTheNextOneIsNotSent(t *testing.T) {
	exact := safetyMarker(rowFirstA)
	legacy := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	for _, claims := range [][]provider.Record{{exact, legacy}, {legacy, exact}} {
		dns := newRowDNS(append([]provider.Record{rowFirstA}, claims...)...)
		r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native"))
		deletions := 0
		dns.deleteFn = func(context.Context, provider.Record) error {
			if deletions++; deletions > 1 {
				return provider.NotSent(errRefusedConnection)
			}
			return nil
		}
		safetyReconcile(t, r)
		if deletions < 2 || len(dns.records) != 2 {
			t.Fatalf("%d deletions left %+v; want one withdrawn claim", deletions, dns.records)
		}
		safetyReconcile(t, r)

		want := []provider.Record{rowFirstA, exact}
		if isRow(claims[0], exact) {
			want = append(want, legacy)
		}
		safetyRecords(t, dns.testMockProvider, want...)
	}
}

// The claim for the whole name is gone, and the record's own one was never
// touched. Removing that one releases the record. Until then it stays the only
// one, also when it says more than the claim for the whole name did.
func TestAClaimThatWasNotWithdrawnIsNotWrittenAgain(t *testing.T) {
	described := rowFirstA
	described.Metadata = map[string]string{"source": "docker"}
	own := safetyMarker(described)
	for _, released := range []bool{false, true} {
		for cause, fail := range map[string]func(*rowDNS) error{
			"never sent": func(*rowDNS) error { return provider.NotSent(errRefusedConnection) },
			"refused":    func(*rowDNS) error { return errors.New("refused") },
			"removed by somebody else": func(dns *rowDNS) error {
				dns.drop(own)
				return provider.ErrNotFound
			},
		} {
			t.Run(fmt.Sprintf("%s/released=%t", cause, released), func(t *testing.T) {
				dns := newRowDNS(rowFirstA, provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil), own)
				r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native"))
				dns.deleteFn = func(_ context.Context, record provider.Record) error {
					if isRow(record, own) {
						return fail(dns)
					}
					return nil
				}
				safetyReconcile(t, r)
				safetyReconcile(t, r)

				want := []provider.Record{rowFirstA}
				if cause != "removed by somebody else" {
					want = append(want, own)
				}
				safetyRecords(t, dns.testMockProvider, want...)

				dns.deleteFn = nil
				if released {
					dns.drop(own)
				}
				safetyReconcile(t, r)
				safetyReconcile(t, r)

				if want = nil; released || cause == "removed by somebody else" {
					want = []provider.Record{rowFirstA}
				}
				safetyRecords(t, dns.testMockProvider, want...)
			})
		}
	}
}

// The backend refuses the deletion, and then every claim after the first one
// that comes back. The record has its own claim again, and whoever removes that
// one releases the record.
func TestOnlyTheClaimForTheRecordComesBack(t *testing.T) {
	own := safetyMarker(rowFirstA)
	dns := newRowDNS(rowFirstA, own, provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil))
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native"))
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, rowFirstA) {
			return errors.New("refused")
		}
		return nil
	}
	written := 0
	dns.createFn = func(context.Context, provider.Record) error {
		if written++; written > 1 {
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, own)

	dns.createFn, dns.deleteFn = nil, nil
	dns.drop(own)
	safetyReconcile(t, r)
	safetyReconcile(t, r)

	safetyRecords(t, dns.testMockProvider, rowFirstA)
}

func rowMX(target string) provider.Record {
	return provider.Record{Hostname: rowFirstA.Hostname, Type: provider.RecordTypeMX, Target: target, TTL: 300, MX: &provider.MXData{Preference: 10}}
}

// The claim for the whole name is the only one that the address has, and the
// mail records come first. A refused change there must not cost the address its
// owner. Its own claim replaces the one for the name when its turn comes.
func TestARefusedDeletionLeavesASiblingItsClaim(t *testing.T) {
	kept, gone := rowMX("mail1.example.net"), rowMX("mail2.example.net")
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	dns := newRowDNS(kept, gone, rowFirstA, safetyMarker(kept), safetyMarker(gone), name)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", *hintedMX(kept.Hostname, kept.Target, 10), *hintedA(rowFirstA.Hostname, rowFirstA.Target)))
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, gone) {
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, kept, gone, rowFirstA, safetyMarker(kept), safetyMarker(gone), name)

	dns.deleteFn = nil
	safetyReconcile(t, r)

	safetyRecords(t, dns.testMockProvider, kept, rowFirstA, safetyMarker(kept), safetyMarker(rowFirstA))
}

// The address has no claim, and one for the whole name would cover it. A marker
// that somebody else writes meanwhile is not that claim.
func TestAMarkerThatAppearsMeanwhileStopsADeletion(t *testing.T) {
	malformed := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	malformed.Target += ",record-version=2,record-type=A"
	for name, marker := range map[string]provider.Record{
		"malformed":      malformed,
		"the whole name": provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil),
	} {
		t.Run(name, func(t *testing.T) {
			dns := newRowDNS(rowFirstA, rowSecondA, safetyMarker(rowSecondA))
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target)))
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, safetyMarker(rowSecondA)) {
					dns.put(marker)
				}
				return nil
			}
			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA, marker)
		})
	}
}

// secondInstance is another instance beside "dns". Without an endpoint, the two
// are instances of one backend.
type secondInstance struct {
	contentDNS
	endpoint string
}

func (secondInstance) Name() string { return "second" }

func (d secondInstance) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{Type: d.Type(), Endpoint: d.endpoint}
}

func addSecondInstance(t *testing.T, r *Reconciler, dns secondInstance, adopt bool) {
	t.Helper()
	r.providers.RegisterFactory("second", func(provider.FactoryConfig) (provider.Provider, error) { return dns, nil })
	if err := r.providers.CreateInstance(provider.ProviderInstanceConfig{Name: "second", TypeName: "second", RecordType: provider.RecordTypeAAAA, Target: "2001:db8::1", TTL: 300,
		Mode: provider.ModeManaged, AdoptExisting: &adopt, Domains: []string{"*.example.com"}}); err != nil {
		t.Fatal(err)
	}
}

// routedTo asks for record from one instance only.
func routedTo(instance string, record provider.Record) source.Hostname {
	claim := *hintedA(record.Hostname, record.Target)
	claim.RecordHints.Provider, claim.RecordHints.Type = instance, string(record.Type)
	return claim
}

// The public zone holds a manual address that only the private zone is asked
// for. It is no reason to keep the claim for the whole name in the public zone.
func TestAClaimForANameIsNotKeptForAnotherBackend(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	public, private := newRowDNS(rowFirstA, rowAAAA, name), newRowDNS()
	r := rowReconciler(t, contentDNS{public}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("second", rowAAAA)))
	addSecondInstance(t, r, secondInstance{contentDNS{private}, "private"}, false)
	// The claim can cover the address until the private zone has it.
	safetyReconcile(t, r)
	safetyReconcile(t, r)

	safetyRecords(t, public.testMockProvider, rowFirstA, rowAAAA, safetyMarker(rowFirstA))
	safetyRecords(t, private.testMockProvider, rowAAAA, safetyMarker(rowAAAA))
}

// Two instances of one backend can differ in what they adopt. The one that a
// record was routed to decides, whichever of them comes first.
func TestAdoptionFollowsTheInstanceOfTheRecord(t *testing.T) {
	for _, adopts := range []string{"dns", "second"} {
		t.Run(adopts, func(t *testing.T) {
			dns := newRowDNS(rowFirstA, rowSecondA)
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("second", rowSecondA)))
			r.config.AdoptExisting = adopts == "dns"
			addSecondInstance(t, r, secondInstance{contentDNS: contentDNS{dns}}, adopts == "second")
			safetyReconcile(t, r)

			adopted := rowFirstA
			if adopts == "second" {
				adopted = rowSecondA
			}
			safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA, safetyMarker(adopted))
		})
	}
}

// A process starts with one of its two instances for a zone. The other one's
// address is not unwanted, only its instance is missing.
func TestAnUnstartedInstanceKeepsItsRecords(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	for storage, stored := range map[string][]provider.Record{
		"exact claims":         {rowFirstA, rowAAAA, safetyMarker(rowFirstA), safetyMarker(rowAAAA)},
		"a claim for the name": {rowFirstA, rowAAAA, name},
	} {
		t.Run(storage, func(t *testing.T) {
			dns := newRowDNS(stored...)
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", source.Hostname{Name: rowFirstA.Hostname, Source: "native"}))
			registry := provider.NewRegistry(quietLogger())
			registry.SetInstanceID("test-instance")
			registry.SetOwnershipStorage("legacy")
			var reachable atomic.Bool
			registry.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
				if cfg.Name == "dns" {
					return contentDNS{dns}, nil
				}
				if !reachable.Load() {
					return nil, errors.New("unavailable")
				}
				return secondInstance{contentDNS: contentDNS{dns}}, nil
			})
			manager := provider.NewManager(registry, provider.WithManagerLogger(quietLogger()), provider.WithManagerConfig(provider.ManagerConfig{InitialRetryInterval: time.Millisecond, MaxRetryInterval: time.Millisecond, RetryBackoffMultiplier: 1}))
			instance := func(name string, address provider.Record) provider.ProviderInstanceConfig {
				return provider.ProviderInstanceConfig{Name: name, TypeName: "mock", RecordType: address.Type, Target: address.Target, TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"}}
			}
			if err := manager.InitializeProviders([]provider.ProviderInstanceConfig{instance("dns", rowFirstA), instance("second", rowAAAA)}); err != nil {
				t.Fatal(err)
			}
			r.providers = registry
			safetyReconcile(t, r)
			safetyReconcile(t, r)
			if records, _ := dns.List(t.Context()); !recordMemberPresent(records, rowAAAA) || len(dns.GetDeleted()) != 0 {
				t.Fatalf("the zone holds %+v", records)
			}

			reachable.Store(true)
			if err := manager.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer manager.Stop()
			for deadline := time.Now().Add(20 * time.Second); manager.PendingCount() != 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the second instance did not start")
				}
			}
			safetyReconcile(t, r)
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, rowFirstA, rowAAAA, safetyMarker(rowFirstA), safetyMarker(rowAAAA))
		})
	}
}

// configured is a provider instance of the configuration. Without a backend it
// cannot start.
type configured struct {
	name, kind string
	dns        provider.Provider
	target     string // rowNewCNAME's if empty
}

// startWith gives r the instances that can start.
func startWith(t *testing.T, r *Reconciler, instances ...configured) {
	t.Helper()
	registry := provider.NewRegistry(quietLogger())
	registry.SetInstanceID("test-instance")
	registry.SetOwnershipStorage("legacy")
	backends, configs := make(map[string]provider.Provider), []provider.ProviderInstanceConfig(nil)
	for _, instance := range instances {
		backends[instance.name] = instance.dns
		registry.RegisterFactory(instance.kind, func(cfg provider.FactoryConfig) (provider.Provider, error) {
			if backends[cfg.Name] == nil {
				return nil, errors.New("unavailable")
			}
			return backends[cfg.Name], nil
		})
		configs = append(configs, provider.ProviderInstanceConfig{Name: instance.name, TypeName: instance.kind, RecordType: provider.RecordTypeCNAME, Target: cmp.Or(instance.target, rowNewCNAME.Target),
			TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"}, ProviderConfig: map[string]string{"ZONE": "example.com"}})
	}
	if err := provider.NewManager(registry, provider.WithManagerLogger(quietLogger())).InitializeProviders(configs); err != nil {
		t.Fatal(err)
	}
	r.providers = registry
}

func ownedAt(hostname string) []provider.Record {
	address := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.50", TTL: 300}
	return []provider.Record{address, safetyMarker(address)}
}

// Only the instances that can share a server with the missing one wait for it.
func TestAMissingInstanceHoldsNoOtherBackend(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	healthy := newRowDNS(append(ownedAt("gone.example.com"), rowFirstA, name)...)
	kept := slices.Concat(ownedAt("one.example.com"), ownedAt("two.example.com"), ownedAt("three.example.com"), ownedAt("four.example.com"))
	beside := newRowDNS(kept...)
	r := rowReconciler(t, contentDNS{healthy}, newTestMockSource("native", routedTo("dns", rowFirstA)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{healthy}},
		configured{name: "second", kind: "other", dns: secondInstance{contentDNS{beside}, "other"}}, configured{name: "missing", kind: "other"})
	safetyReconcile(t, r)
	safetyReconcile(t, r)

	safetyRecords(t, healthy.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
	safetyRecords(t, beside.testMockProvider, kept...)
}

// A workload that selects a missing instance keeps the records it has. The
// cleanup and the upgrade of other names go on.
func TestASelectedInstanceThatIsMissingHoldsOnlyItsName(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	moved := provider.Record{Hostname: "moved.example.com", Type: provider.RecordTypeA, Target: "192.0.2.50", TTL: 300}
	published := moved
	published.Target = "192.0.2.60"
	upgraded := []provider.Record{rowFirstA, safetyMarker(rowFirstA)}
	for _, tc := range []struct {
		name, named, workload string
		want                  []provider.Record
	}{
		{"named record", "missing", "", append(ownedAt(moved.Hostname), upgraded...)},
		{"workload", "", "missing", append(ownedAt(moved.Hostname), upgraded...)},
		{"workload with a second instance", "", "dns,missing", append([]provider.Record{published, safetyMarker(published)}, upgraded...)},
		{"unknown instance", "", "missing,typo", slices.Concat(ownedAt(moved.Hostname), ownedAt("gone.example.com"), []provider.Record{rowFirstA, name})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS(slices.Concat(ownedAt(moved.Hostname), ownedAt("gone.example.com"), []provider.Record{rowFirstA, name})...)
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo(tc.named, published)))
			if tc.workload != "" {
				r.listers[0].(*testMockWorkloadLister).workloads[0].Labels = map[string]string{"dnsweaver.instances": tc.workload}
			}
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
			safetyReconcile(t, r)
			safetyReconcile(t, r)

			safetyRecords(t, dns.testMockProvider, tc.want...)
		})
	}
}

// One of two addresses of a name moves to an instance that has not started. The
// other one stays here, which is no reason to remove the first, or the claim for
// the whole name that covers it.
func TestAnAddressStaysUntilItsNewInstanceStarts(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	dns := newRowDNS(append(ownedAt("gone.example.com"), rowFirstA, name)...)
	src := newTestMockSource("native", routedTo("missing", rowFirstA), routedTo("dns", rowSecondA))
	r := rowReconciler(t, contentDNS{dns}, src)
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, name, rowSecondA, safetyMarker(rowSecondA))
}

// The new instance runs and refuses the address. The old server gives it up in
// the cycle after the new one has it.
func TestAnAddressStaysUntilItsNewInstanceHasIt(t *testing.T) {
	old, dest := newRowDNS(rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA)), newRowDNS()
	r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", routedTo("second", rowFirstA), routedTo("dns", rowSecondA)))
	addSecondInstance(t, r, secondInstance{contentDNS{dest}, "other"}, false)
	refuse := true
	dest.createFn = func(context.Context, provider.Record) error {
		if refuse {
			return errors.New("refused")
		}
		return nil
	}
	for range 2 {
		if _, err := r.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		safetyRecords(t, old.testMockProvider, rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA))
	}
	refuse = false
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, dest.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
	safetyRecords(t, old.testMockProvider, rowSecondA, safetyMarker(rowSecondA))
}

// The new server answers with the address already, but from a record that is not
// dnsweaver's and can go at any time. The old one stays.
func TestAnAddressStaysWhileItsNewInstanceDoesNotOwnIt(t *testing.T) {
	kept := []provider.Record{rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA)}
	old, dest := newRowDNS(kept...), newRowDNS(rowFirstA)
	r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", routedTo("second", rowFirstA), routedTo("dns", rowSecondA)))
	addSecondInstance(t, r, secondInstance{contentDNS{dest}, "other"}, false)
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, old.testMockProvider, kept...)
	safetyRecords(t, dest.testMockProvider, rowFirstA)
}

// forgetfulDNS stores no claims, so only the process knows what it wrote.
type forgetfulDNS struct{ contentDNS }

func (d forgetfulDNS) Capabilities() provider.Capabilities {
	capabilities := d.contentDNS.Capabilities()
	capabilities.SupportsOwnershipTXT = false
	return capabilities
}

// moveWith starts a reconciler where one address moves from old to dest and
// another one stays.
func moveWith(t *testing.T, old *rowDNS, dest provider.Provider, more ...source.Hostname) *Reconciler {
	t.Helper()
	hostnames := append([]source.Hostname{routedTo("dns", rowSecondA), routedTo("second", rowFirstA)}, more...)
	r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", hostnames...))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{old}}, configured{name: "second", kind: "other", dns: dest})
	return r
}

// The new server takes the address but refuses the next one, and will roll both
// back once it can list its records again. Until then the address is not there to
// stay, also while the server refuses to roll back.
func TestAnAddressStaysWhileItsNewInstanceCanRollItBack(t *testing.T) {
	for name, deleteErr := range map[string]error{"rolled back": nil, "rollback refused": errors.New("refused")} {
		t.Run(name, func(t *testing.T) {
			kept := []provider.Record{rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA)}
			old, dest := newRowDNS(kept...), newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			third := rowFirstA
			third.Target = "192.0.2.30"
			r := moveWith(t, old, secondInstance{contentDNS{dest}, "other"}, routedTo("second", third))
			dest.createFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, third) {
					return nil
				}
				dest.listErr = errors.New("unavailable")
				return errors.New("refused")
			}
			dest.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowFirstA) {
					return deleteErr
				}
				return nil
			}
			for range 4 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				dest.listErr = nil
				safetyRecords(t, old.testMockProvider, kept...)
			}
			dest.createFn, dest.deleteFn = nil, nil
			for range 3 {
				safetyReconcile(t, r)
			}
			safetyRecords(t, dest.testMockProvider, rowFirstA, safetyMarker(rowFirstA), third, safetyMarker(third))
			safetyRecords(t, old.testMockProvider, rowSecondA, safetyMarker(rowSecondA))
		})
	}
}

// unmarkedDNS is a second server without claims.
type unmarkedDNS struct{ secondInstance }

func (d unmarkedDNS) Capabilities() provider.Capabilities {
	return forgetfulDNS{d.contentDNS}.Capabilities()
}

// reloadingDNS answers with a new record only after a reload.
type reloadingDNS struct {
	unmarkedDNS
	pending *bool
}

func (d reloadingDNS) PublishPending() bool { return *d.pending }

// refreshingDNS reports only how the last refresh went.
type refreshingDNS struct {
	secondInstance
	pending *bool
}

func (d refreshingDNS) RetryPendingPublishWithOutcome(context.Context) error {
	if *d.pending {
		return errors.New("refused")
	}
	return nil
}

// The new server has stored the address, but does not answer with it yet.
func TestAnAddressStaysUntilItsNewInstanceHasReloaded(t *testing.T) {
	kept := []provider.Record{rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA)}
	check := func(t *testing.T, dest *rowDNS, backend provider.Provider, pending *bool) {
		t.Helper()
		old := newRowDNS(kept...)
		r := moveWith(t, old, backend)
		for range 2 {
			if _, err := r.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			safetyRecords(t, old.testMockProvider, kept...)
		}
		dest.createFn, *pending = nil, false
		safetyReconcile(t, r)
		safetyRecords(t, old.testMockProvider, rowSecondA, safetyMarker(rowSecondA))
	}
	t.Run("reload", func(t *testing.T) {
		dest, pending := newRowDNS(), false
		dest.createFn = func(context.Context, provider.Record) error {
			pending = true
			return nil
		}
		check(t, dest, reloadingDNS{unmarkedDNS{secondInstance{contentDNS{dest}, "other"}}, &pending}, &pending)
	})
	t.Run("refresh", func(t *testing.T) {
		dest, pending := newRowDNS(rowFirstA, safetyMarker(rowFirstA)), true
		check(t, dest, refreshingDNS{secondInstance{contentDNS{dest}, "other"}, &pending}, &pending)
	})
}

// Nothing else wants the name on the old server, so all of it can go there. The
// new server lists the address with its claim, but does not answer with it yet.
func TestALastAddressStaysUntilItsNewInstanceHasPublished(t *testing.T) {
	stored := []provider.Record{rowFirstA, safetyMarker(rowFirstA)}
	for name, backend := range map[string]func(*rowDNS, *bool) provider.Provider{
		"reload": func(dest *rowDNS, pending *bool) provider.Provider {
			return reloadingDNS{unmarkedDNS{secondInstance{contentDNS{dest}, "other"}}, pending}
		},
		"refresh": func(dest *rowDNS, pending *bool) provider.Provider {
			return refreshingDNS{secondInstance{contentDNS{dest}, "other"}, pending}
		},
	} {
		t.Run(name, func(t *testing.T) {
			old, dest, pending := newRowDNS(stored...), newRowDNS(), true
			r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", routedTo("second", rowFirstA)))
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{old}}, configured{name: "second", kind: "other", dns: backend(dest, &pending)})
			for range 3 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				safetyRecords(t, old.testMockProvider, stored...)
			}
			pending = false
			safetyReconcile(t, r)
			safetyRecords(t, old.testMockProvider)
		})
	}
}

// A replacement stops halfway. Before it can be undone, the address that it has
// written moves to an instance that does not have it. Taking the address back
// would leave it on neither server.
func TestAnUnfinishedReplacementKeepsAnAddressThatMoves(t *testing.T) {
	for name, tc := range map[string]struct {
		stays bool // another address of the name is still wanted here
		dest  provider.Provider
	}{
		"missing":                 {true, nil},
		"missing, nothing stays":  {false, nil},
		"refusing":                {true, secondInstance{contentDNS{refusingRowDNS()}, "other"}},
		"refusing, nothing stays": {false, secondInstance{contentDNS{refusingRowDNS()}, "other"}},
	} {
		t.Run(name, func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			src := newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("dns", rowSecondA))
			r := rowReconciler(t, contentDNS{dns}, src)
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "second", kind: "other", dns: tc.dest})
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, rowSecondA) {
					return nil
				}
				dns.listErr = errors.New("unavailable")
				return errors.New("refused")
			}
			if _, err := r.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(r.pendingReplacements) != 1 {
				t.Fatal("the replacement is not pending")
			}
			dns.createFn, dns.listErr = nil, nil

			src.hostnames = []source.Hostname{routedTo("second", rowFirstA)}
			want := []provider.Record{rowFirstA, safetyMarker(rowFirstA)}
			if tc.stays {
				src.hostnames = append(src.hostnames, routedTo("dns", rowSecondA))
				want = append(want, rowSecondA, safetyMarker(rowSecondA))
			}
			for range 3 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				dns.row(t, rowFirstA)
			}
			safetyRecords(t, dns.testMockProvider, want...)
		})
	}
}

// The deletion that should undo a replacement gets no reply and was not applied.
// The address then moves to an instance that does not have it, so it stays here,
// and the ID of its row shows that it is still dnsweaver's own.
func TestAnAddressThatStaysAfterAnUnresolvedRollbackGetsItsClaimBack(t *testing.T) {
	for name, claimFails := range map[string]bool{"claimed before": false, "never claimed": true} {
		t.Run(name, func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			src := newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("dns", rowSecondA))
			r := rowReconciler(t, dns, src)
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: dns}, configured{name: "second", kind: "other"})
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowSecondA) || claimFails && isRow(record, safetyMarker(rowFirstA)) {
					return errors.New("refused")
				}
				return nil
			}
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowFirstA) {
					return io.ErrUnexpectedEOF
				}
				return nil
			}
			for range 2 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				safetyRecords(t, dns.testMockProvider, rowFirstA)
			}
			dns.createFn, dns.deleteFn = nil, nil

			src.hostnames = []source.Hostname{routedTo("second", rowFirstA)}
			for range 2 {
				if _, err := r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
			}
		})
	}
}

func refusingRowDNS() *rowDNS {
	dns := newRowDNS()
	dns.createFn = func(context.Context, provider.Record) error { return errors.New("refused") }
	return dns
}

// An additive instance leaves a text record that somebody else made alone. That
// one can go at any time, so it does not stand for the workload's own.
func TestATextStaysWhileItsNewInstanceDoesNotOwnIt(t *testing.T) {
	blue, green := rowText("blue"), rowText("green")
	kept := []provider.Record{blue, safetyMarker(blue), green, safetyMarker(green)}
	old, dest := newRowDNS(kept...), newRowDNS(blue)
	r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", routedTo("dns", green), routedTo("second", blue)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{old}},
		configured{name: "second", kind: "other", dns: secondInstance{contentDNS{dest}, "other"}})
	for _, instance := range r.providers.All() {
		if instance.Name() == "second" {
			instance.Mode = provider.ModeAdditive
		}
	}
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, old.testMockProvider, kept...)
}

func rowText(target string) provider.Record {
	return provider.Record{Hostname: rowFirstA.Hostname, Type: provider.RecordTypeTXT, Target: target, TTL: 300}
}

// The new server cannot say whose the address is, and this process has not
// written it. Once it has, the old server is done with it.
func TestAnAddressStaysWhileNobodyKnowsWhoseTheNewOneIs(t *testing.T) {
	kept := []provider.Record{rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA)}
	old, dest := newRowDNS(kept...), newRowDNS(rowFirstA)
	r := moveWith(t, old, unmarkedDNS{secondInstance{contentDNS{dest}, "other"}})
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, old.testMockProvider, kept...)

	if err := dest.Delete(t.Context(), rowFirstA); err != nil {
		t.Fatal(err)
	}
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, dest.testMockProvider, rowFirstA)
	safetyRecords(t, old.testMockProvider, rowSecondA, safetyMarker(rowSecondA))
}

// quotedDNS stores what a quoted TXT value stands for.
type quotedDNS struct{ contentDNS }

func (quotedDNS) TXTPresentationText() {}

// A missing instance cannot tell how it stores the value.
func TestAQuotedTextStaysUntilItsNewInstanceStarts(t *testing.T) {
	for _, text := range []struct{ declared, listed string }{
		{"blue", "blue"},
		{`"blue"`, "blue"},
		{`"\"blue\""`, `"blue"`},
		{`"blue"`, `"bl" "ue"`},
	} {
		blue, green := rowText(text.listed), rowText("green")
		dns := newRowDNS(blue, safetyMarker(blue), green, safetyMarker(green))
		r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("missing", rowText(text.declared)), routedTo("dns", green)))
		startWith(t, r, configured{name: "dns", kind: "healthy", dns: quotedDNS{contentDNS{dns}}}, configured{name: "missing", kind: "other"})
		safetyReconcile(t, r)
		safetyRecords(t, dns.testMockProvider, blue, safetyMarker(blue), green, safetyMarker(green))
	}
}

// One workload stays, one has moved to a missing instance, and an IPv6 address
// is not wanted anywhere. Only the moved record waits.
func TestAMissingInstanceHoldsNoOtherTypeOfItsName(t *testing.T) {
	dns := newRowDNS(rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA), rowAAAA, safetyMarker(rowAAAA))
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("missing", rowSecondA)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA))
}

// The old server must still know an address as its own when the new one has it.
func TestAMovingAddressIsNotForgotten(t *testing.T) {
	old, dest := newRowDNS(), newRowDNS()
	src := newTestMockSource("native", routedTo("dns", rowFirstA))
	r := rowReconciler(t, forgetfulDNS{contentDNS{old}}, src)
	addSecondInstance(t, r, secondInstance{contentDNS{dest}, "other"}, false)
	safetyReconcile(t, r)

	src.hostnames = []source.Hostname{routedTo("second", rowFirstA), routedTo("dns", rowSecondA)}
	refuse := true
	dest.createFn = func(context.Context, provider.Record) error {
		if refuse {
			return errors.New("refused")
		}
		return nil
	}
	for range 2 {
		if _, err := r.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		safetyRecords(t, old.testMockProvider, rowFirstA, rowSecondA)
	}
	refuse = false
	safetyReconcile(t, r)
	safetyReconcile(t, r)
	safetyRecords(t, old.testMockProvider, rowSecondA)
}

// Two records of one name are declared for two servers with different targets. An
// outage of one holds back no change on the other.
func TestAMissingInstanceHoldsNoChangeOfAnotherTarget(t *testing.T) {
	public := rowFirstA
	public.Target = "198.51.100.10"
	for _, tc := range []struct{ old, changed provider.Record }{{rowFirstA, rowSecondA}, {rowOldCNAME, rowNewCNAME}, {rowOldCNAME, rowFirstA}} {
		dns := newRowDNS(tc.old, safetyMarker(tc.old))
		r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", tc.changed), routedTo("missing", public)))
		startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
		safetyReconcile(t, r)
		safetyRecords(t, dns.testMockProvider, tc.changed, safetyMarker(tc.changed))
	}
}

// A CNAME moves to an instance that has not started, and another workload wants a
// different one at the same name. Without claims, only the moved record itself
// shows that it is still needed.
func TestAMovedCNAMEIsNotReplacedBeforeItsInstanceStarts(t *testing.T) {
	for _, tracking := range []bool{false, true} {
		stored := []provider.Record{rowOldCNAME}
		if tracking {
			stored = append(stored, safetyMarker(rowOldCNAME))
		}
		for _, elsewhere := range []string{"other", "healthy"} {
			dns := newRowDNS(stored...)
			hostnames := []source.Hostname{routedTo("missing", rowOldCNAME), routedTo("dns", rowNewCNAME)}
			if elsewhere == "healthy" { // Nothing declares the old one, but the missing instance can.
				hostnames = hostnames[1:]
			}
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", hostnames...))
			r.config.OwnershipTracking = tracking
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: elsewhere})
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, stored...)
		}
	}
}

// The same move, but the other workload wants an address, which can replace the
// CNAME only by deleting it.
func TestAMovedCNAMEIsNotReplacedByAnAddress(t *testing.T) {
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("missing", rowOldCNAME), routedTo("dns", rowFirstA)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowOldCNAME, safetyMarker(rowOldCNAME))
}

// A workload selects two servers whose targets differ. What it wants on the missing
// one says nothing about the one that runs, also if that still has the same target.
func TestAMissingInstanceHoldsNoServerOfItsOwnWorkload(t *testing.T) {
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", source.Hostname{Name: rowOldCNAME.Hostname, Source: "native"}))
	r.listers[0].(*testMockWorkloadLister).workloads[0].Labels = map[string]string{"dnsweaver.instances": "dns,missing"}
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other", target: rowOldCNAME.Target})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowNewCNAME, safetyMarker(rowNewCNAME))
}

// Records that wait for their new instance are not lost. They are most of the
// ones that go, and must not stop the cleanup of the one that did.
func TestWaitingRecordsAreNoLargeDrop(t *testing.T) {
	var hostnames []source.Hostname
	var want []provider.Record
	for _, name := range []string{"one.example.com", "two.example.com"} {
		moved := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
		stays := moved
		stays.Target = "192.0.2.20"
		hostnames = append(hostnames, routedTo("missing", moved), routedTo("dns", stays))
		want = append(want, moved, safetyMarker(moved), stays, safetyMarker(stays))
	}
	dns := newRowDNS(append(ownedAt("gone.example.com"), want...)...)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", hostnames...))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, want...)
}

// A selection with an unknown name is a mistake that says nothing about where the
// records belong, also when it names an instance that has not started as well.
// Another workload still has records here, so the cleanup would run.
func TestAnUnknownNameBesideAMissingInstanceStopsRemovals(t *testing.T) {
	gone := ownedAt("gone.example.com")
	for _, tc := range []struct {
		named, selection string
		removed          bool
	}{{"", "missing", true}, {"", "missing,typo", false}, {"missing", "dns", true}, {"missing", "dns,typo", false}} {
		other := rowFirstA
		other.Hostname = "other.example.com"
		dns := newRowDNS(append(gone, rowFirstA, safetyMarker(rowFirstA))...)
		hostnames := []source.Hostname{routedTo("", rowFirstA)}
		if tc.named != "" {
			hostnames = append(hostnames, routedTo(tc.named, other))
		}
		r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", hostnames...))
		lister := r.listers[0].(*testMockWorkloadLister)
		mistaken := lister.workloads[0]
		mistaken.ID, mistaken.Name = "mistaken", "mistaken"
		mistaken.Labels = map[string]string{"dnsweaver.instances": tc.selection}
		lister.workloads = append(lister.workloads, mistaken)
		startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{dns}}, configured{name: "missing", kind: "other"})
		safetyReconcile(t, r)

		want := []provider.Record{rowFirstA, safetyMarker(rowFirstA)}
		if !tc.removed {
			want = append(want, gone...)
		}
		t.Log(tc)
		safetyRecords(t, dns.testMockProvider, want...)
	}
}

// filteredDNS is one of several instances of a server that lists every record,
// whatever the zone of the instance is.
type filteredDNS struct {
	contentDNS
	name, zone string
	filters    bool // It lists only the names in its zone.
}

func (d filteredDNS) Name() string { return d.name }

func (d filteredDNS) FilteredStore() (store, zone string) {
	if d.filters {
		return "same", d.zone
	}
	return "same", ""
}

func (d filteredDNS) List(ctx context.Context) ([]provider.Record, error) {
	records, err := d.contentDNS.List(ctx)
	if !d.filters {
		return records, err
	}
	return slices.DeleteFunc(slices.Clone(records), func(record provider.Record) bool {
		return !strings.HasSuffix(record.Hostname, "."+d.zone)
	}), err
}

func (d filteredDNS) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{Type: "mock", Endpoint: "same", Zone: d.zone}
}

// Each instance sees the other one's records and claims. It must take them for
// the other one's, also when a claim for the whole name is still their only one.
func TestInstancesOfOneStoreKeepEachOthersRecords(t *testing.T) {
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	other := provider.Record{Hostname: "other.example.com", Type: provider.RecordTypeA, Target: "192.0.2.50", TTL: 300}
	dns := newRowDNS(slices.Concat(ownedAt(other.Hostname), ownedAt("gone.example.com"), []provider.Record{rowFirstA, rowAAAA, name})...)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("second", rowAAAA), routedTo("second", other)))
	startWith(t, r, configured{name: "dns", kind: "mock", dns: filteredDNS{contentDNS{dns}, "dns", "example.com", false}},
		configured{name: "second", kind: "mock", dns: filteredDNS{contentDNS{dns}, "second", "sub.example.com", false}})
	refuse := true
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if refuse && isRow(record, safetyMarker(rowAAAA)) {
			return errors.New("refused")
		}
		return nil
	}
	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := append(ownedAt(other.Hostname), rowFirstA, rowAAAA, safetyMarker(rowFirstA))
	safetyRecords(t, dns.testMockProvider, append(want, name)...)

	refuse = false
	for range 3 {
		if result := safetyReconcile(t, r); len(result.Deleted()) != 0 {
			t.Fatalf("removed a record of the other instance: %v", result.Actions)
		}
	}
	safetyRecords(t, dns.testMockProvider, append(want, safetyMarker(rowAAAA))...)
}

// Three addresses of one name come from two instances. Neither may count what
// the other one keeps there as a large drop and stop the cleanup.
func TestAnotherInstancesRecordsAreNoLargeDrop(t *testing.T) {
	third := rowFirstA
	third.Target = "192.0.2.30"
	wanted := []provider.Record{rowFirstA, safetyMarker(rowFirstA), rowSecondA, safetyMarker(rowSecondA), third, safetyMarker(third)}
	dns := newRowDNS(append(ownedAt("gone.example.com"), wanted...)...)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA), routedTo("second", rowSecondA), routedTo("second", third)))
	startWith(t, r, configured{name: "dns", kind: "mock", dns: filteredDNS{contentDNS{dns}, "dns", "example.com", false}},
		configured{name: "second", kind: "mock", dns: filteredDNS{contentDNS{dns}, "second", "sub.example.com", false}})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, wanted...)
}

// Both instances see the two addresses that stay. The drop is three of five
// records, not three of seven, so the cleanup has to stop.
func TestARecordThatTwoInstancesSeeCountsOnce(t *testing.T) {
	first := provider.Record{Hostname: "app.sub.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	second := first
	second.Target = "192.0.2.20"
	want := []provider.Record{first, safetyMarker(first), second, safetyMarker(second)}
	for i := range 3 {
		want = append(want, ownedAt(fmt.Sprintf("gone%d.example.com", i))...)
	}
	dns := newRowDNS(want...)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", first), routedTo("second", second)))
	startWith(t, r, configured{name: "dns", kind: "mock", dns: filteredDNS{contentDNS{dns}, "dns", "example.com", true}},
		configured{name: "second", kind: "mock", dns: filteredDNS{contentDNS{dns}, "second", "sub.example.com", true}})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, want...)
}

// One instance wants two targets, which is a mistake of its own. The other one
// must still see that it does not agree with both.
func TestAConflictIsFoundInEveryOrder(t *testing.T) {
	first := provider.Record{Hostname: "app.sub.example.com", Type: provider.RecordTypeCNAME, Target: "one.example.com", TTL: 300}
	other := first
	other.Target = "two.example.com"
	for _, single := range []string{"dns", "second"} {
		both := map[string]string{"dns": "second", "second": "dns"}[single]
		for _, wanted := range [][]source.Hostname{
			{routedTo(single, first), routedTo(both, first), routedTo(both, other)},
			{routedTo(both, other), routedTo(both, first), routedTo(single, first)},
		} {
			dns := newRowDNS(other, safetyMarker(other))
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", wanted...))
			startWith(t, r, configured{name: "dns", kind: "mock", dns: filteredDNS{contentDNS{dns}, "dns", "example.com", true}},
				configured{name: "second", kind: "mock", dns: filteredDNS{contentDNS{dns}, "second", "sub.example.com", true}})
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, other, safetyMarker(other))
		}
	}
}

// One server can answer a name with one CNAME only. Two instances that want
// different answers there would replace each other's in every cycle.
func TestInstancesOfOneStoreDoNotReplaceEachOthersAnswer(t *testing.T) {
	alias := func(target string) provider.Record {
		return provider.Record{Hostname: "app.sub.example.com", Type: provider.RecordTypeCNAME, Target: target, TTL: 300}
	}
	address := provider.Record{Hostname: "app.sub.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	for name, tc := range map[string]struct {
		second provider.Record
		reason string
	}{
		"other target": {alias("two.example.com"), errSharedCNAMETargets},
		"other type":   {address, errCNAMEWithOtherTypes},
		"same target":  {alias("one.example.com"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			first := alias("one.example.com")
			dns := newRowDNS(first, safetyMarker(first))
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", first), routedTo("second", tc.second)))
			startWith(t, r, configured{name: "dns", kind: "mock", dns: filteredDNS{contentDNS{dns}, "dns", "example.com", true}},
				configured{name: "second", kind: "mock", dns: filteredDNS{contentDNS{dns}, "second", "sub.example.com", true}})
			for range 3 {
				result := safetyReconcile(t, r)
				if held := slices.ContainsFunc(result.Skipped(), func(a Action) bool { return a.Error == tc.reason }); tc.reason != "" && !held {
					t.Errorf("the conflict was not reported: %v", result.Actions)
				}
				safetyRecords(t, dns.testMockProvider, first, safetyMarker(first))
			}
		})
	}
}

// Finishing a write that dnsweaver made takes nothing from a missing instance.
func TestAMissingInstanceDoesNotHoldRepairsAndPublication(t *testing.T) {
	dns := newRowDNS()
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA)))
	publisher := &publishingDNS{contentDNS: contentDNS{dns}}
	startWith(t, r, configured{name: "dns", kind: "mock", dns: publisher}, configured{name: "missing", kind: "mock"})
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if record.Type == provider.RecordTypeTXT {
			return errors.New("refused")
		}
		return nil
	}
	if result, err := r.Reconcile(t.Context()); err != nil || result.FailedCount() == 0 {
		t.Fatalf("the claim was not refused: %v", err)
	}
	safetyRecords(t, dns.testMockProvider, rowFirstA)
	dns.createFn = nil
	safetyReconcile(t, r)

	safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
	if publisher.retries != 2 {
		t.Errorf("published %d times, want once in each cycle", publisher.retries)
	}
}

type publishingDNS struct {
	contentDNS
	retries int
}

func (d *publishingDNS) RetryPendingPublishWithOutcome(context.Context) error {
	d.retries++
	return nil
}

func TestAMissingInstanceHoldsAReplacementByAnEvent(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%t", missing), func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native"))
			instances, want := []configured{{name: "dns", kind: "mock", dns: contentDNS{dns}}}, rowNewCNAME
			if missing {
				instances, want = append(instances, configured{name: "missing", kind: "mock"}), rowOldCNAME
			}
			startWith(t, r, instances...)
			if _, err := r.ReconcileHostname(t.Context(), rowOldCNAME.Hostname); err != nil {
				t.Fatal(err)
			}
			safetyRecords(t, dns.testMockProvider, want, safetyMarker(want))
		})
	}
}

func TestAMissingInstanceHoldsTheTakeoverOfUntaggedMarkers(t *testing.T) {
	untagged := safetyMarker(rowFirstA)
	untagged.Target = provider.MakeMemberOwnershipValue("", rowFirstA, nil)
	dns := newRowDNS(rowFirstA, untagged)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", rowFirstA)))
	r.config.ClaimUntaggedRecords = true
	startWith(t, r, configured{name: "dns", kind: "mock", dns: contentDNS{dns}}, configured{name: "missing", kind: "mock"})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, untagged, safetyMarker(rowFirstA))

	startWith(t, r, configured{name: "dns", kind: "mock", dns: contentDNS{dns}})
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
}

// Whether a damaged marker of this owner covers the address cannot be read.
func TestADamagedMarkerStopsADeletion(t *testing.T) {
	damaged := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	damaged.Target += ",record-version=2,record-type=A"
	dns := newRowDNS(rowFirstA, rowSecondA, safetyMarker(rowFirstA), safetyMarker(rowSecondA), damaged)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target)))
	safetyReconcile(t, r)

	safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA, safetyMarker(rowFirstA), safetyMarker(rowSecondA), damaged)
}

// A claim for the whole name never covered a mail record, so its withdrawal
// must not end in a claim for one.
func TestAWithdrawnNameClaimIsNoProofForAMailRecord(t *testing.T) {
	kept, unclaimed := rowMX("mail1.example.net"), rowMX("mail2.example.net")
	name := provider.OwnershipRecord(rowFirstA.Hostname, 300, "test-instance", nil)
	dns := newRowDNS(kept, unclaimed, safetyMarker(kept), name)
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", *hintedMX(kept.Hostname, kept.Target, 10)))
	r.providers.All()[0].Mode = provider.ModeAuthoritative
	withdrawn := false
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, name) {
			withdrawn, dns.listErr = true, errors.New("unavailable")
		}
		return nil
	}
	safetyReconcile(t, r)
	if !withdrawn || len(r.pendingMemberOwnership) != 0 {
		t.Fatalf("withdrawn = %t, pending claims = %+v; want none for a mail record", withdrawn, r.pendingMemberOwnership)
	}
	dns.deleteFn, dns.listErr = nil, nil
	safetyReconcile(t, r)

	safetyRecords(t, dns.testMockProvider, kept, safetyMarker(kept))
}

// silentRowDNS gives each record an ID and does not report it for a write.
type silentRowDNS struct{ *rowDNS }

func (d silentRowDNS) Create(ctx context.Context, record provider.Record) error {
	return d.rowDNS.Create(unreported(ctx), record)
}

func (d silentRowDNS) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	return d.rowDNS.CreateWithOutcome(unreported(ctx), record)
}

// Between the withdrawal and the refused deletion, another writer replaces the
// row. The claim must not go to that row from the older snapshot.
func TestRefusedRollbackDoesNotClaimAReplacedRow(t *testing.T) {
	for _, reported := range []bool{true, false} {
		t.Run(fmt.Sprintf("row reported=%t", reported), func(t *testing.T) {
			dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
			var backend provider.Provider = dns
			if !reported {
				backend = silentRowDNS{dns}
			}
			src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
			r := rowReconciler(t, backend, src)
			dns.createFn = func(_ context.Context, record provider.Record) error {
				if isRow(record, rowSecondA) {
					return errors.New("quota exceeded")
				}
				return nil
			}
			replaced := false
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if !isRow(record, rowFirstA) {
					return nil
				}
				if replaced {
					dns.recreate(rowFirstA)
				}
				return errors.New("refused")
			}
			safetyReconcile(t, r)
			if reported {
				safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
			} else {
				// Without its ID, the record cannot be told from a replacement.
				dns.recreate(rowFirstA)
			}

			replaced = true
			for range 3 {
				safetyReconcile(t, r)
				for _, row := range dns.records {
					if isRow(row, safetyMarker(rowFirstA)) {
						t.Fatalf("records = %+v; want no claim on the other writer's row", dns.records)
					}
				}
			}
		})
	}
}

// One address can be claimed again, but the deletion of the other one is still
// unresolved. That must stay visible.
func TestUnresolvedRollbackStaysReported(t *testing.T) {
	third := rowFirstA
	third.Target = "192.0.2.30"
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target), *hintedA(third.Hostname, third.Target))
	r := rowReconciler(t, contentDNS{dns}, src)
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, third) {
			return errors.New("quota exceeded")
		}
		return nil
	}
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		switch {
		case isRow(record, rowFirstA):
			return io.ErrUnexpectedEOF
		case isRow(record, rowSecondA):
			dns.listErr = errors.New("unavailable")
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	dns.createFn, dns.deleteFn, dns.listErr = nil, nil, nil

	for range 3 {
		result, err := r.Reconcile(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(result.Actions, func(action Action) bool {
			return action.Status == StatusFailed && action.Target == rowFirstA.Target
		}) {
			t.Fatalf("actions = %+v; want the unresolved deletion of %s", result.Actions, rowFirstA.Target)
		}
	}
	dns.row(t, rowFirstA)
}

// The second address never got its claim, and its rollback is refused while the
// one of the first is unresolved. It gets the claim when the backend takes it.
func TestRefusedRollbackClaimsAnAnswerThatNeverHadAClaim(t *testing.T) {
	dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
	src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
	r := rowReconciler(t, contentDNS{dns}, src)
	dns.createFn = func(_ context.Context, record provider.Record) error {
		if isRow(record, safetyMarker(rowSecondA)) {
			return errors.New("refused")
		}
		return nil
	}
	dns.deleteFn = func(_ context.Context, record provider.Record) error {
		switch {
		case isRow(record, rowFirstA):
			return io.ErrUnexpectedEOF
		case isRow(record, rowSecondA):
			return errors.New("refused")
		}
		return nil
	}
	safetyReconcile(t, r)
	safetyRecords(t, dns.testMockProvider, rowFirstA, rowSecondA)
	dns.createFn, dns.deleteFn = nil, nil

	safetyReconcile(t, r)

	dns.row(t, safetyMarker(rowSecondA))
}

// The rollback of the first address was refused and its claim is back. Whoever
// then removes the claim releases the address, whatever its record ID says.
func TestReleasedAnswerIsNotRolledBack(t *testing.T) {
	for _, backend := range rowBackends {
		for _, before := range []string{"rollback refused", "no rollback yet"} {
			t.Run(backend.name+"/"+before, func(t *testing.T) {
				dns, rows := backend.dns()
				rows.put(rowOldCNAME)
				rows.put(safetyMarker(rowOldCNAME))
				src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target), *hintedA(rowSecondA.Hostname, rowSecondA.Target))
				r := rowReconciler(t, dns, src)
				rows.createFn = func(_ context.Context, record provider.Record) error {
					if !isRow(record, rowSecondA) {
						return nil
					}
					if before == "no rollback yet" {
						rows.listErr = errors.New("unavailable")
					}
					return errors.New("quota exceeded")
				}
				rows.deleteFn = func(_ context.Context, record provider.Record) error {
					if isRow(record, rowFirstA) {
						return errors.New("refused")
					}
					return nil
				}
				safetyReconcile(t, r)
				rows.listErr = nil
				safetyRecords(t, rows.testMockProvider, rowFirstA, safetyMarker(rowFirstA))

				rows.deleteFn = nil
				rows.drop(safetyMarker(rowFirstA))
				safetyReconcile(t, r)

				safetyRecords(t, rows.testMockProvider, rowFirstA)
				if len(r.pendingReplacements) != 0 {
					t.Fatal("the name stays blocked")
				}
			})
		}
	}
}

// The answer has no claim yet, and one of the reads around its rollback fails.
// Whichever it is, the name must not stay blocked by an answer nobody claims.
func TestUnreadableOwnershipKeepsThePendingClaim(t *testing.T) {
	beforeRollback := false
	for failing := 1; ; failing++ {
		dns := newRowDNS(rowOldCNAME, safetyMarker(rowOldCNAME))
		r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target)))
		claimFailed, listings := false, 0
		dns.createFn = func(_ context.Context, record provider.Record) error {
			if isRow(record, safetyMarker(rowFirstA)) {
				claimFailed = true
				return errors.New("refused")
			}
			return nil
		}
		dns.beforeList = func() error {
			if claimFailed {
				listings++
			}
			if listings == failing {
				return errors.New("unavailable")
			}
			return nil
		}
		result, err := r.Reconcile(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if listings < failing {
			break
		}
		beforeRollback = beforeRollback || slices.ContainsFunc(result.Actions, func(action Action) bool {
			return strings.Contains(action.Error, "retiring rollback ownership")
		})
		dns.createFn, dns.beforeList = nil, nil

		safetyReconcile(t, r)
		safetyReconcile(t, r)

		t.Logf("read %d failed: %+v", failing, result.Actions)
		safetyRecords(t, dns.testMockProvider, rowFirstA, safetyMarker(rowFirstA))
	}
	if !beforeRollback {
		t.Fatal("no failed read kept the answer from being rolled back")
	}
}

// Compact storage has withdrawn the claim when the inventory becomes unreadable.
// The error is about the ownership state, but no claim stands any more.
func TestUnreadableInventoryAfterAWithdrawalKeepsTheRecord(t *testing.T) {
	dns := newRowDNS()
	src := newTestMockSource("native", *hintedA(rowFirstA.Hostname, rowFirstA.Target))
	r := ownershipReconciler(t, contentDNS{dns}, "test-instance", src, false, "compact")
	safetyReconcile(t, r)
	dns.row(t, rowFirstA)
	src.hostnames = nil
	dns.afterCreate = func(record provider.Record) error {
		if _, err := provider.DecodeOwnershipManifest(record.Target); err == nil {
			dns.listErr = fmt.Errorf("%w: page unreadable", provider.ErrOwnershipState)
		}
		return nil
	}
	safetyReconcile(t, r)
	if dns.listErr == nil {
		t.Fatal("the claim was not withdrawn")
	}
	dns.row(t, rowFirstA)
	dns.afterCreate, dns.listErr = nil, nil

	safetyReconcile(t, r)
	safetyReconcile(t, r)

	for _, row := range dns.records {
		if isRow(row, rowFirstA) {
			t.Fatalf("records = %+v; want the unwanted answer deleted", dns.records)
		}
	}
}
