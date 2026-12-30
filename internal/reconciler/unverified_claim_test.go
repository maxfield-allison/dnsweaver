package reconciler

import (
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// unverifiedDNS holds a text record that an older release may have stored
// differently from what its claim says.
type unverifiedDNS struct{ contentDNS }

func (unverifiedDNS) ValidateWorkloadClaim(record provider.Record, claim string) error {
	return provider.CheckTXTClaim(record, claim)
}

type unverifiedSecond struct{ secondInstance }

func (unverifiedSecond) ValidateWorkloadClaim(record provider.Record, claim string) error {
	return provider.CheckTXTClaim(record, claim)
}

func TestAnUnverifiedTextClaimHoldsItsRecord(t *testing.T) {
	text := provider.Record{Hostname: rowFirstA.Hostname, Type: provider.RecordTypeTXT, Target: `a\b`, TTL: 300}
	changed := text
	changed.Target = "changed"
	for name, wanted := range map[string][]provider.Record{
		"still declared": {text},
		"changed":        {changed},
		"removed":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			dns := newRowDNS(text, safetyMarker(text))
			src := newTestMockSource("native")
			for _, record := range wanted {
				src.hostnames = append(src.hostnames, routedTo("dns", record))
			}
			r := rowReconciler(t, contentDNS{dns}, src)
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: unverifiedDNS{contentDNS{dns}}})
			for range 2 {
				result, err := r.Reconcile(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				named := func(action Action) bool {
					return strings.Contains(action.Error, `instance "test-instance"`) && strings.Contains(action.Error, "a TXT value with a backslash")
				}
				if wanted != nil && !slices.ContainsFunc(result.Actions, named) {
					t.Errorf("actions = %+v; want the owner and the reason for the hold", result.Actions)
				}
			}
			safetyRecords(t, dns.testMockProvider, text, safetyMarker(text))
		})
	}
}

// 3.x would not recognize the value after a downgrade and write another one.
func TestATextWithABackslashIsRefusedWhereOlderReleasesChangedIt(t *testing.T) {
	text, green := rowText(`a\b`), rowText("green")
	dns := newRowDNS(green, safetyMarker(green))
	r := rowReconciler(t, contentDNS{dns}, newTestMockSource("native", routedTo("dns", text), routedTo("dns", green)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: unverifiedDNS{contentDNS{dns}}})
	result, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(result.Actions, func(action Action) bool { return strings.Contains(action.Error, "without escapes") }) {
		t.Errorf("actions = %+v; want the reason", result.Actions)
	}
	safetyRecords(t, dns.testMockProvider, green, safetyMarker(green))
}

// The value at the new server is somebody else's, although an old claim there
// names it. The old server has the last one that is dnsweaver's own.
func TestATextStaysWhileItsNewInstanceHasAnUnverifiedClaim(t *testing.T) {
	text, green := rowText(`a\b`), rowText("green")
	kept := []provider.Record{text, safetyMarker(text), green, safetyMarker(green)}
	old, dest := newRowDNS(kept...), newRowDNS(rowText("ab"), safetyMarker(text), text)
	r := rowReconciler(t, contentDNS{old}, newTestMockSource("native", routedTo("dns", green), routedTo("second", text)))
	startWith(t, r, configured{name: "dns", kind: "healthy", dns: contentDNS{old}},
		configured{name: "second", kind: "other", dns: unverifiedSecond{secondInstance{contentDNS{dest}, "other"}}})
	for range 2 {
		if _, err := r.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	safetyRecords(t, old.testMockProvider, kept...)
}
