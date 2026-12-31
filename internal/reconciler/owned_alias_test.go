package reconciler

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestOwnedAliasRetargetRequiresCurrentEvidence(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	sibling := old
	sibling.Hostname = "sibling.example.com"
	conflict := provider.Record{Hostname: old.Hostname, Type: provider.RecordTypeA, Target: "192.0.2.77", TTL: 300}
	for _, tc := range []struct {
		name                                     string
		mode                                     provider.OperationalMode
		unowned, partial, mixed, refuse, preview bool
		want                                     ActionStatus
	}{
		{name: "restart", mode: provider.ModeManaged, want: StatusSuccess},
		{name: "owned additive native", mode: provider.ModeAdditive, want: StatusSuccess},
		{name: "old memory and adoption", mode: provider.ModeManaged, unowned: true, want: StatusSkipped},
		{name: "authoritative still needs proof", mode: provider.ModeAuthoritative, unowned: true, want: StatusSkipped},
		{name: "incomplete", mode: provider.ModeManaged, partial: true, want: StatusSkipped},
		{name: "incomplete preview", mode: provider.ModeManaged, partial: true, preview: true, want: StatusSkipped},
		{name: "preview", mode: provider.ModeManaged, preview: true, want: StatusSuccess},
		{name: "mixed incomplete", mode: provider.ModeManaged, partial: true, mixed: true, want: StatusSkipped},
		{name: "mixed refused", mode: provider.ModeManaged, mixed: true, refuse: true, want: StatusSkipped},
		{name: "refused", mode: provider.ModeManaged, refuse: true, want: StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := []provider.Record{old, sibling}
			if tc.mixed {
				records = append(records, conflict)
			}
			r, backend, set, cache := setTestHarness(t, tc.mode, setTestCapabilities(false, true), records, claim)
			backend.provenance = provider.ProvenanceContainer
			native := &stateMockProvider{testMockProvider: backend}
			set.Instance.Provider = native
			if tc.refuse {
				set.Instance.Provider = refusedCNAMEUpdate{backend}
			}
			name := set.Instance.Name()
			cache.listedOwned[name] = append([]provider.Record(nil), records...)
			var prior []provider.Record
			if tc.unowned {
				cache.listedOwned[name] = []provider.Record{sibling}
				prior = []provider.Record{old}
				r.config.AdoptExisting = true
				r.config.OwnershipTracking = false
			}
			r.SetDryRun(tc.preview)
			actions, _ := r.reconcileDesiredSetWithState(t.Context(), set, cache, prior, !tc.partial, true)
			if len(actions) != 1 || actions[0].Status != tc.want || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
				t.Fatalf("actions=%+v creates=%v deletes=%v", actions, backend.GetCreated(), backend.GetDeleted())
			}
			changed := tc.want == StatusSuccess && !tc.preview
			if (len(native.Updated()) == 1) != changed {
				t.Fatalf("native calls = %v", native.Updated())
			}
			if !backendOwnsMember(set.Instance, sibling, cache) {
				t.Fatal("lost the sibling with the same target")
			}
			desired := set.Members[0].Record
			if backendOwnsMember(set.Instance, desired, cache) != changed || backendOwnsMember(set.Instance, old, cache) != (!tc.unowned && !changed) {
				t.Fatalf("stale owned members: %v", cache.listedOwned[name])
			}
			got, _ := cache.getExistingRecords(name, old.Hostname, old.Type)
			if recordMemberPresent(got, desired) != changed || recordMemberPresent(got, old) == changed {
				t.Fatalf("wrong record snapshot %v", got)
			}
		})
	}
}
