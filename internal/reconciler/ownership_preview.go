package reconciler

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// OwnershipContributor describes one source declaration before claims from
// different workloads or platforms are merged into a desired DNS member.
type OwnershipContributor struct {
	Source      string              `json:"source"`
	Router      string              `json:"router,omitempty"`
	Workload    string              `json:"workload,omitempty"`
	WorkloadID  string              `json:"workload_id,omitempty"`
	WorkloadKey string              `json:"workload_key,omitempty"`
	Platform    workload.Platform   `json:"platform,omitempty"`
	Kind        workload.Kind       `json:"kind,omitempty"`
	LabelDigest string              `json:"label_digest,omitempty"`
	Type        provider.RecordType `json:"type"`
	Target      string              `json:"target"`
	TTL         int                 `json:"ttl"`

	Declarations []OwnershipDeclaration `json:"declarations"`

	Record provider.Record `json:"-"`
}

// OwnershipDeclaration identifies a source declaration before same-workload
// claims are combined using the normal record hint precedence.
type OwnershipDeclaration struct {
	Source string `json:"source"`
	Router string `json:"router,omitempty"`
}

// OwnershipContributors runs one extraction pass over a fresh inventory and
// the configured discovery sources, using normal routing and record defaults.
// It performs no provider writes and does not create a running reconciler.
// The result includes separate contributors even when they request the same
// member. Complete is false for incomplete source data or unresolved routing.
// RequiresSelection identifies a claim that would route to this backend if it
// explicitly selected an instance. Binding must retain existing records there.
func OwnershipContributors(ctx context.Context, providers *provider.Registry, sources *source.Registry, instance *provider.ProviderInstance, hostname string, workloads []workload.Workload) (contributors []OwnershipContributor, complete, requiresSelection bool) {
	r := Reconciler{providers: providers}
	contributors = []OwnershipContributor{}
	complete = true
	var compiled desiredCompilation
	addClaims := func(claims source.Hostnames, w workload.Workload) {
		kubernetes := w.IsKubernetes()
		matching := make(source.Hostnames, 0, len(claims))
		declarations := make([]OwnershipDeclaration, 0, len(claims))
		for _, claim := range claims {
			if claim.NormalizedName() != hostname {
				continue
			}
			if claim.Validate() != nil {
				complete = false
				if kubernetes {
					// Runtime precedence sees even invalid declarations before validation.
					matching = append(matching, claim)
				}
				continue
			}
			matching = append(matching, claim)
			declarations = append(declarations, OwnershipDeclaration{Source: claim.Source, Router: claim.Router})
		}
		slices.SortFunc(declarations, func(a, b OwnershipDeclaration) int {
			return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Router, b.Router))
		})
		declarations = slices.Compact(declarations)
		if kubernetes {
			// Preserve source provenance above, then select the claims that can route.
			matching, _ = suppressKubernetesNativeDuplicates(matching)
			matching = matching.ValidHostnames()
		}
		for _, claim := range selectClaims(matching, true) {
			routes, missing, skipped := r.providersForClaim(claim, &compiled)
			if len(missing) != 0 || skipped != nil && (claim.Instances != nil || claim.RecordHints != nil && claim.RecordHints.Provider != "") {
				complete = false
			}
			for _, route := range routes {
				if route == instance {
					contributor := ownershipContributor(w, claim, desiredRecordForClaim(claim, route))
					contributor.Declarations = declarations
					contributors = append(contributors, contributor)
				}
			}
		}
	}
	for _, w := range workloads {
		claims, ok := sources.ExtractAllWithStatus(ctx, w)
		// The legacy marker carries no contributor ID. An inventory member
		// with omitted labels can hide a second contributor to any name.
		complete = complete && ok && w.Labels != nil
		addClaims(claims, w)
	}
	discovered, ok := sources.DiscoverAllWithStatus(ctx)
	addClaims(discovered, workload.Workload{})
	_, requiresSelection = compiled.Unselected[replacementKey{instance.Identity, hostname}]
	return contributors, complete && ok && ctx.Err() == nil, requiresSelection
}

func ownershipContributor(w workload.Workload, claim *source.Hostname, record provider.Record) OwnershipContributor {
	contributor := OwnershipContributor{
		Source: claim.Source, Router: claim.Router, Workload: w.Name, WorkloadID: w.ID,
		Platform: w.Platform, Kind: w.Kind, Type: record.Type, Target: record.Target,
		TTL: record.TTL, Record: record,
	}
	if w.ID != "" {
		contributor.WorkloadKey = dockerWorkloadKey(w.ID)
		encoded, _ := json.Marshal(w.Labels) // A map of strings always marshals.
		sum := sha256.Sum256(encoded)
		contributor.LabelDigest = hex.EncodeToString(sum[:])
	}
	return contributor
}
