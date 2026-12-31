package reconciler

import (
	"context"
	"log/slog"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

type extractedClaims struct {
	// TTLs of equivalent explicit declarations collapsed by selection.
	CollapsedTTLs map[*source.Hostname][]int
	Claims        []*source.Hostname
	DockerIDs     map[*source.Hostname]string
	Unlabeled     map[string]bool
	Unique        map[string]*source.Hostname
	Complete      bool
}

func (r *Reconciler) extractClaims(ctx context.Context, workloads []workload.Workload, result *Result) extractedClaims {
	extracted := extractedClaims{
		Unique:        make(map[string]*source.Hostname),
		CollapsedTTLs: make(map[*source.Hostname][]int),
		DockerIDs:     make(map[*source.Hostname]string), Unlabeled: make(map[string]bool),
		Complete: true,
	}
	origins := make(map[string]string)
	reportedDuplicates := make(map[string]struct{})

	for _, currentWorkload := range workloads {
		var dockerID string
		if r.dockerScope != "" && currentWorkload.Platform == workload.PlatformDocker {
			dockerID = dockerWorkloadKey(currentWorkload.ID)
			if currentWorkload.Labels == nil {
				extracted.Unlabeled[dockerID] = true
			}
		}
		hostnames, complete := r.sources.ExtractAllWithStatus(ctx, currentWorkload)
		if currentWorkload.IsKubernetes() {
			var routingComplete bool
			hostnames, routingComplete = suppressKubernetesNativeDuplicates(hostnames)
			complete = complete && routingComplete
		}
		if !complete {
			extracted.Complete = false
		}
		valid := r.validateClaims(hostnames, currentWorkload.Name, false, result)
		selected := selectClaimsWithTTLs(valid, r.dockerScope != "", extracted.CollapsedTTLs)
		for _, claim := range selected {
			if dockerID != "" {
				extracted.DockerIDs[claim] = dockerID
			}
			normalized := claim.NormalizedName()
			if firstWorkload, exists := origins[normalized]; exists && firstWorkload != currentWorkload.Name {
				duplicateKey := normalized + "\x00" + currentWorkload.Name
				if _, reported := reportedDuplicates[duplicateKey]; !reported {
					reportedDuplicates[duplicateKey] = struct{}{}
					result.HostnamesDuplicate++
					r.logger.Warn("duplicate hostname found in multiple workloads",
						slog.String("hostname", claim.Name),
						slog.String("first_workload", firstWorkload),
						slog.String("duplicate_workload", currentWorkload.Name),
					)
				}
			} else if !exists {
				origins[normalized] = currentWorkload.Name
			}
			extracted.Claims = append(extracted.Claims, claim)
			extracted.addUnique(claim)
		}
	}

	fileHostnames, complete := r.sources.DiscoverAllWithStatus(ctx)
	if !complete {
		extracted.Complete = false
	}
	validFiles := r.validateClaims(fileHostnames, "", true, result)
	for _, claim := range selectClaimsWithTTLs(validFiles, r.dockerScope != "", extracted.CollapsedTTLs) {
		extracted.Claims = append(extracted.Claims, claim)
		extracted.addUnique(claim)
	}

	return extracted
}

// An explicit Kubernetes route governs the matching simple native declaration
// on the same workload. Resolve that duplicate before validation so rejecting
// the explicit record cannot publish the simple declaration elsewhere.
func suppressKubernetesNativeDuplicates(hostnames source.Hostnames) (source.Hostnames, bool) {
	// A present key fences the native claim. Its value records whether at
	// least one explicit claim for that name passed hostname validation.
	var explicit map[string]bool
	for _, claim := range hostnames {
		if claim.Source != "kubernetes" || claim.RecordHints == nil || claim.RecordHints.Provider == "" {
			continue
		}
		if explicit == nil {
			explicit = make(map[string]bool)
		}
		name := claim.NormalizedName()
		explicit[name] = explicit[name] || claim.IsValid()
	}
	if len(explicit) == 0 {
		return hostnames, true
	}

	complete := true
	retained := hostnames[:0]
	for _, claim := range hostnames {
		if claim.Source == "dnsweaver" && claim.Router == "" && (claim.RecordHints == nil || claim.RecordHints.Provider == "") {
			if valid, found := explicit[claim.NormalizedName()]; found {
				// A rejected explicit declaration is insufficient evidence
				// to withdraw records that a valid simple claim had covered.
				complete = complete && (valid || !claim.IsValid())
				continue
			}
		}
		retained = append(retained, claim)
	}
	return retained, complete
}

func (r *Reconciler) validateClaims(hostnames source.Hostnames, workloadName string, fromFile bool, result *Result) source.Hostnames {
	validation := hostnames.ValidateAll()
	for _, invalid := range validation.Invalid {
		attrs := []any{
			slog.String("hostname", invalid.Hostname.Name),
			slog.String("source", invalid.Hostname.Source),
			slog.String("error", invalid.Error.Error()),
		}
		message := "skipping invalid hostname from workload"
		if fromFile {
			message = "skipping invalid hostname from file"
			attrs = append(attrs, slog.String("router", invalid.Hostname.Router))
		} else {
			attrs = append(attrs, slog.String("workload", workloadName))
		}
		r.logger.Warn(message, attrs...)
		result.HostnamesInvalid++
	}
	return validation.Valid
}

func (e *extractedClaims) addUnique(claim *source.Hostname) {
	normalized := claim.NormalizedName()
	if existing, found := e.Unique[normalized]; found {
		e.Unique[normalized] = mergeDuplicateHostname(existing, claim)
		return
	}
	e.Unique[normalized] = claim
}

// SelectRoutingClaims applies the same workload precedence to the offline
// routing check. The first entrypoint wins when a source emits several
// bare claims for one name.
func SelectRoutingClaims(hostnames source.Hostnames) []*source.Hostname {
	return selectClaims(hostnames, false)
}

func selectClaims(hostnames source.Hostnames, keepExplicit bool) []*source.Hostname {
	return selectClaimsWithTTLs(hostnames, keepExplicit, nil)
}

func selectClaimsWithTTLs(hostnames source.Hostnames, keepExplicit bool, collapsedTTLs map[*source.Hostname][]int) []*source.Hostname {
	selected := make([]*source.Hostname, 0, len(hostnames))
	for i := range hostnames {
		candidate := &hostnames[i]
		var sameName []int
		for index, existing := range selected {
			if existing.NormalizedName() == candidate.NormalizedName() {
				sameName = append(sameName, index)
			}
		}
		if len(sameName) == 0 {
			selected = append(selected, candidate)
			continue
		}
		if candidate.RecordHints == nil {
			mergedIntoHinted := false
			for _, index := range sameName {
				if selected[index].RecordHints != nil {
					selected[index] = mergeDuplicateHostname(selected[index], candidate)
					mergedIntoHinted = true
				}
			}
			if mergedIntoHinted {
				continue
			}
		}

		merged := false
		for _, index := range sameName {
			existing := selected[index]
			switch {
			case sameDeclaredMember(existing, candidate):
				// Keep both explicit declarations until their routed values and
				// defaults are known. Otherwise the first source can hide a conflict.
				if keepExplicit && existing.RecordHints != nil && candidate.RecordHints != nil {
					continue
				}
				if collapsedTTLs != nil && existing.RecordHints != nil && candidate.RecordHints != nil &&
					existing.RecordHints.TTL != candidate.RecordHints.TTL {
					collapsedTTLs[existing] = append(collapsedTTLs[existing], candidate.RecordHints.TTL)
				}
				selected[index] = mergeDuplicateHostname(existing, candidate)
				merged = true
			case existing.RecordHints == nil && candidate.RecordHints != nil:
				selected[index] = mergeDuplicateHostname(existing, candidate)
				merged = true
			case existing.RecordHints != nil && candidate.RecordHints == nil:
				selected[index] = mergeDuplicateHostname(existing, candidate)
				merged = true
			}
			if merged {
				break
			}
		}
		if !merged {
			candidate.Metadata = mergeInstanceMetadata(candidate.Metadata, selected[sameName[0]].Metadata)
			selected = append(selected, candidate)
		}
	}
	return selected
}

func sameDeclaredMember(a, b *source.Hostname) bool {
	if a.RecordHints == nil || b.RecordHints == nil {
		return a.RecordHints == nil && b.RecordHints == nil
	}
	if a.RecordHints.Provider != b.RecordHints.Provider ||
		!strings.EqualFold(a.RecordHints.Type, b.RecordHints.Type) {
		return false
	}
	recordA := provider.Record{Type: provider.RecordType(strings.ToUpper(a.RecordHints.Type)), Target: a.RecordHints.Target}
	recordB := provider.Record{Type: provider.RecordType(strings.ToUpper(b.RecordHints.Type)), Target: b.RecordHints.Target}
	if a.RecordHints.SRV != nil {
		recordA.SRV = &provider.SRVData{Priority: a.RecordHints.SRV.Priority, Weight: a.RecordHints.SRV.Weight, Port: a.RecordHints.SRV.Port}
	}
	if b.RecordHints.SRV != nil {
		recordB.SRV = &provider.SRVData{Priority: b.RecordHints.SRV.Priority, Weight: b.RecordHints.SRV.Weight, Port: b.RecordHints.SRV.Port}
	}
	if a.RecordHints.MX != nil {
		recordA.MX = &provider.MXData{Preference: a.RecordHints.MX.Preference}
	}
	if b.RecordHints.MX != nil {
		recordB.MX = &provider.MXData{Preference: b.RecordHints.MX.Preference}
	}
	return provider.SameRecordMember(recordA, recordB)
}
