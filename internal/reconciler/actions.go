// Package reconciler implements the core logic for comparing desired DNS state
// (from sources) with actual DNS state (from providers) and applying changes.
package reconciler

import (
	"log/slog"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// typesConflict reports whether a record of type desired can be created at a
// name that already holds a record of type existing.
//
// DNS only forbids one combination: a CNAME is exclusive and cannot share an
// owner name with any other data (RFC 1034 §3.6.2, RFC 2181 §10.1). Every other
// pairing is legal and common in practice — A + AAAA for dual-stack, either of
// them alongside an HTTPS/SVCB record, SRV alongside address records. Treating
// those as conflicts made dnsweaver skip its own hostnames forever once a second
// record type appeared, including the companion HTTPS record the Technitium
// provider creates itself (issue #165).
//
// Callers handle the same-type case before reaching here; TXT ownership markers
// are filtered out upstream and never reach this comparison.
func typesConflict(desired, existing provider.RecordType) bool {
	return desired == provider.RecordTypeCNAME || existing == provider.RecordTypeCNAME
}

// isSelfReferential reports whether target names the record's own hostname,
// which would create a CNAME pointing at itself (a resolution loop). This
// happens when the configured TARGET is itself a discovered hostname — e.g. a
// reverse proxy that also has a router rule of its own.
func isSelfReferential(hostname, target string, recordType provider.RecordType) bool {
	if recordType != provider.RecordTypeCNAME {
		return false
	}
	return source.NormalizeHostname(hostname) == source.NormalizeHostname(target)
}

// warnOnce logs msg at warn level the first time key is seen and at debug
// level after that. It is for conditions that cannot resolve on their own, where
// repeating the warning every interval is pure noise (issue #165).
func (r *Reconciler) warnOnce(key, msg string, attrs ...any) {
	r.mu.Lock()
	_, seen := r.warnedOnce[key]
	if !seen {
		if r.warnedOnce == nil {
			r.warnedOnce = make(map[string]struct{})
		}
		r.warnedOnce[key] = struct{}{}
	}
	r.mu.Unlock()

	if seen {
		r.logger.Debug(msg, attrs...)
		return
	}
	r.logger.Warn(msg, attrs...)
}

// warnSelfReferentialOnce reports a self-referential CNAME once per
// provider/hostname pair.
func (r *Reconciler) warnSelfReferentialOnce(hostname, providerName, target string) {
	r.warnOnce("self-cname|"+providerName+"|"+hostname,
		"skipping self-referential CNAME (target is the hostname itself)",
		slog.String("hostname", hostname),
		slog.String("provider", providerName),
		slog.String("target", target),
	)
}

// effectiveAdoptExisting resolves the adoption policy for one hostname/provider
// pair. Provider configuration overrides the global default. Workload hints may
// always narrow the policy to false, but may only elevate it to true when the
// operator enabled the per-provider gate.
func (r *Reconciler) effectiveAdoptExisting(hostname *source.Hostname, inst *provider.ProviderInstance) bool {
	effective := r.config.AdoptExisting
	if inst.AdoptExisting != nil {
		effective = *inst.AdoptExisting
	}

	requested := hostname.AdoptExisting
	if hostname.RecordHints != nil && hostname.RecordHints.AdoptExisting != nil {
		requested = hostname.RecordHints.AdoptExisting
	}
	if requested == nil {
		return effective
	}
	if !*requested || effective || inst.AdoptExistingAllowOverrides {
		return *requested
	}

	r.warnOnce("adopt-override-blocked|"+inst.Name()+"|"+hostname.Name,
		"ignoring workload request to enable existing-record adoption; provider does not allow adoption overrides",
		slog.String("hostname", hostname.Name),
		slog.String("provider", inst.Name()),
		slog.String("setting", "DNSWEAVER_"+strings.ToUpper(strings.ReplaceAll(inst.Name(), "-", "_"))+"_ADOPT_EXISTING_ALLOW_OVERRIDES"),
	)
	return false
}

// srvDataEquals compares two SRVData structs for equality.
// Returns true if both are nil or have identical priority, weight, and port.
func srvDataEquals(a, b *provider.SRVData) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Priority == b.Priority && a.Weight == b.Weight && a.Port == b.Port
}

// mxDataEquals compares two MXData structs for equality.
// Returns true if both are nil or have identical preference.
func mxDataEquals(a, b *provider.MXData) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Preference == b.Preference
}
