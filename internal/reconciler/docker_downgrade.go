package reconciler

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	errDockerDowngradeHold        = "Docker discovery scope cannot be verified by this version; retaining existing records"
	errDockerDowngradeStorageHold = "restore the previous ownership storage mode to resume reconciliation for this provider"
)

func (r *Reconciler) prepareOwnershipStorage(ctx context.Context, apply bool) (map[provider.ProviderIdentity]string, error) {
	heldStorage := make(map[provider.ProviderIdentity]string)
	for _, instance := range r.providers.All() {
		migrator, ok := instance.Provider.(provider.OwnershipMigrator)
		if !ok || heldStorage[instance.Identity] != "" {
			continue
		}
		compact, ok := migrator.(*provider.CompactOwnershipProvider)
		if !ok {
			if apply {
				if err := migrator.MigrateOwnership(ctx); err != nil {
					return nil, fmt.Errorf("preparing ownership for %s: %w", instance.Name(), err)
				}
			}
			continue
		}
		held, err := compact.PrepareOwnershipMigration(ctx, hasUnverifiableDockerScope, apply)
		if err != nil {
			if apply {
				return nil, fmt.Errorf("preparing ownership for %s: %w", instance.Name(), err)
			}
			const reason = "could not verify ownership storage for this provider"
			heldStorage[instance.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", instance.Name()), slog.String("error", err.Error()))
		}
		if held {
			heldStorage[instance.Identity] = errDockerDowngradeStorageHold
			r.logger.Warn(errDockerDowngradeStorageHold, slog.String("provider", instance.Name()))
		}
	}
	return heldStorage, nil
}

// The 3.x discovery modes can see only part of a 4.x automatic Docker
// inventory. Keep every record at the physical name while the old process
// cannot verify a scoped claim there, including a claim from another owner.
func (r *Reconciler) holdDockerDowngradeNames(compiled *desiredCompilation, cache *recordCache) {
	for _, instance := range r.providers.All() {
		for name, records := range cache.records[instance.Name()] {
			host := provider.ExtractHostnameFromOwnership(name)
			if host == "" {
				continue
			}
			for _, record := range records {
				if record.Type != provider.RecordTypeTXT || !hasUnverifiableDockerScope(record.Target) {
					continue
				}
				key := replacementKey{instance.Identity, host}
				if _, held := compiled.RejectedNames[key]; held {
					break
				}
				if compiled.RejectedNames == nil {
					compiled.RejectedNames = make(map[replacementKey]struct{})
				}
				compiled.RejectedNames[key] = struct{}{}
				compiled.Skipped = append(compiled.Skipped, Action{
					Type: ActionSkip, Status: StatusSkipped, Provider: instance.Name(), Hostname: host, Error: errDockerDowngradeHold,
				})
				r.logger.Warn(errDockerDowngradeHold, slog.String("provider", instance.Name()), slog.String("hostname", host))
				break
			}
		}
	}
}

func hasUnverifiableDockerScope(value string) bool {
	owned, _, member, _ := provider.ParseMemberOwnershipValue(value)
	if !owned {
		return false
	}
	var scopes int
	for field := range strings.SplitSeq(value, ",") {
		key, _, _ := strings.Cut(field, "=")
		switch key {
		case "docker-ids":
			return true
		case "docker-scope":
			if field != "docker-scope=none" || scopes != 0 {
				return true
			}
			scopes++
		}
	}
	if scopes == 0 {
		return false
	}
	// Only a valid exact-member marker can positively identify a non-Docker claim.
	return member == nil
}
