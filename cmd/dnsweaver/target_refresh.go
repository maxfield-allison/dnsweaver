package main

import (
	"context"
	"log/slog"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/internal/target"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// targetRefresher binds a dynamic resolver to the exact instance being
// registered, including instances that were unavailable during startup.
func targetRefresher(instCfg *config.ProviderInstanceConfig, inst *provider.ProviderInstance, triggerReconcile func(), logger *slog.Logger) *target.Refresher {
	if instCfg.TargetMode == "" {
		return nil
	}
	family := target.FamilyIPv4
	if inst.RecordType == provider.RecordTypeAAAA {
		family = target.FamilyIPv6
	}

	resolver, err := target.Parse(instCfg.TargetMode, family)
	if err != nil {
		// Validation already rejects bad modes; guard defensively.
		logger.Error("invalid target mode; skipping dynamic target",
			slog.String("instance", instCfg.Name),
			slog.String("target_mode", instCfg.TargetMode),
			slog.String("error", err.Error()),
		)
		return nil
	}
	// Apply a custom public-endpoint list if configured (only affects the
	// public resolver).
	if len(instCfg.TargetPublicEndpoints) > 0 {
		if _, isPublic := resolver.(*target.PublicResolver); isPublic {
			resolver = target.NewPublicResolver(family, instCfg.TargetPublicEndpoints)
		}
	}

	return target.NewRefresher(target.RefresherConfig{
		Resolver: resolver,
		Interval: instCfg.TargetRefreshInterval,
		OnChange: func(value string) {
			inst.SetDynamicTarget(value)
			triggerReconcile()
		},
		Logger: logger.With(slog.String("instance", instCfg.Name)),
	})
}

// startProviderTarget runs before a recovered instance becomes visible to
// reconciliation. Start resolves synchronously and keeps the configured
// fallback if the first lookup fails.
func startProviderTarget(ctx context.Context, cfg *config.Config, inst *provider.ProviderInstance, trigger func(), logger *slog.Logger) *target.Refresher {
	for _, c := range cfg.ProviderInstances {
		if c.Name == inst.Name() {
			refresher := targetRefresher(c, inst, trigger, logger)
			if refresher != nil {
				refresher.Start(ctx)
			}
			return refresher
		}
	}
	return nil
}

// stopTargetRefreshers stops each refresher.
func stopTargetRefreshers(refreshers []*target.Refresher) {
	for _, r := range refreshers {
		r.Stop()
	}
}
