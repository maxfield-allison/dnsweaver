package reconciler

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const pendingPublishWarning = "pending provider publication is waiting for ownership holds to clear"

func (r *Reconciler) warnPendingPublishHolds(cache *recordCache, held map[provider.ProviderIdentity]string) {
	instances := r.providersForCycle().All()
	var blockers, reasons []string
	for _, instance := range instances {
		if reason := held[instance.Identity]; reason != "" {
			blockers = append(blockers, instance.Name())
			safeReason := publishHoldReason(reason)
			if !slices.Contains(reasons, safeReason) {
				reasons = append(reasons, safeReason)
			}
		}
	}
	for _, instance := range instances {
		if held[instance.Identity] != "" || !cache.providerAvailable(instance.Name()) {
			continue
		}
		publisher, _ := instance.PendingPublisher()
		if partial, ok := publisher.(provider.PartialCyclePendingPublisher); ok && partial.CanPublishInPartialCycle() {
			continue
		}
		if pending, ok := publisher.(pendingPublisher); ok && pending.PublishPending() {
			r.warnOnce("held-publish|"+instance.Name(), pendingPublishWarning,
				slog.String("provider", instance.Name()), slog.Any("blockers", blockers), slog.Any("reasons", reasons))
		}
	}
}

// Hold details can contain backend error text. Only return diagnostic text
// whose content the reconciler controls.
func publishHoldReason(reason string) string {
	switch reason {
	case webhookProtocolMismatchHold, webhookLayoutMigrationHold, rfcTransportMismatchHold, rfcLayoutMigrationHold,
		"could not verify protocol 1 webhook ownership storage", "could not verify RFC 2136 ownership storage",
		"webhook ownership migration waits for a provider that can share the backend to start":
		return reason
	}
	if strings.HasPrefix(reason, "upgrade evidence held: ") {
		return "upgrade evidence needs attention"
	}
	return "check ownership storage for the listed providers"
}

// retryPendingPublishes runs once per writable cycle. Providers that can
// activate a whole file need a complete cycle before they can publish.
func (r *Reconciler) retryPendingPublishes(ctx context.Context, result *Result, cache *recordCache, held map[provider.ProviderIdentity]string, complete bool) {
	for _, instance := range r.providersForCycle().All() {
		if held[instance.Identity] != "" || !cache.providerAvailable(instance.Name()) {
			cache.unpublished[instance.Name()] = true
			continue
		}
		if publisher, ok := instance.PendingPublisher(); ok {
			if partial, ok := publisher.(provider.PartialCyclePendingPublisher); !complete && (!ok || !partial.CanPublishInPartialCycle()) {
				continue
			}
			if err := publisher.RetryPendingPublishWithOutcome(ctx); err != nil {
				cache.unpublished[instance.Name()] = true
				r.logger.Warn("could not publish pending provider changes", "provider", instance.Name(), "error", err.Error())
				result.AddAction(Action{Type: ActionPublish, Status: StatusFailed, Provider: instance.Name(), Error: err.Error()})
			}
		}
	}
}
