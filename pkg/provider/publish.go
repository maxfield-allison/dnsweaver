package provider

import "context"

// PendingPublisher can retry publishing changes that were already written.
// A call with nothing to publish returns nil without writing.
type PendingPublisher interface {
	RetryPendingPublishWithOutcome(context.Context) error
}

// PartialCyclePendingPublisher can safely publish staged changes during
// incomplete discovery, conflicts at a name, or a hold on another provider.
// The reconciler calls it only when writes are enabled and its own provider
// was read successfully and is free to write.
type PartialCyclePendingPublisher interface {
	PendingPublisher
	CanPublishInPartialCycle() bool
}

// PendingPublisher finds the publishing capability below ownership storage.
func (pi *ProviderInstance) PendingPublisher() (PendingPublisher, bool) {
	publisher, ok := pi.backend().(PendingPublisher)
	return publisher, ok
}
