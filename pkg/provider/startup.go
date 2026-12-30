package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"
)

// Only the initializing goroutine, then the retry loop, advances this batch.
// Keep confirmed clients private until every required version is known.
// A readiness check can provision DNS update access or write a probe record.
type providerStartup struct {
	configs    []ProviderInstanceConfig
	confirmed  map[string]Provider
	registered int
}

// InitializeProviders checks all required API versions before constructing
// other providers or running any readiness checks. Call once before Start.
// The version-checking factories must only perform read-only detection.
func (m *Manager) InitializeProviders(configs []ProviderInstanceConfig) error {
	batch := &providerStartup{configs: configs, confirmed: make(map[string]Provider)}
	waiting := errors.New("waiting for provider API version confirmation")
	pending := make(map[string]*PendingProvider, len(configs))
	for _, cfg := range configs {
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("invalid provider config %q: %w", cfg.Name, err)
		}
		if _, exists := pending[cfg.Name]; exists {
			return fmt.Errorf("duplicate provider instance %q", cfg.Name)
		}
		pending[cfg.Name] = &PendingProvider{
			Config:             cfg,
			LastError:          waiting,
			versionUnconfirmed: m.config.RequiresVersionConfirmation != nil && m.config.RequiresVersionConfirmation(cfg),
		}
	}
	m.mu.Lock()
	if m.running || m.startup != nil || len(m.pending) != 0 || m.registry.Count() != 0 || m.initializationError != nil {
		m.mu.Unlock()
		return errors.New("provider manager already initialized")
	}
	m.registry.mu.Lock()
	m.registry.priority = make(map[string]int, len(configs))
	m.registry.configured = make(map[string]configuredRecord, len(configs))
	for i, cfg := range configs {
		m.registry.priority[cfg.Name] = i
		m.registry.expectLocked(cfg)
	}
	m.registry.mu.Unlock()
	m.startup = batch
	m.pending = pending
	m.mu.Unlock()
	return m.advanceStartup(context.Background(), batch, false)
}

func (m *Manager) advanceStartup(ctx context.Context, batch *providerStartup, retry bool) error {
	waiting := false
	for _, cfg := range batch.configs[batch.registered:] {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.RLock()
		check := m.pending[cfg.Name]
		m.mu.RUnlock()
		if !check.versionUnconfirmed {
			continue
		}
		if time.Now().Before(check.NextRetryAt) {
			waiting = true
			continue
		}
		backend, err := m.registry.buildBackend(ctx, cfg)
		if errors.Is(err, ErrUnsupportedAPIVersion) {
			return m.failInitialization(cfg.Name, err)
		}
		if err != nil {
			m.scheduleVersionRetry(check, err)
			waiting = true
			continue
		}
		batch.confirmed[cfg.Name] = backend
		m.mu.Lock()
		check.versionUnconfirmed = false
		m.mu.Unlock()
	}
	if waiting {
		return nil
	}

	// Registration order is routing priority, regardless of probe order.
	for _, cfg := range batch.configs[batch.registered:] {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.initializeProvider(ctx, cfg, batch.confirmed[cfg.Name]); err != nil {
			return err
		}
		batch.registered++
		if inst, ok := m.registry.Get(cfg.Name); ok {
			m.mu.Lock()
			delete(m.pending, cfg.Name)
			m.updateCountMetricsLocked()
			m.mu.Unlock()
			if retry && m.config.OnProviderReady != nil {
				m.config.OnProviderReady(cfg.Name, inst)
			}
		}
	}
	if retry {
		m.registry.WarnDuplicateIdentities()
	}
	m.mu.Lock()
	m.startup = nil
	if retry {
		m.signalReconciliationReadyLocked()
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) scheduleVersionRetry(check *PendingProvider, cause error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delay := m.config.InitialRetryInterval
	if check.AttemptCount > 0 {
		delay = min(m.config.MaxRetryInterval, time.Duration(float64(check.RetryInterval)*m.config.RetryBackoffMultiplier))
	}
	check.RetryInterval = delay
	check.LastAttempt = time.Now()
	check.NextRetryAt = check.LastAttempt.Add(delay)
	check.AttemptCount++
	check.LastError = cause
	metrics.ProviderAvailable.WithLabelValues(check.Config.Name, check.Config.TypeName).Set(0)
	metrics.ProviderInitRetries.WithLabelValues(check.Config.Name, "failed").Inc()
	m.updateCountMetricsLocked()
	m.logger.Warn("provider API version unconfirmed, delaying readiness checks", "provider", check.Config.Name, "error", cause.Error(), "retry_in", delay)
}
