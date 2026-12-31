// Package provider contains the provider manager for graceful provider initialization.
package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"
)

// Providers without ownership TXT may still list owned rows or files.
// A matching target alone does not establish ownership after a restart.
const (
	noOwnershipTXTWarning = "provider does not support TXT ownership. After a restart, managed cleanup requires records the provider can identify as owned by this instance"
	noOwnershipTXTDocs    = "https://maxfield-allison.github.io/dnsweaver/configuration/multi-instance/#records-left-behind-by-a-restart"
)

// ManagerConfig holds configuration for the provider manager.
type ManagerConfig struct {
	// InitialRetryInterval is the initial interval between retry attempts for failed providers.
	// Default: 5 seconds.
	InitialRetryInterval time.Duration

	// MaxRetryInterval is the maximum interval between retry attempts (caps exponential backoff).
	// Default: 5 minutes.
	MaxRetryInterval time.Duration

	// RetryBackoffMultiplier is the multiplier for exponential backoff.
	// Default: 2.0.
	RetryBackoffMultiplier float64

	// OnProviderReady is called when a previously-pending provider recovers.
	// Use this to register health checkers or perform other post-recovery setup.
	// Called outside the manager's lock — safe to call into other components.
	// May be nil.
	OnProviderReady func(name string, inst *ProviderInstance)

	// RequiresVersionConfirmation identifies instances whose server version must
	// be confirmed before reconciliation. A factory success confirms the version,
	// even if the subsequent connectivity check fails.
	RequiresVersionConfirmation func(ProviderInstanceConfig) bool
}

// DefaultManagerConfig returns a ManagerConfig with sensible defaults.
func DefaultManagerConfig() ManagerConfig {
	return ManagerConfig{
		InitialRetryInterval:   5 * time.Second,
		MaxRetryInterval:       5 * time.Minute,
		RetryBackoffMultiplier: 2.0,
	}
}

// PendingProvider holds configuration and state for a provider that failed to initialize.
type PendingProvider struct {
	Config        ProviderInstanceConfig
	LastError     error
	LastAttempt   time.Time
	AttemptCount  int
	NextRetryAt   time.Time
	RetryInterval time.Duration

	versionUnconfirmed bool
}

// Manager handles graceful provider initialization with retry logic.
// It wraps a Registry and provides:
//   - Non-fatal initialization: providers that fail to connect don't crash the app
//   - Background retry: failed providers are retried with exponential backoff
//   - Status reporting: tracks which providers are ready vs pending
type Manager struct {
	registry *Registry
	config   ManagerConfig
	logger   *slog.Logger

	mu            sync.RWMutex
	pending       map[string]*PendingProvider // name -> pending config
	startup       *providerStartup
	cancelRetry   context.CancelFunc
	beforePublish func(context.Context, *ProviderInstance)
	doneCh        chan struct{}
	running       bool

	reconciliationReady chan struct{}
	fatalInitialization chan struct{}
	initializationError error
}

// ManagerOption is a functional option for configuring the Manager.
type ManagerOption func(*Manager)

// WithManagerConfig sets the manager configuration.
func WithManagerConfig(cfg ManagerConfig) ManagerOption {
	return func(m *Manager) {
		m.config = cfg
	}
}

// WithManagerLogger sets a custom logger for the manager.
func WithManagerLogger(logger *slog.Logger) ManagerOption {
	return func(m *Manager) {
		m.logger = logger
	}
}

// NewManager creates a new provider manager wrapping the given registry.
func NewManager(registry *Registry, opts ...ManagerOption) *Manager {
	m := &Manager{
		registry:            registry,
		config:              DefaultManagerConfig(),
		logger:              slog.Default(),
		pending:             make(map[string]*PendingProvider),
		doneCh:              make(chan struct{}),
		reconciliationReady: make(chan struct{}),
		fatalInitialization: make(chan struct{}),
	}

	for _, opt := range opts {
		opt(m)
	}

	return m
}

// SetOnProviderReady sets the callback invoked when a pending provider recovers.
// Must be called before Start().
func (m *Manager) SetOnProviderReady(fn func(name string, inst *ProviderInstance)) {
	m.config.OnProviderReady = fn
}

// SetBeforePublish installs the synchronous target initializer for providers
// that become ready after startup. Set it before Start.
func (m *Manager) SetBeforePublish(fn func(context.Context, *ProviderInstance)) {
	m.beforePublish = fn
}

// connect returns a non-nil instance once the factory confirms the API version,
// even if connectivity fails. Only a ready instance may enter the routing table.
func (m *Manager) connect(ctx context.Context, cfg ProviderInstanceConfig, prepared Provider) (*ProviderInstance, error) {
	inst, err := m.registry.buildInstance(ctx, cfg, prepared)
	if err != nil {
		return nil, err
	}
	if err := m.checkAndPublish(ctx, cfg, inst); err != nil {
		if closer, ok := inst.Provider.(Closer); ok {
			if closeErr := closer.Close(); closeErr != nil {
				m.logger.Warn("closing unavailable provider", "provider", cfg.Name, "error", closeErr.Error())
			}
		}
		return inst, err
	}
	return inst, nil
}

func (m *Manager) checkAndPublish(ctx context.Context, cfg ProviderInstanceConfig, inst *ProviderInstance) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ProbeReadiness(ctx, inst.Provider); err != nil {
		return fmt.Errorf("connectivity check failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.beforePublish != nil {
		m.beforePublish(ctx, inst)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.registry.publish(cfg, inst)
}

// ProbeReadiness pings one provider with the daemon's ten-second readiness
// budget, within any earlier caller deadline.
func ProbeReadiness(ctx context.Context, backend Provider) error {
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return backend.Ping(pingCtx)
}

// InitializeProvider attempts to create a provider instance and verify connectivity.
// Invalid configuration and a confirmed unsupported API version are fatal.
// Other initialization or connectivity failures are queued for retry.
func (m *Manager) InitializeProvider(cfg ProviderInstanceConfig) error {
	m.mu.RLock()
	active := m.startup != nil || m.running || m.initializationError != nil
	m.mu.RUnlock()
	if active {
		return errors.New("cannot initialize a single provider during batch startup, after failure or while running")
	}
	return m.initializeProvider(context.Background(), cfg, nil)
}

func (m *Manager) initializeProvider(ctx context.Context, cfg ProviderInstanceConfig, prepared Provider) error {
	// Validate configuration first - invalid configs should fail immediately
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid provider config %q: %w", cfg.Name, err)
	}

	m.registry.expect(cfg)
	inst, err := m.connect(ctx, cfg, prepared)
	versionUnconfirmed := inst == nil && m.config.RequiresVersionConfirmation != nil && m.config.RequiresVersionConfirmation(cfg)
	if err == nil {
		m.logger.Info("provider initialized and connected", "provider", cfg.Name, "type", cfg.TypeName)
		if inst.lacksTXTOwnership() {
			m.logger.Warn(noOwnershipTXTWarning, "provider", cfg.Name, "type", cfg.TypeName, "docs", noOwnershipTXTDocs)
		}
		metrics.ProviderAvailable.WithLabelValues(cfg.Name, cfg.TypeName).Set(1)
		m.updateCountMetrics()
		return nil
	}
	if errors.Is(err, ErrUnsupportedAPIVersion) {
		return m.failInitialization(cfg.Name, err)
	}

	// Provider failed to initialize - add to pending list
	m.mu.Lock()
	defer m.mu.Unlock()

	m.pending[cfg.Name] = &PendingProvider{
		Config:             cfg,
		LastError:          err,
		LastAttempt:        time.Now(),
		AttemptCount:       1,
		NextRetryAt:        time.Now().Add(m.config.InitialRetryInterval),
		RetryInterval:      m.config.InitialRetryInterval,
		versionUnconfirmed: versionUnconfirmed,
	}

	// Record metrics
	metrics.ProviderAvailable.WithLabelValues(cfg.Name, cfg.TypeName).Set(0)
	metrics.ProviderInitRetries.WithLabelValues(cfg.Name, "failed").Inc()
	m.updateCountMetricsLocked()

	m.logger.Warn("provider initialization failed, will retry",
		slog.String("provider", cfg.Name),
		slog.String("type", cfg.TypeName),
		slog.String("error", err.Error()),
		slog.Duration("retry_in", m.config.InitialRetryInterval),
	)

	return nil
}

// Start begins the background retry loop for pending providers.
// Call this after initializing all providers.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if err := m.initializationError; err != nil {
		m.mu.Unlock()
		return err
	}
	if m.running {
		m.mu.Unlock()
		return fmt.Errorf("provider manager already running")
	}
	m.running = true
	ctx, m.cancelRetry = context.WithCancel(ctx)
	m.doneCh = make(chan struct{})
	m.signalReconciliationReadyLocked()
	m.mu.Unlock()

	go m.retryLoop(ctx)

	m.logger.Info("provider manager started",
		slog.Int("ready_providers", m.registry.Count()),
		slog.Int("pending_providers", m.PendingCount()),
	)

	return nil
}

// Stop gracefully shuts down the background retry loop.
func (m *Manager) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.cancelRetry()
	done := m.doneCh
	m.mu.Unlock()

	// Wait for the retry loop to finish
	<-done
	m.mu.Lock()
	if m.doneCh == done {
		m.running = false
	}
	m.mu.Unlock()
	m.logger.Info("provider manager stopped")
}

// retryLoop is the background goroutine that retries failed providers.
func (m *Manager) retryLoop(ctx context.Context) {
	defer close(m.doneCh)

	// Check for pending providers every second
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.fatalInitialization:
			return
		case <-ticker.C:
			if err := m.retryPendingProviders(ctx); err != nil {
				return
			}
		}
	}
}

// retryPendingProviders checks and retries providers that are due for retry.
func (m *Manager) retryPendingProviders(ctx context.Context) error {
	m.mu.Lock()
	if batch := m.startup; batch != nil {
		m.mu.Unlock()
		return m.advanceStartup(ctx, batch, true)
	}
	// Get providers due for retry
	var toRetry []*PendingProvider
	now := time.Now()
	for _, pending := range m.pending {
		if now.After(pending.NextRetryAt) || now.Equal(pending.NextRetryAt) {
			toRetry = append(toRetry, pending)
		}
	}
	m.mu.Unlock()

	for _, pending := range toRetry {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.retryProvider(ctx, pending); err != nil {
			return err
		}
	}
	return nil
}

// retryProvider attempts to initialize a single pending provider.
func (m *Manager) retryProvider(ctx context.Context, pending *PendingProvider) error {
	cfg := pending.Config

	m.logger.Debug("retrying provider initialization",
		slog.String("provider", cfg.Name),
		slog.Int("attempt", pending.AttemptCount+1),
	)

	candidate, err := m.connect(ctx, cfg, nil)
	versionConfirmed := candidate != nil
	if errors.Is(err, ErrUnsupportedAPIVersion) {
		return m.failInitialization(cfg.Name, err)
	}

	m.mu.Lock()

	if err == nil {
		// Success! Remove from pending list
		delete(m.pending, cfg.Name)
		m.signalReconciliationReadyLocked()

		// Record metrics
		metrics.ProviderAvailable.WithLabelValues(cfg.Name, cfg.TypeName).Set(1)
		metrics.ProviderInitRetries.WithLabelValues(cfg.Name, "success").Inc()
		m.updateCountMetricsLocked()

		m.logger.Info("provider initialized and connected after retry",
			slog.String("provider", cfg.Name),
			slog.String("type", cfg.TypeName),
			slog.Int("attempts", pending.AttemptCount+1),
		)
		m.mu.Unlock()

		// Warn if provider cannot store ownership TXT records
		if inst, ok := m.registry.Get(cfg.Name); ok {
			if inst.lacksTXTOwnership() {
				m.logger.Warn(noOwnershipTXTWarning,
					slog.String("provider", cfg.Name),
					slog.String("type", cfg.TypeName),
					slog.String("docs", noOwnershipTXTDocs),
				)
			}
		}

		// Notify outside the lock to prevent deadlocks (#127)
		if m.config.OnProviderReady != nil {
			if inst, ok := m.registry.Get(cfg.Name); ok {
				m.config.OnProviderReady(cfg.Name, inst)
			}
		}
		return nil
	}
	defer m.mu.Unlock()

	// Still failing - update retry state with exponential backoff
	pending.LastError = err
	pending.LastAttempt = time.Now()
	pending.AttemptCount++
	if versionConfirmed {
		pending.versionUnconfirmed = false
		m.signalReconciliationReadyLocked()
	}

	// Calculate next retry interval with exponential backoff
	newInterval := time.Duration(float64(pending.RetryInterval) * m.config.RetryBackoffMultiplier)
	if newInterval > m.config.MaxRetryInterval {
		newInterval = m.config.MaxRetryInterval
	}
	pending.RetryInterval = newInterval
	pending.NextRetryAt = time.Now().Add(newInterval)

	// Record failed retry metric
	metrics.ProviderInitRetries.WithLabelValues(cfg.Name, "failed").Inc()

	m.logger.Warn("provider retry failed",
		slog.String("provider", cfg.Name),
		slog.String("error", err.Error()),
		slog.Int("attempt", pending.AttemptCount),
		slog.Duration("next_retry_in", newInterval),
	)
	return nil
}

// ReconciliationReady closes once the initial version confirmations complete.
// Use ReconciliationAllowed before each pass to also account for fatal errors.
func (m *Manager) ReconciliationReady() <-chan struct{} {
	return m.reconciliationReady
}

// ReconciliationAllowed reports whether the provider version checks permit reconciliation.
func (m *Manager) ReconciliationAllowed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reconciliationAllowedLocked()
}

func (m *Manager) reconciliationAllowedLocked() bool {
	if m.initializationError != nil || m.startup != nil {
		return false
	}
	for _, pending := range m.pending {
		if pending.versionUnconfirmed {
			return false
		}
	}
	return true
}

func (m *Manager) signalReconciliationReadyLocked() {
	if !m.reconciliationAllowedLocked() {
		return
	}
	select {
	case <-m.reconciliationReady:
	default:
		close(m.reconciliationReady)
	}
}

// FatalInitialization closes when a provider reports an unsupported version.
// InitializationError returns the cause.
func (m *Manager) FatalInitialization() <-chan struct{} {
	return m.fatalInitialization
}

// InitializationError returns the first fatal provider API version error.
func (m *Manager) InitializationError() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.initializationError
}

func (m *Manager) failInitialization(name string, cause error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.initializationError == nil {
		m.initializationError = fmt.Errorf("initializing provider %q: %w", name, cause)
		delete(m.pending, name)
		m.updateCountMetricsLocked()
		close(m.fatalInitialization)
	}
	return m.initializationError
}

// updateCountMetrics updates the providers_ready and providers_pending gauge metrics.
// Must not hold the lock when calling this method.
func (m *Manager) updateCountMetrics() {
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.updateCountMetricsLocked()
}

// updateCountMetricsLocked updates the providers_ready and providers_pending gauge metrics.
// Caller must hold at least a read lock.
func (m *Manager) updateCountMetricsLocked() {
	metrics.ProvidersReady.Set(float64(m.registry.Count()))
	metrics.ProvidersPending.Set(float64(len(m.pending)))
}

// Registry returns the underlying provider registry.
func (m *Manager) Registry() *Registry {
	return m.registry
}

// PendingCount returns the number of providers pending initialization.
func (m *Manager) PendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pending)
}

// ReadyCount returns the number of ready (initialized) providers.
func (m *Manager) ReadyCount() int {
	return m.registry.Count()
}

// TotalCount returns the total number of configured providers (ready + pending).
func (m *Manager) TotalCount() int {
	return m.ReadyCount() + m.PendingCount()
}

// IsFullyReady returns true if all configured providers are initialized.
func (m *Manager) IsFullyReady() bool {
	return m.PendingCount() == 0
}

// PendingProviders returns information about providers pending initialization.
func (m *Manager) PendingProviders() []PendingProviderStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]PendingProviderStatus, 0, len(m.pending))
	for _, p := range m.pending {
		result = append(result, PendingProviderStatus{
			Name:         p.Config.Name,
			Type:         p.Config.TypeName,
			LastError:    p.LastError.Error(),
			LastAttempt:  p.LastAttempt,
			AttemptCount: p.AttemptCount,
			NextRetryAt:  p.NextRetryAt,
		})
	}

	return result
}

// PendingProviderStatus holds status information for a pending provider.
type PendingProviderStatus struct {
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	LastError    string    `json:"last_error"`
	LastAttempt  time.Time `json:"last_attempt"`
	AttemptCount int       `json:"attempt_count"`
	NextRetryAt  time.Time `json:"next_retry_at"`
}

// ProviderStatus represents the availability status of a provider for health checks.
type ProviderStatus struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

// AllProviderStatuses returns the status of all configured providers (ready and pending).
func (m *Manager) AllProviderStatuses() []ProviderStatus {
	statuses := make([]ProviderStatus, 0)

	// Add ready providers
	for _, inst := range m.registry.All() {
		statuses = append(statuses, ProviderStatus{
			Name:      inst.Name(),
			Type:      inst.Type(),
			Available: true,
		})
	}

	// Add pending providers
	m.mu.RLock()
	for _, p := range m.pending {
		statuses = append(statuses, ProviderStatus{
			Name:      p.Config.Name,
			Type:      p.Config.TypeName,
			Available: false,
			Error:     p.LastError.Error(),
		})
	}
	m.mu.RUnlock()

	return statuses
}
