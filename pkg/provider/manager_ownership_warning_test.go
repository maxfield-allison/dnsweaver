package provider

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lockedBuffer lets the retry goroutine and the test share one log.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func noTXTProviderConfig(name string) ProviderInstanceConfig {
	return ProviderInstanceConfig{
		Name:       name,
		TypeName:   "mock",
		RecordType: RecordTypeA,
		Target:     "192.0.2.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	}
}

func assertRestartWarning(t *testing.T, logs string) {
	t.Helper()
	if !strings.Contains(logs, "managed cleanup requires records the provider can identify as owned by this instance") {
		t.Errorf("logs = %q, want the restart warning", logs)
	}
	if strings.Contains(logs, "records left behind across a restart are not cleaned up") {
		t.Errorf("logs = %q, must allow for durable row and file ownership", logs)
	}
	if !strings.Contains(logs, "#records-left-behind-by-a-restart") {
		t.Errorf("logs = %q, want a link to the Records Left Behind by a Restart section", logs)
	}
	if strings.Contains(logs, "inference") {
		t.Errorf("logs = %q, must not promise target-based ownership inference", logs)
	}
}

func TestManager_InitializeProvider_WarnsWhenProviderHasNoOwnershipTXT(t *testing.T) {
	var logs lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	registry := NewRegistry(logger)
	registry.RegisterFactory("mock", successFactory(&managerTestProvider{name: "no-txt", typeName: "mock"}))
	manager := NewManager(registry, WithManagerLogger(logger))

	if err := manager.InitializeProvider(noTXTProviderConfig("no-txt")); err != nil {
		t.Fatalf("InitializeProvider() error = %v", err)
	}

	assertRestartWarning(t, logs.String())
}

func TestManager_InitializeProvider_NoWarningWhenProviderHasOwnershipTXT(t *testing.T) {
	var logs lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	registry := NewRegistry(logger)
	mp := &managerTestProvider{name: "with-txt", typeName: "mock", capabilities: Capabilities{SupportsOwnershipTXT: true}}
	registry.RegisterFactory("mock", successFactory(mp))
	manager := NewManager(registry, WithManagerLogger(logger))

	if err := manager.InitializeProvider(noTXTProviderConfig("with-txt")); err != nil {
		t.Fatalf("InitializeProvider() error = %v", err)
	}

	if strings.Contains(logs.String(), "does not support TXT") {
		t.Errorf("logs = %q, want no warning for a provider that stores ownership TXT", logs.String())
	}
}

func TestManager_RetryLoop_WarnsWhenRecoveredProviderHasNoOwnershipTXT(t *testing.T) {
	var logs lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	registry := NewRegistry(logger)
	pingAttempts := atomic.Int32{}
	dp := &dynamicPingProvider{name: "no-txt", typeName: "mock", pingAttempts: &pingAttempts, failUntil: 1}
	registry.RegisterFactory("mock", func(FactoryConfig) (Provider, error) { return dp, nil })
	manager := NewManager(registry,
		WithManagerLogger(logger),
		WithManagerConfig(ManagerConfig{
			InitialRetryInterval:   20 * time.Millisecond,
			MaxRetryInterval:       50 * time.Millisecond,
			RetryBackoffMultiplier: 1.5,
		}),
	)
	recovered := make(chan struct{}, 1)
	manager.SetOnProviderReady(func(string, *ProviderInstance) { recovered <- struct{}{} })

	_ = manager.InitializeProvider(noTXTProviderConfig("no-txt"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = manager.Start(ctx)
	defer manager.Stop()

	select {
	case <-recovered:
	case <-ctx.Done():
		t.Fatal("provider did not recover")
	}

	assertRestartWarning(t, logs.String())
}
