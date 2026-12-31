package watcher

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/maxfield-allison/dnsweaver/internal/docker"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.DebounceInterval != 2*time.Second {
		t.Errorf("expected DebounceInterval 2s, got %v", cfg.DebounceInterval)
	}

	if cfg.ReconnectInterval != 5*time.Second {
		t.Errorf("expected ReconnectInterval 5s, got %v", cfg.ReconnectInterval)
	}
}

func TestMockWatcher_Start(t *testing.T) {
	mock := NewMockWatcher()

	if mock.IsRunning() {
		t.Error("expected mock to not be running initially")
	}

	err := mock.Start(context.Background())
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	if !mock.IsRunning() {
		t.Error("expected mock to be running after Start")
	}
}

func TestMockWatcher_Stop(t *testing.T) {
	mock := NewMockWatcher()
	_ = mock.Start(context.Background())

	mock.Stop()

	if mock.IsRunning() {
		t.Error("expected mock to not be running after Stop")
	}
}

func TestMockWatcher_SimulateEvent(t *testing.T) {
	mock := NewMockWatcher()

	if mock.TriggerCount() != 0 {
		t.Error("expected 0 triggers initially")
	}

	mock.SimulateEvent()
	mock.SimulateEvent()
	mock.SimulateEvent()

	if mock.TriggerCount() != 3 {
		t.Errorf("expected 3 triggers, got %d", mock.TriggerCount())
	}
}

func TestMockWatcher_OnTrigger(t *testing.T) {
	mock := NewMockWatcher()

	var called int32
	mock.OnTrigger(func() {
		atomic.AddInt32(&called, 1)
	})

	mock.SimulateEvent()
	mock.SimulateEvent()

	if atomic.LoadInt32(&called) != 2 {
		t.Errorf("expected callback called 2 times, got %d", called)
	}
}

func TestMockWatcher_SimulatedError(t *testing.T) {
	mock := NewMockWatcher()
	mock.SimulatedError = context.DeadlineExceeded

	err := mock.Start(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected DeadlineExceeded error, got %v", err)
	}

	if mock.IsRunning() {
		t.Error("expected mock to not be running when Start fails")
	}
}

// TestNew_WithOptions tests the watcher constructor with options.
func TestNew_WithOptions(t *testing.T) {
	cfg := Config{
		DebounceInterval:  100 * time.Millisecond,
		ReconnectInterval: 200 * time.Millisecond,
	}

	var called bool
	onReconcile := func() {
		called = true
	}

	// Can't test with real Docker client in unit tests,
	// but we can verify the constructor doesn't panic
	w := New(nil, onReconcile, WithConfig(cfg))

	if w.config.DebounceInterval != 100*time.Millisecond {
		t.Errorf("expected debounce 100ms, got %v", w.config.DebounceInterval)
	}

	if w.config.ReconnectInterval != 200*time.Millisecond {
		t.Errorf("expected reconnect 200ms, got %v", w.config.ReconnectInterval)
	}

	// Verify callback is set
	if w.onReconcile == nil {
		t.Error("expected onReconcile to be set")
	}

	// But not called yet
	if called {
		t.Error("expected callback not to be called yet")
	}
}

func TestWatcher_TriggerNow(t *testing.T) {
	var triggered bool
	onReconcile := func() {
		triggered = true
	}

	w := New(nil, onReconcile)

	// TriggerNow should call the callback immediately
	w.TriggerNow()

	if !triggered {
		t.Error("expected TriggerNow to call onReconcile")
	}
}

func TestWatcher_IsRunning(t *testing.T) {
	w := New(nil, func() {})

	// Initially not running
	if w.IsRunning() {
		t.Error("expected watcher to not be running initially")
	}
}

// ============================================================================
// Event Debouncing Tests (#68)
// ============================================================================

// TestWatcher_Debounce_SingleEvent verifies that a single event triggers
// reconciliation after the debounce interval.
func TestWatcher_Debounce_SingleEvent(t *testing.T) {
	var reconcileCalled int32
	onReconcile := func() {
		atomic.AddInt32(&reconcileCalled, 1)
	}

	w := New(nil, onReconcile, WithConfig(Config{
		DebounceInterval:  50 * time.Millisecond,
		ReconnectInterval: 100 * time.Millisecond,
	}))

	// Simulate receiving an event (call handleEvent directly)
	w.handleEvent(createTestEvent("container", "start", "test-container"))

	// Immediately after, reconcile should NOT have been called
	if atomic.LoadInt32(&reconcileCalled) != 0 {
		t.Error("reconcile should not be called immediately after event")
	}

	// Wait for debounce interval + buffer
	time.Sleep(80 * time.Millisecond)

	if atomic.LoadInt32(&reconcileCalled) != 1 {
		t.Errorf("expected exactly 1 reconcile call, got %d", reconcileCalled)
	}
}

// TestWatcher_Debounce_RapidEvents verifies that multiple rapid events only
// trigger ONE reconciliation (debounce timer resets on each event).
func TestWatcher_Debounce_RapidEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const debounceInterval = 100 * time.Millisecond
		var calls atomic.Int32
		w := New(nil, func() { calls.Add(1) }, WithConfig(Config{
			DebounceInterval:  debounceInterval,
			ReconnectInterval: 100 * time.Millisecond,
		}))

		w.handleEvent(createTestEvent("container", "start", "container-a"))
		for _, name := range []string{"container-b", "container-c", "container-d", "container-e"} {
			time.Sleep(20 * time.Millisecond)
			w.handleEvent(createTestEvent("container", "start", name))
		}

		// All earlier deadlines pass before the final event's deadline.
		time.Sleep(debounceInterval - time.Nanosecond)
		synctest.Wait()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected no reconcile calls before the last deadline, got %d", got)
		}

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected exactly one reconcile call at the last deadline, got %d", got)
		}
	})
}

// TestWatcher_Debounce_RespectsInterval verifies debounce uses configured interval.
func TestWatcher_Debounce_RespectsInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const debounceInterval = 100 * time.Millisecond
		var calls atomic.Int32
		w := New(nil, func() { calls.Add(1) }, WithConfig(Config{
			DebounceInterval:  debounceInterval,
			ReconnectInterval: 100 * time.Millisecond,
		}))

		w.handleEvent(createTestEvent("container", "start", "test"))

		time.Sleep(debounceInterval - time.Nanosecond)
		synctest.Wait()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected no reconcile calls before the configured deadline, got %d", got)
		}

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected exactly one reconcile call at the configured deadline, got %d", got)
		}
	})
}

// ============================================================================
// Lifecycle Edge Case Tests (#68)
// ============================================================================

// TestWatcher_Stop_Idempotent verifies calling Stop multiple times is safe.
func TestWatcher_Stop_Idempotent(t *testing.T) {
	w := New(nil, func() {})

	// Stop without starting — should not panic
	w.Stop()
	w.Stop()
	w.Stop()

	// All stops should be no-ops
	if w.IsRunning() {
		t.Error("watcher should not be running after Stop calls")
	}
}

// TestWatcher_Start_WhenAlreadyRunning verifies Start is idempotent.
func TestWatcher_Start_WhenAlreadyRunning(t *testing.T) {
	w := New(nil, func() {})

	// Manually set running state (simulating a started watcher)
	w.mu.Lock()
	w.running = true
	w.mu.Unlock()

	// Start should return nil and not change state
	err := w.Start(context.Background())
	if err != nil {
		t.Errorf("Start when already running should return nil, got %v", err)
	}

	if !w.IsRunning() {
		t.Error("watcher should still be running")
	}
}

// TestWatcher_TriggerNow_CancelsDebounce verifies TriggerNow cancels pending debounce.
func TestWatcher_TriggerNow_CancelsDebounce(t *testing.T) {
	var reconcileCalled int32
	onReconcile := func() {
		atomic.AddInt32(&reconcileCalled, 1)
	}

	w := New(nil, onReconcile, WithConfig(Config{
		DebounceInterval:  500 * time.Millisecond, // Long debounce
		ReconnectInterval: 100 * time.Millisecond,
	}))

	// Start a debounce timer
	w.handleEvent(createTestEvent("container", "start", "test"))

	// Immediately call TriggerNow — should cancel debounce and trigger immediately
	time.Sleep(10 * time.Millisecond) // Small delay to ensure timer is set
	w.TriggerNow()

	// Should have exactly 1 call from TriggerNow
	if atomic.LoadInt32(&reconcileCalled) != 1 {
		t.Errorf("expected 1 reconcile call from TriggerNow, got %d", reconcileCalled)
	}

	// Wait to ensure debounce timer doesn't fire again
	time.Sleep(600 * time.Millisecond)

	// Should still be exactly 1 call
	if atomic.LoadInt32(&reconcileCalled) != 1 {
		t.Errorf("debounce timer should have been canceled, got %d calls", reconcileCalled)
	}
}

// TestWatcher_TriggerNow_WithNilCallback verifies TriggerNow handles nil callback safely.
func TestWatcher_TriggerNow_WithNilCallback(t *testing.T) {
	w := New(nil, nil) // nil callback

	// Should not panic
	w.TriggerNow()
}

// TestWatcher_Stop_CancelsPendingDebounce verifies Stop cancels pending debounce timer.
func TestWatcher_Stop_CancelsPendingDebounce(t *testing.T) {
	var reconcileCalled int32
	onReconcile := func() {
		atomic.AddInt32(&reconcileCalled, 1)
	}

	w := New(nil, onReconcile, WithConfig(Config{
		DebounceInterval:  200 * time.Millisecond,
		ReconnectInterval: 100 * time.Millisecond,
	}))

	// Start a debounce timer
	w.handleEvent(createTestEvent("container", "start", "test"))

	// Stop the watcher
	w.Stop()

	// Wait for what would have been the debounce period
	time.Sleep(300 * time.Millisecond)

	// Reconcile should NOT have been called because Stop canceled the timer
	if atomic.LoadInt32(&reconcileCalled) != 0 {
		t.Errorf("Stop should cancel debounce timer, got %d calls", reconcileCalled)
	}
}

// ============================================================================
// Event Filtering Tests (#68)
// ============================================================================

// filterValues returns the values of one filter term in sorted order.
func filterValues(f client.Filters, term string) []string {
	values := make([]string, 0, len(f[term]))
	for v := range f[term] {
		values = append(values, v)
	}
	sort.Strings(values)
	return values
}

func TestEventSubscriptions(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		scope                       docker.DiscoveryScope
		containers, services, tasks bool
	}{
		{"manager", docker.DiscoveryScope{ConfiguredMode: docker.ModeAuto, Role: docker.SwarmManager}, true, true, false},
		{"worker", docker.DiscoveryScope{ConfiguredMode: docker.ModeAuto, Role: docker.SwarmWorker}, true, false, false},
		{"inactive", docker.DiscoveryScope{ConfiguredMode: docker.ModeAuto, Role: docker.SwarmInactive}, true, false, false},
		{"swarm", docker.DiscoveryScope{ConfiguredMode: docker.ModeSwarm}, false, true, false},
		{"standalone", docker.DiscoveryScope{ConfiguredMode: docker.ModeStandalone}, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filters := eventFilters(tc.scope)
			kinds := filterValues(filters, "type")
			if slices.Contains(kinds, "service") != tc.services || slices.Contains(kinds, "container") != tc.containers || len(filterValues(filters, "event")) != 0 {
				t.Fatalf("unexpected filters %v", filters)
			}
			for _, action := range []events.Action{"create", "update", "remove"} {
				if relevantEvent(tc.scope, events.Message{Type: events.ServiceEventType, Action: action}) != tc.services {
					t.Errorf("service %s", action)
				}
			}
			for _, action := range []events.Action{"create", "start", "restart", "pause", "unpause", "stop", "die", "destroy", "rename"} {
				event := events.Message{Type: events.ContainerEventType, Action: action}
				if relevantEvent(tc.scope, event) != tc.containers {
					t.Errorf("container %s", action)
				}
				event.Actor.Attributes = map[string]string{"com.docker.swarm.task": ""}
				if relevantEvent(tc.scope, event) != tc.tasks {
					t.Errorf("task %s", action)
				}
			}
			if relevantEvent(tc.scope, events.Message{Type: events.ServiceEventType, Action: events.ActionStart}) || relevantEvent(tc.scope, events.Message{Type: events.ContainerEventType, Action: events.ActionRemove}) {
				t.Error("cross-kind action accepted")
			}
		})
	}
}

// ============================================================================
// WithLogger Option Tests
// ============================================================================

// TestWatcher_WithLogger verifies the logger option works correctly.
func TestWatcher_WithLogger(t *testing.T) {
	// Create watcher without logger option — should use default
	w := New(nil, func() {})
	if w.logger == nil {
		t.Error("expected default logger to be set")
	}
}

// TestWatcher_WithLogger_Nil verifies nil logger is ignored.
func TestWatcher_WithLogger_Nil(t *testing.T) {
	w := New(nil, func() {}, WithLogger(nil))
	if w.logger == nil {
		t.Error("nil logger option should be ignored, default should be used")
	}
}

// ============================================================================
// Helper Functions
// ============================================================================

// createTestEvent creates a Docker event message for testing.
func createTestEvent(eventType, action, actorID string) events.Message {
	return events.Message{
		Type:   events.Type(eventType),
		Action: events.Action(action),
		Actor: events.Actor{
			ID: actorID,
			Attributes: map[string]string{
				"name": actorID,
			},
		},
		Time:     time.Now().Unix(),
		TimeNano: time.Now().UnixNano(),
	}
}
