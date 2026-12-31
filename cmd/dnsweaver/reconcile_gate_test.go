package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconcileGateEventDuringCatchUp(t *testing.T) {
	var g *reconcileGate
	var scans, active atomic.Int32
	third := make(chan struct{})
	g = newReconcileGate(func(_ string) bool {
		if active.Add(1) != 1 {
			t.Error("overlapping scans")
		}
		defer active.Add(-1)
		switch scans.Add(1) {
		case 1, 2:
			// Each burst must become exactly one new scan, without a polling tick.
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(g.trigger)
			}
			wg.Wait()
		case 3:
			close(third)
		default:
			t.Error("extra scan")
		}
		return false
	})
	g.start()
	select {
	case <-third:
	case <-time.After(3 * time.Second):
		t.Fatal("event during catch-up did not trigger another scan")
	}
	<-g.stop()
	g.trigger()
	if scans.Load() != 3 || active.Load() != 0 {
		t.Fatalf("scans=%d active=%d", scans.Load(), active.Load())
	}
}

func TestReconcileGateShutdown(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	g := newReconcileGate(func(_ string) bool { close(started); <-release; return false })
	go g.start()
	<-started
	g.trigger()
	done := g.stop()
	select {
	case <-done:
		t.Error("shutdown finished with active scan")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not drain")
	}
	<-g.stop()
	g.trigger()
	idle := newReconcileGate(func(_ string) bool { t.Error("late trigger started after shutdown"); return false })
	<-idle.stop()
	idle.trigger()
}

func TestReconcileGateWaitsForTargetsAndRetriesQuietFailure(t *testing.T) {
	var scans atomic.Int32
	success := make(chan struct{})
	g := newReconcileGate(func(_ string) bool {
		switch scans.Add(1) {
		case 1:
			return false
		case 2, 3:
			return true
		case 4:
			close(success)
		default:
			t.Error("unrequested retry")
		}
		return false
	})
	g.delay = time.Millisecond
	g.trigger()
	if scans.Load() != 0 {
		t.Fatal("scan before target resolution")
	}
	g.start()
	g.trigger()
	select {
	case <-success:
	case <-time.After(2 * time.Second):
		t.Fatal("failed reconnect did not recover without polling")
	}
	<-g.stop()
	if scans.Load() != 4 {
		t.Fatalf("saw %d scans", scans.Load())
	}
}

func TestReconcileGateBoundsRetries(t *testing.T) {
	var calls atomic.Int32
	g := newReconcileGate(func(_ string) bool { calls.Add(1); return true })
	g.delay = time.Millisecond
	g.start()
	defer g.stop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		idle := !g.running && g.retry == nil
		g.mu.Unlock()
		if idle {
			if calls.Load() != 4 {
				t.Fatalf("got %d attempts", calls.Load())
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("retries did not stop")
}
