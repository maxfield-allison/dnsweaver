package main

import (
	"crypto/rand"
	"sync"
	"time"
)

// reconcileGate serializes full scans. A trigger during any pass requests
// another pass, even if polling is disabled and no more events arrive.
type reconcileGate struct {
	mu                                 sync.Mutex
	run                                func(string) bool
	started, running, pending, stopped bool
	retries                            int
	retry                              *time.Timer
	delay                              time.Duration
	done                               chan struct{}
}

func newReconcileGate(run func(string) bool) *reconcileGate {
	return &reconcileGate{run: run, delay: time.Second, done: make(chan struct{})}
}

// start opens the gate only after the initial dynamic targets are resolved.
// The first full scan covers any events received during initialization.
func (g *reconcileGate) start() {
	g.mu.Lock()
	if g.started || g.stopped {
		g.mu.Unlock()
		return
	}
	g.started = true
	g.running = true
	g.mu.Unlock()
	g.scan()
}

func (g *reconcileGate) trigger() {
	g.mu.Lock()
	if g.stopped || !g.started {
		g.mu.Unlock()
		return
	}
	if g.running {
		g.pending = true
		g.mu.Unlock()
		return
	}
	if g.retry != nil {
		g.retry.Stop()
		g.retry = nil
	}
	g.retries = 0
	g.running = true
	g.mu.Unlock()
	g.scan()
}

func (g *reconcileGate) scan() {
	// Keep the initial scan synchronous. A busy event stream must not prevent
	// the caller from entering the shutdown loop or receiving further events.
	if g.next(g.run("triggered")) {
		go g.catchUp()
	}
}

func (g *reconcileGate) catchUp() {
	for {
		if !g.next(g.run("pending catch-up")) {
			return
		}
	}
}

// Check for pending work and release the running slot under the same lock.
func (g *reconcileGate) next(failedListing bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending && !g.stopped {
		g.pending = false
		g.retries = 0
		return true
	}
	g.running = false
	if g.stopped {
		close(g.done)
	} else if failedListing && g.retries < 3 {
		// Retry only pre-write discovery failures. A real event supersedes the timer.
		delay := g.delay << g.retries
		// Spread reconnects over the last quarter of each backoff.
		var jitter [1]byte
		_, _ = rand.Read(jitter[:]) // crypto/rand.Read always fills the buffer.
		delay -= delay * time.Duration(jitter[0]) / 1024
		g.retries++
		var timer *time.Timer
		timer = time.AfterFunc(delay, func() {
			g.mu.Lock()
			if g.stopped || g.retry != timer {
				g.mu.Unlock()
				return
			}
			g.retry = nil
			g.running = true
			g.mu.Unlock()
			g.scan()
		})
		g.retry = timer
	}
	return false
}

// stop prevents late callbacks from racing the shutdown wait.
func (g *reconcileGate) stop() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopped {
		g.stopped = true
		if g.retry != nil {
			g.retry.Stop()
			g.retry = nil
		}
		if !g.running {
			close(g.done)
		}
	}
	return g.done
}
