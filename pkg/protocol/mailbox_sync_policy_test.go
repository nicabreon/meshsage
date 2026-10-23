package protocol

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

type controlledMailboxFallbackTimer struct {
	ch       chan time.Time
	resets   chan time.Duration
	stopFlag bool
}

func newControlledMailboxFallbackTimer() *controlledMailboxFallbackTimer {
	return &controlledMailboxFallbackTimer{
		ch:     make(chan time.Time, 1),
		resets: make(chan time.Duration, 8),
	}
}

func (t *controlledMailboxFallbackTimer) Chan() <-chan time.Time { return t.ch }
func (t *controlledMailboxFallbackTimer) Stop() bool {
	wasActive := !t.stopFlag
	t.stopFlag = true
	return wasActive
}
func (t *controlledMailboxFallbackTimer) Reset(delay time.Duration) bool {
	t.stopFlag = false
	t.resets <- delay
	return true
}
func (t *controlledMailboxFallbackTimer) Fire() { t.ch <- time.Now() }

func TestMailboxFallbackIntervalsAreBoundedBySubscriptionState(t *testing.T) {
	if got := mailboxFallbackInterval(false); got != time.Minute {
		t.Fatalf("unavailable fallback interval = %s, want %s", got, time.Minute)
	}
	if got := mailboxFallbackInterval(true); got != 5*time.Minute {
		t.Fatalf("healthy fallback interval = %s, want %s", got, 5*time.Minute)
	}

	for _, subscribed := range []bool{false, true} {
		base := mailboxFallbackInterval(subscribed)
		for i := 0; i < 100; i++ {
			got := jitteredInterval(base, mailboxFallbackJitter)
			minimum := base * 9 / 10
			maximum := base * 11 / 10
			if got < minimum || got > maximum {
				t.Fatalf("jittered interval %s outside [%s, %s]", got, minimum, maximum)
			}
		}
	}
}

func TestPreKeyCheckCadenceExpandsOnlyWithHealthyStock(t *testing.T) {
	got := preKeyCheckMinInterval
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, preKeyCheckMaxInterval, preKeyCheckMaxInterval} {
		got = nextPreKeyCheckInterval(got, true)
		if got != want {
			t.Fatalf("healthy cadence = %s, want %s", got, want)
		}
	}
	if got = nextPreKeyCheckInterval(got, false); got != preKeyCheckMinInterval {
		t.Fatalf("low-stock cadence = %s, want %s", got, preKeyCheckMinInterval)
	}
}

func TestMailboxSyncGuardCleanupIsOwnerScoped(t *testing.T) {
	relayID := peer.ID("mailbox-sync-test-relay")
	activeSyncsMutex.Lock()
	previous, hadPrevious := activeSyncs[relayID]
	activeSyncs[relayID] = mailboxSyncOwner{token: 101, ctx: context.Background()}
	activeSyncsMutex.Unlock()
	t.Cleanup(func() {
		activeSyncsMutex.Lock()
		if hadPrevious {
			activeSyncs[relayID] = previous
		} else {
			delete(activeSyncs, relayID)
		}
		activeSyncsMutex.Unlock()
	})

	if releaseMailboxSync(relayID, 100) {
		t.Fatal("stale worker released a newer worker's guard")
	}
	activeSyncsMutex.Lock()
	owner := activeSyncs[relayID].token
	activeSyncsMutex.Unlock()
	if owner != 101 {
		t.Fatalf("guard owner = %d, want 101", owner)
	}
	if !releaseMailboxSync(relayID, 101) {
		t.Fatal("current worker failed to release its guard")
	}
}

func TestNativeMailboxPollingCapability(t *testing.T) {
	if !NativeMailboxPollingSupported() {
		t.Fatal("native runtime should advertise its mailbox fallback worker")
	}
}

func TestMailboxPollingIntervalSettings(t *testing.T) {
	defer SetMailboxPollingInterval(60)
	if err := SetMailboxPollingInterval(0); err != nil {
		t.Fatal(err)
	}
	if got := mailboxFallbackInterval(false); got != 0 {
		t.Fatalf("manual-only fallback interval = %s, want disabled", got)
	}
	if got := mailboxFallbackInterval(true); got != 0 {
		t.Fatalf("manual-only healthy fallback interval = %s, want disabled", got)
	}
	if err := SetMailboxPollingInterval(900); err != nil {
		t.Fatal(err)
	}
	if got := mailboxFallbackInterval(false); got != 900*time.Second {
		t.Fatalf("configured fallback interval = %s, want 15m", got)
	}
	if got := mailboxFallbackInterval(true); got != 900*time.Second {
		t.Fatalf("healthy fallback interval = %s, want 15m", got)
	}
	if err := SetMailboxPollingInterval(30); err != nil {
		t.Fatal(err)
	}
	if got := mailboxFallbackInterval(true); got != mailboxFallbackHealthy {
		t.Fatalf("healthy fallback interval = %s, want bounded minimum %s", got, mailboxFallbackHealthy)
	}
	for _, invalid := range []int{-1, 1, 29, 3601} {
		if err := SetMailboxPollingInterval(invalid); err == nil {
			t.Fatalf("interval %d should have been rejected", invalid)
		}
	}
}

func TestMailboxPollingConfigChangeResetsTimerWithoutFetch(t *testing.T) {
	defer SetMailboxPollingInterval(60)
	if err := SetMailboxPollingInterval(60); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relayID := peer.ID("config-test-relay")
	configWake := make(chan struct{}, 1)
	activeSyncsMutex.Lock()
	previous, hadPrevious := activeSyncs[relayID]
	activeSyncs[relayID] = mailboxSyncOwner{token: 505, ctx: ctx, configWake: configWake}
	activeSyncsMutex.Unlock()
	t.Cleanup(func() {
		activeSyncsMutex.Lock()
		if hadPrevious {
			activeSyncs[relayID] = previous
		} else {
			delete(activeSyncs, relayID)
		}
		activeSyncsMutex.Unlock()
	})
	timer := newControlledMailboxFallbackTimer()
	fetches := make(chan struct{}, 1)
	go runMailboxFallbackLoopWith(ctx, relayID, 505, nil, nil, configWake,
		func(time.Duration) mailboxFallbackTimer { return timer },
		func(d time.Duration, _ int) time.Duration { return d },
		func() { fetches <- struct{}{} }, nil)

	if err := SetMailboxPollingInterval(900); err != nil {
		t.Fatal(err)
	}
	receiveDuration(t, timer.resets, 900*time.Second)
	select {
	case <-fetches:
		t.Fatal("polling configuration change triggered a mailbox fetch")
	default:
	}
}

func TestRepeatedMailboxSubscriptionFailuresDoNotDelayFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	status := make(chan bool, 4)
	wake := make(chan struct{}, 1)
	configWake := make(chan struct{}, 1)
	timer := newControlledMailboxFallbackTimer()
	fetches := make(chan struct{}, 4)
	statusEvents := make(chan bool, 4)
	go runMailboxFallbackLoopWith(ctx, peer.ID("fallback-test-relay"), 0, status, wake, configWake,
		func(time.Duration) mailboxFallbackTimer { return timer },
		func(d time.Duration, _ int) time.Duration { return d },
		func() { fetches <- struct{}{} },
		func(active bool) { statusEvents <- active })

	status <- false
	receiveBool(t, statusEvents, false)
	receiveDuration(t, timer.resets, mailboxFallbackUnavailable)

	// Retry failures may arrive more often than the fallback period. They must
	// not restart that timer or keep pushing the next mailbox fetch out.
	status <- false
	select {
	case delay := <-timer.resets:
		t.Fatalf("repeated inactive status reset fallback timer to %s", delay)
	default:
	}
	select {
	case active := <-statusEvents:
		t.Fatalf("repeated inactive status emitted duplicate callback: %t", active)
	default:
	}

	timer.Fire()
	select {
	case <-fetches:
	case <-time.After(time.Second):
		t.Fatal("fallback fetch did not run after controlled timer fired")
	}
}

func TestMailboxWakeTriggersImmediateFallbackFetch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wake := make(chan struct{}, 1)
	timer := newControlledMailboxFallbackTimer()
	fetches := make(chan struct{}, 1)
	go runMailboxFallbackLoopWith(ctx, peer.ID("wake-test-relay"), 0, nil, wake, nil,
		func(time.Duration) mailboxFallbackTimer { return timer },
		func(d time.Duration, _ int) time.Duration { return d },
		func() { fetches <- struct{}{} }, nil)

	wake <- struct{}{}
	select {
	case <-fetches:
	case <-time.After(time.Second):
		t.Fatal("worker wake did not trigger an immediate fetch")
	}
}

func TestStaleMailboxWorkerCannotPublishSubscriptionState(t *testing.T) {
	relayID := peer.ID("mailbox-status-restart-test-relay")
	activeSyncsMutex.Lock()
	previous, hadPrevious := activeSyncs[relayID]
	activeSyncs[relayID] = mailboxSyncOwner{token: 202, ctx: context.Background()}
	activeSyncsMutex.Unlock()
	t.Cleanup(func() {
		activeSyncsMutex.Lock()
		if hadPrevious {
			activeSyncs[relayID] = previous
		} else {
			delete(activeSyncs, relayID)
		}
		activeSyncsMutex.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	status := make(chan bool, 1)
	events := make(chan bool, 1)
	done := make(chan struct{})
	timer := newControlledMailboxFallbackTimer()
	go func() {
		defer close(done)
		runMailboxFallbackLoopWith(ctx, relayID, 201, status, nil, nil,
			func(time.Duration) mailboxFallbackTimer { return timer },
			func(d time.Duration, _ int) time.Duration { return d },
			func() {}, func(active bool) { events <- active })
	}()

	status <- false
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stale worker did not exit after ownership check")
	}
	select {
	case active := <-events:
		t.Fatalf("stale worker published subscription state %t", active)
	default:
	}
}

func TestCanceledMailboxFetchCanBeReplacedWithoutStaleCleanup(t *testing.T) {
	relayID := peer.ID("mailbox-fetch-restart-test-relay")
	activeFetchesMutex.Lock()
	previous, hadPrevious := activeFetches[relayID]
	delete(activeFetches, relayID)
	activeFetchesMutex.Unlock()
	t.Cleanup(func() {
		activeFetchesMutex.Lock()
		if hadPrevious {
			activeFetches[relayID] = previous
		} else {
			delete(activeFetches, relayID)
		}
		activeFetchesMutex.Unlock()
	})

	oldCtx, cancelOld := context.WithCancel(context.Background())
	oldOwner, ok := acquireMailboxFetch(oldCtx, relayID)
	if !ok {
		t.Fatal("failed to acquire first fetch")
	}
	cancelOld()

	newCtx, cancelNew := context.WithCancel(context.Background())
	defer cancelNew()
	newOwner, ok := acquireMailboxFetch(newCtx, relayID)
	if !ok {
		t.Fatal("canceled runtime fetch prevented the new runtime fetch")
	}
	if releaseMailboxFetch(relayID, oldOwner) {
		t.Fatal("stale fetch cleanup released the new runtime guard")
	}
	activeFetchesMutex.Lock()
	current := activeFetches[relayID]
	activeFetchesMutex.Unlock()
	if current.token != newOwner {
		t.Fatalf("active fetch owner = %d, want %d", current.token, newOwner)
	}
	if !releaseMailboxFetch(relayID, newOwner) {
		t.Fatal("new runtime fetch failed to release its guard")
	}
}

func receiveBool(t *testing.T, ch <-chan bool, want bool) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("status event = %t, want %t", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for status event")
	}
}

func receiveDuration(t *testing.T, ch <-chan time.Duration, want time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("timer reset = %s, want %s", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for timer reset")
	}
}
