package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"
)

func TestRuntimeSnapshotRetainsCancelledHostAcrossStop(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	h, err := mn.GenPeer()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	publishNodeRuntime(nodeRuntime{host: h, priv: h.Peerstore().PrivKey(h.ID()), ctx: ctx, cancel: cancel})
	captured := nodeRuntimeSnapshot()
	old := detachNodeRuntime()
	old.cancel()
	require.Equal(t, h.ID(), captured.host.ID())
	require.ErrorIs(t, captured.ctx.Err(), context.Canceled)
	require.Nil(t, nodeRuntimeSnapshot().host)
	require.False(t, waitForNodeContext(captured.ctx, time.Second))
}

func TestPeerEventTrackerEmitsOnlyPeerLevelTransitions(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	h, err := mn.GenPeer()
	require.NoError(t, err)
	tracker := newPeerEventTracker()
	peerID := h.ID()

	require.True(t, tracker.SetConnected(peerID, true), "first live connection emits connected")
	require.False(t, tracker.SetConnected(peerID, true), "additional connection does not emit another connected event")
	require.False(t, tracker.SetConnected(peerID, true), "remaining connection keeps peer connected")
	require.True(t, tracker.SetConnected(peerID, false), "last connection closing emits disconnected")
	require.False(t, tracker.SetConnected(peerID, false), "duplicate close does not emit another event")
	require.True(t, tracker.SetConnected(peerID, true), "a quick reconnect emits connected even within the old five-second throttle")
}

func TestDelayedPeerCallbacksUseObservedConnectionState(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	h, err := mn.GenPeer()
	require.NoError(t, err)
	tracker := newPeerEventTracker()
	peerID := h.ID()

	require.Equal(t, "peer_connected", peerConnectionTransition(tracker, peerID, true))
	// A delayed DisconnectedF after a replacement connection is up must not
	// emit peer_disconnected based on the callback name.
	require.Empty(t, peerConnectionTransition(tracker, peerID, true))
	require.Equal(t, "peer_disconnected", peerConnectionTransition(tracker, peerID, false))
	// A delayed ConnectedF after the last socket closed must not emit connected.
	require.Empty(t, peerConnectionTransition(tracker, peerID, false))
}

func TestRuntimeSnapshotsStayConsistentDuringReplacement(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	t.Cleanup(func() { detachNodeRuntime() })
	first, err := mn.GenPeer()
	require.NoError(t, err)
	second, err := mn.GenPeer()
	require.NoError(t, err)
	type identityContextKey struct{}
	states := []nodeRuntime{
		{host: first, priv: first.Peerstore().PrivKey(first.ID()), ctx: context.WithValue(context.Background(), identityContextKey{}, first.ID())},
		{host: second, priv: second.Peerstore().PrivKey(second.ID()), ctx: context.WithValue(context.Background(), identityContextKey{}, second.ID())},
	}
	errors := make(chan error, 8)
	var readers sync.WaitGroup
	for i := 0; i < 8; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for j := 0; j < 1000; j++ {
				state := nodeRuntimeSnapshot()
				if state.host != nil && (state.ctx == nil || state.priv == nil || state.ctx.Value(identityContextKey{}) != state.host.ID()) {
					errors <- fmt.Errorf("runtime snapshot mixed two node sessions")
					return
				}
			}
		}()
	}
	for i := 0; i < 1000; i++ {
		publishNodeRuntime(states[i%2])
		if i%3 == 0 {
			detachNodeRuntime()
		}
	}
	readers.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
}

func TestQueueResetWakesOldPollersAndCreatesFreshSession(t *testing.T) {
	slot := newQueueSlot()
	old := slot.current.Load()
	done := make(chan string, 1)
	go func() { done <- old.Pop() }()
	slot.Reset()
	select {
	case event := <-done:
		require.Empty(t, event)
	case <-time.After(time.Second):
		t.Fatal("queue reset did not wake old poller")
	}
	slot.Push("new-session-event")
	require.Equal(t, "new-session-event", slot.Pop())
	require.NotSame(t, old, slot.current.Load())
}

func TestQueueSlotConcurrentPollingAndReset(t *testing.T) {
	slot := newQueueSlot()
	var workers sync.WaitGroup
	for i := 0; i < 20; i++ {
		workers.Add(2)
		go func() {
			defer workers.Done()
			_ = slot.Pop()
		}()
		go func() {
			defer workers.Done()
			slot.Push("event")
			slot.Reset()
		}()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		slot.Reset()
		t.Fatal("concurrent queue operations did not finish")
	}
}
