package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQueuePopTimesOutAndReturnsQueuedEvent(t *testing.T) {
	q := NewQueue()
	started := time.Now()
	done := make(chan string, 1)
	go func() { done <- q.Pop() }()
	select {
	case event := <-done:
		require.Empty(t, event)
		require.GreaterOrEqual(t, time.Since(started), 450*time.Millisecond)
	case <-time.After(2 * time.Second):
		q.Close()
		t.Fatal("Pop did not time out")
	}
	q.Push("event")
	require.Equal(t, "event", q.Pop())
}

func TestQueueCloseWakesWaiter(t *testing.T) {
	q := NewQueue()
	done := make(chan string, 1)
	go func() { done <- q.Pop() }()
	q.Close()
	select {
	case event := <-done:
		require.Empty(t, event)
	case <-time.After(time.Second):
		t.Fatal("closed queue blocked")
	}
}
