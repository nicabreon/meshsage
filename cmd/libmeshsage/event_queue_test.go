package main

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/nicabreon/meshsage/pkg/logger"
)

// Regression: Queue.Push used to log its overflow warning through the logger
// while holding q.mu. StartNode routes the logger through EventWriter, which
// calls eventQueue.Push again, so the first overflow self-deadlocked the node.
func TestEventQueueOverflowWithEventWriterDoesNotDeadlock(t *testing.T) {
	portMutex.Lock()
	savedPorts := globalPortIDs
	globalPortIDs = nil
	portMutex.Unlock()
	eventQueue.Reset()
	logger.SetOutput(&EventWriter{original: io.Discard})
	done := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			// The pushing goroutine is stuck holding the queue lock; resetting
			// would block on it, so leave the queue alone and just fail.
			return
		}
		logger.SetOutput(os.Stderr)
		eventQueue.Reset()
		portMutex.Lock()
		globalPortIDs = savedPorts
		portMutex.Unlock()
	})

	go func() {
		for i := 0; i < maxQueuedEvents+10; i++ {
			eventQueue.Push(`{"type":"test"}`)
		}
		logger.Info().Msg("after overflow")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("event queue deadlocked on overflow")
	}
}
