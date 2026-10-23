package protocol

import (
	"testing"
	"time"
)

func TestHeaderSyncSuccessfulRelayResetsEarlierFailures(t *testing.T) {
	state := headerSyncRetryState{}

	// This round had an earlier relay error and then a healthy relay that caught
	// up. The result is a success, so the earlier error must not trigger retries.
	delay := state.nextDelay(headerSyncRound{
		foundRelay:     true,
		relaySucceeded: true,
		caughtUp:       true,
	})
	if delay < 48*time.Second || delay > 72*time.Second {
		t.Fatalf("successful caught-up round delay = %v, want idle delay in [48s, 72s]", delay)
	}
	if state.consecutiveFailures != 0 {
		t.Fatalf("successful relay left failure streak at %d", state.consecutiveFailures)
	}

	// A later all-failed round starts from the first retry interval again.
	delay = state.nextDelay(headerSyncRound{foundRelay: true})
	if delay < 1200*time.Millisecond || delay > 1800*time.Millisecond {
		t.Fatalf("retry after successful relay = %v, want initial interval in [1.2s, 1.8s]", delay)
	}
	if state.consecutiveFailures != 1 {
		t.Fatalf("all-failed round set failure streak to %d, want 1", state.consecutiveFailures)
	}
}

func TestHeaderSyncAllRelayFailuresBackOffAndCap(t *testing.T) {
	state := headerSyncRetryState{}
	var delay time.Duration
	for i := 1; i <= 12; i++ {
		delay = state.nextDelay(headerSyncRound{foundRelay: true})
		if delay <= 0 || delay > headerSyncMaxRetryDelay {
			t.Fatalf("all-failed round %d delay = %v, outside (0, %v]", i, delay, headerSyncMaxRetryDelay)
		}
	}
	if state.consecutiveFailures != 12 {
		t.Fatalf("failure streak = %d, want 12", state.consecutiveFailures)
	}
	if delay < 240*time.Second {
		t.Fatalf("capped retry delay = %v, want near 300s cap", delay)
	}

	// Further failures remain bounded at the configured ceiling.
	for i := 0; i < 20; i++ {
		delay = state.nextDelay(headerSyncRound{foundRelay: true})
		if delay > headerSyncMaxRetryDelay {
			t.Fatalf("continued failure delay = %v, exceeds cap %v", delay, headerSyncMaxRetryDelay)
		}
	}
}

func TestHeaderSyncProgressKeepsFastFollowUp(t *testing.T) {
	state := headerSyncRetryState{consecutiveFailures: 5, idleDelay: headerSyncMaxRetryDelay}
	delay := state.nextDelay(headerSyncRound{foundRelay: true, progressed: true})
	if delay < time.Second || delay > 2*time.Second {
		t.Fatalf("progress follow-up = %v, want fast [1s, 2s] retry", delay)
	}
	if state.consecutiveFailures != 0 {
		t.Fatalf("progress did not reset failure streak: %d", state.consecutiveFailures)
	}
}
