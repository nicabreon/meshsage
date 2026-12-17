package network

import (
	"context"
	"testing"
	"time"
)

func TestBroadRendezvousPolicy(t *testing.T) {
	tests := []struct {
		name         string
		forced       bool
		infraPeers   int
		wantRun      bool
		wantCallback bool
	}{
		{name: "forced client with three infrastructure peers skips broad calls", forced: true, infraPeers: 3, wantRun: false},
		{name: "forced client with single infrastructure peer skips broad calls", forced: true, infraPeers: 1, wantRun: false},
		{name: "forced client with no infrastructure keeps fallback", forced: true, infraPeers: 0, wantRun: true, wantCallback: true},
		{name: "hybrid keeps broad rendezvous", forced: false, infraPeers: 3, wantRun: true, wantCallback: true},
		{name: "hybrid with single infrastructure peer keeps broad rendezvous", forced: false, infraPeers: 1, wantRun: true, wantCallback: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			ran, success := runBroadRendezvousIfNeeded(tc.forced, tc.infraPeers, func() bool {
				calls++ // stands in for the Advertise + FindPeers operation.
				return true
			})
			if ran != tc.wantRun || (calls > 0) != tc.wantCallback {
				t.Fatalf("ran=%v callbackCalls=%d, want ran=%v callback=%v", ran, calls, tc.wantRun, tc.wantCallback)
			}
			if tc.wantCallback && !success {
				t.Fatal("successful fallback callback was reported as failed")
			}
		})
	}
}

func TestDiscoveryBackoffIsBounded(t *testing.T) {
	if got := discoveryBackoff(1); got != 2*time.Minute {
		t.Fatalf("first retry = %v, want 2m", got)
	}
	if got := discoveryBackoff(2); got != 4*time.Minute {
		t.Fatalf("second retry = %v, want 4m", got)
	}
	if got := discoveryBackoff(100); got != maxDiscoveryBackoff {
		t.Fatalf("capped retry = %v, want %v", got, maxDiscoveryBackoff)
	}

	base := discoveryBackoff(2)
	for i := 0; i < 100; i++ {
		got := jitterDiscoveryDelay(base)
		if got < base*8/10 || got > base*12/10 {
			t.Fatalf("jittered retry %v outside expected range around %v", got, base)
		}
	}
}

func TestDiscoveryWaitHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitForDiscovery(ctx, time.Hour) {
		t.Fatal("wait continued after context cancellation")
	}
}
