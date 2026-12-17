package network

import (
	"context"
	"math/rand"
	"time"
)

const (
	discoveryPollInterval   = 2 * time.Minute
	discoveryAttemptTimeout = 30 * time.Second
	maxDiscoveryBackoff     = 15 * time.Minute
	// A forced client-only node only needs one connected infrastructure peer to
	// perform targeted DHT lookups and mailbox sync; broad rendezvous remains a
	// fallback whenever no infrastructure peer is connected.
	minimumInfraPeers = 1
)

// runBroadRendezvousIfNeeded suppresses only global broad discovery for forced
// clients that already have enough connected infrastructure peers. The callback
// is where Advertise and FindPeers run, so a skipped iteration performs neither.
func runBroadRendezvousIfNeeded(forceClientOnly bool, connectedInfraPeers int, run func() bool) (ran bool, success bool) {
	if forceClientOnly && connectedInfraPeers >= minimumInfraPeers {
		return false, false
	}
	return true, run()
}

// discoveryBackoff returns the retry delay after a failed rendezvous attempt.
// The first retry preserves the existing two-minute cadence; subsequent waits
// grow exponentially and stop at a bounded ceiling.
func discoveryBackoff(failures int) time.Duration {
	if failures <= 0 {
		return discoveryPollInterval
	}
	delay := discoveryPollInterval
	for i := 1; i < failures && delay < maxDiscoveryBackoff; i++ {
		delay *= 2
	}
	if delay > maxDiscoveryBackoff {
		return maxDiscoveryBackoff
	}
	return delay
}

func jitterDiscoveryDelay(delay time.Duration) time.Duration {
	// ±20% jitter avoids synchronized retries across a fleet.
	return time.Duration(float64(delay) * (0.8 + rand.Float64()*0.4))
}

func waitForDiscovery(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
