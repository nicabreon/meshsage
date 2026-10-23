package main

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

var resumeRetryDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

const clientSeedProbeInterval = 5 * time.Minute

// Checking local connection state is cheap; active probes on healthy mobile
// connections are needed much less often. Explicit resume always probes.
func periodicSeedRecoveryDue(clientOnly, allConnected bool, lastStarted, now time.Time) bool {
	return !clientOnly || !allConnected || lastStarted.IsZero() || now.Sub(lastStarted) >= clientSeedProbeInterval
}

func seedRecoveryCheckDelay() time.Duration {
	return 27*time.Second + time.Duration(rand.Int64N(int64(6*time.Second)+1))
}

func defaultResumeRetryDelays() []time.Duration {
	return append([]time.Duration(nil), resumeRetryDelays...)
}

// resumeReconnectCoordinator coalesces lifecycle and user-triggered resume
// calls. A second caller must not tear down or race the first caller's dials.
type resumeCoordinator struct {
	mu          sync.Mutex
	running     bool
	lastStarted time.Time
}

func (c *resumeCoordinator) Start(ctx context.Context, reconnect func(context.Context)) bool {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return false
	}
	c.running = true
	c.lastStarted = time.Now()
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
		}()
		reconnect(ctx)
	}()
	return true
}

func (c *resumeCoordinator) LastStarted() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastStarted
}

// groupPeerAddrs combines transport addresses for the same peer, preventing
// duplicate concurrent dials when a seed is advertised over TCP and QUIC.
func groupPeerAddrs(addrs []peer.AddrInfo) []peer.AddrInfo {
	byPeer := make(map[peer.ID]int, len(addrs))
	grouped := make([]peer.AddrInfo, 0, len(addrs))
	seenAddrs := make(map[peer.ID]map[string]struct{}, len(addrs))
	for _, info := range addrs {
		if info.ID == "" {
			continue
		}
		index, exists := byPeer[info.ID]
		if !exists {
			index = len(grouped)
			byPeer[info.ID] = index
			grouped = append(grouped, peer.AddrInfo{ID: info.ID})
			seenAddrs[info.ID] = make(map[string]struct{})
		}
		for _, addr := range info.Addrs {
			key := addr.String()
			if _, exists := seenAddrs[info.ID][key]; exists {
				continue
			}
			seenAddrs[info.ID][key] = struct{}{}
			grouped[index].Addrs = append(grouped[index].Addrs, addr)
		}
	}
	return grouped
}

// parsePeerAddrs parses full p2p multiaddrs and combines different transport
// addresses belonging to one peer.
func parsePeerAddrs(raw []string) []peer.AddrInfo {
	var addrs []peer.AddrInfo
	for _, value := range raw {
		addr, err := multiaddr.NewMultiaddr(value)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(addr)
		if err != nil {
			continue
		}
		addrs = append(addrs, *info)
	}
	return groupPeerAddrs(addrs)
}

// reconnectPeers retries each target in bounded rounds. The callbacks let the
// host preserve a healthy existing connection and prepare stale peers before
// Connect is attempted. Each peer is dialed at most once per round.
func reconnectPeers(
	ctx context.Context,
	targets []peer.AddrInfo,
	retryDelays []time.Duration,
	isHealthy func(peer.ID) bool,
	clearBackoff func(peer.ID),
	connect func(context.Context, peer.AddrInfo) error,
) {
	targets = groupPeerAddrs(targets)
	for _, delay := range retryDelays {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return
		}

		var attempts sync.WaitGroup
		healthy := make(map[peer.ID]bool, len(targets))
		for _, target := range targets {
			if ctx.Err() != nil {
				break
			}
			healthy[target.ID] = isHealthy(target.ID)
			if healthy[target.ID] {
				continue
			}
			if clearBackoff != nil {
				clearBackoff(target.ID)
			}
			attempts.Add(1)
			go func(target peer.AddrInfo) {
				defer attempts.Done()
				connect(ctx, target)
			}(target)
		}
		attempts.Wait()

		allHealthy := len(targets) > 0
		for _, target := range targets {
			if !healthy[target.ID] && !isHealthy(target.ID) {
				allHealthy = false
				break
			}
		}
		if allHealthy {
			return
		}
	}
}
