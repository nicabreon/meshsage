package main

import (
	"context"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
)

var resumeRetryDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

const (
	clientSeedProbeInterval  = 5 * time.Minute
	maxLearnedRelays         = 32
	maxCachedFallbackTargets = 12
)

var (
	bootstrapRegistryMu    sync.RWMutex
	customBootstrapSeeds   []peer.AddrInfo
	learnedBootstrapRelays []peer.AddrInfo
	dynamicBootstrapSeeds  []peer.AddrInfo
)

// setDynamicBootstrapSeeds stores verified seeds discovered via signed DNS TXT
// or BitTorrent Mainline DHT (BEP-44) fallback configs.
func setDynamicBootstrapSeeds(raw []string) []peer.AddrInfo {
	var valid []string
	for _, s := range raw {
		if corenet.IsSupportedBootstrapMultiaddr(s) {
			valid = append(valid, s)
		}
	}
	parsed := parsePeerAddrs(valid)
	bootstrapRegistryMu.Lock()
	dynamicBootstrapSeeds = parsed
	bootstrapRegistryMu.Unlock()
	return parsed
}

// setCustomBootstrapSeeds updates user/community relay addresses used alongside
// DefaultSeeds during initial recovery and ResumeNetwork.
func setCustomBootstrapSeeds(raw []string) []peer.AddrInfo {
	parsed := parsePeerAddrs(raw)
	bootstrapRegistryMu.Lock()
	customBootstrapSeeds = parsed
	bootstrapRegistryMu.Unlock()
	return parsed
}

// addLearnedBootstrapRelay records a healthy infrastructure/relay peer learned
// via PEX or an active infra connection so future reconnects do not depend on a
// single hardcoded seed.
func addLearnedBootstrapRelay(info peer.AddrInfo) {
	if info.ID == "" || len(info.Addrs) == 0 {
		return
	}
	bootstrapRegistryMu.Lock()
	defer bootstrapRegistryMu.Unlock()
	combined := append([]peer.AddrInfo{info}, learnedBootstrapRelays...)
	grouped := groupPeerAddrs(combined)
	if len(grouped) > maxLearnedRelays {
		grouped = grouped[:maxLearnedRelays]
	}
	learnedBootstrapRelays = grouped
}

// buildBootstrapTargets combines DefaultSeeds, user-configured custom relays,
// dynamically learned PEX/infra relays, and cached public peers from peers.json
// into a deduplicated, bounded target list.
func buildBootstrapTargets(defaultSeeds []string, dataDir string, localID peer.ID) []peer.AddrInfo {
	var all []peer.AddrInfo
	all = append(all, parsePeerAddrs(defaultSeeds)...)

	bootstrapRegistryMu.Lock()
	all = append(all, customBootstrapSeeds...)
	all = append(all, dynamicBootstrapSeeds...)
	// Evict repeatedly unreachable learned PEX relays so dead entries don't
	// waste reconnect attempts or crowd out healthy relays.
	liveLearned := learnedBootstrapRelays[:0]
	for _, info := range learnedBootstrapRelays {
		if coreproto.GlobalRelayHealth.ShouldEvict(info.ID) {
			continue
		}
		liveLearned = append(liveLearned, info)
		all = append(all, info)
	}
	learnedBootstrapRelays = liveLearned
	bootstrapRegistryMu.Unlock()

	if dataDir != "" {
		cached := corenet.LoadPeerInfos(dataDir)
		addedCached := 0
		for _, info := range cached {
			if addedCached >= maxCachedFallbackTargets {
				break
			}
			if info.ID == "" || info.ID == localID {
				continue
			}
			var usable []multiaddr.Multiaddr
			for _, addr := range info.Addrs {
				s := addr.String()
				if strings.Contains(s, "/tcp/") || strings.Contains(s, "/p2p-circuit") {
					continue
				}
				if corenet.HasPublicAddr([]multiaddr.Multiaddr{addr}) {
					usable = append(usable, addr)
				}
			}
			if len(usable) > 0 {
				all = append(all, peer.AddrInfo{ID: info.ID, Addrs: usable})
				addedCached++
			}
		}
	}

	grouped := groupPeerAddrs(all)
	filtered := grouped[:0]
	for _, info := range grouped {
		if (localID == "" || info.ID != localID) && len(info.Addrs) > 0 {
			filtered = append(filtered, info)
		}
	}
	return coreproto.GlobalRelayHealth.RankAddrInfos(filtered)
}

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
