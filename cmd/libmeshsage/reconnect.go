package main

import (
	"context"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
)

var resumeRetryDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

const (
	clientSeedProbeInterval    = 5 * time.Minute
	maxLearnedRelays           = 32
	maxCachedFallbackTargets   = 12
	defaultTargetHealthyRelays = 2
	defaultReconnectWaveSize   = 3
)

// reconnectOptions controls quorum short-circuiting, staged wave concurrency,
// and failure cooldown skipping during reconnect rounds.
type reconnectOptions struct {
	TargetHealthy int                // stop dialing once this many targets are healthy (<= 0 means all)
	WaveSize      int                // max concurrent dials per wave (<= 0 means all remaining in one wave)
	InCooldown    func(peer.ID) bool // optional predicate to skip cooling-down targets when alternatives exist
}

func defaultClientReconnectOptions() reconnectOptions {
	return reconnectOptions{
		TargetHealthy: defaultTargetHealthyRelays,
		WaveSize:      defaultReconnectWaveSize,
		InCooldown:    coreproto.GlobalRelayHealth.IsCoolingDown,
	}
}

// hasHealthyRelayQuorum reports whether enough bootstrap targets are already
// connected to satisfy the desired relay quorum.
func hasHealthyRelayQuorum(targets []peer.AddrInfo, isConnected func(peer.ID) bool, targetQuorum int) bool {
	if len(targets) == 0 {
		return false
	}
	needed := targetQuorum
	if needed <= 0 || needed > len(targets) {
		needed = len(targets)
	}
	connected := 0
	for _, t := range targets {
		if isConnected(t.ID) {
			connected++
			if connected >= needed {
				return true
			}
		}
	}
	return false
}

var (
	bootstrapRegistryMu    sync.RWMutex
	customBootstrapSeeds   []peer.AddrInfo
	learnedBootstrapRelays []peer.AddrInfo
	dynamicBootstrapSeeds  []peer.AddrInfo
)

func syncTrustedRelayGaterLocked(oldList, newList, otherTrusted []peer.AddrInfo) {
	keep := make(map[peer.ID]struct{}, len(newList)+len(otherTrusted))
	for _, info := range newList {
		keep[info.ID] = struct{}{}
		corenet.AllowTrustedRelay(info.ID)
	}
	for _, info := range otherTrusted {
		keep[info.ID] = struct{}{}
	}
	for _, info := range oldList {
		if _, ok := keep[info.ID]; !ok {
			corenet.RevokeTrustedRelay(info.ID)
		}
	}
}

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
	old := dynamicBootstrapSeeds
	dynamicBootstrapSeeds = parsed
	syncTrustedRelayGaterLocked(old, parsed, customBootstrapSeeds)
	bootstrapRegistryMu.Unlock()
	return parsed
}

// setCustomBootstrapSeeds updates user/community relay addresses used alongside
// DefaultSeeds during initial recovery and ResumeNetwork.
func setCustomBootstrapSeeds(raw []string) []peer.AddrInfo {
	parsed := parsePeerAddrs(raw)
	bootstrapRegistryMu.Lock()
	old := customBootstrapSeeds
	customBootstrapSeeds = parsed
	syncTrustedRelayGaterLocked(old, parsed, dynamicBootstrapSeeds)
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

// buildBootstrapTargets combines trusted seeds (DefaultSeeds, custom relays,
// Ed25519-signed dynamic seeds) ahead of untrusted fallbacks (PEX relays and
// cached public peers from peers.json) so unsigned PEX entries can never crowd
// out trusted infrastructure during an Eclipse attempt.
func buildBootstrapTargets(defaultSeeds []string, dataDir string, localID peer.ID) []peer.AddrInfo {
	var trustedRaw []peer.AddrInfo
	var untrustedRaw []peer.AddrInfo
	trustedRaw = append(trustedRaw, parsePeerAddrs(defaultSeeds)...)

	bootstrapRegistryMu.Lock()
	trustedRaw = append(trustedRaw, customBootstrapSeeds...)
	trustedRaw = append(trustedRaw, dynamicBootstrapSeeds...)
	// Evict repeatedly unreachable learned PEX relays so dead entries don't
	// waste reconnect attempts or crowd out healthy relays. They stay in the
	// learned list (bounded by maxLearnedRelays) and are retried once the
	// eviction expires, with a clean failure streak.
	for _, info := range learnedBootstrapRelays {
		if coreproto.GlobalRelayHealth.ShouldEvict(info.ID) {
			corenet.MarkRelayEvicted(info.ID)
			coreproto.GlobalRelayHealth.ForgiveFailures(info.ID)
		}
		if corenet.IsRelayEvicted(info.ID) {
			continue
		}
		untrustedRaw = append(untrustedRaw, info)
	}
	bootstrapRegistryMu.Unlock()

	if dataDir != "" {
		cached := corenet.LoadPeerInfos(dataDir)
		addedCached := 0
		for _, info := range cached {
			if addedCached >= maxCachedFallbackTargets {
				break
			}
			if info.ID == "" || info.ID == localID || corenet.IsRelayEvicted(info.ID) {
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
				untrustedRaw = append(untrustedRaw, peer.AddrInfo{ID: info.ID, Addrs: usable})
				addedCached++
			}
		}
	}

	trustedGrouped := groupPeerAddrs(trustedRaw)
	trustedSet := make(map[peer.ID]struct{}, len(trustedGrouped))
	trustedFiltered := make([]peer.AddrInfo, 0, len(trustedGrouped))
	for _, info := range trustedGrouped {
		if (localID == "" || info.ID != localID) && len(info.Addrs) > 0 {
			trustedSet[info.ID] = struct{}{}
			trustedFiltered = append(trustedFiltered, info)
		}
	}

	untrustedGrouped := groupPeerAddrs(untrustedRaw)
	untrustedFiltered := make([]peer.AddrInfo, 0, len(untrustedGrouped))
	for _, info := range untrustedGrouped {
		if _, isTrusted := trustedSet[info.ID]; isTrusted {
			continue
		}
		if (localID == "" || info.ID != localID) && len(info.Addrs) > 0 {
			untrustedFiltered = append(untrustedFiltered, info)
		}
	}

	rankedTrusted := coreproto.GlobalRelayHealth.RankAddrInfos(trustedFiltered)
	rankedUntrusted := coreproto.GlobalRelayHealth.RankAddrInfos(untrustedFiltered)
	return append(rankedTrusted, rankedUntrusted...)
}

// recordRelayDial updates relay health after a reconnect dial. When this node
// has no connection to anyone, a failed dial most likely means the device is
// offline; blaming the relays would evict every one of them.
func recordRelayDial(h host.Host, id peer.ID, rtt time.Duration, err error) {
	switch {
	case err == nil:
		coreproto.GlobalRelayHealth.RecordSuccess(id, rtt)
	case len(h.Network().Peers()) == 0:
		coreproto.GlobalRelayHealth.ForgiveFailures(id)
	default:
		coreproto.GlobalRelayHealth.RecordFailure(id)
	}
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
	reconnectPeersWithOptions(ctx, targets, retryDelays, reconnectOptions{}, isHealthy, clearBackoff, connect)
}

// reconnectPeersWithOptions retries targets in bounded rounds with optional
// healthy-relay quorum short-circuiting, staged wave dialing, and cooldown skipping.
func reconnectPeersWithOptions(
	ctx context.Context,
	targets []peer.AddrInfo,
	retryDelays []time.Duration,
	opts reconnectOptions,
	isHealthy func(peer.ID) bool,
	clearBackoff func(peer.ID),
	connect func(context.Context, peer.AddrInfo) error,
) {
	targets = groupPeerAddrs(targets)
	if len(targets) == 0 {
		return
	}
	targetHealthy := opts.TargetHealthy
	if targetHealthy > len(targets) {
		targetHealthy = len(targets)
	}
	waveSize := opts.WaveSize
	if waveSize <= 0 {
		waveSize = len(targets)
	}

	dialWave := func(wave []peer.AddrInfo) {
		var attempts sync.WaitGroup
		for _, target := range wave {
			if ctx.Err() != nil {
				break
			}
			if clearBackoff != nil {
				clearBackoff(target.ID)
			}
			attempts.Add(1)
			go func(target peer.AddrInfo) {
				defer attempts.Done()
				_ = connect(ctx, target)
			}(target)
		}
		attempts.Wait()
	}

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

		healthy := make(map[peer.ID]bool, len(targets))
		healthyCount := 0
		var ready []peer.AddrInfo
		var coolingDown []peer.AddrInfo

		for _, target := range targets {
			if ctx.Err() != nil {
				return
			}
			if isHealthy(target.ID) {
				healthy[target.ID] = true
				healthyCount++
				if targetHealthy > 0 && healthyCount >= targetHealthy {
					return
				}
				continue
			}
			if opts.InCooldown != nil && opts.InCooldown(target.ID) {
				coolingDown = append(coolingDown, target)
			} else {
				ready = append(ready, target)
			}
		}

		if targetHealthy <= 0 && healthyCount == len(targets) {
			return
		}

		runWaves := func(list []peer.AddrInfo) bool {
			for start := 0; start < len(list); start += waveSize {
				if ctx.Err() != nil {
					return true
				}
				end := start + waveSize
				if end > len(list) {
					end = len(list)
				}
				wave := list[start:end]
				dialWave(wave)
				for _, target := range wave {
					if !healthy[target.ID] && isHealthy(target.ID) {
						healthy[target.ID] = true
						healthyCount++
					}
				}
				if targetHealthy > 0 && healthyCount >= targetHealthy {
					return true
				}
			}
			return false
		}

		if runWaves(ready) {
			return
		}
		// Only dial cooling-down targets if we still have zero healthy relays
		// so we avoid wasting mobile data/battery on known-failing relays when
		// at least one relay is already up or ready candidates succeeded.
		if healthyCount == 0 && len(coolingDown) > 0 {
			if runWaves(coolingDown) {
				return
			}
		}

		if targetHealthy > 0 {
			if healthyCount >= targetHealthy {
				return
			}
		} else if healthyCount == len(targets) {
			return
		}
	}
}
