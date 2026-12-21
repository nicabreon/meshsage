package protocol

import (
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	relayCooldownBase        = 15 * time.Second
	relayCooldownMax         = 15 * time.Minute
	relayEvictConsecFailures = 6
)

// RelayHealthStats records rolling health and latency metrics for a relay peer.
type RelayHealthStats struct {
	Successes           int
	Failures            int
	ConsecutiveFailures int
	EWMARTT             time.Duration
	LastSeen            time.Time
	CooldownUntil       time.Time
}

// RelayHealthTracker scores infrastructure relays by success rate, EWMA RTT,
// and failure cooldown so bootstrap recovery, mailbox uploads, and PEX prefer
// healthy low-latency relays and evict dead/unresponsive ones.
type RelayHealthTracker struct {
	mu    sync.RWMutex
	stats map[peer.ID]*RelayHealthStats
	nowFn func() time.Time
}

// GlobalRelayHealth tracks relay reliability across the node runtime.
var GlobalRelayHealth = NewRelayHealthTracker()

func NewRelayHealthTracker() *RelayHealthTracker {
	return &RelayHealthTracker{
		stats: make(map[peer.ID]*RelayHealthStats),
		nowFn: time.Now,
	}
}

func (t *RelayHealthTracker) getOrCreateLocked(id peer.ID) *RelayHealthStats {
	s, ok := t.stats[id]
	if !ok {
		s = &RelayHealthStats{}
		t.stats[id] = s
	}
	return s
}

// RecordSuccess updates success counters, EWMA RTT, and clears failure cooldown.
func (t *RelayHealthTracker) RecordSuccess(id peer.ID, rtt time.Duration) {
	if id == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()
	s := t.getOrCreateLocked(id)
	s.Successes++
	s.ConsecutiveFailures = 0
	s.LastSeen = now
	s.CooldownUntil = time.Time{}
	if rtt > 0 {
		if s.EWMARTT <= 0 {
			s.EWMARTT = rtt
		} else {
			s.EWMARTT = time.Duration(0.3*float64(rtt) + 0.7*float64(s.EWMARTT))
		}
	}
}

// RecordFailure increments failure counters and applies bounded exponential
// cooldown once a relay fails repeatedly.
func (t *RelayHealthTracker) RecordFailure(id peer.ID) {
	if id == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()
	s := t.getOrCreateLocked(id)
	s.Failures++
	s.ConsecutiveFailures++
	if s.ConsecutiveFailures >= 2 {
		shift := s.ConsecutiveFailures - 2
		if shift > 8 {
			shift = 8
		}
		cooldown := relayCooldownBase << shift
		if cooldown > relayCooldownMax {
			cooldown = relayCooldownMax
		}
		s.CooldownUntil = now.Add(cooldown)
	}
}

// ForgiveFailures clears the failure streak and cooldown of a relay without
// counting a success, for failures that say nothing about the relay itself.
func (t *RelayHealthTracker) ForgiveFailures(id peer.ID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.stats[id]; ok {
		s.ConsecutiveFailures = 0
		s.CooldownUntil = time.Time{}
	}
}

// IsCoolingDown reports whether a relay is temporarily demoted due to consecutive failures.
func (t *RelayHealthTracker) IsCoolingDown(id peer.ID) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.stats[id]
	if !ok || s.CooldownUntil.IsZero() {
		return false
	}
	return t.nowFn().Before(s.CooldownUntil)
}

// ShouldEvict reports whether a dynamically learned relay has failed enough
// consecutive times to be evicted from the learned PEX pool.
func (t *RelayHealthTracker) ShouldEvict(id peer.ID) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.stats[id]
	if !ok {
		return false
	}
	return s.ConsecutiveFailures >= relayEvictConsecFailures
}

// Score computes a higher-is-better priority score for relay selection.
func (t *RelayHealthTracker) Score(id peer.ID) float64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.scoreLocked(id, t.nowFn())
}

func (t *RelayHealthTracker) scoreLocked(id peer.ID, now time.Time) float64 {
	s, ok := t.stats[id]
	if !ok {
		return 50.0 // neutral baseline for unseen relays
	}
	total := s.Successes + s.Failures
	successRate := 0.5
	if total > 0 {
		successRate = float64(s.Successes) / float64(total)
	}
	score := 100.0 * successRate

	// Reward low RTT (up to +30 points for <= 50ms, tapering down to 0 at >= 1500ms).
	if s.EWMARTT > 0 {
		ms := float64(s.EWMARTT.Milliseconds())
		latencyBonus := 30.0 - (ms / 50.0)
		if latencyBonus < 0 {
			latencyBonus = 0
		}
		score += latencyBonus
	}

	// Penalize consecutive failures & active cooldown heavily.
	score -= float64(s.ConsecutiveFailures) * 15.0
	if !s.CooldownUntil.IsZero() && now.Before(s.CooldownUntil) {
		score -= 100.0
	}
	return score
}

// RankPeers returns a copy of peers sorted by descending relay health score.
func (t *RelayHealthTracker) RankPeers(peers []peer.ID) []peer.ID {
	out := append([]peer.ID(nil), peers...)
	if len(out) <= 1 {
		return out
	}
	t.mu.RLock()
	now := t.nowFn()
	scores := make(map[peer.ID]float64, len(out))
	for _, p := range out {
		scores[p] = t.scoreLocked(p, now)
	}
	t.mu.RUnlock()

	sort.SliceStable(out, func(i, j int) bool {
		return scores[out[i]] > scores[out[j]]
	})
	return out
}

// RankAddrInfos returns a copy of infos sorted by descending relay health score.
func (t *RelayHealthTracker) RankAddrInfos(infos []peer.AddrInfo) []peer.AddrInfo {
	out := append([]peer.AddrInfo(nil), infos...)
	if len(out) <= 1 {
		return out
	}
	t.mu.RLock()
	now := t.nowFn()
	scores := make(map[peer.ID]float64, len(out))
	for _, info := range out {
		scores[info.ID] = t.scoreLocked(info.ID, now)
	}
	t.mu.RUnlock()

	sort.SliceStable(out, func(i, j int) bool {
		return scores[out[i].ID] > scores[out[j].ID]
	})
	return out
}
