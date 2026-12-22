package network

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/nicabreon/meshsage/pkg/logger"
)

// DirectPath upgrades contact connections from a relay to a direct path.
//
// Messages keep flowing over whatever connection exists (relay included)
// while it works in the background; libp2p then prefers the direct
// connection for new streams. Order of candidates: same-subnet LAN
// addresses, then public ones. DCUtR hole punching still runs on its own
// for relayed connections; this complements it with LAN addresses (which
// DCUtR never uses) and with cached addresses when no server is reachable.
type DirectPathConfig struct {
	// IsContact limits direct dials to peers we have a chat session with.
	IsContact func(peer.ID) bool
	// CachedAddrs returns addresses the contact announced earlier.
	CachedAddrs func(peer.ID) []multiaddr.Multiaddr
	// RecentContacts lists contacts worth reconnecting to without a server.
	RecentContacts func() []peer.ID
	// OnDirect is called after a direct connection succeeds.
	OnDirect func(peer.ID, multiaddr.Multiaddr)
	// OnLocalAddrsChanged is called when this device's direct addresses
	// change (e.g. a new Wi-Fi network), to re-announce them.
	OnLocalAddrsChanged func()
}

const (
	directDialTimeout   = 8 * time.Second
	directRelayDelay    = 3 * time.Second // let identify and DCUtR go first
	directMinBackoff    = 30 * time.Second
	directMaxBackoff    = 30 * time.Minute
	directSweepInterval = 60 * time.Second
	directAddrTTL       = 30 * time.Minute
	maxServerlessDials  = 20
)

type directPeerState struct {
	inFlight bool
	nextTry  time.Time
	backoff  time.Duration
}

type DirectPath struct {
	h   host.Host
	cfg DirectPathConfig
	ctx context.Context

	mu        sync.Mutex
	peers     map[peer.ID]*directPeerState
	localKey  string
	localNets func() []*net.IPNet
	now       func() time.Time
	dial      func(ctx context.Context, pi peer.AddrInfo) error
}

// NewDirectPath creates the manager; call Start to run it.
func NewDirectPath(ctx context.Context, h host.Host, cfg DirectPathConfig) *DirectPath {
	d := &DirectPath{h: h, cfg: cfg, ctx: ctx, peers: map[peer.ID]*directPeerState{}, localNets: localIPNets, now: time.Now}
	d.dial = func(ctx context.Context, pi peer.AddrInfo) error {
		return h.Connect(network.WithForceDirectDial(ctx, "meshsage direct path"), pi)
	}
	return d
}

var (
	directPathMu sync.RWMutex
	directPath   *DirectPath
)

// StartDirectPath starts the process-wide manager for h.
func StartDirectPath(ctx context.Context, h host.Host, cfg DirectPathConfig) *DirectPath {
	d := NewDirectPath(ctx, h, cfg)
	directPathMu.Lock()
	directPath = d
	directPathMu.Unlock()
	h.Network().Notify(&network.NotifyBundle{ConnectedF: func(_ network.Network, c network.Conn) {
		if isRelayedConn(c) {
			go func(p peer.ID) {
				select {
				case <-time.After(directRelayDelay):
					d.Try(p)
				case <-ctx.Done():
				}
			}(c.RemotePeer())
		}
	}})
	go d.loop()
	return d
}

// TryDirectPath asks the running manager to try a direct path to p.
func TryDirectPath(p peer.ID) {
	directPathMu.RLock()
	d := directPath
	directPathMu.RUnlock()
	if d != nil {
		d.Try(p)
	}
}

func isRelayedConn(c network.Conn) bool {
	return strings.Contains(c.RemoteMultiaddr().String(), "/p2p-circuit")
}

// hasDirectConn reports whether a non-relayed connection to p exists.
func hasDirectConn(h host.Host, p peer.ID) bool {
	for _, c := range h.Network().ConnsToPeer(p) {
		if !isRelayedConn(c) {
			return true
		}
	}
	return false
}

// candidates gathers and ranks direct addresses for p.
func (d *DirectPath) candidates(p peer.ID) []multiaddr.Multiaddr {
	all := append([]multiaddr.Multiaddr{}, d.h.Peerstore().Addrs(p)...)
	if d.cfg.CachedAddrs != nil {
		all = append(all, d.cfg.CachedAddrs(p)...)
	}
	return RankDirectCandidates(all, d.localNets())
}

// Try starts a background direct dial to p unless one is running, a
// direct connection exists, or p is in backoff.
func (d *DirectPath) Try(p peer.ID) {
	if p == "" || p == d.h.ID() || (d.cfg.IsContact != nil && !d.cfg.IsContact(p)) {
		return
	}
	if hasDirectConn(d.h, p) {
		return
	}
	d.mu.Lock()
	st := d.peers[p]
	if st == nil {
		st = &directPeerState{}
		d.peers[p] = st
	}
	if st.inFlight || d.now().Before(st.nextTry) {
		d.mu.Unlock()
		return
	}
	st.inFlight = true
	d.mu.Unlock()
	go d.attempt(p)
}

func (d *DirectPath) attempt(p peer.ID) {
	defer logger.RecoverLoop("directPath")
	ok := d.tryOnce(p)
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.peers[p]
	st.inFlight = false
	if ok {
		st.backoff = 0
		st.nextTry = time.Time{}
		return
	}
	if st.backoff == 0 {
		st.backoff = directMinBackoff
	} else if st.backoff *= 2; st.backoff > directMaxBackoff {
		st.backoff = directMaxBackoff
	}
	st.nextTry = d.now().Add(st.backoff)
}

func (d *DirectPath) tryOnce(p peer.ID) bool {
	cands := d.candidates(p)
	if len(cands) == 0 {
		return false
	}
	// Known only for this attempt window; the swarm dials private
	// addresses first and public ones shortly after.
	d.h.Peerstore().AddAddrs(p, cands, directAddrTTL)
	ctx, cancel := context.WithTimeout(d.ctx, directDialTimeout)
	defer cancel()
	if err := d.dial(ctx, peer.AddrInfo{ID: p, Addrs: cands}); err != nil {
		logger.Debug().Err(err).Str("peerID", p.String()).Int("candidates", len(cands)).Msg("DirectPath: direct dial failed, staying on relay")
		return false
	}
	for _, c := range d.h.Network().ConnsToPeer(p) {
		if !isRelayedConn(c) {
			logger.Info().Str("peerID", p.String()).Str("addr", c.RemoteMultiaddr().String()).Msg("DirectPath: direct connection established")
			if d.cfg.OnDirect != nil {
				d.cfg.OnDirect(p, c.RemoteMultiaddr())
			}
			return true
		}
	}
	return false
}

// localAddrsKey fingerprints this device's direct addresses.
func localAddrsKey(addrs []multiaddr.Multiaddr) string {
	s := make([]string, 0, len(addrs))
	for _, a := range addrs {
		s = append(s, a.String())
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

// networkChanged resets backoff so every contact is retried on the new
// network (stale direct connections fail on their own and traffic falls
// back to the relay).
func (d *DirectPath) networkChanged() {
	d.mu.Lock()
	for _, st := range d.peers {
		st.backoff = 0
		st.nextTry = time.Time{}
	}
	d.mu.Unlock()
	if d.cfg.OnLocalAddrsChanged != nil {
		d.cfg.OnLocalAddrsChanged()
	}
	d.sweep(true)
}

// sweep retries contacts that are only reachable through a relay and, with
// serverless set, contacts with no connection at all (same Wi-Fi without
// internet or without a reachable relay).
func (d *DirectPath) sweep(serverless bool) {
	for _, p := range d.h.Network().Peers() {
		if !hasDirectConn(d.h, p) {
			d.Try(p)
		}
	}
	if !serverless || d.cfg.RecentContacts == nil {
		return
	}
	n := 0
	for _, p := range d.cfg.RecentContacts() {
		if n == maxServerlessDials {
			break
		}
		if len(d.h.Network().ConnsToPeer(p)) == 0 {
			d.Try(p)
			n++
		}
	}
}

func (d *DirectPath) checkLocalAddrs() {
	key := localAddrsKey(LocalDirectAddrs(d.h))
	d.mu.Lock()
	changed := d.localKey != "" && key != d.localKey
	first := d.localKey == ""
	d.localKey = key
	d.mu.Unlock()
	if changed {
		logger.Info().Msg("DirectPath: local network changed, retrying direct paths")
		d.networkChanged()
	} else if first {
		d.sweep(true)
	}
}

func (d *DirectPath) loop() {
	defer logger.RecoverLoop("directPathLoop")
	// Give the node a moment to listen and learn addresses.
	select {
	case <-time.After(10 * time.Second):
	case <-d.ctx.Done():
		return
	}
	t := time.NewTicker(directSweepInterval)
	defer t.Stop()
	for {
		d.checkLocalAddrs()
		d.sweep(false)
		select {
		case <-t.C:
		case <-d.ctx.Done():
			return
		}
	}
}
