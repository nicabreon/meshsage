package protocol

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

var (
	directHostMu sync.RWMutex
	directHost   host.Host
)

// SetDirectAddrsHost sets the host whose addresses go into profile updates.
func SetDirectAddrsHost(h host.Host) {
	directHostMu.Lock()
	directHost = h
	directHostMu.Unlock()
}

func localDirectAddrStrings() []string {
	directHostMu.RLock()
	h := directHost
	directHostMu.RUnlock()
	if h == nil {
		return nil
	}
	var out []string
	for _, a := range corenet.LocalDirectAddrs(h) {
		out = append(out, a.String())
	}
	return out
}

// noteContactDirectAddrs stores addresses a contact announced over E2EE and
// tries a direct connection with them.
func noteContactDirectAddrs(h host.Host, p peer.ID, raw []string, announcedAt int64) {
	addrs := corenet.ParseContactDirectAddrs(raw)
	if len(addrs) == 0 {
		return
	}
	strs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		strs = append(strs, a.String())
	}
	applied, err := corestore.SaveContactDirectAddrs(p.String(), strs, announcedAt)
	if err != nil {
		logger.Warn().Err(err).Str("peerID", p.String()).Msg("Failed to store contact direct addresses")
		return
	}
	if applied {
		corenet.TryDirectPath(p)
	}
}

// CachedContactDirectAddrs returns a contact's announced addresses plus the
// last address a direct connection worked on.
func CachedContactDirectAddrs(p peer.ID) []multiaddr.Multiaddr {
	c, ok, err := corestore.GetContactDirectAddrs(p.String())
	if err != nil || !ok {
		return nil
	}
	raw := append([]string{}, c.Addrs...)
	if c.LastOKAddr != "" {
		raw = append([]string{c.LastOKAddr}, raw...)
	}
	return corenet.ParseContactDirectAddrs(raw)
}

// RecentDirectContacts lists contacts with cached addresses, most recently
// reachable first.
func RecentDirectContacts() []peer.ID {
	list, err := corestore.ListContactDirectAddrs(50)
	if err != nil {
		return nil
	}
	var out []peer.ID
	for _, c := range list {
		if p, err := peer.Decode(c.PeerID); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// RecordDirectSuccess remembers the address a direct connection worked on.
func RecordDirectSuccess(p peer.ID, addr multiaddr.Multiaddr) {
	// Drop the /p2p suffix if present; the peer ID is the key.
	if a, _ := multiaddr.SplitLast(addr); a != nil {
		if _, err := addr.ValueForProtocol(multiaddr.P_P2P); err == nil {
			addr = a
		}
	}
	if err := corestore.MarkContactDirectOK(p.String(), addr.String()); err != nil {
		logger.Debug().Err(err).Msg("Failed to record direct path success")
	}
}

var lastAddrAnnounce sync.Map // peer ID -> time.Time

// AnnounceDirectAddrs re-sends our profile (with current addresses) to
// connected contacts after a network change. At most once per minute each.
func AnnounceDirectAddrs(ctx context.Context, h host.Host, isContact func(peer.ID) bool) {
	now := time.Now()
	for _, p := range h.Network().Peers() {
		if !isContact(p) {
			continue
		}
		if last, ok := lastAddrAnnounce.Load(p); ok && now.Sub(last.(time.Time)) < time.Minute {
			continue
		}
		lastAddrAnnounce.Store(p, now)
		go func(p peer.ID) {
			defer logger.RecoverLoop("announceDirectAddrs")
			c, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			if err := SendProfileKeyShare(c, h, p); err != nil {
				logger.Debug().Err(err).Str("peerID", p.String()).Msg("Failed to announce new direct addresses")
			}
		}(p)
	}
}

// PeerSecurity summarises a contact's encryption and direct-path state for
// the contact details screen.
type PeerSecurity struct {
	Encryption    string // "v2", "v1" or "none"
	LastDirectAt  int64  // unix seconds, 0 if never
	LastDirectLAN bool
}

// PeerSecurityInfo reports the session version and last direct connection.
func PeerSecurityInfo(peerID string) PeerSecurity {
	out := PeerSecurity{Encryption: "none"}
	if s, err := corestore.LoadSessionState(peerID); err == nil && s.RootKey != "" {
		out.Encryption = "v1"
		if s.Version >= 2 {
			out.Encryption = "v2"
		}
	}
	if c, ok, err := corestore.GetContactDirectAddrs(peerID); err == nil && ok && c.LastOKAt > 0 {
		out.LastDirectAt = c.LastOKAt
		if a, err := multiaddr.NewMultiaddr(c.LastOKAddr); err == nil {
			for _, p := range []int{multiaddr.P_IP4, multiaddr.P_IP6} {
				if v, err := a.ValueForProtocol(p); err == nil {
					out.LastDirectLAN = IsLANAddress(v)
				}
			}
		}
	}
	return out
}

// IsLANAddress reports whether ip is a private (local network) address.
func IsLANAddress(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && (parsed.IsPrivate() || (parsed.To4() != nil && parsed[12] == 100 && parsed[13]&0xc0 == 64))
}
