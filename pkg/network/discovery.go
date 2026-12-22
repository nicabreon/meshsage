package network

import (
	"context"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/nicabreon/meshsage/pkg/logger"
)

// DiscoveryServiceTag is the identifier for our application on the local and global network
const DiscoveryServiceTag = "p2p-core-messaging"

// EnableMDNS determines whether local mDNS peer discovery is active.
// Set to false by default on mobile to save battery and network interface wakeup overhead.
var EnableMDNS bool = false

var (
	mdnsMu      sync.Mutex
	mdnsService mdns.Service
	mdnsHost    host.Host
)

// IsMDNSEnabled reports whether local mDNS discovery is currently enabled.
func IsMDNSEnabled() bool {
	mdnsMu.Lock()
	defer mdnsMu.Unlock()
	return EnableMDNS
}

// StopMDNS shuts down any active mDNS discovery service cleanly.
func StopMDNS() {
	mdnsMu.Lock()
	svc := mdnsService
	mdnsService = nil
	mdnsHost = nil
	mdnsMu.Unlock()
	if svc != nil {
		_ = svc.Close()
	}
}

// SetMDNSEnabled dynamically enables or disables local LAN mDNS peer discovery
// without restarting the libp2p host.
func SetMDNSEnabled(h host.Host, enabled bool) error {
	mdnsMu.Lock()
	EnableMDNS = enabled
	if !enabled {
		svc := mdnsService
		mdnsService = nil
		mdnsHost = nil
		mdnsMu.Unlock()
		if svc != nil {
			_ = svc.Close()
			logger.Info().Msg("mDNS discovery disabled and stopped")
		}
		return nil
	}
	if h == nil {
		mdnsMu.Unlock()
		return nil
	}
	if mdnsService != nil && mdnsHost == h {
		mdnsMu.Unlock()
		return nil
	}
	oldSvc := mdnsService
	mdnsService = nil
	mdnsHost = nil
	mdnsMu.Unlock()
	if oldSvc != nil {
		_ = oldSvc.Close()
	}

	svc := mdns.NewMdnsService(h, DiscoveryServiceTag, &mdnsNotifee{h: h})
	if err := svc.Start(); err != nil {
		logger.Error().Err(err).Msg("Failed to start mDNS service")
		return err
	}

	mdnsMu.Lock()
	if !EnableMDNS {
		mdnsMu.Unlock()
		_ = svc.Close()
		return nil
	}
	mdnsService = svc
	mdnsHost = h
	mdnsMu.Unlock()
	logger.Info().Msg("mDNS discovery started dynamically")
	return nil
}

// mdnsNotifee gets notified when we find a new peer via mDNS
type mdnsNotifee struct {
	h host.Host
}

// HandlePeerFound connects to peers discovered via mDNS
func (n *mdnsNotifee) HandlePeerFound(pi peer.AddrInfo) {
	if pi.ID == n.h.ID() {
		return
	}
	logger.Debug().Str("peerID", pi.ID.String()).Msg("mDNS: Found local peer")

	// Automatically connect to the discovered peer
	err := n.h.Connect(context.Background(), pi)
	if err != nil {
		logger.Debug().Err(err).Str("peerID", pi.ID.String()).Msg("mDNS: Connection failed")
	} else {
		logger.Info().Str("peerID", pi.ID.String()).Msg("mDNS: Successfully connected to local peer")
	}
}

// SetupDiscovery sets up mDNS discovery to automatically find local peers, and DHT routing discovery for global peers
func SetupDiscovery(ctx context.Context, h host.Host) error {
	// 1. Setup mDNS Service in background so it never blocks startup (if enabled)
	if IsMDNSEnabled() {
		go func() {
			if err := SetMDNSEnabled(h, true); err != nil {
				logger.Error().Err(err).Msg("Failed to start mDNS service")
			}
		}()
	}

	// Ensure active mDNS listener stops cleanly when the node context cancels.
	go func() {
		<-ctx.Done()
		StopMDNS()
	}()

	// 2. Setup DHT Rendezvous Discovery in the background
	go func() {
		if !waitForDiscovery(ctx, 5*time.Second) {
			return
		}

		failures := 0
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			// Don't advertise/discover if the network node is stopping.
			if h.Network().Peers() == nil {
				return
			}

			// Forced clients with a healthy set of infrastructure connections have
			// no need for global rendezvous. DHT remains available for targeted lookups.
			attemptRan, attemptOK := runBroadRendezvousIfNeeded(ForceClientOnly(), connectedInfrastructurePeers(h), func() bool {
				return runDHTRendezvous(ctx, h)
			})
			if !attemptRan {
				logger.Debug().Msg("DHT Discovery: Skipping broad rendezvous; forced client-only node has sufficient infrastructure peers")
				failures = 0
				if !waitForDiscovery(ctx, discoveryPollInterval) {
					return
				}
				continue
			}

			if attemptOK {
				failures = 0
			} else {
				failures++
			}
			if !waitForDiscovery(ctx, jitterDiscoveryDelay(discoveryBackoff(failures))) {
				return
			}
		}
	}()

	return nil
}

func runDHTRendezvous(ctx context.Context, h host.Host) bool {
	if GlobalDHT == nil {
		logger.Debug().Msg("DHT Discovery: DHT unavailable; retaining fallback discovery retry")
		return false
	}

	routingDisc := routing.NewRoutingDiscovery(GlobalDHT)
	attemptCtx, cancelAttempt := context.WithTimeout(ctx, discoveryAttemptTimeout)
	defer cancelAttempt()

	logger.Debug().Msg("DHT Discovery: Advertising our presence to the swarm...")
	_, advertiseErr := routingDisc.Advertise(attemptCtx, DiscoveryServiceTag, discovery.TTL(10*time.Minute))
	peerChan, findErr := routingDisc.FindPeers(attemptCtx, DiscoveryServiceTag, discovery.Limit(15))
	if findErr != nil {
		return false
	}

	for {
		var pinfo peer.AddrInfo
		var open bool
		select {
		case <-attemptCtx.Done():
			open = false
		case pinfo, open = <-peerChan:
		}
		if !open {
			break
		}
		if pinfo.ID == h.ID() || h.Network().Connectedness(pinfo.ID) == network.Connected {
			continue
		}
		if IsDedicated && !HasPublicAddr(pinfo.Addrs) {
			logger.Debug().Str("peerID", pinfo.ID.String()).Msg("DHT Discovery: Skipping dialing client-only peer (no public addresses)")
			continue
		}

		logger.Info().Str("peerID", pinfo.ID.String()).Msg("DHT Discovery: Attempting connection to discovered peer")
		go func(pi peer.AddrInfo) {
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()

			if errDial := h.Connect(dialCtx, pi); errDial == nil {
				logger.Info().Str("peerID", pi.ID.String()).Msg("DHT Discovery: Successfully connected")
			} else {
				logger.Debug().Err(errDial).Str("peerID", pi.ID.String()).Msg("DHT Discovery: Connection failed")
			}
		}(pinfo)
	}
	return advertiseErr == nil && attemptCtx.Err() == nil
}

// ConnectedInfrastructurePeers counts connected Meshsage relay/infra peers.
func ConnectedInfrastructurePeers(h host.Host) int { return connectedInfrastructurePeers(h) }

func connectedInfrastructurePeers(h host.Host) int {
	if h == nil {
		return 0
	}
	count := 0
	for _, p := range h.Network().Peers() {
		protocols, _ := h.Peerstore().GetProtocols(p)
		for _, proto := range protocols {
			if proto == "/p2p-core/infra/1.1.0" || proto == "/p2p-core/infra/dedicated/1.1.0" {
				count++
				break
			}
		}
	}
	return count
}
