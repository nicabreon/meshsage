package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/multiformats/go-multiaddr"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
)

const (
	// PEXProtocolID exchanges healthy infrastructure/relay peer addresses so
	// clients learn additional relays dynamically without relying on a single
	// hardcoded seed.
	PEXProtocolID     = "/meshsage/pex/1.0.0"
	maxPEXPeers       = 16
	maxPEXAddrsPeer   = 6
	maxPEXPayload     = 16 * 1024
	pexMinPeerSpacing = 30 * time.Second
	maxPEXRateEntries = 2048
)

var (
	pexRateMu      sync.Mutex
	pexLastRequest = make(map[peer.ID]time.Time)
	pexNowFn       = time.Now
)

func allowPEXRequest(requester peer.ID) bool {
	pexRateMu.Lock()
	defer pexRateMu.Unlock()
	now := pexNowFn()
	if len(pexLastRequest) > maxPEXRateEntries {
		cutoff := now.Add(-5 * time.Minute)
		for p, ts := range pexLastRequest {
			if ts.Before(cutoff) {
				delete(pexLastRequest, p)
			}
		}
	}
	if last, ok := pexLastRequest[requester]; ok && now.Sub(last) < pexMinPeerSpacing {
		return false
	}
	pexLastRequest[requester] = now
	return true
}

// PEXPeer describes a relay/infrastructure peer shared over PEX.
type PEXPeer struct {
	ID    string   `json:"id"`
	Addrs []string `json:"addrs"`
}

// PEXResponse is the JSON response returned by SetupPEXService.
type PEXResponse struct {
	Version string    `json:"version"`
	Relays  []PEXPeer `json:"relays"`
}

// SetupPEXService registers the lightweight Relay Peer Exchange handler.
func SetupPEXService(h host.Host) {
	if h == nil {
		return
	}
	h.SetStreamHandler(PEXProtocolID, func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))

		requester := s.Conn().RemotePeer()
		if !allowPEXRequest(requester) {
			logger.Debug().Str("peerID", requester.String()).Msg("PEX: Rate-limited repeated request")
			return
		}
		relays := collectConnectedPEXRelays(h, requester)
		respBytes, err := json.Marshal(PEXResponse{
			Version: "1.0.0",
			Relays:  relays,
		})
		if err != nil {
			return
		}
		_, _ = s.Write(append(respBytes, '\n'))
	})
}

func collectConnectedPEXRelays(h host.Host, exclude peer.ID) []PEXPeer {
	if h == nil {
		return nil
	}
	ranked := GlobalRelayHealth.RankPeers(h.Network().Peers())
	var out []PEXPeer
	for _, p := range ranked {
		if len(out) >= maxPEXPeers {
			break
		}
		if p == h.ID() || p == exclude {
			continue
		}
		if GlobalRelayHealth.IsCoolingDown(p) {
			continue
		}
		if !isPeerInfrastructure(h, p) {
			continue
		}
		addrs := filterShareableRelayAddrs(h.Peerstore().Addrs(p))
		if len(addrs) == 0 {
			continue
		}
		out = append(out, PEXPeer{ID: p.String(), Addrs: addrs})
	}
	return out
}

func isPeerInfrastructure(h host.Host, p peer.ID) bool {
	protos, err := h.Peerstore().GetProtocols(p)
	if err != nil {
		return false
	}
	for _, proto := range protos {
		s := string(proto)
		if s == InfrastructureProtocolID || s == DedicatedProtocolID {
			return true
		}
	}
	return false
}

func filterShareableRelayAddrs(addrs []multiaddr.Multiaddr) []string {
	seen := make(map[string]struct{}, len(addrs))
	var result []string
	for _, addr := range addrs {
		if len(result) >= maxPEXAddrsPeer {
			break
		}
		if addr == nil {
			continue
		}
		addrStr := addr.String()
		if strings.Contains(addrStr, "/p2p-circuit") || strings.Contains(addrStr, "/tcp/") {
			continue
		}
		if !corenet.HasPublicAddr([]multiaddr.Multiaddr{addr}) {
			continue
		}
		if _, dup := seen[addrStr]; dup {
			continue
		}
		seen[addrStr] = struct{}{}
		result = append(result, addrStr)
	}
	return result
}

// FetchPEXRelays queries a connected peer for known healthy relay/infra peers,
// validates the returned multiaddrs, caches them in Peerstore, and returns them.
func FetchPEXRelays(ctx context.Context, h host.Host, remote peer.ID) ([]peer.AddrInfo, error) {
	if h == nil || remote == "" || remote == h.ID() {
		return nil, fmt.Errorf("invalid PEX peer")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	s, err := openMeshsageStream(dialCtx, h, remote, PEXProtocolID)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))

	line, err := readBoundedLine(bufio.NewReader(s), maxPEXPayload)
	if err != nil {
		return nil, err
	}

	var resp PEXResponse
	if err := decodeSingleJSON([]byte(strings.TrimSpace(line)), &resp); err != nil {
		return nil, err
	}

	var learned []peer.AddrInfo
	for _, entry := range resp.Relays {
		if len(learned) >= maxPEXPeers {
			break
		}
		pid, err := peer.Decode(strings.TrimSpace(entry.ID))
		if err != nil || pid == h.ID() || pid == remote {
			continue
		}
		var validAddrs []multiaddr.Multiaddr
		for _, aStr := range entry.Addrs {
			if len(validAddrs) >= maxPEXAddrsPeer {
				break
			}
			ma, err := multiaddr.NewMultiaddr(strings.TrimSpace(aStr))
			if err != nil {
				continue
			}
			sAddr := ma.String()
			if strings.Contains(sAddr, "/p2p-circuit") || strings.Contains(sAddr, "/tcp/") {
				continue
			}
			if !corenet.HasPublicAddr([]multiaddr.Multiaddr{ma}) {
				continue
			}
			validAddrs = append(validAddrs, ma)
		}
		if len(validAddrs) == 0 {
			continue
		}
		h.Peerstore().AddAddrs(pid, validAddrs, peerstore.AddressTTL)
		learned = append(learned, peer.AddrInfo{ID: pid, Addrs: validAddrs})
	}

	if len(learned) > 0 {
		logger.Info().Str("from", remote.String()).Int("count", len(learned)).Msg("PEX: Learned healthy relay peers")
	}
	return learned, nil
}
