package main

import (
	"context"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/nicabreon/meshsage/pkg/turn"
)

var iceCredentialCache = turn.NewCredentialCache()

// turnCredentialsFromSeeds requests credentials only from the configured
// pinned seed IDs, and only while they are already connected. Connected peers
// discovered through any other path are never considered credential issuers.
func turnCredentialsFromSeeds(ctx context.Context, h host.Host, seeds []string, cache *turn.CredentialCache) []turn.Credentials {
	if h == nil || cache == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	seen := make(map[peer.ID]struct{})
	var out []turn.Credentials
	for _, raw := range seeds {
		ma, err := multiaddr.NewMultiaddr(raw)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		if _, ok := seen[info.ID]; ok {
			continue
		}
		seen[info.ID] = struct{}{}
		if len(h.Network().ConnsToPeer(info.ID)) == 0 {
			continue
		}
		creds, err := cache.Get(ctx, h, info.ID)
		if err == nil {
			out = append(out, creds)
			break // ICE needs one TURN service; avoid serial network calls to every seed.
		}
	}
	return out
}
