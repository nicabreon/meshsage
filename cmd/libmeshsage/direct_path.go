package main

import (
	"context"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// startDirectPath lets contacts on the same network (or reachable public
// addresses) talk without the relay; the relay stays as fallback.
func startDirectPath(ctx context.Context, h host.Host) {
	isContact := func(p peer.ID) bool { return corestore.HasSession(p.String()) }
	coreproto.SetDirectAddrsHost(h)
	corenet.StartDirectPath(ctx, h, corenet.DirectPathConfig{
		IsContact:      isContact,
		CachedAddrs:    coreproto.CachedContactDirectAddrs,
		RecentContacts: coreproto.RecentDirectContacts,
		OnDirect:       coreproto.RecordDirectSuccess,
		OnLocalAddrsChanged: func() {
			coreproto.AnnounceDirectAddrs(ctx, h, isContact)
		},
	})
}
