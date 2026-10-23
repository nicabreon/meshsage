package protocol

import (
	"context"

	"github.com/libp2p/go-libp2p/core/host"
	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// openMeshsageStream allows protocol streams over a valid limited connection,
// such as a circuit-v2 relay reservation. This option does not bypass relay,
// connection-gater, or resource-manager policy; it opts this application
// stream into libp2p's explicit limited-connection allowance.
func openMeshsageStream(
	ctx context.Context,
	h host.Host,
	peerID peer.ID,
	protocols ...protocol.ID,
) (libnetwork.Stream, error) {
	return h.NewStream(libnetwork.WithAllowLimitedConn(ctx, "meshsage protocol stream"), peerID, protocols...)
}
