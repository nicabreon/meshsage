package protocol

import (
	"context"
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peerstore"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"
)

func TestPEXExchangesOnlyPublicInfraRelays(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	client, err := mn.GenPeer()
	require.NoError(t, err)
	relay1, err := mn.GenPeer()
	require.NoError(t, err)
	relay2, err := mn.GenPeer()
	require.NoError(t, err)
	nonInfraClient, err := mn.GenPeer()
	require.NoError(t, err)

	SetupPEXService(relay1)
	relay2.SetStreamHandler(InfrastructureProtocolID, func(s network.Stream) {
		_ = s.Close()
	})

	// Connect client <-> relay1, relay1 <-> relay2, relay1 <-> nonInfraClient
	_, err = mn.LinkPeers(client.ID(), relay1.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(client.ID(), relay1.ID())
	require.NoError(t, err)

	_, err = mn.LinkPeers(relay1.ID(), relay2.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(relay1.ID(), relay2.ID())
	require.NoError(t, err)

	_, err = mn.LinkPeers(relay1.ID(), nonInfraClient.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(relay1.ID(), nonInfraClient.ID())
	require.NoError(t, err)

	// Mark relay2 as infrastructure with a public QUIC address plus a private/TCP address to test filtering.
	require.NoError(t, relay1.Peerstore().AddProtocols(relay2.ID(), InfrastructureProtocolID))
	pubQuic, err := multiaddr.NewMultiaddr("/ip4/203.0.113.42/udp/4004/quic-v1")
	require.NoError(t, err)
	privLan, err := multiaddr.NewMultiaddr("/ip4/192.168.1.10/udp/4004/quic-v1")
	require.NoError(t, err)
	pubTCP, err := multiaddr.NewMultiaddr("/ip4/203.0.113.42/tcp/4004")
	require.NoError(t, err)
	relay1.Peerstore().AddAddrs(relay2.ID(), []multiaddr.Multiaddr{pubQuic, privLan, pubTCP}, peerstore.PermanentAddrTTL)

	// nonInfraClient has a public QUIC addr too, but is NOT an infrastructure peer.
	nonInfraPub, err := multiaddr.NewMultiaddr("/ip4/198.51.100.7/udp/4004/quic-v1")
	require.NoError(t, err)
	relay1.Peerstore().AddAddrs(nonInfraClient.ID(), []multiaddr.Multiaddr{nonInfraPub}, peerstore.PermanentAddrTTL)

	learned, err := FetchPEXRelays(context.Background(), client, relay1.ID())
	require.NoError(t, err)
	require.Len(t, learned, 1)
	require.Equal(t, relay2.ID(), learned[0].ID)
	require.Len(t, learned[0].Addrs, 1)
	require.Equal(t, pubQuic.String(), learned[0].Addrs[0].String())
	require.NotEmpty(t, client.Peerstore().Addrs(relay2.ID()), "learned PEX relay addrs must be cached in Peerstore")
}
