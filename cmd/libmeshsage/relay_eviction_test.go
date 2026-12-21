package main

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	"github.com/stretchr/testify/require"
)

// Regression: while the phone was offline every reconnect dial counted against
// the relays, so learned relays were evicted (and blocked) until app restart.
func TestOfflineDeviceDoesNotEvictLearnedRelays(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() {
		_ = mn.Close()
		bootstrapRegistryMu.Lock()
		learnedBootstrapRelays = nil
		bootstrapRegistryMu.Unlock()
		corenet.ClearEvictedRelays()
	})
	self, err := mn.GenPeer()
	require.NoError(t, err)
	relay, err := mn.GenPeer()
	require.NoError(t, err)
	other, err := mn.GenPeer()
	require.NoError(t, err)
	for _, info := range parsePeerAddrs([]string{"/ip4/198.51.100.20/udp/4005/quic-v1/p2p/" + relay.ID().String()}) {
		addLearnedBootstrapRelay(info)
	}
	hasRelay := func() bool {
		for _, target := range buildBootstrapTargets(nil, "", self.ID()) {
			if target.ID == relay.ID() {
				return true
			}
		}
		return false
	}
	noDelays := make([]time.Duration, 5)
	reconnect := func() {
		reconnectDefaultSeeds(context.Background(), self, []peer.AddrInfo{{ID: relay.ID()}}, noDelays)
	}

	// No connection to anyone: the device is offline, relays are not to blame.
	for i := 0; i < 4; i++ {
		reconnect()
		require.True(t, hasRelay(), "round %d", i)
	}
	require.False(t, corenet.IsRelayEvicted(relay.ID()))

	// Online (another peer is connected) but this relay stays dead: evict it.
	_, err = mn.LinkPeers(self.ID(), other.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(self.ID(), other.ID())
	require.NoError(t, err)
	reconnect()
	reconnect()
	require.False(t, hasRelay())
	require.True(t, corenet.IsRelayEvicted(relay.ID()))

	// Once the eviction ends the relay is tried again with a clean streak.
	corenet.UnmarkRelayEvicted(relay.ID())
	require.True(t, hasRelay())
	require.False(t, coreproto.GlobalRelayHealth.ShouldEvict(relay.ID()))
}
