package protocol

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"
)

func TestRelayHealthRanksLowRTTAboveSlowAndDemotesFailing(t *testing.T) {
	tracker := NewRelayHealthTracker()
	now := time.Now()
	tracker.nowFn = func() time.Time { return now }

	fast := peer.ID("relay-fast")
	slow := peer.ID("relay-slow")
	dead := peer.ID("relay-dead")

	tracker.RecordSuccess(fast, 30*time.Millisecond)
	tracker.RecordSuccess(slow, 800*time.Millisecond)
	tracker.RecordFailure(dead)
	tracker.RecordFailure(dead)

	require.True(t, tracker.IsCoolingDown(dead))
	require.False(t, tracker.ShouldEvict(dead))

	ranked := tracker.RankPeers([]peer.ID{dead, slow, fast})
	require.Equal(t, []peer.ID{fast, slow, dead}, ranked)

	// After 6 consecutive failures, dead relay is marked for eviction.
	for i := 0; i < 4; i++ {
		tracker.RecordFailure(dead)
	}
	require.True(t, tracker.ShouldEvict(dead))

	// A subsequent success clears cooldown & eviction state.
	tracker.RecordSuccess(dead, 20*time.Millisecond)
	require.False(t, tracker.IsCoolingDown(dead))
	require.False(t, tracker.ShouldEvict(dead))
}

func TestPEXRateLimitsRepeatedRequestsFromSamePeer(t *testing.T) {
	prevNow := pexNowFn
	pexRateMu.Lock()
	pexLastRequest = make(map[peer.ID]time.Time)
	pexRateMu.Unlock()
	now := time.Now()
	pexNowFn = func() time.Time { return now }
	t.Cleanup(func() {
		pexNowFn = prevNow
		pexRateMu.Lock()
		pexLastRequest = make(map[peer.ID]time.Time)
		pexRateMu.Unlock()
	})

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	client, err := mn.GenPeer()
	require.NoError(t, err)
	relay1, err := mn.GenPeer()
	require.NoError(t, err)
	relay2, err := mn.GenPeer()
	require.NoError(t, err)

	SetupPEXService(relay1)
	relay2.SetStreamHandler(InfrastructureProtocolID, func(s network.Stream) { _ = s.Close() })

	_, err = mn.LinkPeers(client.ID(), relay1.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(client.ID(), relay1.ID())
	require.NoError(t, err)
	_, err = mn.LinkPeers(relay1.ID(), relay2.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(relay1.ID(), relay2.ID())
	require.NoError(t, err)

	pubQuic, err := multiaddr.NewMultiaddr("/ip4/203.0.113.55/udp/4004/quic-v1")
	require.NoError(t, err)
	relay1.Peerstore().AddAddrs(relay2.ID(), []multiaddr.Multiaddr{pubQuic}, peerstore.PermanentAddrTTL)

	// Identify runs asynchronously; relay1 only shares peers it knows are infra.
	require.Eventually(t, func() bool { return isPeerInfrastructure(relay1, relay2.ID()) }, 2*time.Second, 5*time.Millisecond)

	// First PEX request succeeds.
	learned, err := FetchPEXRelays(context.Background(), client, relay1.ID())
	require.NoError(t, err)
	require.Len(t, learned, 1)

	// Immediate second request within 30s is rate-limited (closed cleanly).
	_, err = FetchPEXRelays(context.Background(), client, relay1.ID())
	require.Error(t, err, "repeated PEX request within rate-limit window must be rejected")

	// After 31s window passes, request succeeds again.
	now = now.Add(31 * time.Second)
	learned, err = FetchPEXRelays(context.Background(), client, relay1.ID())
	require.NoError(t, err)
	require.Len(t, learned, 1)
}

func TestPEXSubnetDiversityCapsSameSubnetSybilFlood(t *testing.T) {
	mustMA := func(s string) []multiaddr.Multiaddr {
		ma, err := multiaddr.NewMultiaddr(s)
		require.NoError(t, err)
		return []multiaddr.Multiaddr{ma}
	}

	candidates := []peer.AddrInfo{
		{ID: peer.ID("sybil-1"), Addrs: mustMA("/ip4/203.0.113.10/udp/4004/quic-v1")},
		{ID: peer.ID("sybil-2"), Addrs: mustMA("/ip4/203.0.113.11/udp/4004/quic-v1")},
		{ID: peer.ID("sybil-3"), Addrs: mustMA("/ip4/203.0.113.12/udp/4004/quic-v1")},
		{ID: peer.ID("sybil-4"), Addrs: mustMA("/ip4/203.0.113.13/udp/4004/quic-v1")},
		{ID: peer.ID("other-v4"), Addrs: mustMA("/ip4/198.51.100.7/udp/4004/quic-v1")},
		{ID: peer.ID("v6-a"), Addrs: mustMA("/ip6/2001:db8:abcd::1/udp/4004/quic-v1")},
		{ID: peer.ID("v6-b"), Addrs: mustMA("/ip6/2001:db8:abcd::2/udp/4004/quic-v1")},
		{ID: peer.ID("v6-c"), Addrs: mustMA("/ip6/2001:db8:abcd::3/udp/4004/quic-v1")},
	}

	diverse := filterDiversePEXRelays(candidates, maxPEXPeersPerSubnet)
	gotIDs := make([]peer.ID, 0, len(diverse))
	for _, info := range diverse {
		gotIDs = append(gotIDs, info.ID)
	}
	require.Equal(t, []peer.ID{"sybil-1", "sybil-2", "other-v4", "v6-a", "v6-b"}, gotIDs,
		"at most 2 unsigned PEX relays per IPv4 /24 or IPv6 /48 subnet may be accepted")
}
