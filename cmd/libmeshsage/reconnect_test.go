package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/multiformats/go-multiaddr"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	"github.com/stretchr/testify/require"
)

func TestResumeCoordinatorCoalescesConcurrentCalls(t *testing.T) {
	var coordinator resumeCoordinator
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	var runs atomic.Int32

	reconnect := func(context.Context) {
		runs.Add(1)
		close(started)
		<-release
		close(finished)
	}
	require.True(t, coordinator.Start(context.Background(), reconnect))
	<-started
	firstStarted := coordinator.LastStarted()
	require.False(t, firstStarted.IsZero())
	require.False(t, coordinator.Start(context.Background(), reconnect))
	require.Equal(t, firstStarted, coordinator.LastStarted(), "coalesced calls must not postpone the next periodic probe")
	require.EqualValues(t, 1, runs.Load())
	close(release)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("resume reconnect did not finish")
	}
}

func TestClientPeriodicRecoverySkipsHealthyProbesUntilDue(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name         string
		clientOnly   bool
		allConnected bool
		lastStarted  time.Time
		want         bool
	}{
		{"healthy client", true, true, now.Add(-30 * time.Second), false},
		{"healthy client just before deadline", true, true, now.Add(-clientSeedProbeInterval + time.Nanosecond), false},
		{"healthy client deadline", true, true, now.Add(-clientSeedProbeInterval), true},
		{"missing connection", true, false, now, true},
		{"first check", true, true, time.Time{}, true},
		{"hybrid", false, true, now, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, periodicSeedRecoveryDue(tt.clientOnly, tt.allConnected, tt.lastStarted, now))
		})
	}
}

func TestReconnectChecksHealthyPeerOnlyOncePerRound(t *testing.T) {
	id := peer.ID("healthy-seed")
	checks := 0
	reconnectPeers(context.Background(), []peer.AddrInfo{{ID: id}}, []time.Duration{0, 0},
		func(peer.ID) bool { checks++; return true },
		func(peer.ID) { t.Fatal("healthy peer must not clear backoff") },
		func(context.Context, peer.AddrInfo) error { t.Error("healthy peer must not dial"); return nil },
	)
	require.Equal(t, 1, checks, "do not repeat an active probe just to check the round result")
}

func TestGroupPeerAddrsCombinesTransportAddresses(t *testing.T) {
	id := peer.ID("peer-one")
	tcp, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	require.NoError(t, err)
	quic, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/udp/4001/quic-v1")
	require.NoError(t, err)
	grouped := groupPeerAddrs([]peer.AddrInfo{
		{ID: id, Addrs: []multiaddr.Multiaddr{tcp}},
		{ID: id, Addrs: []multiaddr.Multiaddr{quic, tcp}},
	})
	require.Len(t, grouped, 1)
	require.Equal(t, id, grouped[0].ID)
	require.Len(t, grouped[0].Addrs, 2)
}

func TestReconnectPeersPreservesHealthyPeerAndRetriesTransientFailure(t *testing.T) {
	ctx := context.Background()
	id := peer.ID("seed-peer")
	seed := []peer.AddrInfo{{ID: id}}
	connected := false
	var clearCount atomic.Int32
	var dialCount atomic.Int32

	reconnectPeers(ctx, seed, []time.Duration{0, 0, 0},
		func(peer.ID) bool { return connected },
		func(peer.ID) { clearCount.Add(1) },
		func(context.Context, peer.AddrInfo) error {
			if dialCount.Add(1) == 1 {
				return errors.New("temporary network unavailable")
			}
			connected = true
			return nil
		},
	)
	require.EqualValues(t, 2, dialCount.Load())
	require.EqualValues(t, 2, clearCount.Load())

	// A second resume sees a healthy peer and must leave it alone.
	reconnectPeers(ctx, seed, []time.Duration{0},
		func(peer.ID) bool { return connected },
		func(peer.ID) { clearCount.Add(1) },
		func(context.Context, peer.AddrInfo) error {
			dialCount.Add(1)
			return nil
		},
	)
	require.EqualValues(t, 2, dialCount.Load())
	require.EqualValues(t, 2, clearCount.Load())
}

func TestForegroundResumeCannotBeSwallowedByTransientPeriodicDial(t *testing.T) {
	var coordinator resumeCoordinator
	id := peer.ID("seed-peer")
	seed := []peer.AddrInfo{{ID: id}}
	var dialCount atomic.Int32
	var foregroundRuns atomic.Int32
	connected := false
	started := make(chan struct{})
	finished := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	require.True(t, coordinator.Start(ctx, func(ctx context.Context) {
		reconnectPeers(ctx, seed, defaultResumeRetryDelays(),
			func(peer.ID) bool { return connected }, nil,
			func(context.Context, peer.AddrInfo) error {
				if dialCount.Add(1) == 1 {
					close(started)
					return errors.New("transient startup dial failure")
				}
				connected = true
				return nil
			},
		)
		close(finished)
	}))
	<-started
	require.False(t, coordinator.Start(ctx, func(context.Context) { foregroundRuns.Add(1) }), "foreground resume coalesces with active bounded retry job")
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("bounded retry job did not recover after a transient first dial")
	}
	require.EqualValues(t, 2, dialCount.Load())
	require.True(t, connected)
	require.Zero(t, foregroundRuns.Load())
}

func TestReconnectPeersDoesNotOverlapDialsForSamePeer(t *testing.T) {
	id := peer.ID("seed-peer")
	seed := []peer.AddrInfo{{ID: id}, {ID: id}}
	var active atomic.Int32
	var maxActive atomic.Int32
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reconnectPeers(ctx, seed, []time.Duration{0, 0},
		func(peer.ID) bool { return calls.Load() >= 2 }, nil,
		func(context.Context, peer.AddrInfo) error {
			current := active.Add(1)
			for previous := maxActive.Load(); current > previous && !maxActive.CompareAndSwap(previous, current); previous = maxActive.Load() {
			}
			calls.Add(1)
			time.Sleep(10 * time.Millisecond)
			active.Add(-1)
			return errors.New("still unavailable")
		},
	)
	require.EqualValues(t, 1, maxActive.Load(), "duplicate peer targets must be grouped before dialing")
	require.EqualValues(t, 2, calls.Load(), "one peer should receive at most one dial per retry round")
}

func TestConcurrentResumeKeepsHealthyPeerConnected(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	first, err := mn.GenPeer()
	require.NoError(t, err)
	second, err := mn.GenPeer()
	require.NoError(t, err)
	second.SetStreamHandler(protocol.ID("/ipfs/ping/1.0.0"), func(stream network.Stream) {
		_ = stream.Close()
	})
	_, err = mn.LinkPeers(first.ID(), second.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(first.ID(), second.ID())
	require.NoError(t, err)

	var coordinator resumeCoordinator
	var healthChecks atomic.Int32
	reconnect := func(ctx context.Context) {
		if resumePeerHealthy(ctx, first, second.ID()) {
			healthChecks.Add(1)
		}
	}
	require.True(t, coordinator.Start(context.Background(), reconnect))
	require.False(t, coordinator.Start(context.Background(), reconnect))
	deadline := time.Now().Add(time.Second)
	for healthChecks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	require.EqualValues(t, 1, healthChecks.Load(), "duplicate resume should share one health check")
	require.True(t, peerHasConnections(first.Network(), second.ID()), "healthy connection must not be closed")
}

func TestCanceledResumeProbePreservesExistingConnection(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	first, err := mn.GenPeer()
	require.NoError(t, err)
	second, err := mn.GenPeer()
	require.NoError(t, err)
	_, err = mn.LinkPeers(first.ID(), second.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(first.ID(), second.ID())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.True(t, resumePeerHealthy(ctx, first, second.ID()))
	require.True(t, peerHasConnections(first.Network(), second.ID()), "operation cancellation must not close a live peer")
}

func TestNetworkStatsIncludeConnectedPeerSnapshot(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	first, err := mn.GenPeer()
	require.NoError(t, err)
	second, err := mn.GenPeer()
	require.NoError(t, err)
	_, err = mn.LinkPeers(first.ID(), second.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(first.ID(), second.ID())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	runtime := nodeRuntime{host: first, ctx: ctx, clientOnly: true}
	payload := networkStatsWithRuntime(`{"total_sent_bytes":9007199254740993}`, runtime)
	var decoded struct {
		TotalSentBytes json.Number `json:"total_sent_bytes"`
		Connected      []string    `json:"connected_peer_ids"`
		NodeRunning    bool        `json:"node_running"`
		MailboxManaged bool        `json:"mailbox_polling_managed"`
	}
	decoder := json.NewDecoder(strings.NewReader(payload))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&decoded))
	require.Equal(t, json.Number("9007199254740993"), decoded.TotalSentBytes)
	require.Equal(t, []string{second.ID().String()}, decoded.Connected)
	require.True(t, decoded.NodeRunning)
	require.True(t, decoded.MailboxManaged)

	hybrid := runtime
	hybrid.clientOnly = false
	require.NoError(t, json.Unmarshal([]byte(networkStatsWithRuntime(`{}`, hybrid)), &decoded))
	require.False(t, decoded.MailboxManaged, "hybrid nodes must retain the legacy polling owner")

	cancel()
	payload = networkStatsWithRuntime(`{}`, runtime)
	require.NoError(t, json.Unmarshal([]byte(payload), &decoded))
	require.False(t, decoded.NodeRunning)
	require.False(t, decoded.MailboxManaged)
}

func TestDefaultSeedsUseSupportedTransportsOnly(t *testing.T) {
	require.NotEmpty(t, DefaultSeeds)
	parsed := parsePeerAddrs(DefaultSeeds)
	require.NotEmpty(t, parsed)
	for _, seed := range DefaultSeeds {
		require.NotContains(t, seed, "/tcp/", "host only registers QUIC and WebRTC Direct transports")
		require.True(t, strings.Contains(seed, "/quic-v1/") || strings.Contains(seed, "/webrtc-direct/"), "seed must use a supported transport: %s", seed)
	}
}

func TestQuicPortFromAddrsExtractsActiveQuicPort(t *testing.T) {
	webrtcAddr, err := multiaddr.NewMultiaddr("/ip4/192.168.49.1/udp/51111/webrtc-direct")
	require.NoError(t, err)
	quicAddr, err := multiaddr.NewMultiaddr("/ip4/192.168.49.1/udp/49876/quic-v1")
	require.NoError(t, err)
	tcpAddr, err := multiaddr.NewMultiaddr("/ip4/192.168.49.1/tcp/4001")
	require.NoError(t, err)

	require.Equal(t, 49876, quicPortFromAddrs([]multiaddr.Multiaddr{webrtcAddr, tcpAddr, quicAddr}))
	require.Equal(t, 0, quicPortFromAddrs([]multiaddr.Multiaddr{webrtcAddr, tcpAddr}))
}

func TestBuildBootstrapTargetsCombinesSeedsCustomLearnedAndCachedPeers(t *testing.T) {
	bootstrapRegistryMu.Lock()
	prevCustom := customBootstrapSeeds
	prevLearned := learnedBootstrapRelays
	customBootstrapSeeds = nil
	learnedBootstrapRelays = nil
	bootstrapRegistryMu.Unlock()
	t.Cleanup(func() {
		bootstrapRegistryMu.Lock()
		customBootstrapSeeds = prevCustom
		learnedBootstrapRelays = prevLearned
		bootstrapRegistryMu.Unlock()
	})

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	selfPeer, err := mn.GenPeer()
	require.NoError(t, err)
	customPeer, err := mn.GenPeer()
	require.NoError(t, err)
	learnedPeer, err := mn.GenPeer()
	require.NoError(t, err)
	cachedPublicPeer, err := mn.GenPeer()
	require.NoError(t, err)
	cachedPrivatePeer, err := mn.GenPeer()
	require.NoError(t, err)

	customRaw := "/ip4/203.0.113.10/udp/4004/quic-v1/p2p/" + customPeer.ID().String()
	setCustomBootstrapSeeds([]string{customRaw})

	learnedAddr, err := multiaddr.NewMultiaddr("/ip4/198.51.100.20/udp/4004/quic-v1")
	require.NoError(t, err)
	addLearnedBootstrapRelay(peer.AddrInfo{ID: learnedPeer.ID(), Addrs: []multiaddr.Multiaddr{learnedAddr}})

	dir := t.TempDir()
	peersJSON := map[string][]string{
		cachedPublicPeer.ID().String():  {"/ip4/192.0.2.30/udp/4004/quic-v1"},
		cachedPrivatePeer.ID().String(): {"/ip4/192.168.1.99/udp/4004/quic-v1"},
		selfPeer.ID().String():          {"/ip4/192.0.2.99/udp/4004/quic-v1"},
	}
	encoded, err := json.Marshal(peersJSON)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "peers.json"), encoded, 0644))

	targets := buildBootstrapTargets(DefaultSeeds, dir, selfPeer.ID())
	ids := make(map[peer.ID]bool, len(targets))
	for _, info := range targets {
		ids[info.ID] = true
	}

	defaultID := parsePeerAddrs(DefaultSeeds)[0].ID
	require.True(t, ids[defaultID], "default seed must be included")
	require.True(t, ids[customPeer.ID()], "custom relay must be included")
	require.True(t, ids[learnedPeer.ID()], "learned PEX relay must be included")
	require.True(t, ids[cachedPublicPeer.ID()], "cached public peer from peers.json must be included as fallback")
	require.False(t, ids[cachedPrivatePeer.ID()], "private LAN-only cached peer must not pollute WAN fallback")
	require.False(t, ids[selfPeer.ID()], "self peer ID must be excluded")
}

func TestReconnectStopsAtHealthyQuorumWithoutDialingRemainingTargets(t *testing.T) {
	targets := []peer.AddrInfo{
		{ID: peer.ID("relay-1")},
		{ID: peer.ID("relay-2")},
		{ID: peer.ID("relay-3")},
		{ID: peer.ID("relay-4")},
		{ID: peer.ID("relay-5")},
		{ID: peer.ID("relay-6")},
	}
	var mu sync.Mutex
	connected := map[peer.ID]bool{}
	dialed := map[peer.ID]int{}
	var active atomic.Int32
	var maxActive atomic.Int32

	reconnectPeersWithOptions(
		context.Background(),
		targets,
		[]time.Duration{0, 0, 0},
		reconnectOptions{TargetHealthy: 2, WaveSize: 3},
		func(id peer.ID) bool {
			mu.Lock()
			defer mu.Unlock()
			return connected[id]
		},
		nil,
		func(_ context.Context, info peer.AddrInfo) error {
			cur := active.Add(1)
			for prev := maxActive.Load(); cur > prev && !maxActive.CompareAndSwap(prev, cur); prev = maxActive.Load() {
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)

			mu.Lock()
			dialed[info.ID]++
			if info.ID == peer.ID("relay-1") || info.ID == peer.ID("relay-2") {
				connected[info.ID] = true
			}
			mu.Unlock()
			return nil
		},
	)

	require.LessOrEqual(t, maxActive.Load(), int32(3), "wave concurrency must not exceed WaveSize")
	require.Equal(t, 1, dialed[peer.ID("relay-1")])
	require.Equal(t, 1, dialed[peer.ID("relay-2")])
	require.Equal(t, 1, dialed[peer.ID("relay-3")])
	require.Zero(t, dialed[peer.ID("relay-4")], "must short-circuit after wave 1 meets TargetHealthy=2")
	require.Zero(t, dialed[peer.ID("relay-5")], "must short-circuit after wave 1 meets TargetHealthy=2")
	require.Zero(t, dialed[peer.ID("relay-6")], "must short-circuit after wave 1 meets TargetHealthy=2")
}

func TestReconnectSkipsCoolingDownPeersWhenHealthyPeerExists(t *testing.T) {
	targets := []peer.AddrInfo{
		{ID: peer.ID("healthy-relay")},
		{ID: peer.ID("dead-cooldown-relay")},
		{ID: peer.ID("ready-backup-relay")},
	}
	var mu sync.Mutex
	connected := map[peer.ID]bool{peer.ID("healthy-relay"): true}
	dialed := map[peer.ID]int{}

	reconnectPeersWithOptions(
		context.Background(),
		targets,
		[]time.Duration{0},
		reconnectOptions{
			TargetHealthy: 2,
			WaveSize:      2,
			InCooldown: func(id peer.ID) bool {
				return id == peer.ID("dead-cooldown-relay")
			},
		},
		func(id peer.ID) bool {
			mu.Lock()
			defer mu.Unlock()
			return connected[id]
		},
		nil,
		func(_ context.Context, info peer.AddrInfo) error {
			mu.Lock()
			dialed[info.ID]++
			if info.ID == peer.ID("ready-backup-relay") {
				connected[info.ID] = true
			}
			mu.Unlock()
			return nil
		},
	)

	require.Zero(t, dialed[peer.ID("healthy-relay")], "already healthy relay must not be redialed")
	require.Zero(t, dialed[peer.ID("dead-cooldown-relay")], "cooling-down dead relay must be skipped")
	require.Equal(t, 1, dialed[peer.ID("ready-backup-relay")], "ready non-cooldown backup relay must be dialed")
}

func TestHasHealthyRelayQuorum(t *testing.T) {
	targets := []peer.AddrInfo{{ID: "r1"}, {ID: "r2"}, {ID: "r3"}, {ID: "r4"}}
	require.False(t, hasHealthyRelayQuorum(targets, func(id peer.ID) bool { return id == "r1" }, 2))
	require.True(t, hasHealthyRelayQuorum(targets, func(id peer.ID) bool { return id == "r1" || id == "r3" }, 2))
	require.True(t, hasHealthyRelayQuorum([]peer.AddrInfo{{ID: "only"}}, func(id peer.ID) bool { return id == "only" }, 2))
	require.False(t, hasHealthyRelayQuorum(nil, func(peer.ID) bool { return true }, 2))
}

func TestBuildBootstrapTargetsPrioritizesTrustedSeedsOverPEXAndSyncsGater(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() {
		_ = mn.Close()
		setCustomBootstrapSeeds(nil)
		setDynamicBootstrapSeeds(nil)
		bootstrapRegistryMu.Lock()
		learnedBootstrapRelays = nil
		bootstrapRegistryMu.Unlock()
		corenet.ClearEvictedRelays()
	})

	selfPeer, err := mn.GenPeer()
	require.NoError(t, err)
	trustedDynamic, err := mn.GenPeer()
	require.NoError(t, err)
	pexFast, err := mn.GenPeer()
	require.NoError(t, err)
	pexDead, err := mn.GenPeer()
	require.NoError(t, err)

	setDynamicBootstrapSeeds([]string{"/ip4/203.0.113.1/udp/4004/quic-v1/p2p/" + trustedDynamic.ID().String()})

	fastAddr, err := multiaddr.NewMultiaddr("/ip4/198.51.100.10/udp/4004/quic-v1")
	require.NoError(t, err)
	deadAddr, err := multiaddr.NewMultiaddr("/ip4/198.51.100.11/udp/4004/quic-v1")
	require.NoError(t, err)
	addLearnedBootstrapRelay(peer.AddrInfo{ID: pexFast.ID(), Addrs: []multiaddr.Multiaddr{fastAddr}})
	addLearnedBootstrapRelay(peer.AddrInfo{ID: pexDead.ID(), Addrs: []multiaddr.Multiaddr{deadAddr}})

	// Give unsigned PEX peer a great synthetic score, and fail pexDead 6 times.
	coreproto.GlobalRelayHealth.RecordSuccess(pexFast.ID(), 5*time.Millisecond)
	for i := 0; i < 6; i++ {
		coreproto.GlobalRelayHealth.RecordFailure(pexDead.ID())
	}

	targets := buildBootstrapTargets(nil, "", selfPeer.ID())
	require.Len(t, targets, 2)
	require.Equal(t, trustedDynamic.ID(), targets[0].ID, "trusted/signed dynamic seed must always rank ahead of unsigned PEX relay")
	require.Equal(t, pexFast.ID(), targets[1].ID)
	require.True(t, corenet.IsRelayEvicted(pexDead.ID()), "evicted PEX relay must be marked evicted in gater")
}
