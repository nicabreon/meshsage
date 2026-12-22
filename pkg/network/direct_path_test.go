package network

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"
)

func maddrs(t *testing.T, ss ...string) []multiaddr.Multiaddr {
	t.Helper()
	var out []multiaddr.Multiaddr
	for _, s := range ss {
		a, err := multiaddr.NewMultiaddr(s)
		require.NoError(t, err)
		out = append(out, a)
	}
	return out
}

func strs(as []multiaddr.Multiaddr) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	require.NoError(t, err)
	n.IP = ip
	return n
}

func TestRankDirectCandidatesPrefersSameSubnetAndDropsForeignLAN(t *testing.T) {
	nets := []*net.IPNet{mustCIDR(t, "192.168.1.20/24")}
	got := RankDirectCandidates(maddrs(t,
		"/ip4/203.0.113.9/udp/4001/quic-v1",  // public
		"/ip4/10.0.0.5/udp/4001/quic-v1",     // other LAN: dropped
		"/ip4/192.168.1.33/udp/4001/quic-v1", // our LAN: first
		"/ip4/127.0.0.1/udp/4001/quic-v1",    // loopback: dropped
		"/ip4/203.0.113.9/udp/4001/quic-v1/p2p/12D3KooWGzBvGfXykL6E3CnSW4CJk2ULoc1z1Tb2e7NAq36zXX4V/p2p-circuit",
		"/ip4/192.168.1.33/udp/4002/webrtc-direct",
		"/ip4/192.168.1.33/tcp/4001",
	), nets)
	require.Equal(t, []string{
		"/ip4/192.168.1.33/udp/4001/quic-v1",
		"/ip4/192.168.1.33/tcp/4001",
		"/ip4/203.0.113.9/udp/4001/quic-v1",
	}, strs(got))
}

func TestParseContactDirectAddrsRejectsUnsafeInput(t *testing.T) {
	got := ParseContactDirectAddrs([]string{
		"/ip4/192.168.1.33/udp/4001/quic-v1",
		"not-a-multiaddr",
		"/dns4/evil.example/udp/4001/quic-v1",
		"/ip4/0.0.0.0/udp/4001/quic-v1",
		"/ip4/224.0.0.251/udp/5353/quic-v1",
		"/ip4/192.168.1.34/udp/4001/quic-v1/p2p/12D3KooWGzBvGfXykL6E3CnSW4CJk2ULoc1z1Tb2e7NAq36zXX4V",
		"/ip4/198.51.100.4/tcp/4001",
		"/ip4/198.51.100.5/tcp/4001/" + strings.Repeat("x", 300),
	})
	require.Equal(t, []string{"/ip4/192.168.1.33/udp/4001/quic-v1", "/ip4/198.51.100.4/tcp/4001"}, strs(got))

	many := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		many = append(many, "/ip4/198.51.100.4/tcp/"+string(rune('1'+i%9))+"001")
	}
	require.LessOrEqual(t, len(ParseContactDirectAddrs(many)), maxDirectAddrs)
}

func TestLocalDirectAddrsExpandsWildcardToLANAddress(t *testing.T) {
	prev := interfaceAddrsFn
	interfaceAddrsFn = func() ([]net.Addr, error) {
		return []net.Addr{mustCIDR(t, "127.0.0.1/8"), mustCIDR(t, "192.168.50.7/24"), mustCIDR(t, "fe80::1/64")}, nil
	}
	t.Cleanup(func() { interfaceAddrsFn = prev })

	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/0.0.0.0/udp/0/quic-v1"), libp2p.NoSecurity, libp2p.DisableRelay())
	if err != nil {
		h, err = libp2p.New(libp2p.ListenAddrStrings("/ip4/0.0.0.0/udp/0/quic-v1"), libp2p.DisableRelay())
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })

	got := strs(LocalDirectAddrs(h))
	require.NotEmpty(t, got)
	require.True(t, strings.HasPrefix(got[0], "/ip4/192.168.50.7/udp/"), "got %v", got)
	for _, a := range got {
		require.NotContains(t, a, "127.0.0.1")
		require.NotContains(t, a, "0.0.0.0")
	}
}

func TestHideLANFromIdentifyForClientsWithoutMDNS(t *testing.T) {
	prevClient, prevDedicated := IsClientOnly(), IsDedicated
	discoveredPublicIPMu.Lock()
	prevSTUN := discoveredPublicIP
	discoveredPublicIP = nil
	discoveredPublicIPMu.Unlock()
	IsDedicated = false
	t.Cleanup(func() {
		SetIsClientOnly(prevClient)
		IsDedicated = prevDedicated
		discoveredPublicIPMu.Lock()
		discoveredPublicIP = prevSTUN
		discoveredPublicIPMu.Unlock()
	})
	lan := maddrs(t, "/ip4/192.168.1.20/udp/4001/quic-v1", "/ip4/203.0.113.9/udp/4001/quic-v1")

	SetIsClientOnly(true)
	require.False(t, IsMDNSEnabled())
	require.Equal(t, []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}, strs(filterAddrsWithSTUN(lan)))

	SetIsClientOnly(false)
	require.Len(t, filterAddrsWithSTUN(lan), 2, "servers keep advertising every address")
}

func TestDirectPathBackoffDedupAndNetworkChange(t *testing.T) {
	h, err := libp2p.New(libp2p.NoListenAddrs, libp2p.DisableRelay())
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	other, err := peer.Decode("12D3KooWGzBvGfXykL6E3CnSW4CJk2ULoc1z1Tb2e7NAq36zXX4V")
	require.NoError(t, err)
	stranger, err := peer.Decode("12D3KooWJQ5jBo86Bow8Gh6H1C3yXKpLfiSA6abJFFjYcWStbCjj")
	require.NoError(t, err)

	var dials atomic.Int32
	release := make(chan struct{})
	d := NewDirectPath(context.Background(), h, DirectPathConfig{
		IsContact:      func(p peer.ID) bool { return p == other },
		CachedAddrs:    func(peer.ID) []multiaddr.Multiaddr { return maddrs(t, "/ip4/192.168.1.33/udp/4001/quic-v1") },
		RecentContacts: func() []peer.ID { return []peer.ID{other} },
	})
	d.localNets = func() []*net.IPNet { return []*net.IPNet{mustCIDR(t, "192.168.1.20/24")} }
	clock := time.Now()
	d.now = func() time.Time { return clock }
	d.dial = func(ctx context.Context, pi peer.AddrInfo) error {
		dials.Add(1)
		require.Equal(t, []string{"/ip4/192.168.1.33/udp/4001/quic-v1"}, strs(pi.Addrs))
		<-release
		return errors.New("unreachable")
	}
	waitIdle := func() {
		require.Eventually(t, func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			st := d.peers[other]
			return st != nil && !st.inFlight
		}, 2*time.Second, 5*time.Millisecond)
	}

	d.Try(stranger) // not a contact: never dialled
	d.Try(other)
	d.Try(other) // in flight: deduplicated
	close(release)
	waitIdle()
	require.EqualValues(t, 1, dials.Load())

	d.Try(other) // in backoff
	require.EqualValues(t, 1, dials.Load())
	clock = clock.Add(directMinBackoff + time.Second)
	d.Try(other)
	waitIdle()
	require.EqualValues(t, 2, dials.Load())
	d.mu.Lock()
	require.Equal(t, 2*directMinBackoff, d.peers[other].backoff)
	d.mu.Unlock()

	d.networkChanged() // new network: retry right away
	waitIdle()
	require.EqualValues(t, 3, dials.Load())
}
