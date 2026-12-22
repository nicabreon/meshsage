package protocol

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestProfileUpdateCarriesDirectAddrs(t *testing.T) {
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/0.0.0.0/udp/0/quic-v1"), libp2p.DisableRelay())
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	SetDirectAddrsHost(h)
	t.Cleanup(func() { SetDirectAddrsHost(nil) })

	env, err := newProfileUpdateEnvelope("pu", 1, "n", "", "")
	require.NoError(t, err)
	var payload profileUpdatePayload
	require.NoError(t, json.Unmarshal([]byte(env.Content), &payload))
	for _, a := range payload.Addrs {
		require.NotContains(t, a, "127.0.0.1")
		require.NotContains(t, a, "/p2p-circuit")
	}
}

func TestReceivedDirectAddrsAreValidatedAndCached(t *testing.T) {
	require.NoError(t, store.InitDatabase(filepath.Join(t.TempDir(), "storage.db")))
	t.Cleanup(func() { _ = store.DB().Close(); store.SetDB(nil) })
	h, err := libp2p.New(libp2p.NoListenAddrs, libp2p.DisableRelay())
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	p, err := peer.Decode("12D3KooWGzBvGfXykL6E3CnSW4CJk2ULoc1z1Tb2e7NAq36zXX4V")
	require.NoError(t, err)

	noteContactDirectAddrs(h, p, []string{"/ip4/192.168.1.33/udp/4001/quic-v1", "garbage", "/dns4/x.example/tcp/1"}, 10)
	got := CachedContactDirectAddrs(p)
	require.Len(t, got, 1)
	require.Equal(t, "/ip4/192.168.1.33/udp/4001/quic-v1", got[0].String())

	ok, err := multiaddr.NewMultiaddr("/ip4/192.168.1.33/udp/4001/quic-v1/p2p/" + p.String())
	require.NoError(t, err)
	RecordDirectSuccess(p, ok)
	c, found, err := store.GetContactDirectAddrs(p.String())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "/ip4/192.168.1.33/udp/4001/quic-v1", c.LastOKAddr)
	require.Equal(t, []peer.ID{p}, RecentDirectContacts())
}
