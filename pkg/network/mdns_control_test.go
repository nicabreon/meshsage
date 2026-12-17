package network

import (
	"os"
	"path/filepath"
	"testing"

	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"
)

func TestSetMDNSEnabledTogglesStateAndStopsCleanly(t *testing.T) {
	prev := IsMDNSEnabled()
	t.Cleanup(func() {
		StopMDNS()
		_ = SetMDNSEnabled(nil, prev)
	})

	require.NoError(t, SetMDNSEnabled(nil, true))
	require.True(t, IsMDNSEnabled())
	require.NoError(t, SetMDNSEnabled(nil, false))
	require.False(t, IsMDNSEnabled())

	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	h, err := mn.GenPeer()
	require.NoError(t, err)

	// Enabling with a live host starts (or reports OS multicast error gracefully),
	// and disabling always clears state without panic.
	_ = SetMDNSEnabled(h, true)
	require.NoError(t, SetMDNSEnabled(h, false))
	require.False(t, IsMDNSEnabled())
}

func TestLoadPeerInfosParsesValidPeersJSON(t *testing.T) {
	dir := t.TempDir()
	raw := `{
		"12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95": [
			"/ip4/103.127.138.103/udp/4004/quic-v1",
			"not-a-multiaddr"
		],
		"invalid-peer-id": [
			"/ip4/103.127.138.103/udp/4004/quic-v1"
		]
	}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "peers.json"), []byte(raw), 0644))

	infos := LoadPeerInfos(dir)
	require.Len(t, infos, 1)
	require.Equal(t, "12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95", infos[0].ID.String())
	require.Len(t, infos[0].Addrs, 1)
	require.Equal(t, "/ip4/103.127.138.103/udp/4004/quic-v1", infos[0].Addrs[0].String())
}
