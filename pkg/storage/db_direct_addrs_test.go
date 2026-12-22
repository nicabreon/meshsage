package storage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContactDirectAddrsFreshnessAndEncryption(t *testing.T) {
	initCorrectnessDB(t)
	addrs := []string{"/ip4/192.168.1.33/udp/4001/quic-v1"}

	applied, err := SaveContactDirectAddrs("peerA", addrs, 200)
	require.NoError(t, err)
	require.True(t, applied)

	// A delayed, older announcement must not replace newer addresses.
	applied, err = SaveContactDirectAddrs("peerA", []string{"/ip4/10.0.0.9/udp/4001/quic-v1"}, 100)
	require.NoError(t, err)
	require.False(t, applied)

	require.NoError(t, MarkContactDirectOK("peerA", addrs[0]))
	c, ok, err := GetContactDirectAddrs("peerA")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, addrs, c.Addrs)
	require.Equal(t, addrs[0], c.LastOKAddr)
	require.NotZero(t, c.LastOKAt)

	// Addresses are not stored in clear text.
	var raw, rawOK string
	require.NoError(t, DB().QueryRow(`SELECT addrs, last_ok_addr FROM contact_direct_addrs WHERE peer_id='peerA'`).Scan(&raw, &rawOK))
	require.False(t, strings.Contains(raw, "192.168"))
	require.False(t, strings.Contains(rawOK, "192.168"))

	_, ok, err = GetContactDirectAddrs("unknown")
	require.NoError(t, err)
	require.False(t, ok)

	_, err = SaveContactDirectAddrs("peerB", addrs, 300)
	require.NoError(t, err)
	list, err := ListContactDirectAddrs(10)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "peerA", list[0].PeerID, "recently reachable contacts come first")
}
