package network

import (
	"context"
	"crypto/rand"
	"reflect"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/stretchr/testify/require"
)

// A node that was offline must be able to redial its UDP-only relays at once, so
// the running swarm must have no UDP black-hole counter.
func TestNodeHasNoUDPBlackHoleFilter(t *testing.T) {
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	h, err := NewNode(context.Background(), Config{
		ListenAddr: "/ip4/127.0.0.1/udp/0/quic-v1", PrivateKey: priv, DataDir: t.TempDir(), IsClientOnly: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })

	sw, ok := h.Network().(*swarm.Swarm)
	require.True(t, ok, "unexpected network type %T", h.Network())
	detector := reflect.ValueOf(sw).Elem().FieldByName("bhd")
	require.True(t, detector.IsValid(), "libp2p renamed its black-hole detector; update this test")
	udp := detector.Elem().FieldByName("udp")
	require.True(t, udp.IsValid(), "libp2p renamed its UDP counter; update this test")
	require.True(t, udp.IsNil(), "UDP black-hole filter is active")
}
