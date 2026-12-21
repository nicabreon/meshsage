package network

import (
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
)

func TestRelayEvictionExpires(t *testing.T) {
	t.Cleanup(ClearEvictedRelays)
	id := peer.ID("evicted-relay")
	MarkRelayEvicted(id)
	require.True(t, IsRelayEvicted(id))
	evictedRelays.Store(id, time.Now().Add(-time.Second))
	require.False(t, IsRelayEvicted(id))
}
