package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func setupOutboxPair(t *testing.T) (mn mocknet.Mocknet, alice, bob host.Host) {
	t.Helper()
	prevClientOnly := corenet.IsClientOnly()
	corenet.SetIsClientOnly(true)
	_ = corestore.CloseDatabase()
	require.NoError(t, corestore.InitDatabase(filepath.Join(t.TempDir(), "drain.db")))
	mn = mocknet.New()
	t.Cleanup(func() {
		_ = mn.Close()
		_ = corestore.CloseDatabase()
		corenet.SetIsClientOnly(prevClientOnly)
	})
	var err error
	alice, err = mn.GenPeer()
	require.NoError(t, err)
	bob, err = mn.GenPeer()
	require.NoError(t, err)
	return mn, alice, bob
}

// Regression: every relay that connected started its own drain, so three
// relays sent every queued envelope three times.
func TestConcurrentOutboxDrainsSendEachEnvelopeOnceInOrder(t *testing.T) {
	mn, alice, bob := setupOutboxPair(t)
	want := []string{"DR:one", "DR:two", "DR:three"}
	for _, env := range want {
		err := transmitEnvelopeWithOptions(context.Background(), alice, bob.ID(), env, "id-"+env[3:], true)
		require.ErrorIs(t, err, ErrMessageQueued)
	}

	var mu sync.Mutex
	var got []string
	bob.SetStreamHandler(MessagingProtocolID, func(s network.Stream) {
		defer s.Close()
		var length uint32
		if binary.Read(s, binary.LittleEndian, &length) != nil {
			return
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		mu.Lock()
		got = append(got, string(buf))
		mu.Unlock()
		_, _ = s.Write([]byte("OK\n"))
	})
	_, err := mn.LinkPeers(alice.ID(), bob.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(alice.ID(), bob.ID())
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); DrainAllPendingOutbox(context.Background(), alice) }()
		go func() { defer wg.Done(); DrainPendingDirectQueue(context.Background(), alice, bob.ID()) }()
	}
	wg.Wait()
	require.Equal(t, want, got)
	left, err := corestore.LoadOutboxEntries("")
	require.NoError(t, err)
	require.Empty(t, left)
}

// Regression: a call offer that could not be sent was kept for up to 7 days and
// rang the callee long after the caller had been told "unreachable".
func TestCallSignalsAreNeverQueuedInOutbox(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	priv := alice.Peerstore().PrivKey(alice.ID())

	// Give alice a session with bob, so sending reaches the transmit step.
	bobPriv := bob.Peerstore().PrivKey(bob.ID())
	_, pkPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	saveSignedPreKeyForTest(t, bob, bobPriv, pkPub)

	_, err = SendMessage(context.Background(), alice, priv, bob.ID(), "hello")
	require.ErrorIs(t, err, ErrMessageQueued, "ordinary text is still queued")

	_, err = SendMessage(context.Background(), alice, priv, bob.ID(), `{"msg_type":"call_signal","action":"offer","sdp":"v=0"}`)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrMessageQueued)

	entries, err := corestore.LoadOutboxEntries(bob.ID().String())
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the text message may be queued")
}

func saveSignedPreKeyForTest(t *testing.T, owner host.Host, priv crypto.PrivKey, pub []byte) {
	t.Helper()
	sig, err := corecrypto.Sign(priv, pub)
	require.NoError(t, err)
	// Mock peers use hashed IDs, so the owner key must be stored separately.
	ownerPub, err := crypto.MarshalPublicKey(priv.GetPublic())
	require.NoError(t, err)
	require.NoError(t, corestore.SavePreKeyOwnerPublicKey(owner.ID().String(), base64.StdEncoding.EncodeToString(ownerPub)))
	require.NoError(t, corestore.SavePreKey(owner.ID().String(), fmt.Sprintf("%x", sha256.Sum256(pub))[:12], base64.StdEncoding.EncodeToString(pub), "", base64.StdEncoding.EncodeToString(sig)))
}

func TestExpireStaleCallSignal(t *testing.T) {
	offer := `{"msg_type":"call_signal","action":"offer","isVideo":true,"sdp":"v=0"}`
	now := GetVirtualTime()

	for _, ts := range []int64{0, now.UnixNano(), now.Add(-45 * time.Second).UnixNano(), now.Add(time.Hour).UnixNano()} {
		got, keep := expireStaleCallSignal(offer, ts)
		require.True(t, keep)
		require.Equal(t, offer, got)
	}

	old := now.Add(-10 * time.Minute).UnixNano()
	got, keep := expireStaleCallSignal(offer, old)
	require.True(t, keep)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &payload))
	require.Equal(t, map[string]any{"msg_type": "call_signal", "action": "offer", "isVideo": true, "stale": true}, payload)

	_, keep = expireStaleCallSignal(`{"msg_type":"call_signal","action":"hangup"}`, old)
	require.False(t, keep)
}
