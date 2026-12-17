package protocol

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func initTempPreKeyDB(t *testing.T) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "prekey_direct.db")
	_ = corestore.CloseDatabase()
	require.NoError(t, corestore.InitDatabase(dbPath))
	t.Cleanup(func() {
		_ = corestore.CloseDatabase()
	})
}

func TestEnsureLocalPreKeyStockGeneratesAndPreservesExisting(t *testing.T) {
	initTempPreKeyDB(t)

	priv, pub, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	localID, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)

	generated, err := EnsureLocalPreKeyStock(localID, priv, 5)
	require.NoError(t, err)
	require.Equal(t, 5, generated)
	require.Equal(t, 5, corestore.GetPreKeyCount(localID.String()))

	// Calling again with same threshold must be a no-op.
	generatedAgain, err := EnsureLocalPreKeyStock(localID, priv, 5)
	require.NoError(t, err)
	require.Equal(t, 0, generatedAgain)
	require.Equal(t, 5, corestore.GetPreKeyCount(localID.String()))

	// Consuming one key leaves 4; top-up generates only the missing 1.
	keyID, pubB64, sigB64, err := corestore.FetchOnePreKey(localID.String(), localID.String())
	require.NoError(t, err)
	require.NotEmpty(t, keyID)
	require.NoError(t, verifyPreKey(pub, OneTimeKey{KeyID: keyID, PublicKey: pubB64, Signature: sigB64}))
	require.Equal(t, 4, corestore.GetPreKeyCount(localID.String()))

	refilled, err := EnsureLocalPreKeyStock(localID, priv, 5)
	require.NoError(t, err)
	require.Equal(t, 1, refilled)
	require.Equal(t, 5, corestore.GetPreKeyCount(localID.String()))
}

func TestOrderedPreKeySourcesPrioritizesConnectedTarget(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	alice, err := mn.GenPeer()
	require.NoError(t, err)
	relay1, err := mn.GenPeer()
	require.NoError(t, err)
	relay2, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)

	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())

	ordered := orderedPreKeySources(alice, bob.ID())
	require.Len(t, ordered, 3)
	require.Equal(t, bob.ID(), ordered[0], "connected target peer must be queried before relays")

	seen := map[peer.ID]int{}
	for _, p := range ordered {
		seen[p]++
	}
	require.Equal(t, 1, seen[bob.ID()])
	require.Equal(t, 1, seen[relay1.ID()])
	require.Equal(t, 1, seen[relay2.ID()])
}

func TestDirectP2PX3DHWithoutRelay(t *testing.T) {
	initTempPreKeyDB(t)

	prevClientOnly := corenet.IsClientOnly()
	corenet.SetIsClientOnly(true)
	t.Cleanup(func() { corenet.SetIsClientOnly(prevClientOnly) })

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	unrelatedRelay, err := mn.GenPeer()
	require.NoError(t, err)

	var relayFetchCalls atomic.Int32
	unrelatedRelay.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) {
		relayFetchCalls.Add(1)
		defer s.Close()
		_, _ = s.Write([]byte("ERROR: No keys available\n"))
	})

	// Bob is a client-only node with pre-key service registered and NO relay upload.
	SetupPreKeyService(bob)
	bobPriv := bob.Peerstore().PrivKey(bob.ID())
	require.NotNil(t, bobPriv)

	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())

	// Ensure Alice knows both peers support PreKeyProtocolID in Peerstore.
	require.NoError(t, alice.Peerstore().AddProtocols(bob.ID(), PreKeyProtocolID))
	require.NoError(t, alice.Peerstore().AddProtocols(unrelatedRelay.ID(), PreKeyProtocolID))

	// Even if Bob starts with 0 keys (or startup-populated keys), direct FETCH
	// against Bob's own Peer ID succeeds without any relay.
	x3dhInitiateCooldown.Delete(bob.ID().String())
	alicePriv := alice.Peerstore().PrivKey(alice.ID())
	env, err := PrepareSecureEnvelope(context.Background(), alice, alicePriv, bob.ID(), []byte(`{"id":"m1","content":"hello direct"}`))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(env, "X3DH:"), "expected X3DH envelope, got %q", env)
	require.Zero(t, relayFetchCalls.Load(), "direct connected target must satisfy X3DH pre-key fetch before touching relays")
}
