package protocol

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestContactCardExportVerifyTamperAndOfflineX3DH(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "contact_card.db")
	_ = corestore.CloseDatabase()
	require.NoError(t, corestore.InitDatabase(dbPath))
	t.Cleanup(func() { _ = corestore.CloseDatabase() })

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bobPriv, bobPub, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	bobID, err := peer.IDFromPublicKey(bobPub)
	require.NoError(t, err)

	// Bob exports a signed Contact Card (includes verified signed Pre-Key + Nostr pub).
	uri, err := ExportContactCard(nil, bobPriv, "@bob_offline")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(uri, ContactCardURIPrefix))
	require.Less(t, len(uri), 1024, "QR contact card URI should remain compact")

	card, err := ParseAndVerifyContactCard(uri)
	require.NoError(t, err)
	require.Equal(t, bobID.String(), card.PeerID)
	require.Equal(t, "@bob_offline", card.Alias)
	require.NotNil(t, card.PreKey)
	require.Len(t, card.NostrPub, 64)

	// Tampering alias must fail signature check.
	tampered := *card
	tampered.Alias = "@impersonator"
	rawTampered, _ := json.Marshal(&tampered)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(rawTampered)
	_ = zw.Close()
	tamperedURI := ContactCardURIPrefix + base64.RawURLEncoding.EncodeToString(zbuf.Bytes())
	_, err = ParseAndVerifyContactCard(tamperedURI)
	require.Error(t, err)

	// Alice (with ZERO connected peers and ZERO relays) imports Bob's card
	// and initiates X3DH completely offline!
	imported, err := ImportContactCard(alice, uri)
	require.NoError(t, err)
	require.Equal(t, bobID.String(), imported.PeerID)
	require.Empty(t, alice.Network().Peers())

	x3dhInitiateCooldown.Delete(bobID.String())
	alicePriv := alice.Peerstore().PrivKey(alice.ID())
	env, err := PrepareSecureEnvelope(context.Background(), alice, alicePriv, bobID, []byte(`{"id":"c1","content":"hello from QR card"}`))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(env, "X3DH:"), "expected offline X3DH envelope from imported Contact Card, got %q", env)
}
