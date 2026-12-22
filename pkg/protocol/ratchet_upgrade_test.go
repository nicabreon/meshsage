package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

type drTestPeers struct {
	alice, bob host.Host
	ctx        context.Context
}

func newDRTestPeers(t *testing.T) *drTestPeers {
	t.Helper()
	return newDRTestPeersWithKeyPrefix(t, "")
}

func newDRTestPeersWithKeyPrefix(t *testing.T, keyPrefix string) *drTestPeers {
	t.Helper()
	require.NoError(t, store.InitDatabase(filepath.Join(t.TempDir(), "storage.db")))
	t.Cleanup(func() {
		if store.DB() != nil {
			_ = store.DB().Close()
			store.SetDB(nil)
		}
	})
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	for _, owner := range []host.Host{alice, bob} {
		owner := owner
		for i := 0; i < 4; i++ {
			private, public, err := corecrypto.GenerateEphemeralKeypair()
			require.NoError(t, err)
			sig, err := owner.Peerstore().PrivKey(owner.ID()).Sign(public)
			require.NoError(t, err)
			require.NoError(t, store.SavePreKey(owner.ID().String(), keyPrefix+fmt.Sprintf("dr-%s-%d", owner.ID().String()[len(owner.ID().String())-6:], i),
				base64.StdEncoding.EncodeToString(public), base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(sig)))
		}
		owner.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) { handlePreKeyStreamWithHost(owner, s) })
	}
	require.NoError(t, alice.Peerstore().AddProtocols(bob.ID(), PreKeyProtocolID))
	require.NoError(t, bob.Peerstore().AddProtocols(alice.ID(), PreKeyProtocolID))
	require.NoError(t, mn.ConnectAllButSelf())
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // receive-side effects are not needed here
	return &drTestPeers{alice: alice, bob: bob, ctx: ctx}
}

func (p *drTestPeers) wire(t *testing.T, ctx context.Context, from, to host.Host, id, prefix string) string {
	t.Helper()
	env := MessageEnvelope{ID: id, Type: MsgTypeText, Content: "text " + id, Timestamp: 1}
	sig, err := from.Peerstore().PrivKey(from.ID()).Sign([]byte(env.Content + id))
	require.NoError(t, err)
	env.Signature = base64.StdEncoding.EncodeToString(sig)
	env.MinePoW(16)
	payload, err := json.Marshal(env)
	require.NoError(t, err)
	w, err := PrepareSecureEnvelope(ctx, from, from.Peerstore().PrivKey(from.ID()), to.ID(), payload)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(w, prefix), "want %s, got %.8s", prefix, w)
	return w
}

func (p *drTestPeers) deliver(t *testing.T, from, to host.Host, w string) bool {
	t.Helper()
	return ProcessSecureEnvelope(p.ctx, to, from.ID(), w, "")
}

func drPayloadVersion(t *testing.T, w string) int {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(w, "DR:"))
	require.NoError(t, err)
	parsed, err := corecrypto.ParseRatchetPayload(string(raw))
	require.NoError(t, err)
	return parsed.Version
}

func sessionVersion(t *testing.T, peerID string) int {
	t.Helper()
	s, err := store.LoadSessionState(peerID)
	require.NoError(t, err)
	return s.Version
}

func TestLegacyPeerKeepsV1Protocol(t *testing.T) {
	p := newDRTestPeers(t)
	bg := context.Background()
	// No capability announced: an old client must get the old handshake.
	require.True(t, p.deliver(t, p.alice, p.bob, p.wire(t, bg, p.alice, p.bob, "legacy-1", "X3DH:")))
	reply := p.wire(t, bg, p.bob, p.alice, "legacy-2", "DR:")
	require.Equal(t, corecrypto.RatchetV1, drPayloadVersion(t, reply))
	require.True(t, p.deliver(t, p.bob, p.alice, reply))
	require.Equal(t, 1, sessionVersion(t, p.bob.ID().String()))
	require.False(t, needsRatchetUpgrade(p.bob.ID().String()))
}

func TestV2HandshakeAndConversation(t *testing.T) {
	p := newDRTestPeers(t)
	bg := context.Background()
	require.NoError(t, store.SavePeerRatchetVersion(p.bob.ID().String(), 2))
	require.True(t, p.deliver(t, p.alice, p.bob, p.wire(t, bg, p.alice, p.bob, "v2-1", "X3DH2:")))
	// Bob learns Alice speaks v2 from her v2 handshake.
	require.Equal(t, 2, store.GetPeerRatchetVersion(p.alice.ID().String()))
	for i := 0; i < 3; i++ {
		w := p.wire(t, bg, p.bob, p.alice, fmt.Sprintf("v2-b%d", i), "DR:")
		require.Equal(t, corecrypto.RatchetV2, drPayloadVersion(t, w))
		require.True(t, p.deliver(t, p.bob, p.alice, w))
		w = p.wire(t, bg, p.alice, p.bob, fmt.Sprintf("v2-a%d", i), "DR:")
		require.Equal(t, corecrypto.RatchetV2, drPayloadVersion(t, w))
		require.True(t, p.deliver(t, p.alice, p.bob, w))
	}
	require.Equal(t, 2, sessionVersion(t, p.bob.ID().String()))
	require.Equal(t, 2, sessionVersion(t, p.alice.ID().String()))
}

func TestV2HandshakeCannotBeRelabelledAsV1(t *testing.T) {
	p := newDRTestPeers(t)
	require.NoError(t, store.SavePeerRatchetVersion(p.bob.ID().String(), 2))
	w := p.wire(t, context.Background(), p.alice, p.bob, "relabel", "X3DH2:")
	require.False(t, p.deliver(t, p.alice, p.bob, "X3DH:"+strings.TrimPrefix(w, "X3DH2:")))
}

func TestAutomaticUpgradeFromV1KeepsInFlightMessages(t *testing.T) {
	p := newDRTestPeers(t)
	bg := context.Background()

	// An existing v1 session, created before either side announced v2.
	require.True(t, p.deliver(t, p.alice, p.bob, p.wire(t, bg, p.alice, p.bob, "old-1", "X3DH:")))
	require.True(t, p.deliver(t, p.bob, p.alice, p.wire(t, bg, p.bob, p.alice, "old-2", "DR:")))
	inFlight := p.wire(t, bg, p.alice, p.bob, "old-inflight", "DR:")
	require.Equal(t, corecrypto.RatchetV1, drPayloadVersion(t, inFlight))

	// Bob announces v2 (profile update). Alice must now upgrade.
	require.NoError(t, store.SavePeerRatchetVersion(p.bob.ID().String(), 2))
	require.True(t, needsRatchetUpgrade(p.bob.ID().String()))
	upgrade := p.wire(t, withForceNewSession(bg), p.alice, p.bob, "upgrade", "X3DH2:")
	require.True(t, p.deliver(t, p.alice, p.bob, upgrade))
	require.Equal(t, 2, sessionVersion(t, p.bob.ID().String()))
	require.Equal(t, 2, sessionVersion(t, p.alice.ID().String()))
	require.False(t, needsRatchetUpgrade(p.bob.ID().String()))

	// A forced handshake does not replace a session that is already v2.
	p.wire(t, withForceNewSession(bg), p.alice, p.bob, "no-second-upgrade", "DR:")

	// The v1 message sent before the upgrade still decrypts (archived epoch).
	require.True(t, p.deliver(t, p.alice, p.bob, inFlight))

	// A late v1 handshake/DR cannot win back over the v2 session.
	w := p.wire(t, bg, p.bob, p.alice, "after-1", "DR:")
	require.Equal(t, corecrypto.RatchetV2, drPayloadVersion(t, w))
	require.True(t, p.deliver(t, p.bob, p.alice, w))
	w = p.wire(t, bg, p.alice, p.bob, "after-2", "DR:")
	require.Equal(t, corecrypto.RatchetV2, drPayloadVersion(t, w))
	require.True(t, p.deliver(t, p.alice, p.bob, w))
	require.Equal(t, 2, sessionVersion(t, p.alice.ID().String()))
}

func TestProfileUpdateAnnouncesRatchetVersion(t *testing.T) {
	env, err := newProfileUpdateEnvelope("pu", 1, "n", "", "")
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(env.Content), &payload))
	require.EqualValues(t, LocalRatchetVersion, payload["dr"])
}

func TestV2PreKeyMakesFirstHandshakeV2(t *testing.T) {
	p := newDRTestPeersWithKeyPrefix(t, preKeyV2Prefix)
	bg := context.Background()
	// No capability announced yet: the pre-key ID alone selects v2.
	require.Equal(t, 1, store.GetPeerRatchetVersion(p.bob.ID().String()))
	require.True(t, p.deliver(t, p.alice, p.bob, p.wire(t, bg, p.alice, p.bob, "first-v2", "X3DH2:")))
	require.Equal(t, 2, sessionVersion(t, p.alice.ID().String()))
	require.Equal(t, 2, sessionVersion(t, p.bob.ID().String()))
	require.False(t, needsRatchetUpgrade(p.bob.ID().String()), "no follow-up upgrade handshake")
	w := p.wire(t, bg, p.bob, p.alice, "first-v2-reply", "DR:")
	require.Equal(t, corecrypto.RatchetV2, drPayloadVersion(t, w))
	require.True(t, p.deliver(t, p.bob, p.alice, w))
}

func TestNewPreKeyIDsAdvertiseV2(t *testing.T) {
	id := newPreKeyID([]byte("some-public-key-bytes-0123456789"))
	require.True(t, strings.HasPrefix(id, preKeyV2Prefix))
	require.NoError(t, verifyPreKeyIDCharset(id))
	require.Equal(t, corecrypto.RatchetV1, x3dhRatchetVersion("12D3KooWUnknownPeer", "abcdef012345"))
	require.Equal(t, corecrypto.RatchetV2, x3dhRatchetVersion("12D3KooWUnknownPeer", id))
}

// verifyPreKeyIDCharset reuses verifyPreKey's ID rules (old clients and
// relays apply the same ones), so a prefixed ID stays acceptable to them.
func verifyPreKeyIDCharset(id string) error {
	err := verifyPreKey(nil, OneTimeKey{KeyID: id})
	if err != nil && !strings.Contains(err.Error(), "owner") {
		return err
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("invalid prekey ID char %q", c)
		}
	}
	return nil
}
