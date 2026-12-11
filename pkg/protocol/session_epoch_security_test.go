package protocol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestSessionEpochElectionIsStableAcrossArrivalAndClock(t *testing.T) {
	_, firstID := regressionIdentity(t)
	_, secondID := regressionIdentity(t)
	lowerID, higherID := firstID, secondID
	if secondID.String() < firstID.String() {
		lowerID, higherID = secondID, firstID
	}
	// Higher-ID endpoint currently has its own initiation active; the incoming
	// lower-ID initiation must win regardless of its timestamp.
	current := store.StoredSession{PeerID: lowerID.String(), InitiatorID: higherID.String(), EpochID: "z-current", HandshakeTime: 1}
	incoming := store.StoredSession{PeerID: lowerID.String(), InitiatorID: lowerID.String(), EpochID: "a-incoming", HandshakeTime: 1 << 62}
	prefer, err := preferIncomingEpoch(current, incoming, higherID)
	require.NoError(t, err)
	require.True(t, prefer, "lower canonical initiator ID wins regardless of arrival time")

	// At the other endpoint, the same lower-ID initiation is already current.
	currentAtLowerEndpoint := store.StoredSession{PeerID: higherID.String(), InitiatorID: lowerID.String(), EpochID: "a-incoming"}
	incomingAtLowerEndpoint := store.StoredSession{PeerID: higherID.String(), InitiatorID: higherID.String(), EpochID: "z-current", HandshakeTime: 1 << 62}
	prefer, err = preferIncomingEpoch(currentAtLowerEndpoint, incomingAtLowerEndpoint, lowerID)
	require.NoError(t, err)
	require.False(t, prefer, "both endpoints must elect the same initiator")

	// Same initiator: epoch ID, not the unauthenticated application timestamp,
	// gives a deterministic tie-break.
	current = store.StoredSession{PeerID: higherID.String(), InitiatorID: higherID.String(), EpochID: "b-current", HandshakeTime: 1 << 62}
	incoming = store.StoredSession{PeerID: higherID.String(), InitiatorID: higherID.String(), EpochID: "a-incoming", HandshakeTime: -1 << 62}
	prefer, err = preferIncomingEpoch(current, incoming, higherID)
	require.NoError(t, err)
	require.True(t, prefer)
	incoming.EpochID = "c-incoming"
	incoming.HandshakeTime = 1 << 62
	prefer, err = preferIncomingEpoch(current, incoming, higherID)
	require.NoError(t, err)
	require.False(t, prefer)
}

func TestArchivedSkippedKeyNamespaceDoesNotConsumeActiveEpochKey(t *testing.T) {
	regressionDB(t)
	receiver := regressionHost(t)
	senderPriv, senderID := regressionIdentity(t)
	_, ratchetPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	encode := base64.StdEncoding.EncodeToString

	archived := testEpochSession(senderID.String(), "archived-epoch", "archived-root", ratchetPub)
	require.NoError(t, store.SaveSessionState(archived))
	active := testEpochSession(senderID.String(), "active-epoch", "active-root", ratchetPub)
	active.RootKey, active.SendChainKey, active.RecvChainKey = "", "", ""
	require.NoError(t, store.SaveNewSession(active))

	activeKey := bytes.Repeat([]byte{0x31}, 32)
	archivedKey := bytes.Repeat([]byte{0x72}, 32)
	require.Len(t, activeKey, 32)
	require.Len(t, archivedKey, 32)
	for epoch, key := range map[string][]byte{"active-epoch": activeKey, "archived-epoch": archivedKey} {
		storedKey, err := store.EncryptColumn(base64.StdEncoding.EncodeToString(key))
		require.NoError(t, err)
		_, err = store.DB().Exec(`INSERT INTO skipped_keys_epochs(peer_id,epoch_id,ratchet_pub,counter,msg_key) VALUES(?,?,?,?,?)`,
			senderID.String(), epoch, base64.StdEncoding.EncodeToString(ratchetPub), 0, storedKey)
		require.NoError(t, err)
	}

	env := signedEpochTestEnvelope(t, senderPriv, "archived-skipped", "decrypt with archived key")
	plain, err := json.Marshal(env)
	require.NoError(t, err)
	ciphertext, err := corecrypto.EncryptMessage(archivedKey, string(plain))
	require.NoError(t, err)
	storedArchiveKey, err := store.PeekSkippedKeyForEpoch(senderID.String(), "archived-epoch", ratchetPub, 0)
	require.NoError(t, err)
	require.Equal(t, archivedKey, storedArchiveKey)
	decrypted, err := corecrypto.DecryptMessage(storedArchiveKey, ciphertext)
	require.NoError(t, err)
	require.Equal(t, string(plain), decrypted)
	_, err = validateDecryptedPayload(receiver, senderID, []byte(decrypted))
	require.NoError(t, err)
	wire := "DR:" + encode([]byte(fmt.Sprintf("%s|0|0|%s", encode(ratchetPub), ciphertext)))

	var delivered MessageEnvelope
	ok := processRatchetEnvelope(context.Background(), receiver, senderID, wire, "epoch-skipped-test", func(got MessageEnvelope) bool {
		delivered = got
		return true
	})
	require.True(t, ok)
	require.Equal(t, env.ID, delivered.ID)
	got, err := store.PeekSkippedKeyForEpoch(senderID.String(), "active-epoch", ratchetPub, 0)
	require.NoError(t, err)
	require.Equal(t, activeKey, got, "same ratchet pub and counter in the active epoch must remain untouched")
	_, err = store.PeekSkippedKeyForEpoch(senderID.String(), "archived-epoch", ratchetPub, 0)
	require.ErrorIs(t, err, sql.ErrNoRows, "only the authenticated archived key is consumed")

	state, err := store.LoadSessionState(senderID.String())
	require.NoError(t, err)
	require.Equal(t, "active-epoch", state.EpochID)
	require.Empty(t, state.RootKey)
}

func TestX3DHReplayAfterArchiveAndRestartCannotChangeActiveEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epoch-replay.db")
	require.NoError(t, store.InitDatabase(path))
	t.Cleanup(func() {
		if store.DB() != nil {
			_ = store.DB().Close()
		}
	})
	receiver := regressionHost(t)
	sender := regressionHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Suppress optional ACK/profile sends.

	firstWire, firstEpoch := makeAuthenticatedX3DHForTest(t, sender, receiver, "replay-prekey-1", "first handshake")
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), firstWire, ""))
	_, err := store.FindPrivateKeyByID("replay-prekey-1")
	require.Error(t, err, "successfully used prekey is consumed")
	active, err := store.LoadSessionState(sender.ID().String())
	require.NoError(t, err)
	require.Equal(t, firstEpoch, active.EpochID)

	// Ensure the next deterministic same-initiator epoch wins, which archives
	// the first one before the replay is attempted.
	secondWire, secondEpoch := makeAuthenticatedX3DHForTest(t, sender, receiver, "replay-prekey-2", "second handshake")
	require.Less(t, secondEpoch, firstEpoch)
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), secondWire, ""))
	active, err = store.LoadSessionState(sender.ID().String())
	require.NoError(t, err)
	require.Equal(t, secondEpoch, active.EpochID)

	if err := store.DB().Close(); err != nil {
		t.Fatal(err)
	}
	store.SetDB(nil)
	require.NoError(t, store.InitDatabase(path))
	candidates, err := store.LoadSessionCandidates(sender.ID().String())
	require.NoError(t, err)
	require.Len(t, candidates, 2)
	require.Equal(t, secondEpoch, candidates[0].EpochID)
	require.Equal(t, firstEpoch, candidates[1].EpochID)
	before := candidates[0]

	// The original exact ciphertext is a replay after restart. It may be
	// acknowledged as already processed, but cannot install/promote its epoch.
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), firstWire, ""))
	after, err := store.LoadSessionState(sender.ID().String())
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Len(t, mustSessionCandidates(t, sender.ID().String()), 2)
	_, err = store.FindPrivateKeyByID("replay-prekey-1")
	require.Error(t, err, "the original one-time prekey remains consumed")

	require.NoError(t, store.ResetSessionForEnvelope(sender.ID().String(), "epoch-test-reset"))
	require.Empty(t, mustSessionCandidates(t, sender.ID().String()), "reset removes active and archived epoch state")
	freshWire, freshEpoch := makeAuthenticatedX3DHForTest(t, sender, receiver, "replay-prekey-after-reset", "fresh after reset")
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), freshWire, ""))
	afterReset, err := store.LoadSessionState(sender.ID().String())
	require.NoError(t, err)
	require.Equal(t, freshEpoch, afterReset.EpochID)
}

func TestFailedX3DHAuthenticationDoesNotMutateEpochOrConsumePrekey(t *testing.T) {
	regressionDB(t)
	receiver := regressionHost(t)
	sender := regressionHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	validWire, _ := makeAuthenticatedX3DHForTest(t, sender, receiver, "auth-base-prekey", "base session")
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), validWire, ""))
	before := mustSessionCandidates(t, sender.ID().String())

	badGCM, _ := makeAuthenticatedX3DHForTest(t, sender, receiver, "bad-gcm-prekey", "bad GCM")
	parts := strings.SplitN(badGCM, ":", 5)
	require.Len(t, parts, 5)
	parts[4] = base64.StdEncoding.EncodeToString([]byte("not an authenticated ciphertext"))
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), strings.Join(parts, ":"), ""))
	require.Equal(t, before, mustSessionCandidates(t, sender.ID().String()))
	_, err := store.FindPrivateKeyByID("bad-gcm-prekey")
	require.NoError(t, err)

	badSignature, _ := makeAuthenticatedX3DHForTest(t, sender, receiver, "bad-signature-prekey", "bad signature")
	parts = strings.SplitN(badSignature, ":", 5)
	require.Len(t, parts, 5)
	// Keep X3DH AEAD valid but replace the encrypted plaintext with a valid
	// envelope signed by the wrong identity. Rebuild under this handshake key.
	priv, err := store.FindPrivateKeyByID("bad-signature-prekey")
	require.NoError(t, err)
	privBytes, err := base64.StdEncoding.DecodeString(priv)
	require.NoError(t, err)
	ePub, err := base64.StdEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	aesKey, err := corecrypto.DeriveSharedSecret(privBytes, ePub)
	require.NoError(t, err)
	wrongPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	badEnv := MessageEnvelope{ID: "bad-payload-signature", Type: MsgTypeText, Content: "wrong signer", Timestamp: 1}
	sig, err := wrongPriv.Sign([]byte(badEnv.Content + badEnv.ID))
	require.NoError(t, err)
	badEnv.Signature = base64.StdEncoding.EncodeToString(sig)
	badEnv.MinePoW(16)
	badPlain, err := json.Marshal(badEnv)
	require.NoError(t, err)
	sealed, err := corecrypto.EncryptMessageRaw(aesKey, badPlain)
	require.NoError(t, err)
	parts[4] = base64.StdEncoding.EncodeToString(sealed)
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), strings.Join(parts, ":"), ""))
	require.Equal(t, before, mustSessionCandidates(t, sender.ID().String()))
	_, err = store.FindPrivateKeyByID("bad-signature-prekey")
	require.NoError(t, err)
}

func testEpochSession(peerID, epochID, root string, remoteRatchet []byte) store.StoredSession {
	localPriv, localPub, err := corecrypto.GenerateEphemeralKeypair()
	if err != nil {
		panic(err)
	}
	encode := base64.StdEncoding.EncodeToString
	rootKey := sha256.Sum256([]byte(root))
	return store.StoredSession{
		PeerID: peerID, EpochID: epochID, InitiatorID: peerID,
		RemoteIdentityKey: "test-identity", RootKey: encode(rootKey[:]),
		SendChainKey:     encode([]byte("send-chain-key-0123456789012345")),
		RecvChainKey:     encode([]byte("recv-chain-key-0123456789012345")),
		RemoteRatchetPub: encode(remoteRatchet), LocalRatchetPriv: encode(localPriv), LocalRatchetPub: encode(localPub),
	}
}

func signedEpochTestEnvelope(t *testing.T, priv crypto.PrivKey, id, content string) MessageEnvelope {
	t.Helper()
	env := MessageEnvelope{ID: id, Type: MsgTypeText, Content: content, Timestamp: time.Now().UnixNano()}
	sig, err := priv.Sign([]byte(content + id))
	require.NoError(t, err)
	env.Signature = base64.StdEncoding.EncodeToString(sig)
	env.MinePoW(16)
	return env
}

func makeAuthenticatedX3DHForTest(t *testing.T, sender, receiver host.Host, keyID, content string) (wire, epochID string) {
	t.Helper()
	prekeyPriv, prekeyPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	require.NoError(t, store.SavePreKey(receiver.ID().String(), keyID,
		base64.StdEncoding.EncodeToString(prekeyPub), base64.StdEncoding.EncodeToString(prekeyPriv), "test-signature"))

	var ephemeralPriv, ephemeralPub, ratchetPriv, ratchetPub []byte
	for {
		ephemeralPriv, ephemeralPub, err = corecrypto.GenerateEphemeralKeypair()
		require.NoError(t, err)
		ratchetPriv, ratchetPub, err = corecrypto.GenerateEphemeralKeypair()
		require.NoError(t, err)
		ePubB64 := base64.StdEncoding.EncodeToString(ephemeralPub)
		rPubB64 := base64.StdEncoding.EncodeToString(ratchetPub)
		epochID = x3dhEpochID(sender.ID(), receiver.ID(), keyID, ePubB64, rPubB64)
		current, loadErr := store.LoadSessionState(sender.ID().String())
		if loadErr != nil || epochID < current.EpochID {
			break
		}
	}
	shared, err := corecrypto.DeriveSharedSecret(ephemeralPriv, prekeyPub)
	require.NoError(t, err)
	env := signedEpochTestEnvelope(t, sender.Peerstore().PrivKey(sender.ID()), keyID+"-message", content)
	plain, err := json.Marshal(env)
	require.NoError(t, err)
	ciphertext, err := corecrypto.EncryptMessageRaw(shared, plain)
	require.NoError(t, err)
	wire = fmt.Sprintf("X3DH:%s:%s:%s:%s", keyID,
		base64.StdEncoding.EncodeToString(ephemeralPub),
		base64.StdEncoding.EncodeToString(ratchetPub),
		base64.StdEncoding.EncodeToString(ciphertext))
	_ = ratchetPriv // The receiver derives its own response ratchet keypair.
	return wire, epochID
}

func mustSessionCandidates(t *testing.T, peerID string) []store.StoredSession {
	t.Helper()
	candidates, err := store.LoadSessionCandidates(peerID)
	require.NoError(t, err)
	return candidates
}
