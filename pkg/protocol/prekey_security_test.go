package protocol

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func prekeyTestBatch(t testing.TB, priv crypto.PrivKey, owner peer.ID) PreKeyBatch {
	t.Helper()
	_, pub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	sig, err := priv.Sign(pub)
	require.NoError(t, err)
	batch := PreKeyBatch{OwnerID: owner.String(), Keys: []OneTimeKey{{KeyID: "valid-key", PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}}}
	prekeyTestSignBatch(t, priv, &batch)
	return batch
}

func prekeyTestSignBatch(t testing.TB, priv crypto.PrivKey, batch *PreKeyBatch) {
	t.Helper()
	var data strings.Builder
	data.WriteString(batch.OwnerID)
	for _, key := range batch.Keys {
		data.WriteString(key.KeyID)
		data.WriteString(key.PublicKey)
	}
	sig, err := priv.Sign([]byte(data.String()))
	require.NoError(t, err)
	batch.Signature = base64.StdEncoding.EncodeToString(sig)
}

func TestPreKeyBatchRequiresIndividualIdentitySignatures(t *testing.T) {
	priv, pub, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	owner, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	valid := prekeyTestBatch(t, priv, owner)
	require.NoError(t, verifyBatchSignature(valid))
	for _, tc := range []struct {
		name   string
		mutate func(*PreKeyBatch)
	}{
		{"missing-key-id", func(b *PreKeyBatch) { b.Keys[0].KeyID = "" }},
		{"key-id-delimiter", func(b *PreKeyBatch) { b.Keys[0].KeyID = "key:injected" }},
		{"malformed-public-key", func(b *PreKeyBatch) { b.Keys[0].PublicKey = strings.Repeat("!", 44) }},
		{"low-order-public-key", func(b *PreKeyBatch) { b.Keys[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) }},
		{"missing-key-signature", func(b *PreKeyBatch) { b.Keys[0].Signature = "" }},
		{"invalid-key-signature", func(b *PreKeyBatch) { b.Keys[0].Signature = base64.StdEncoding.EncodeToString(make([]byte, 64)) }},
		{"empty-batch", func(b *PreKeyBatch) { b.Keys = nil }},
		{"duplicate-key-id", func(b *PreKeyBatch) { b.Keys = append(b.Keys, b.Keys[0]) }},
		{"oversized-batch", func(b *PreKeyBatch) { b.Keys = make([]OneTimeKey, MaxPreKeyBatchKeys+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batch := valid
			batch.Keys = append([]OneTimeKey(nil), valid.Keys...)
			tc.mutate(&batch)
			// A valid outer signature alone must not authorize unusable or
			// unsigned individual prekeys that clients subsequently fetch.
			prekeyTestSignBatch(t, priv, &batch)
			require.Error(t, verifyBatchSignature(batch))
		})
	}
}

func TestFetchPreKeyAuthenticatesRecipientThroughRelayAndDirect(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	client, err := mn.GenPeer()
	require.NoError(t, err)
	relay, err := mn.GenPeer()
	require.NoError(t, err)
	owner, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())
	valid := prekeyTestBatch(t, owner.Peerstore().PrivKey(owner.ID()), owner.ID()).Keys[0]
	ownerPubBytes, err := crypto.MarshalPublicKey(owner.Peerstore().PubKey(owner.ID()))
	require.NoError(t, err)
	valid.OwnerPublicKey = base64.StdEncoding.EncodeToString(ownerPubBytes)
	for _, tc := range []struct {
		name   string
		server host.Host
		mutate func(*OneTimeKey)
		valid  bool
	}{
		{"recipient-signature-via-relay", relay, func(k *OneTimeKey) {}, true},
		{"recipient-signature-direct", owner, func(k *OneTimeKey) {}, true},
		{"unknown-rsa-owner-without-public-key", relay, func(k *OneTimeKey) { k.OwnerPublicKey = "" }, false},
		{"owner-public-key-substitution", relay, func(k *OneTimeKey) {
			pub, err := crypto.MarshalPublicKey(relay.Peerstore().PubKey(relay.ID()))
			require.NoError(t, err)
			k.OwnerPublicKey = base64.StdEncoding.EncodeToString(pub)
		}, false},
		{"missing-signature", relay, func(k *OneTimeKey) { k.Signature = "" }, false},
		{"relay-substitution", relay, func(k *OneTimeKey) {
			pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
			require.NoError(t, err)
			sig, err := relay.Peerstore().PrivKey(relay.ID()).Sign(pub)
			require.NoError(t, err)
			k.Signature = base64.StdEncoding.EncodeToString(sig)
		}, false},
		{"invalid-key", relay, func(k *OneTimeKey) { k.PublicKey = "AA==" }, false},
		{"invalid-key-id", relay, func(k *OneTimeKey) { k.KeyID = "key:injected" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := valid
			tc.mutate(&key)
			response, err := json.Marshal(key)
			require.NoError(t, err)
			tc.server.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) {
				defer s.Close()
				_, err := readBoundedLine(bufio.NewReader(s), 512)
				if err == nil {
					_, _ = s.Write(append(response, '\n'))
				}
			})
			id, pub, sig, err := FetchPreKey(context.Background(), prekeyUnknownOwnerHost{client, owner.ID()}, tc.server.ID(), owner.ID().String())
			if tc.valid {
				require.NoError(t, err)
				require.Equal(t, key.KeyID, id)
				require.Equal(t, key.PublicKey, pub)
				require.Equal(t, key.Signature, sig)
			} else {
				require.Error(t, err)
				require.Empty(t, id)
				require.Empty(t, pub)
				require.Empty(t, sig)
			}
		})
	}
}

func TestVerifiedPreKeyX3DHAndBidirectionalRatchetWorkflow(t *testing.T) {
	regressionDB(t)
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())
	bob.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) { handlePreKeyStreamWithHost(bob, s) })
	require.NoError(t, alice.Peerstore().AddProtocols(bob.ID(), PreKeyProtocolID))
	prePriv, prePub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	sig, err := bob.Peerstore().PrivKey(bob.ID()).Sign(prePub)
	require.NoError(t, err)
	require.NoError(t, store.SavePreKey(bob.ID().String(), "workflow-key", base64.StdEncoding.EncodeToString(prePub), base64.StdEncoding.EncodeToString(prePriv), base64.StdEncoding.EncodeToString(sig)))
	// Processing is synchronous. Disable optional background ACK/profile
	// callbacks so this local fixture can drive each ratchet exchange itself.
	receiveCtx, cancel := context.WithCancel(context.Background())
	cancel()
	for i, tc := range []struct {
		sender, receiver host.Host
		prefix           string
	}{
		{alice, bob, "X3DH:"},
		{alice, bob, "DR:"},
		{bob, alice, "DR:"},
		{alice, bob, "DR:"},
	} {
		payload, err := json.Marshal(MessageEnvelope{ID: fmt.Sprintf("workflow-%d", i), Type: MsgTypeHandshakeAck})
		require.NoError(t, err)
		wire, err := PrepareSecureEnvelope(context.Background(), tc.sender, tc.sender.Peerstore().PrivKey(tc.sender.ID()), tc.receiver.ID(), payload)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(wire, tc.prefix))
		require.True(t, ProcessSecureEnvelope(receiveCtx, tc.receiver, tc.sender.ID(), wire, ""))
	}
	_, err = store.FindPrivateKeyByID("workflow-key")
	require.Error(t, err, "successfully consumed private prekey must be removed")
}

func TestCompressedPreKeyBatchBoundsAndCorruption(t *testing.T) {
	compress := func(data []byte) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, err := w.Write(data)
		require.NoError(t, err)
		require.NoError(t, w.Close())
		return b.Bytes()
	}
	validJSON := []byte(`{"owner_id":"owner","keys":[],"signature":"signature"}`)
	decoded, err := decodeCompressedPreKeyBatch(compress(validJSON))
	require.NoError(t, err)
	require.Equal(t, "owner", decoded.OwnerID)
	corrupt := compress(validJSON)
	corrupt[len(corrupt)-1] ^= 1
	for _, tc := range []struct {
		name       string
		compressed []byte
	}{
		{"decompressed-limit", compress(bytes.Repeat([]byte{' '}, MaxPreKeyBatchSize+1))},
		{"compressed-limit", make([]byte, MaxPreKeyCompressedSize+1)},
		{"corrupt-checksum", corrupt},
		{"trailing-json", compress(append(validJSON, []byte(` {}`)...))},
		{"invalid-gzip", []byte("not gzip")},
	} {
		t.Run(tc.name, func(t *testing.T) { _, err := decodeCompressedPreKeyBatch(tc.compressed); require.Error(t, err) })
	}
}

func TestUploadedPublicPreKeysPreserveOwnerPrivateKeys(t *testing.T) {
	regressionDB(t)
	priv, pub, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	owner, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	batch := prekeyTestBatch(t, priv, owner)
	key := batch.Keys[0]
	require.NoError(t, store.SavePreKey(owner.String(), key.KeyID, key.PublicKey, "retained-private-key", key.Signature))
	require.NoError(t, verifyBatchSignature(batch))
	require.NoError(t, storePublicPreKeyBatch(batch, pub))
	ownerPublicKey, err := store.LoadPreKeyOwnerPublicKey(owner.String())
	require.NoError(t, err)
	expectedPublicKey, err := crypto.MarshalPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString(expectedPublicKey), ownerPublicKey)
	retained, err := store.FindPrivateKeyByID(key.KeyID)
	require.NoError(t, err)
	require.Equal(t, "retained-private-key", retained)
}

func TestUploadPreKeysReturnsRelayRejection(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	owner, err := mn.GenPeer()
	require.NoError(t, err)
	relay, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())
	relay.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) {
		defer s.Close()
		r := bufio.NewReader(s)
		line, err := readBoundedLine(r, 512)
		if err != nil {
			return
		}
		var size int
		if _, err := fmt.Sscanf(line, "UPLOAD_GZIP %d", &size); err != nil || size < 0 || size > MaxPreKeyCompressedSize {
			return
		}
		if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
			return
		}
		_, _ = s.Write([]byte("ERROR: Storage failed\n"))
	})
	batch := prekeyTestBatch(t, owner.Peerstore().PrivKey(owner.ID()), owner.ID())
	err = UploadPreKeys(context.Background(), owner, relay.ID(), batch)
	require.ErrorContains(t, err, "Storage failed")
}

type prekeySigningFailure struct{ crypto.PrivKey }

func (k prekeySigningFailure) Sign([]byte) ([]byte, error) {
	return nil, fmt.Errorf("synthetic signing failure")
}

type prekeyFailingPeerstore struct{ peerstore.Peerstore }

func (p prekeyFailingPeerstore) PrivKey(id peer.ID) crypto.PrivKey {
	return prekeySigningFailure{p.Peerstore.PrivKey(id)}
}

type prekeyFailingHost struct{ host.Host }

func (h prekeyFailingHost) Peerstore() peerstore.Peerstore {
	return prekeyFailingPeerstore{h.Host.Peerstore()}
}

// Offline hashed identities have no embedded public key and need the relay's
// supplied identity key, even if mocknet identification has warmed its cache.
type prekeyUnknownOwnerHost struct {
	host.Host
	owner peer.ID
}
type prekeyUnknownOwnerPeerstore struct {
	peerstore.Peerstore
	owner peer.ID
}

func (p prekeyUnknownOwnerPeerstore) PubKey(id peer.ID) crypto.PubKey {
	if id == p.owner {
		return nil
	}
	return p.Peerstore.PubKey(id)
}
func (h prekeyUnknownOwnerHost) Peerstore() peerstore.Peerstore {
	return prekeyUnknownOwnerPeerstore{h.Host.Peerstore(), h.owner}
}

func TestTransmitEnvelopeFailsClosedOnSigningAndSize(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	h, err := mn.GenPeer()
	require.NoError(t, err)
	_, target := regressionIdentity(t)
	err = transmitEnvelope(context.Background(), prekeyFailingHost{h}, target, "REQUEST_X3DH")
	require.ErrorContains(t, err, "synthetic signing failure")
	err = transmitEnvelope(context.Background(), h, target, strings.Repeat("x", MaxMessageSize+1))
	require.ErrorContains(t, err, "maximum message size")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = transmitEnvelope(ctx, h, target, "REQUEST_X3DH")
	require.ErrorIs(t, err, context.Canceled)
}

func FuzzCompressedPreKeyBatch(f *testing.F) {
	f.Add([]byte("not gzip"))
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(`{"owner_id":"owner","keys":[]}`))
	_ = w.Close()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, compressed []byte) {
		_, _ = decodeCompressedPreKeyBatch(compressed)
	})
}
