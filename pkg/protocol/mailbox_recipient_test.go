package protocol

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
)

func newTestIdentity(t *testing.T) (crypto.PrivKey, peer.ID) {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(nil)
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(priv)
	require.NoError(t, err)
	return priv, id
}

// A mailbox envelope signed for one recipient must not be accepted when a
// third party re-stores it at another peer's mailbox coordinate.
func TestMailboxEnvelopeRecipientBinding(t *testing.T) {
	senderPriv, _ := newTestIdentity(t)
	_, alice := newTestIdentity(t)
	_, carol := newTestIdentity(t)
	pub := senderPriv.GetPublic()

	wrapped, err := WrapEnvelopeForRecipient(senderPriv, "DR:payload", carol)
	require.NoError(t, err)

	payload, bound, err := VerifySignedEnvelopeFor(wrapped, pub, carol)
	require.NoError(t, err)
	require.True(t, bound)
	require.Equal(t, "DR:payload", payload)

	_, _, err = VerifySignedEnvelopeFor(wrapped, pub, alice)
	require.Error(t, err, "envelope for Carol must be rejected at Alice")

	// Tampering with the recipient field must break the recipient signature.
	var env SignedMailboxEnvelope
	require.NoError(t, json.Unmarshal([]byte(wrapped), &env))
	env.To = alice.String()
	tampered, err := json.Marshal(env)
	require.NoError(t, err)
	_, _, err = VerifySignedEnvelopeFor(string(tampered), pub, alice)
	require.Error(t, err, "rewritten recipient must fail verification")

	// Legacy envelopes (no binding) still verify, but are reported unbound.
	legacy, err := WrapEnvelopeWithSignature(senderPriv, "DR:payload")
	require.NoError(t, err)
	_, bound, err = VerifySignedEnvelopeFor(legacy, pub, alice)
	require.NoError(t, err)
	require.False(t, bound)

	// Old verifier API keeps accepting bound envelopes (backward compatible).
	_, err = VerifySignedEnvelope(wrapped, pub)
	require.NoError(t, err)
}

// A decryption failure on an unbound (possibly re-routed) mailbox envelope
// must not trigger a session-reset request towards the sender.
func TestSendRequestX3DHSkippedForUnboundMailboxEnvelope(t *testing.T) {
	_, target := newTestIdentity(t)
	x3dhRequestCooldown.Delete(target.String())
	ctx := context.WithValue(context.Background(), unboundMailboxEnvelopeKey{}, true)
	h := regressionHost(t)
	sendRequestX3DH(ctx, h, target)
	_, recorded := x3dhRequestCooldown.Load(target.String())
	require.False(t, recorded, "no reset request may be attempted for an unbound envelope")
}
