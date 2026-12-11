package protocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestReceiveRetriesAfterPayloadStorageFailure(t *testing.T) {
	for _, path := range []string{"ratchet", "skipped", "x3dh"} {
		t.Run(path, func(t *testing.T) {
			regressionDB(t)
			h := regressionHost(t)
			_, sender := regressionIdentity(t)
			env := MessageEnvelope{ID: "durable-" + path, Type: MsgTypeText, Content: "retry must retain this message", Timestamp: time.Now().UnixNano()}
			// Real senders always mine PoW before transmitting (SendMessage
			// mines 16), so the test envelope must satisfy the receiver's
			// content-floor check.
			env.MinePoW(16)
			plain, err := json.Marshal(env)
			require.NoError(t, err)
			remotePriv := bytes.Repeat([]byte{1}, 32)
			remotePub, err := corecrypto.DerivePublicKey(remotePriv)
			require.NoError(t, err)
			localPriv := bytes.Repeat([]byte{2}, 32)
			localPub, err := corecrypto.DerivePublicKey(localPriv)
			require.NoError(t, err)
			chain := bytes.Repeat([]byte{3}, 32)
			encode := base64.StdEncoding.EncodeToString
			var wire string
			switch path {
			case "ratchet":
				sending := corecrypto.SessionState{SendChainKey: chain, LocalRatchetPubkey: remotePub}
				payload, err := sending.EncryptWithRatchet(string(plain))
				require.NoError(t, err)
				wire = "DR:" + encode([]byte(payload))
				require.NoError(t, store.SaveSession(sender.String(), "", encode(chain), encode(chain), encode(chain), encode(remotePub), encode(localPriv), encode(localPub), 0, 0, 0, 0))
			case "skipped":
				ciphertext, err := corecrypto.EncryptMessage(chain, string(plain))
				require.NoError(t, err)
				wire = "DR:" + encode([]byte(fmt.Sprintf("%s|0|0|%s", encode(remotePub), ciphertext)))
				require.NoError(t, store.SaveSkippedKey(sender.String(), remotePub, 0, chain))
			case "x3dh":
				shared, err := corecrypto.DeriveSharedSecret(remotePriv, localPub)
				require.NoError(t, err)
				ciphertext, err := corecrypto.EncryptMessageRaw(shared, plain)
				require.NoError(t, err)
				require.NoError(t, store.SavePreKey(h.ID().String(), "durable-prekey", encode(localPub), encode(localPriv), ""))
				wire = "X3DH:durable-prekey:" + encode(remotePub) + ":" + encode(remotePub) + ":" + encode(ciphertext)
			}
			oldCallback := MessageCallback
			t.Cleanup(func() { MessageCallback = oldCallback })
			deliveries := 0
			MessageCallback = func(MessageEvent) { deliveries++ }
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // Disable automatic network replies in this database regression.
			_, err = store.DB().Exec(`CREATE TRIGGER reject_received_message BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END`)
			require.NoError(t, err)
			require.False(t, ProcessSecureEnvelope(ctx, h, sender, wire, ""))
			require.Equal(t, 0, deliveries)
			_, err = store.DB().Exec(`DROP TRIGGER reject_received_message`)
			require.NoError(t, err)
			_, err = store.DB().Exec(`CREATE TRIGGER reject_received_receipt BEFORE INSERT ON processed_envelopes BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END`)
			require.NoError(t, err)
			require.False(t, ProcessSecureEnvelope(ctx, h, sender, wire, ""))
			require.Equal(t, 0, deliveries, "UI must wait for durable completion")
			_, err = store.DB().Exec(`DROP TRIGGER reject_received_receipt`)
			require.NoError(t, err)
			require.True(t, ProcessSecureEnvelope(ctx, h, sender, wire, ""), "the same ciphertext must remain retryable")
			require.True(t, ProcessSecureEnvelope(ctx, h, sender, wire, ""), "accepted retry must be idempotent")
			var count int
			require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_id = ?`, env.ID).Scan(&count))
			require.Equal(t, 1, count)
			require.Equal(t, 1, deliveries)
		})
	}
}

func TestOfflineStorageRequiresAtLeastOneStorageNode(t *testing.T) {
	regressionDB(t)
	h := regressionHost(t)
	_, target := regressionIdentity(t)
	previousMode := corenet.IsClientOnly()
	corenet.SetIsClientOnly(true)
	t.Cleanup(func() { corenet.SetIsClientOnly(previousMode) })
	require.ErrorContains(t, StoreOfflineMessage(context.Background(), h, target, "sender", "payload"), "no mailbox storage nodes")
	// A cancelled caller must never receive a false queued-success response.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, StoreOfflineMessage(ctx, h, target, "sender", "payload"), context.Canceled)
}

func TestMailboxRecoveryRequestCannotReplayOrChangeRecipient(t *testing.T) {
	regressionDB(t)
	receiver := regressionHost(t)
	sender := regressionHost(t)
	other := regressionHost(t)
	priv := sender.Peerstore().PrivKey(sender.ID())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	saveSession := func() {
		require.NoError(t, store.SaveSession(sender.ID().String(), "", "root", "send", "receive", "", "", "", 0, 0, 0, 0))
	}
	saveSession()
	legacy, err := WrapEnvelopeWithSignature(priv, "REQUEST_X3DH")
	require.NoError(t, err)
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), legacy, "legacy-recovery"))
	require.True(t, store.HasSession(sender.ID().String()))
	wrongRecipient, err := createX3DHRequest(sender, other.ID())
	require.NoError(t, err)
	wrongRecipient, err = WrapEnvelopeWithSignature(priv, wrongRecipient)
	require.NoError(t, err)
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), wrongRecipient, "wrong-recipient-recovery"))
	require.True(t, store.HasSession(sender.ID().String()))
	request, err := createX3DHRequest(sender, receiver.ID())
	require.NoError(t, err)
	request, err = WrapEnvelopeWithSignature(priv, request)
	require.NoError(t, err)
	_, err = store.DB().Exec(`CREATE TRIGGER reject_reset_receipt BEFORE INSERT ON processed_envelopes BEGIN SELECT RAISE(ABORT, 'injected reset receipt failure'); END`)
	require.NoError(t, err)
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), request, "signed-recovery"))
	require.True(t, store.HasSession(sender.ID().String()), "failed reset transaction must preserve its session")
	_, err = store.DB().Exec(`DROP TRIGGER reject_reset_receipt`)
	require.NoError(t, err)
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), request, "signed-recovery"))
	require.False(t, store.HasSession(sender.ID().String()))
	saveSession()
	require.True(t, ProcessSecureEnvelope(ctx, receiver, sender.ID(), request, "replayed-recovery"))
	require.True(t, store.HasSession(sender.ID().String()), "replaying a successful recovery must not delete the new session")
}
