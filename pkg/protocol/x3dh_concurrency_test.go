package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestCrossedX3DHFirstMessagesRemainBidirectional(t *testing.T) {
	for _, tc := range []struct {
		name         string
		firstArrival string
		concurrent   bool
	}{
		{name: "alice-x3dh-arrives-first", firstArrival: "alice"},
		{name: "bob-x3dh-arrives-first", firstArrival: "bob"},
		{name: "concurrent-start-alice-arrives-first", firstArrival: "alice", concurrent: true},
		{name: "concurrent-start-bob-arrives-first", firstArrival: "bob", concurrent: true},
	} {
		t.Run(tc.name, func(t *testing.T) { runCrossedX3DHCase(t, tc.firstArrival, tc.concurrent) })
	}
}

func runCrossedX3DHCase(t *testing.T, firstArrival string, concurrentStart bool) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "storage.db")
	require.NoError(t, store.InitDatabase(dbPath))
	t.Cleanup(func() {
		if store.DB() != nil {
			_ = store.DB().Close()
		}
	})
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	prekeyArrivals := make(chan struct{}, 2)
	prekeyRelease := make(chan struct{})
	var releaseOnce sync.Once
	releasePrekeys := func() { releaseOnce.Do(func() { close(prekeyRelease) }) }
	defer releasePrekeys()

	installPreKey := func(owner host.Host, keyID string) {
		private, public, err := corecrypto.GenerateEphemeralKeypair()
		require.NoError(t, err)
		signature, err := owner.Peerstore().PrivKey(owner.ID()).Sign(public)
		require.NoError(t, err)
		require.NoError(t, store.SavePreKey(
			owner.ID().String(), keyID,
			base64.StdEncoding.EncodeToString(public),
			base64.StdEncoding.EncodeToString(private),
			base64.StdEncoding.EncodeToString(signature),
		))
		owner.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) {
			if concurrentStart {
				prekeyArrivals <- struct{}{}
				<-prekeyRelease
			}
			handlePreKeyStreamWithHost(owner, s)
		})
	}
	installPreKey(alice, "crossed-alice-prekey")
	installPreKey(bob, "crossed-bob-prekey")
	require.NoError(t, alice.Peerstore().AddProtocols(bob.ID(), PreKeyProtocolID))
	require.NoError(t, bob.Peerstore().AddProtocols(alice.ID(), PreKeyProtocolID))
	// Register handlers before connecting so mocknet Identify advertises them.
	require.NoError(t, mn.ConnectAllButSelf())

	textPayload := func(id, content string, sender host.Host) []byte {
		env := MessageEnvelope{ID: id, Type: MsgTypeText, Content: content, Timestamp: 1}
		sig, err := sender.Peerstore().PrivKey(sender.ID()).Sign([]byte(content + id))
		require.NoError(t, err)
		env.Signature = base64.StdEncoding.EncodeToString(sig)
		env.MinePoW(16)
		payload, err := json.Marshal(env)
		require.NoError(t, err)
		return payload
	}
	prepare := func(sender, receiver host.Host, payload []byte, prefix string) string {
		wire, err := PrepareSecureEnvelope(context.Background(), sender, sender.Peerstore().PrivKey(sender.ID()), receiver.ID(), payload)
		require.NoError(t, err)
		require.Regexp(t, "^"+prefix, wire)
		return wire
	}

	// Both first X3DH text messages and their following DR wires are prepared
	// before either X3DH arrives. This reproduces crossed initiation without sleeps.
	alicePayload := textPayload("crossed-alice-first", "Alice first", alice)
	bobPayload := textPayload("crossed-bob-first", "Bob first", bob)
	var aliceFirst, bobFirst string
	if concurrentStart {
		type preparedResult struct {
			sender peer.ID
			wire   string
			err    error
		}
		results := make(chan preparedResult, 2)
		go func() {
			wire, err := PrepareSecureEnvelope(context.Background(), alice, alice.Peerstore().PrivKey(alice.ID()), bob.ID(), alicePayload)
			results <- preparedResult{sender: alice.ID(), wire: wire, err: err}
		}()
		go func() {
			wire, err := PrepareSecureEnvelope(context.Background(), bob, bob.Peerstore().PrivKey(bob.ID()), alice.ID(), bobPayload)
			results <- preparedResult{sender: bob.ID(), wire: wire, err: err}
		}()
		for i := 0; i < 2; i++ {
			select {
			case <-prekeyArrivals:
			case <-time.After(5 * time.Second):
				t.Fatal("both concurrent starts did not reach pre-key fetch")
			}
		}
		releasePrekeys()
		for i := 0; i < 2; i++ {
			result := <-results
			require.NoError(t, result.err)
			require.Regexp(t, `^X3DH:`, result.wire)
			if result.sender == alice.ID() {
				aliceFirst = result.wire
			} else {
				bobFirst = result.wire
			}
		}
	} else {
		aliceFirst = prepare(alice, bob, alicePayload, `X3DH:`)
		bobFirst = prepare(bob, alice, bobPayload, `X3DH:`)
	}
	aliceDelayed := prepare(alice, bob, textPayload("crossed-alice-delayed", "Alice delayed", alice), `DR:`)
	bobDelayed := prepare(bob, alice, textPayload("crossed-bob-delayed", "Bob delayed", bob), `DR:`)
	aliceReceiveCtx, cancelAlice := context.WithCancel(context.Background())
	cancelAlice()
	bobReceiveCtx, cancelBob := context.WithCancel(context.Background())
	cancelBob()
	deliverAliceFirst := func() {
		require.True(t, ProcessSecureEnvelope(bobReceiveCtx, bob, alice.ID(), aliceFirst, ""), "Bob must persist Alice's first X3DH text")
	}
	deliverBobFirst := func() {
		require.True(t, ProcessSecureEnvelope(aliceReceiveCtx, alice, bob.ID(), bobFirst, ""), "Alice must persist Bob's first X3DH text")
	}
	if firstArrival == "alice" {
		deliverAliceFirst()
	} else {
		deliverBobFirst()
	}

	// Restart storage after one X3DH commit and before the other arrives.
	require.NoError(t, store.DB().Close())
	store.SetDB(nil)
	require.NoError(t, store.InitDatabase(dbPath))
	if firstArrival == "alice" {
		deliverBobFirst()
	} else {
		deliverAliceFirst()
	}

	// Both peers must independently select the same primary handshake epoch,
	// using the deterministic lower initiator ID as the tie-break.
	aliceActive, err := store.LoadSessionState(bob.ID().String())
	require.NoError(t, err)
	bobActive, err := store.LoadSessionState(alice.ID().String())
	require.NoError(t, err)
	if aliceActive.EpochID != bobActive.EpochID || aliceActive.InitiatorID != bobActive.InitiatorID {
		t.Fatal("peers selected different primary X3DH epochs")
	}
	primaryInitiator := alice.ID()
	if bob.ID().String() < alice.ID().String() {
		primaryInitiator = bob.ID()
	}
	if aliceActive.InitiatorID != primaryInitiator.String() {
		t.Fatal("primary epoch did not use the lexicographically lower initiator ID")
	}

	// Deliver the primary epoch's prepared DR now. Hold the losing epoch's DR
	// until after ACK, an active DH ratchet, and a second DB reopen below.
	aliceIsPrimary := primaryInitiator == alice.ID()
	if aliceIsPrimary {
		require.True(t, ProcessSecureEnvelope(bobReceiveCtx, bob, alice.ID(), aliceDelayed, ""), "Bob must decrypt Alice's primary-epoch DR")
	} else {
		require.True(t, ProcessSecureEnvelope(aliceReceiveCtx, alice, bob.ID(), bobDelayed, ""), "Alice must decrypt Bob's primary-epoch DR")
	}

	ackPayload := func(id string) []byte {
		payload, err := json.Marshal(MessageEnvelope{ID: id, Type: MsgTypeHandshakeAck, Timestamp: 2})
		require.NoError(t, err)
		return payload
	}
	aliceAck := prepare(alice, bob, ackPayload("alice-crossed-ack"), `DR:`)
	require.True(t, ProcessSecureEnvelope(bobReceiveCtx, bob, alice.ID(), aliceAck, ""), "Bob must accept Alice's DR ACK")
	bobAck := prepare(bob, alice, ackPayload("bob-crossed-ack"), `DR:`)
	require.True(t, ProcessSecureEnvelope(aliceReceiveCtx, alice, bob.ID(), bobAck, ""), "Alice must accept Bob's DR ACK")

	// Force an ordinary DH ratchet step from the primary initiator, then have
	// the peer reply using its active send chain. This moves the active epoch
	// beyond the original crossed-handshake state.
	var rotationSender, rotationReceiver host.Host
	var senderReceiveCtx, receiverReceiveCtx context.Context
	if aliceIsPrimary {
		rotationSender, rotationReceiver = alice, bob
		senderReceiveCtx, receiverReceiveCtx = aliceReceiveCtx, bobReceiveCtx
	} else {
		rotationSender, rotationReceiver = bob, alice
		senderReceiveCtx, receiverReceiveCtx = bobReceiveCtx, aliceReceiveCtx
	}
	rotationWire := prepare(rotationSender, rotationReceiver, textPayload("crossed-primary-rotation", "active ratchet", rotationSender), `DR:`)
	require.True(t, ProcessSecureEnvelope(receiverReceiveCtx, rotationReceiver, rotationSender.ID(), rotationWire, ""), "peer must accept the primary epoch's active DR")
	responseWire := prepare(rotationReceiver, rotationSender, textPayload("crossed-ratchet-response", "ratchet response", rotationReceiver), `DR:`)
	require.True(t, ProcessSecureEnvelope(senderReceiveCtx, rotationSender, rotationReceiver.ID(), responseWire, ""), "primary initiator must accept the active ratchet response and advance its DH ratchet")

	// Persist the active state across a second restart before delivering the
	// delayed losing-epoch wire. A successful archive trial must not promote it.
	activeBeforeDelayed, err := store.LoadSessionState(rotationReceiver.ID().String())
	require.NoError(t, err)
	require.NoError(t, store.DB().Close())
	store.SetDB(nil)
	require.NoError(t, store.InitDatabase(dbPath))
	if aliceIsPrimary {
		require.True(t, ProcessSecureEnvelope(aliceReceiveCtx, alice, bob.ID(), bobDelayed, ""), "Alice must decrypt Bob's delayed losing-epoch DR after restart")
	} else {
		require.True(t, ProcessSecureEnvelope(bobReceiveCtx, bob, alice.ID(), aliceDelayed, ""), "Bob must decrypt Alice's delayed losing-epoch DR after restart")
	}
	activeAfterDelayed, err := store.LoadSessionState(rotationReceiver.ID().String())
	require.NoError(t, err)
	if activeBeforeDelayed.EpochID != activeAfterDelayed.EpochID {
		t.Fatal("decrypting a delayed archived DR promoted it over the active epoch")
	}

	postRestartWire := prepare(rotationSender, rotationReceiver, textPayload("crossed-post-restart", "after restart", rotationSender), `DR:`)
	require.True(t, ProcessSecureEnvelope(receiverReceiveCtx, rotationReceiver, rotationSender.ID(), postRestartWire, ""), "post-restart active send must decrypt using persisted ratchet keys")

	// Each ordinary direction is then tested with replay detection and a forged
	// copy. Failed authentication must leave the persisted ratchet untouched.
	for _, tc := range []struct {
		sender, receiver host.Host
		receiveCtx       context.Context
		id, content      string
	}{
		{sender: alice, receiver: bob, receiveCtx: bobReceiveCtx, id: "crossed-alice-second", content: "Alice second"},
		{sender: bob, receiver: alice, receiveCtx: aliceReceiveCtx, id: "crossed-bob-second", content: "Bob second"},
	} {
		validWire := prepare(tc.sender, tc.receiver, textPayload(tc.id, tc.content, tc.sender), `DR:`)
		before := sessionSnapshot(t, tc.sender.ID().String())
		if ProcessSecureEnvelope(tc.receiveCtx, tc.receiver, tc.sender.ID(), corruptDRCiphertext(t, validWire), "") {
			t.Fatal("modified DR ciphertext was accepted")
		}
		afterReject := sessionSnapshot(t, tc.sender.ID().String())
		if !reflect.DeepEqual(before, afterReject) {
			t.Fatal("authentication failure changed persisted session state")
		}
		require.True(t, ProcessSecureEnvelope(tc.receiveCtx, tc.receiver, tc.sender.ID(), validWire, ""), "authentic DR must remain usable after forged ciphertext")
		afterAccept := sessionSnapshot(t, tc.sender.ID().String())
		require.True(t, ProcessSecureEnvelope(tc.receiveCtx, tc.receiver, tc.sender.ID(), validWire, ""), "accepted DR replay must be idempotent")
		afterReplay := sessionSnapshot(t, tc.sender.ID().String())
		if !reflect.DeepEqual(afterAccept, afterReplay) {
			t.Fatal("replaying an accepted envelope advanced persisted session state")
		}
	}

	for _, id := range []string{
		"crossed-alice-first", "crossed-bob-first", "crossed-alice-delayed", "crossed-bob-delayed",
		"crossed-alice-second", "crossed-bob-second", "crossed-primary-rotation", "crossed-ratchet-response", "crossed-post-restart",
	} {
		var count int
		require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_id = ?`, id).Scan(&count), fmt.Sprintf("count message %s", id))
		if count != 1 {
			t.Fatalf("message %s persisted %d times, want exactly once", id, count)
		}
	}
}

func sessionSnapshot(t *testing.T, peerID string) []any {
	t.Helper()
	candidates, err := store.LoadSessionCandidates(peerID)
	require.NoError(t, err)
	return []any{candidates}
}

func corruptDRCiphertext(t *testing.T, wire string) string {
	t.Helper()
	outer := strings.SplitN(wire, ":", 2)
	require.Len(t, outer, 2)
	framed, err := base64.StdEncoding.DecodeString(outer[1])
	require.NoError(t, err)
	parts := strings.SplitN(string(framed), "|", 4)
	require.Len(t, parts, 4)
	ciphertext, err := base64.StdEncoding.DecodeString(parts[3])
	require.NoError(t, err)
	require.NotEmpty(t, ciphertext)
	ciphertext[len(ciphertext)-1] ^= 1 // Preserve valid framing and base64; break the GCM tag.
	parts[3] = base64.StdEncoding.EncodeToString(ciphertext)
	return outer[0] + ":" + base64.StdEncoding.EncodeToString([]byte(strings.Join(parts, "|")))
}
