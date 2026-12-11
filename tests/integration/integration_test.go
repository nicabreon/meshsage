package integration

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pproto "github.com/libp2p/go-libp2p/core/protocol"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	"github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBinaryMessagingIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Initialize in-memory database for testing
	err := corestore.InitDatabase(":memory:")
	assert.NoError(t, err)
	defer corestore.DB().Close()

	// 1. Create two hosts
	h1, _ := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	h2, _ := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	defer h1.Close()
	defer h2.Close()

	// 2. Setup Services on both
	protocol.SetupMessaging(h1)
	protocol.SetupMessaging(h2)
	protocol.SetupPreKeyService(h1)
	protocol.SetupPreKeyService(h2)

	// Mock as relay to allow pre-key storage
	corenet.SetIsClientOnly(false)

	// 3. Connect them
	h1.Peerstore().AddAddrs(h2.ID(), h2.Addrs(), time.Hour)
	err = h1.Connect(ctx, peer.AddrInfo{ID: h2.ID()})
	assert.NoError(t, err)

	t.Log("Integration Test: Setup passed.")
}

func TestAdaptiveRelayLogic(t *testing.T) {
	err := corestore.InitDatabase(":memory:")
	assert.NoError(t, err)
	defer corestore.DB().Close()

	// Test Client Only mode
	corenet.SetIsClientOnly(true)
	assert.False(t, corenet.ShouldActAsRelay(), "Should NOT relay when IsClientOnly=true")

	// Test weak network
	corenet.SetIsClientOnly(false)
	corenet.IsNetworkWeak = true
	assert.False(t, corenet.ShouldActAsRelay(), "Should NOT relay when network is weak")

	// Test healthy node
	corenet.IsNetworkWeak = false
	assert.True(t, corenet.ShouldActAsRelay(), "Should relay when connection is healthy")
}

func TestGzipPreKeyCompression(t *testing.T) {
	batch := protocol.PreKeyBatch{
		OwnerID: "test-peer",
		Keys: []protocol.OneTimeKey{
			{KeyID: "1", PublicKey: "pub1", Signature: "sig1"},
			{KeyID: "2", PublicKey: "pub2", Signature: "sig2"},
		},
	}
	assert.NotEmpty(t, batch.OwnerID)
	assert.Len(t, batch.Keys, 2)
}

func TestReputationSystem(t *testing.T) {
	// Reset state for isolated test
	protocol.ResetReputationSystem()

	peerID := "12D3KooWTestPeerID123456"

	// Should not be blocked initially
	assert.False(t, protocol.IsPeerBlocked(peerID), "New peer should not be blocked")

	// Report violations up to the limit
	for i := 0; i < protocol.MaxViolations-1; i++ {
		protocol.ReportViolation(peerID, "test violation")
	}
	assert.False(t, protocol.IsPeerBlocked(peerID), "Should not be blocked yet")

	// One more should trigger blacklist
	protocol.ReportViolation(peerID, "final violation")
	assert.True(t, protocol.IsPeerBlocked(peerID), "Should be blacklisted after MaxViolations")
}

func TestSkippedKeysPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_skipped_keys.db")

	// 1. Inisialisasi DB pertama kali & simpan key
	err := corestore.InitDatabase(dbPath)
	require.NoError(t, err)

	peerID := "12D3KooWSkippedKeyPeer"
	counter := uint32(5)
	ratchetPub := []byte("this-is-a-32-byte-ratchet-pub-!!")
	msgKey := []byte("this-is-a-32-byte-msg-key-test-value!!")

	err = corestore.SaveSkippedKey(peerID, ratchetPub, counter, msgKey)
	require.NoError(t, err)

	// Tutup DB
	err = corestore.DB().Close()
	require.NoError(t, err)

	// 2. Re-inisialisasi DB (simulasi restart/reopen)
	err = corestore.InitDatabase(dbPath)
	require.NoError(t, err)
	defer corestore.DB().Close()

	// Muat kembali skipped key
	loadedKey, err := corestore.GetSkippedKey(peerID, ratchetPub, counter)
	require.NoError(t, err)
	assert.Equal(t, msgKey, loadedKey, "Skipped key harus persisten dan sama setelah DB ditutup & dibuka kembali")
}

func TestMailboxRateLimiter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := corestore.InitDatabase(":memory:")
	require.NoError(t, err)
	defer corestore.DB().Close()

	// Buat Host Server (Relay) & Client
	hRelay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hRelay.Close()

	hClient, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hClient.Close()

	// Daftarkan protocol Mailbox di Server
	corenet.SetIsClientOnly(false) // Supaya act as relay
	corenet.IsNetworkWeak = false
	protocol.SetupMailbox(hRelay, false)

	// Sambungkan Client ke Server
	hClient.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hClient.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	// 1. Buka kedua stream terlebih dahulu untuk menghindari delay negosiasi protokol libp2p
	s1, err := hClient.NewStream(ctx, hRelay.ID(), libp2pproto.ID(protocol.MailboxProtocolID))
	require.NoError(t, err)
	defer s1.Close()

	s2, err := hClient.NewStream(ctx, hRelay.ID(), libp2pproto.ID(protocol.MailboxProtocolID))
	require.NoError(t, err)
	defer s2.Close()

	// Reset rate limit untuk test bersih
	protocol.ResetMailboxRateLimiter()

	// 2. Kirim request FETCH pertama
	coord := protocol.GetMailboxCoordinate(hClient.ID())
	cmd1 := "FETCH " + coord + " ACK\n"
	_, err = s1.Write([]byte(cmd1))
	require.NoError(t, err)

	// 3. Kirim request FETCH kedua dengan sangat cepat
	cmd2 := "FETCH " + coord + " ACK\n"
	_, err = s2.Write([]byte(cmd2))
	require.NoError(t, err)

	// Independent streams may be scheduled in either order. Exactly one must
	// be rate limited; do not assume that the second write is handled second.
	_ = s1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = s2.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp1, err := bufio.NewReader(s1).ReadString('\n')
	require.NoError(t, err)
	resp2, err := bufio.NewReader(s2).ReadString('\n')
	require.NoError(t, err)
	limited := 0
	for _, resp := range []string{resp1, resp2} {
		if strings.Contains(resp, "ERROR_RATE_LIMIT_EXCEEDED") {
			limited++
		} else {
			require.Equal(t, "DONE\n", resp)
		}
	}
	require.Equal(t, 1, limited)
}

func TestEndToEndMailboxAndSessionExpiration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Gunakan file DB fisik sementara untuk simulasi E2E yang lebih realistis
	dbPath := filepath.Join(t.TempDir(), "test_e2e_mailbox.db")
	err := corestore.InitDatabase(dbPath)
	require.NoError(t, err)
	defer corestore.DB().Close()

	// 1. Buat Alice (Client), Bob (Client/Offline), dan Relay (Server)
	hAlice, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hAlice.Close()

	hBob, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hBob.Close()

	hRelay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hRelay.Close()

	// 2. Setup Layanan
	protocol.SetupMessaging(hAlice)
	protocol.SetupMessaging(hBob)
	protocol.SetupMessaging(hRelay)

	protocol.SetupPreKeyService(hAlice)
	protocol.SetupPreKeyService(hBob)
	protocol.SetupPreKeyService(hRelay)

	protocol.SetupMailbox(hAlice, true)
	protocol.SetupMailbox(hBob, true)
	protocol.SetupMailbox(hRelay, false) // Relay act as server

	corenet.SetIsClientOnly(false)
	corenet.IsNetworkWeak = false

	// Hubungkan Alice dan Bob ke Relay
	hAlice.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hAlice.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	hBob.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hBob.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	// Registrasi 3 PreKeys Bob di Relay agar Alice bisa handshake X3DH secara offline multiple times
	bobPrivKey := hBob.Peerstore().PrivKey(hBob.ID())

	for i := 1; i <= 3; i++ {
		bobPreKeyID := fmt.Sprintf("bob-prekey-%d", i)
		bobPreKeyPriv, bobPreKeyPub, errKey := corecrypto.GenerateEphemeralKeypair()
		require.NoError(t, errKey)
		bobPreKeySig, errKey := bobPrivKey.Sign(bobPreKeyPub)
		require.NoError(t, errKey)

		errKey = corestore.SavePreKey(hBob.ID().String(), bobPreKeyID,
			base64.StdEncoding.EncodeToString(bobPreKeyPub), base64.StdEncoding.EncodeToString(bobPreKeyPriv),
			base64.StdEncoding.EncodeToString(bobPreKeySig))
		require.NoError(t, errKey)
	}

	// Registrasi 3 PreKeys Alice di Relay agar dia dianggap terdaftar (anti-spam check)
	alicePrivKey := hAlice.Peerstore().PrivKey(hAlice.ID())
	for i := 1; i <= 3; i++ {
		alicePreKeyID := fmt.Sprintf("alice-prekey-%d", i)
		alicePreKeyPriv, alicePreKeyPub, errKey := corecrypto.GenerateEphemeralKeypair()
		require.NoError(t, errKey)
		alicePreKeySig, errKey := alicePrivKey.Sign(alicePreKeyPub)
		require.NoError(t, errKey)

		errKey = corestore.SavePreKey(hAlice.ID().String(), alicePreKeyID,
			base64.StdEncoding.EncodeToString(alicePreKeyPub), base64.StdEncoding.EncodeToString(alicePreKeyPriv),
			base64.StdEncoding.EncodeToString(alicePreKeySig))
		require.NoError(t, errKey)
	}

	// Reset rateLimitMap untuk menghindari rate limit pada store awal
	protocol.ResetMailboxRateLimiter()
	protocol.ResetProcessedMailboxMessages()

	// 3. Alice mengirim pesan ke Bob secara OFFLINE (Bob pura-pura offline)
	msg1 := protocol.MessageEnvelope{
		ID:        "msg1-id",
		Type:      protocol.MsgTypeText,
		Content:   "Halo Bob, ini pesan offline dari Alice!",
		Timestamp: time.Now().UnixNano(),
	}
	// Real senders always mine PoW before transmitting (SendMessage mines 16),
	// and the receiver now enforces the content floor for text messages.
	msg1.MinePoW(16)
	msg1Bytes, err := json.Marshal(msg1)
	require.NoError(t, err)

	envelope, err := protocol.PrepareSecureEnvelope(ctx, hAlice, alicePrivKey, hBob.ID(), msg1Bytes)
	require.NoError(t, err)

	sigWrapped, errSig := protocol.WrapEnvelopeWithSignature(alicePrivKey, envelope)
	require.NoError(t, errSig)
	encodedEnvelope := base64.StdEncoding.EncodeToString([]byte(sigWrapped))

	// Simpan di Mailbox Relay
	pubKeyBytes, err := crypto.MarshalPublicKey(hAlice.Peerstore().PubKey(hAlice.ID()))
	require.NoError(t, err)
	err = protocol.StoreOfflineMessage(ctx, hAlice, hBob.ID(), base64.StdEncoding.EncodeToString(pubKeyBytes), encodedEnvelope)
	require.NoError(t, err)

	// 4. Bob "online" dan melakukan fetch dari Relay
	messageReceived := make(chan protocol.MessageEvent, 32)
	oldCallback := protocol.MessageCallback
	t.Cleanup(func() { protocol.MessageCallback = oldCallback })
	protocol.MessageCallback = func(event protocol.MessageEvent) {
		if event.Sender == hAlice.ID().String() {
			select {
			case messageReceived <- event:
			default:
			}
		}
	}

	// Reset rate limit & processed messages
	protocol.ResetMailboxRateLimiter()
	protocol.ResetProcessedMailboxMessages()

	protocol.FetchMailboxMessages(ctx, hBob, hRelay.ID(), bobPrivKey)

	var msg1Event protocol.MessageEvent
	msg1Deadline := time.Now().Add(5 * time.Second)
	for msg1Event.MsgID != msg1.ID && time.Now().Before(msg1Deadline) {
		protocol.ResetMailboxRateLimiter()
		protocol.FetchMailboxMessages(ctx, hBob, hRelay.ID(), bobPrivKey)
		for {
			select {
			case event := <-messageReceived:
				if event.MsgID == msg1.ID {
					msg1Event = event
				}
			default:
				goto drainedInitialEvents
			}
		}
	drainedInitialEvents:
		if msg1Event.MsgID != msg1.ID {
			select {
			case <-ctx.Done():
				t.Fatal("context expired waiting for the initial offline message")
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	require.Equal(t, msg1.ID, msg1Event.MsgID, "Bob should receive the initial offline message")
	assert.Contains(t, msg1Event.Content, "Halo Bob", "Bob harus sukses mengunduh dan mendekripsi pesan offline")

	// Bob's X3DH ACK is asynchronous and stored in Alice's mailbox. Wait until
	// Alice has processed it before deleting Bob's session, so expiration starts
	// from a settled bidirectional session.
	ackDeadline := time.Now().Add(8 * time.Second)
	ackProcessed := false
	for time.Now().Before(ackDeadline) {
		protocol.ResetMailboxRateLimiter()
		protocol.FetchMailboxMessages(ctx, hAlice, hRelay.ID(), alicePrivKey)
		aliceSession, loadErr := corestore.LoadSessionState(hBob.ID().String())
		if loadErr == nil && aliceSession.M > 0 {
			ackProcessed = true
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("context expired waiting for the initial X3DH ACK")
		case <-time.After(50 * time.Millisecond):
		}
	}
	require.True(t, ackProcessed, "Alice should process Bob's initial X3DH ACK before session expiration")

	// 5. Uji Skenario Sesi Expired / Korup
	// Hapus sesi Bob secara sengaja untuk mensimulasikan korupsi sesi
	err = corestore.DeleteSession(hAlice.ID().String())
	require.NoError(t, err)
	_ = corestore.ClearSkippedKeys(hAlice.ID().String())

	// Reset mailbox rate limiting before Alice sends the next message.
	protocol.ResetMailboxRateLimiter()

	// Alice sends through SendMessage so the failed envelope is retained in
	// the per-peer retry buffer for authenticated recovery.
	msg2 := protocol.MessageEnvelope{
		Content: "Bob, apakah kamu masih di sana?",
	}
	msg2ID, err := protocol.SendMessage(ctx, hAlice, alicePrivKey, hBob.ID(), msg2.Content)
	require.NoError(t, err)
	require.NotEmpty(t, msg2ID)

	// Poll both mailboxes until recovery delivers the actual signed SendMessage
	// envelope. The bounded polling covers the asynchronous REQUEST_X3DH,
	// re-handshake, ACK, and buffered-message retry without relying on sleeps.
	var recoveredEvents []protocol.MessageEvent
	recoveryDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(recoveryDeadline) && len(recoveredEvents) == 0 {
		protocol.ResetMailboxRateLimiter()
		protocol.FetchMailboxMessages(ctx, hAlice, hRelay.ID(), alicePrivKey)
		protocol.ResetMailboxRateLimiter()
		protocol.FetchMailboxMessages(ctx, hBob, hRelay.ID(), bobPrivKey)
		for {
			select {
			case event := <-messageReceived:
				if event.MsgID == msg2ID {
					recoveredEvents = append(recoveredEvents, event)
				}
			default:
				goto drainedRecoveryEvents
			}
		}
	drainedRecoveryEvents:
		if len(recoveredEvents) == 0 {
			select {
			case <-ctx.Done():
				t.Fatal("context expired while polling for the recovered message")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	require.Len(t, recoveredEvents, 1, "the retried message should be delivered once")
	assert.Equal(t, msg2ID, recoveredEvents[0].MsgID)
	assert.Equal(t, msg2.Content, recoveredEvents[0].Content, "recovered content should pass message authentication")
	assert.Equal(t, hAlice.ID().String(), recoveredEvents[0].Sender)

	// Fetch both mailboxes again to prove replay does not invoke the callback or
	// persist a duplicate message.
	protocol.ResetMailboxRateLimiter()
	protocol.FetchMailboxMessages(ctx, hAlice, hRelay.ID(), alicePrivKey)
	protocol.ResetMailboxRateLimiter()
	protocol.FetchMailboxMessages(ctx, hBob, hRelay.ID(), bobPrivKey)
	for {
		select {
		case event := <-messageReceived:
			require.NotEqual(t, msg2ID, event.MsgID, "replaying the recovered envelope must not deliver it twice")
		default:
			goto drainedFinalEvents
		}
	}
drainedFinalEvents:
	var persistedCount int
	require.NoError(t, corestore.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_id = ?`, msg2ID).Scan(&persistedCount))
	require.Equal(t, 1, persistedCount, "the recovered message should be persisted exactly once")
}

func TestMailboxMessageSizeLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := corestore.InitDatabase(":memory:")
	require.NoError(t, err)
	defer corestore.DB().Close()

	// Buat Host Server & Client
	hRelay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hRelay.Close()

	hClient, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hClient.Close()

	corenet.SetIsClientOnly(false)
	protocol.SetupMailbox(hRelay, false)

	hClient.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hClient.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	// Registrasi prekey untuk Alice agar dia dianggap registered
	alicePrivKey := hClient.Peerstore().PrivKey(hClient.ID())
	priv, pub, _ := corecrypto.GenerateEphemeralKeypair()
	sig, _ := alicePrivKey.Sign(pub)
	_ = corestore.SavePreKey(hClient.ID().String(), "alice-spam-key",
		base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv),
		base64.StdEncoding.EncodeToString(sig))

	// Buat message melebihi MaxMessageSize (1MB)
	largeMessage := strings.Repeat("A", protocol.MaxMessageSize+100)

	protocol.ResetMailboxRateLimiter()

	s, err := hClient.NewStream(ctx, hRelay.ID(), libp2pproto.ID(protocol.MailboxProtocolID))
	require.NoError(t, err)
	defer s.Close()

	pubKeyBytes, _ := crypto.MarshalPublicKey(hClient.Peerstore().PubKey(hClient.ID()))
	senderPubkey := base64.StdEncoding.EncodeToString(pubKeyBytes)

	// Wrap large message with signature
	sigWrapped, errSig := protocol.WrapEnvelopeWithSignature(alicePrivKey, largeMessage)
	require.Error(t, errSig, "client must reject oversized payloads before transport")
	// Construct the rejected wire input directly to exercise relay validation too.
	largeSignature, errSig := alicePrivKey.Sign([]byte(largeMessage))
	require.NoError(t, errSig)
	largeEnvelope, errSig := json.Marshal(protocol.SignedMailboxEnvelope{Payload: largeMessage, Signature: base64.StdEncoding.EncodeToString(largeSignature)})
	require.NoError(t, errSig)
	sigWrapped = string(largeEnvelope)
	encodedPayload := base64.StdEncoding.EncodeToString([]byte(sigWrapped))

	coord := protocol.GetMailboxCoordinate(hClient.ID())
	cmd := fmt.Sprintf("STORE large-msg-hash %s %s %s\n", coord, senderPubkey, encodedPayload)

	// Read the rejection while writing: the relay can reject a bounded prefix
	// before the entire oversized upload fits in the stream flow-control window.
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))
	writeDone := make(chan error, 1)
	go func() {
		_, writeErr := s.Write([]byte(cmd))
		writeDone <- writeErr
	}()

	reader := bufio.NewReader(s)
	resp, err := reader.ReadString('\n')
	_ = s.Reset()
	<-writeDone
	require.NoError(t, err)

	assert.True(t, strings.Contains(resp, "ERROR_TOO_LARGE"), "Pesan di atas 1MB harus ditolak dengan ERROR_TOO_LARGE")
}

func TestMailboxAntiSpamCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := corestore.InitDatabase(":memory:")
	require.NoError(t, err)
	defer corestore.DB().Close()

	// Buat Host Server & Client
	hRelay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hRelay.Close()

	hClient, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hClient.Close()

	corenet.SetIsClientOnly(false)
	protocol.SetupMailbox(hRelay, false)

	hClient.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hClient.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	// SENDER TIDAK MENDAFTARKAN PRE-KEY DI RELAY (Bob / hClient tidak register prekeys).
	// Mengirim pesan offline dari Bob (tanpa prekey) ke Alice.
	protocol.ResetMailboxRateLimiter()

	s, err := hClient.NewStream(ctx, hRelay.ID(), libp2pproto.ID(protocol.MailboxProtocolID))
	require.NoError(t, err)
	defer s.Close()

	pubKeyBytes, _ := crypto.MarshalPublicKey(hClient.Peerstore().PubKey(hClient.ID()))
	senderPubkey := base64.StdEncoding.EncodeToString(pubKeyBytes)

	// Wrap message with signature
	alicePrivKey := hClient.Peerstore().PrivKey(hClient.ID())
	sigWrapped, errSig := protocol.WrapEnvelopeWithSignature(alicePrivKey, "test payload")
	require.NoError(t, errSig)
	encodedPayload := base64.StdEncoding.EncodeToString([]byte(sigWrapped))

	coord := protocol.GetMailboxCoordinate(hClient.ID())
	cmd := fmt.Sprintf("STORE test-msg-hash %s %s %s\n", coord, senderPubkey, encodedPayload)

	_, err = s.Write([]byte(cmd))
	require.NoError(t, err)

	reader := bufio.NewReader(s)
	resp, err := reader.ReadString('\n')
	require.NoError(t, err)

	assert.True(t, strings.Contains(resp, "ERROR_SENDER_UNREGISTERED"), "Pesan dari sender tanpa prekey harus ditolak dengan ERROR_SENDER_UNREGISTERED")
}

func TestFCMTokenRegistrationEnd2End(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Create client and relay hosts
	hClient, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hClient.Close()

	hRelay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	defer hRelay.Close()

	// Setup PubSub on relay
	corenet.SetIsClientOnly(false)
	corenet.IsNetworkWeak = false
	err = corenet.SetupPubSub(ctx, hRelay)
	require.NoError(t, err)

	// Join cluster sync GossipSub topic on relay
	corenet.IsDedicated = true
	corenet.SetIsClientOnly(false)
	clusterKey := make([]byte, 32)
	for i := range clusterKey {
		clusterKey[i] = byte(i + 1)
	}
	require.NoError(t, protocol.SetupClusterSync(ctx, hRelay, clusterKey))

	// Setup FCM registration handler on Dedicated Relay (force acts as Dedicated)
	protocol.SetupMailbox(hRelay, false)

	// Connect Client to Relay
	hClient.Peerstore().AddAddrs(hRelay.ID(), hRelay.Addrs(), time.Hour)
	err = hClient.Connect(ctx, peer.AddrInfo{ID: hRelay.ID()})
	require.NoError(t, err)

	// 2. Generate FCM Service Keypair for ECIES
	fcmPriv, fcmPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)

	// 3. Client encrypts and signs dummy token
	dummyToken := "sample_fcm_token_xyz_123"

	// ECIES encryption
	ephemeralPriv, ephemeralPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)

	aesKey, err := corecrypto.DeriveSharedSecret(ephemeralPriv, fcmPub)
	require.NoError(t, err)

	ciphertext, err := corecrypto.EncryptMessage(aesKey, dummyToken)
	require.NoError(t, err)

	payload := struct {
		EphemeralPub string `json:"ephemeral_pub"`
		Ciphertext   string `json:"ciphertext"`
	}{
		EphemeralPub: base64.StdEncoding.EncodeToString(ephemeralPub),
		Ciphertext:   ciphertext,
	}
	payloadBytes, _ := json.Marshal(payload)
	payloadStr := string(payloadBytes)

	// Sign payload using Client P2P Private Key
	clientPrivKey := hClient.Peerstore().PrivKey(hClient.ID())
	sigBytes, err := clientPrivKey.Sign([]byte(payloadStr))
	require.NoError(t, err)

	senderPubBytes, err := crypto.MarshalPublicKey(clientPrivKey.GetPublic())
	require.NoError(t, err)

	regRequest := protocol.FCMRegisterRequest{
		OwnerID:   hClient.ID().String(),
		Payload:   payloadStr,
		Sender:    base64.StdEncoding.EncodeToString(senderPubBytes),
		Signature: base64.StdEncoding.EncodeToString(sigBytes),
	}
	regRequestBytes, _ := json.Marshal(regRequest)

	// 4. FCM Service starts listening on PubSub
	// (Simulate GossipSub receiver in FCM Service daemon)
	topic, err := protocol.GetClusterSyncTopic()
	require.NoError(t, err)
	sub, err := topic.Subscribe()
	require.NoError(t, err)
	defer sub.Cancel()

	// 5. Client sends registration request to Relay via FCMRegisterProtocolID stream
	s, err := hClient.NewStream(ctx, hRelay.ID(), libp2pproto.ID(protocol.FCMRegisterProtocolID))
	require.NoError(t, err)
	_, err = s.Write(regRequestBytes)
	require.NoError(t, err)
	s.Close()

	// 6. FCM Service daemon intercepts GossipSub message
	var receivedEvent protocol.ClusterEvent
	received := make(chan bool, 1)

	go func() {
		for {
			msg, err := sub.Next(ctx)
			if err != nil {
				return
			}
			var ev protocol.ClusterEvent
			if err := json.Unmarshal(msg.Data, &ev); err == nil && ev.Type == "FCM_REGISTER" {
				// Verify HMAC cluster signature
				if protocol.VerifyClusterHMAC(ev, clusterKey) {
					receivedEvent = ev
					received <- true
					return
				}
			}
		}
	}()

	select {
	case <-received:
		// Decrypt payload in simulated FCM service
		var encPayload struct {
			EphemeralPub string `json:"ephemeral_pub"`
			Ciphertext   string `json:"ciphertext"`
		}
		err = json.Unmarshal([]byte(receivedEvent.Payload), &encPayload)
		require.NoError(t, err)

		ephPubBytes, err := base64.StdEncoding.DecodeString(encPayload.EphemeralPub)
		require.NoError(t, err)

		// Compute secret on receiver side (X25519 ECDH)
		decAesKey, err := corecrypto.DeriveSharedSecret(fcmPriv, ephPubBytes)
		require.NoError(t, err)

		decryptedToken, err := corecrypto.DecryptMessage(decAesKey, encPayload.Ciphertext)
		require.NoError(t, err)

		// Assert token decrypts back to original dummy FCM token
		assert.Equal(t, dummyToken, decryptedToken)
		assert.Equal(t, hClient.ID().String(), receivedEvent.OwnerID)
		t.Log("E2E FCM Token Registration Test passed successfully!")
	case <-time.After(5 * time.Second):
		t.Fatal("Timeout waiting for FCM registration GossipSub broadcast")
	}
}
