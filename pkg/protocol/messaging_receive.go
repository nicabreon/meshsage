package protocol

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// ProcessSecureEnvelope menangani dekripsi X3DH dan pemrosesan JSON payload
// receiveEnvelopeHash derives the durable hash that keys staged plaintexts
// (pending_received_envelopes) and processed receipts. It must be derived from
// the same inputs everywhere — the mailbox relay's msgHash is a different
// namespace and must never be looked up against this table.
func receiveEnvelopeHash(senderID peer.ID, localID peer.ID, envelope string) string {
	envHashBytes := sha256.Sum256([]byte(senderID.String() + "\x00" + localID.String() + "\x00" + envelope))
	return fmt.Sprintf("%x", envHashBytes)
}

func ProcessSecureEnvelope(ctx context.Context, h host.Host, senderID peer.ID, envelope string, msgHash string) (success bool) {
	if h == nil || senderID == "" || len(envelope) == 0 || len(envelope) > MaxMessageSize {
		return false
	}
	// Update last active status of the peer
	connType := "relay"
	relayVia := ""
	if h != nil {
		conns := h.Network().ConnsToPeer(senderID)
		if len(conns) > 0 {
			addrStr := conns[0].RemoteMultiaddr().String()
			if strings.Contains(addrStr, "webrtc-direct") {
				connType = "direct_webrtc"
			} else if strings.Contains(addrStr, "p2p-circuit") {
				connType = "relay"
				parts := strings.Split(addrStr, "/")
				for i, part := range parts {
					if part == "p2p-circuit" && i >= 2 {
						for j := i - 1; j >= 0; j-- {
							if parts[j] == "p2p" && j+1 < i {
								relayVia = parts[j+1]
								break
							}
						}
						break
					}
				}
			} else {
				connType = "direct_quic"
			}
		}
	}
	UpdatePeerActivity(senderID.String(), connType, relayVia)

	// Mailbox relays are not trusted to authenticate the sender for us.
	actualEnvelope := envelope
	if strings.HasPrefix(envelope, "{") {
		pub, err := senderPublicKey(h, senderID)
		if err != nil {
			return false
		}
		var bound bool
		actualEnvelope, bound, err = VerifySignedEnvelopeFor(envelope, pub, h.ID())
		if err != nil {
			logger.Warn().Err(err).Msg("Rejecting unauthenticated mailbox envelope")
			processedMailboxMessages.Delete(msgHash)
			return false
		}
		if !bound {
			// Legacy envelope without a recipient binding: anyone holding a copy
			// could have re-stored it at our coordinate, so a decryption failure
			// must not make us ask the sender to reset the session.
			ctx = context.WithValue(ctx, unboundMailboxEnvelopeKey{}, true)
		}
	} else if msgHash != "" {
		processedMailboxMessages.Delete(msgHash)
		return false
	}
	envelope = actualEnvelope

	envHash := receiveEnvelopeHash(senderID, h.ID(), envelope)
	sessionMu := getSessionLock(senderID.String())
	sessionMu.Lock()
	defer sessionMu.Unlock()

	durable := false
	defer func() {
		if success && !durable && envelope != "REQUEST_X3DH" {
			if err := corestore.SaveProcessedEnvelope(envHash); err != nil {
				success = false
			}
		}
		if msgHash != "" {
			if success {
				processedMailboxMessages.Store(msgHash, true)
				_ = corestore.SaveProcessedMailboxMessage(msgHash)
			} else {
				processedMailboxMessages.Delete(msgHash)
				_ = corestore.DeleteProcessedMailboxMessage(msgHash)
			}
		}
	}()

	if corestore.IsEnvelopeProcessed(envHash) {
		logger.Info().Str("envHash", envHash[:8]).Msg("ProcessSecureEnvelope: Envelope ciphertext already processed, skipping duplicate")
		success = true
		durable = true
		return
	}

	// Persist authenticated plaintext with cryptographic progress before delivery.
	// A failed handler can retry the durable payload without reusing a message key.
	deliverReceived := func(env MessageEnvelope) bool {
		var effects []func()
		deliveryCtx := context.WithValue(ctx, receivedEffectsKey{}, &effects)
		if !handleIncomingPayload(deliveryCtx, h, senderID, env, msgHash) {
			return false
		}
		if err := corestore.CompleteReceivedEnvelope(envHash); err != nil {
			return false
		}
		durable = true
		for _, effect := range effects {
			effect()
		}
		if isX3DHEnvelope(envelope) {
			go sendHandshakeAck(ctx, h, senderID)
		}
		return true
	}
	pendingPlaintext, pendingErr := corestore.LoadPendingReceivedEnvelope(envHash)
	if pendingErr == nil {
		env, err := validateDecryptedPayload(h, senderID, []byte(pendingPlaintext))
		if err != nil {
			return false
		}
		return deliverReceived(env)
	}
	if !errors.Is(pendingErr, sql.ErrNoRows) {
		return false
	}

	envType := "UNKNOWN"
	if strings.HasPrefix(envelope, "RESET:") {
		envType = "RESET"
	} else if strings.HasPrefix(envelope, "REQUEST_X3DH") {
		envType = "REQUEST_X3DH"
	} else if strings.HasPrefix(envelope, "DR:") {
		envType = "DR"
	} else if strings.HasPrefix(envelope, x3dhV2Prefix) {
		envType = "X3DH2"
	} else if strings.HasPrefix(envelope, "X3DH:") {
		envType = "X3DH"
	}
	logger.Info().Str("senderID", senderID.String()).Str("type", envType).Msg("ProcessSecureEnvelope: processing incoming envelope")

	var aesKey []byte
	var encryptedPayloadB64 string
	var isX3DH bool
	var keyID string
	var initialSession *corecrypto.SessionState
	var incomingEpoch string
	var payloadAD []byte

	if strings.HasPrefix(envelope, "RESET:") {
		parts := strings.SplitN(envelope, ":", 3)
		if len(parts) != 3 {
			logger.Error().Msg("Invalid RESET envelope format")
			return
		}
		timestampStr := parts[1]
		sigB64 := parts[2]
		ts, err := strconv.ParseInt(timestampStr, 10, 64)
		if err != nil || ts < time.Now().Add(-5*time.Minute).Unix() || ts > time.Now().Add(time.Minute).Unix() {
			return false
		}

		// Try ExtractPublicKey first (works for Ed25519 inline peer IDs)
		// Fall back to peerstore if not available (e.g. RSA, secp256k1)
		pubKey, err := senderPublicKey(h, senderID)
		if err != nil {
			return false
		}

		dataToVerify := []byte(fmt.Sprintf("RESET:%s:%s:%s", timestampStr, senderID.String(), h.ID().String()))
		sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			logger.Error().Err(err).Msg("RESET: failed to decode signature")
			return
		}

		valid, err := pubKey.Verify(dataToVerify, sigBytes)
		if err != nil || !valid {
			logger.Warn().Str("senderID", senderID.String()).Msg("RESET: invalid signature detected")
			return
		}

		// Signature is valid! Delete the session state for the sender
		logger.Info().Str("senderID", senderID.String()).Msg("RESET: Session reset request verified. Deleting session state.")
		if err := corestore.ResetSessionForEnvelope(senderID.String(), envHash); err != nil {
			logger.Error().Err(err).Str("senderID", senderID.String()).Msg("RESET: failed to delete session state")
			return false
		}
		durable = true
		// Ask sender to re-initiate X3DH so both sides are in sync
		go sendRequestX3DH(ctx, h, senderID)
		success = true
		return
	}

	if envelope == "REQUEST_X3DH" || strings.HasPrefix(envelope, "REQUEST_X3DH:") {
		if envelope == "REQUEST_X3DH" {
			// Legacy recovery controls require an authenticated live peer.
			if msgHash != "" {
				return false
			}
		} else {
			parts := strings.Split(envelope, ":")
			if len(parts) != 4 {
				return false
			}
			ts, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || ts < time.Now().Add(-5*time.Minute).UnixNano() || ts > time.Now().Add(time.Minute).UnixNano() {
				return false
			}
			nonce, err := hex.DecodeString(parts[2])
			if err != nil || len(nonce) != 16 {
				return false
			}
			pub, err := senderPublicKey(h, senderID)
			if err != nil {
				return false
			}
			sig, err := base64.StdEncoding.DecodeString(parts[3])
			if err != nil {
				return false
			}
			valid, err := pub.Verify([]byte(strings.Join(parts[:3], ":")+":"+senderID.String()+":"+h.ID().String()), sig)
			if err != nil || !valid {
				return false
			}
		}
		// Counterparty's pre-key was not found or their session is corrupt.
		// Clear our local session and automatically re-initiate a fresh X3DH
		// so the handshake completes without requiring the user to send a message.
		logger.Info().Str("senderID", senderID.String()).Msg("REQUEST_X3DH: Clearing local session and auto-reinitiating fresh X3DH handshake.")
		if envelope != "REQUEST_X3DH" {
			if err := corestore.ResetSessionForEnvelope(senderID.String(), envHash); err != nil {
				return false
			}
			durable = true
		} else if err := corestore.DeleteSession(senderID.String()); err != nil {
			return false
		}
		// Re-initiate after a brief delay to give the remote node time to upload
		// fresh pre-keys if they just started up (avoids immediate 'no pre-key' failure).
		// After X3DH re-handshake completes, retry any recently sent messages
		// that the receiver couldn't decrypt (their ratchet key was stale).
		go func(target peer.ID) {
			if !waitForX3DHRecovery(ctx, target) {
				return
			}
			sendHandshakeAck(ctx, h, target)
			// X3DH ACK selesai → session baru sudah tersedia di kedua sisi.
			// Tunggu sebentar untuk memastikan ACK diterima dan session di-save,
			// lalu re-send semua pesan yang sebelumnya gagal di-decrypt oleh receiver.
			privKey := h.Peerstore().PrivKey(h.ID())
			if privKey != nil {
				if !waitForContext(ctx, 500*time.Millisecond) {
					return
				}
				retrySentMessages(ctx, h, privKey, target)
			}
		}(senderID)
		success = true
		return
	}

	if strings.HasPrefix(envelope, "DR:") {
		return processRatchetEnvelope(ctx, h, senderID, envelope, envHash, deliverReceived)
	} else if isX3DHEnvelope(envelope) {
		// 2. Jalur Handshake X3DH (Lengkap)
		v2 := strings.HasPrefix(envelope, x3dhV2Prefix)
		logger.Info().Str("peerID", senderID.String()).Msg("Receiving new X3DH Handshake")
		// Format baru: X3DH:keyID:ePub:senderRatchetPub:encryptedPayload
		parts := strings.SplitN(envelope, ":", 5)
		if len(parts) < 4 {
			logger.Error().Int("parts", len(parts)).Msg("ProcessSecureEnvelope: X3DH envelope format invalid (too few parts)")
			return
		}

		isX3DH = true
		keyID = parts[1]
		ePubB64 := parts[2]
		// Dukung format lama (4 parts) dan baru (5 parts dengan ratchetPub)
		var senderRatchetPubB64 string
		if len(parts) == 5 {
			senderRatchetPubB64 = parts[3]
			encryptedPayloadB64 = parts[4]
		} else if v2 {
			logger.Error().Msg("ProcessSecureEnvelope: X3DH2 envelope without ratchet key")
			return
		} else {
			encryptedPayloadB64 = parts[3]
		}

		incomingEpoch = x3dhEpochID(senderID, h.ID(), keyID, ePubB64, senderRatchetPubB64)

		privKeyB64, err := corestore.FindPrivateKeyByID(keyID)
		if err != nil || privKeyB64 == "" {
			logger.Error().Str("keyID", keyID).Str("senderID", senderID.String()).Msg("Receiver's Pre-Key not found (expired or rotated). Requesting fresh X3DH from sender.")
			// Tell sender to fetch a fresh pre-key and retry with a new X3DH handshake.
			go sendRequestX3DH(ctx, h, senderID)
			pushDecryptionErrorToUI(h, senderID, "Receiver's pre-key not found in local DB (expired or rotated)")
			return
		}
		if err := corestore.MarkPreKeyUsed(keyID); err != nil {
			logger.Warn().Err(err).Str("keyID", keyID).Msg("X3DH: failed to mark pre-key as used")
		}
		privKeyBytes, _ := base64.StdEncoding.DecodeString(privKeyB64)
		ePubBytes, _ := base64.StdEncoding.DecodeString(ePubB64)
		logger.Debug().Msg("Deriving shared secret from receiver's Pre-Key...")
		aesKey, err = corecrypto.DeriveSharedSecret(privKeyBytes, ePubBytes)
		if err != nil {
			logger.Error().Err(err).Msg("ProcessSecureEnvelope: X3DH DeriveSharedSecret failed")
			return
		}

		// Inisialisasi ratchet keys di sisi receiver
		bobPreKeyPub, err := corecrypto.DerivePublicKey(privKeyBytes)
		if err != nil {
			logger.Error().Err(err).Msg("ProcessSecureEnvelope: X3DH DerivePublicKey failed")
			return
		}
		bobPreKeyPubB64 := base64.StdEncoding.EncodeToString(bobPreKeyPub)

		// Lakukan DH Receive Step awal menggunakan privKeyBytes (Bob_PreKey_Priv) dan senderRatchetPub
		recvChainKey := []byte{}
		if senderRatchetPubB64 != "" {
			senderRatchetPubBytes, decErr := base64.StdEncoding.DecodeString(senderRatchetPubB64)
			if decErr == nil {
				recvChainSecret, dhErr := corecrypto.DeriveSharedSecret(privKeyBytes, senderRatchetPubBytes)
				if dhErr == nil {
					res, err := corecrypto.HKDFExpand(recvChainSecret, "p2p-core-dh-ratchet", 64)
					if err == nil {
						recvChainKey = res[32:]
					}
				}
			}
		}

		localRatchetPriv, localRatchetPub, keyErr := corecrypto.GenerateEphemeralKeypair()
		if keyErr != nil {
			return false
		}
		senderRatchetPub, decodeErr := base64.StdEncoding.DecodeString(senderRatchetPubB64)
		if decodeErr != nil || len(senderRatchetPub) != 32 {
			return false
		}
		sendSecret, dhErr := corecrypto.DeriveSharedSecret(localRatchetPriv, senderRatchetPub)
		if dhErr != nil {
			return false
		}
		resSend, kdfErr := corecrypto.HKDFExpand(sendSecret, "p2p-core-dh-ratchet", 64)
		if kdfErr != nil {
			return false
		}
		initialSession = &corecrypto.SessionState{
			RemoteIdentityKey: []byte(bobPreKeyPubB64), RootKey: resSend[:32],
			SendChainKey: resSend[32:], RecvChainKey: recvChainKey,
			RemoteRatchetPubkey: senderRatchetPub, LocalRatchetPrivkey: localRatchetPriv, LocalRatchetPubkey: localRatchetPub,
		}
		if v2 {
			// v2: start from the X3DH secret bound to both peers and this
			// handshake; the payload's AD pins the version.
			root0, err := corecrypto.X3DHRootV2(aesKey, senderID.String(), h.ID().String(), keyID, ePubB64)
			if err != nil {
				return false
			}
			st, err := corecrypto.NewV2ResponderSession(root0, privKeyBytes, senderRatchetPub)
			if err != nil {
				return false
			}
			st.RemoteIdentityKey = []byte(bobPreKeyPubB64)
			initialSession = st
			payloadAD = []byte(corecrypto.X3DHV2AD)
		}

	} else {
		snippet := envelope
		if len(snippet) > 50 {
			snippet = snippet[:50] + "..."
		}
		logger.Warn().Str("senderID", senderID.String()).Str("envelope", snippet).Msg("ProcessSecureEnvelope: unknown or unhandled envelope type")
		pushDecryptionErrorToUI(h, senderID, "Unknown envelope prefix (envelope: "+snippet+")")
		return
	}

	// 3. Dekripsi Payload
	encryptedPayload, _ := base64.StdEncoding.DecodeString(encryptedPayloadB64)
	plaintextBytes, err := corecrypto.DecryptMessageRawAD(aesKey, encryptedPayload, payloadAD)
	if err != nil {
		logger.Error().Str("peerID", senderID.String()).Err(err).Msg("E2EE X3DH decryption failed; retaining existing session")
		pushDecryptionErrorToUI(h, senderID, "X3DH decryption failed: "+err.Error())
		return
	}
	env, validationErr := validateDecryptedPayload(h, senderID, plaintextBytes)
	if validationErr != nil {
		return false
	}
	commit := corestore.ReceiveCommit{
		EnvelopeHash: envHash, PeerID: senderID.String(), Plaintext: string(plaintextBytes),
	}
	if initialSession != nil {
		commit.Session = receivedStoredSession(senderID.String(), string(initialSession.RemoteIdentityKey), initialSession)
		commit.Session.EpochID = incomingEpoch
		commit.Session.InitiatorID = senderID.String()
		commit.NewSession = true
		commit.ActivateSession = true
		current, err := corestore.LoadSessionState(senderID.String())
		if err == nil {
			preferred, err := preferIncomingEpoch(current, *commit.Session, h.ID())
			if err != nil {
				return false
			}
			commit.ActivateSession = preferred
		} else if !errors.Is(err, sql.ErrNoRows) {
			return false
		}
	}
	if isX3DH {
		commit.ConsumePreKeyID = keyID
	}
	if err := corestore.CommitReceivedEnvelope(commit); err != nil {
		return false
	}
	if initialSession != nil && initialSession.EffectiveVersion() >= corecrypto.RatchetV2 {
		// Only a v2-capable peer can send a v2 handshake.
		_ = corestore.SavePeerRatchetVersion(senderID.String(), initialSession.EffectiveVersion())
	}
	logger.Info().Str("senderID", senderID.String()).Msg("ProcessSecureEnvelope: X3DH envelope decrypted successfully")
	success = deliverReceived(env)
	return
}

type receivedEffectsKey struct{}

func emitReceivedEffect(ctx context.Context, effect func()) {
	if effects, ok := ctx.Value(receivedEffectsKey{}).(*[]func()); ok {
		*effects = append(*effects, effect)
		return
	}
	effect()
}

func receivedStoredSession(peerID, remoteIdentity string, state *corecrypto.SessionState) *corestore.StoredSession {
	encode := base64.StdEncoding.EncodeToString
	return &corestore.StoredSession{
		PeerID: peerID, RemoteIdentityKey: remoteIdentity,
		RootKey: encode(state.RootKey), SendChainKey: encode(state.SendChainKey), RecvChainKey: encode(state.RecvChainKey),
		RemoteRatchetPub: encode(state.RemoteRatchetPubkey), LocalRatchetPriv: encode(state.LocalRatchetPrivkey), LocalRatchetPub: encode(state.LocalRatchetPubkey),
		N: state.N, M: state.M, PN: state.PN, OutboundMsgsSinceRatchet: state.OutboundMessagesSinceRatchet,
		Version: state.EffectiveVersion(),
	}
}

func validateDecryptedPayload(h host.Host, senderID peer.ID, plaintext []byte) (MessageEnvelope, error) {
	var env MessageEnvelope
	if len(plaintext) > MaxMessageSize {
		return env, fmt.Errorf("payload too large")
	}
	if err := decodeSingleJSON(plaintext, &env); err != nil {
		return env, err
	}
	if env.ID == "" {
		return env, fmt.Errorf("missing message ID")
	}
	if !safeMessageID(env.ID) {
		return env, fmt.Errorf("invalid message ID")
	}
	switch env.Type {
	case MsgTypeText, MsgTypeFile, MsgTypeGroup, MsgTypeStatus, MsgTypeHandshakeAck, MsgTypeProfileKeyShare, MsgTypeProfileUpdate:
	default:
		return env, fmt.Errorf("unknown message type")
	}
	// PoW anti-spam: user-visible content envelopes must meet the production
	// difficulty floor regardless of what the sender declares. Control/status/
	// profile envelopes have no floor so peers that legitimately send them
	// without mined PoW (legacy senders, SendStatusUpdate, handshake acks)
	// keep working. Mirrors the mailbox (mailbox_client.go) and blockchain
	// (verifyTransactionEvidence) floors of 16, with the same test-mode
	// relaxation. See VerifyPoW: it returns true for PoWDiff <= 0.
	minPoWDiff := 0
	switch env.Type {
	case MsgTypeText, MsgTypeFile, MsgTypeGroup:
		minPoWDiff = 16
		if flag.Lookup("test.v") != nil {
			minPoWDiff = 1
		}
	}
	if env.PoWDiff < minPoWDiff || env.PoWDiff > 256 || !env.VerifyPoW() {
		return env, fmt.Errorf("invalid proof of work")
	}
	if env.Signature != "" {
		pub, err := senderPublicKey(h, senderID)
		if err != nil {
			return env, err
		}
		sig, err := base64.StdEncoding.DecodeString(env.Signature)
		if err != nil {
			return env, err
		}
		valid, err := pub.Verify([]byte(env.Content+env.ID), sig)
		if err != nil || !valid {
			return env, fmt.Errorf("invalid message signature")
		}
	}
	return env, nil
}

func processDecryptedPayload(ctx context.Context, h host.Host, senderID peer.ID, plaintext []byte, msgHash string) bool {
	env, err := validateDecryptedPayload(h, senderID, plaintext)
	if err != nil {
		return false
	}
	return handleIncomingPayload(ctx, h, senderID, env, msgHash)
}

func isCallSignal(content string) bool {
	if strings.HasPrefix(content, "{") && strings.HasSuffix(content, "}") {
		return strings.Contains(content, `"msg_type":"call_signal"`) || strings.Contains(content, `msg_type:call_signal`)
	}
	return false
}

// maxCallSignalAge is how long call signaling stays actionable. The caller
// gives up after 45 seconds, so an older offer must never ring.
const maxCallSignalAge = 90 * time.Second

// expireStaleCallSignal handles signaling that arrived too late, for example
// from a mailbox. Stale offers are returned marked "stale" so the app can log a
// missed call; every other stale signal is dropped (keep=false).
func expireStaleCallSignal(content string, timestampNano int64) (result string, keep bool) {
	if timestampNano <= 0 || GetVirtualTime().Sub(time.Unix(0, timestampNano)) <= maxCallSignalAge {
		return content, true
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(content), &payload); err != nil || payload["action"] != "offer" {
		return "", false
	}
	// The SDP is useless now; keep only what the call log needs.
	marked, err := json.Marshal(map[string]any{
		"msg_type": "call_signal",
		"action":   "offer",
		"isVideo":  payload["isVideo"] == true,
		"stale":    true,
	})
	if err != nil {
		return "", false
	}
	return string(marked), true
}

func pushDecryptionErrorToUI(h host.Host, senderID peer.ID, errStr string) {
	logger.Error().Str("senderID", senderID.String()).Str("error", errStr).Msg("Decryption failed (suppressed from UI, auto-renegotiating if needed)")
}

func handleIncomingPayload(ctx context.Context, h host.Host, senderID peer.ID, env MessageEnvelope, msgHash string) bool {

	switch env.Type {
	case MsgTypeProfileKeyShare:
		logger.Info().Str("peerID", senderID.String()).Msg("Received E2EE profile key share from peer")
		avatarKey := env.Content
		if avatarKey != "" {
			name, cid, _, path, err := corestore.GetPeerProfile(senderID.String())
			if err != nil {
				name = ""
				cid = ""
				path = ""
			}
			// Gate on the publish timestamp: an old key share (delayed mailbox
			// delivery) must not replace the key of a newer avatar version.
			applied, err := corestore.SavePeerProfileUpdate(senderID.String(), name, cid, avatarKey, path, env.Timestamp/int64(time.Second))
			if err != nil {
				return false
			}
			if applied && cid != "" {
				TriggerAvatarDownload(senderID.String(), cid, avatarKey)
			}
		}
		// Notify Dart UI of profile update
		if ProfileUpdateCallback != nil {
			ProfileUpdateCallback(senderID.String())
		}
		return true

	case MsgTypeProfileUpdate:
		logger.Info().Str("peerID", senderID.String()).Msg("Received E2EE profile update from peer")
		var payload struct {
			DisplayName string   `json:"display_name"`
			AvatarCID   string   `json:"avatar_cid"`
			AvatarKey   string   `json:"avatar_key"`
			NostrPub    string   `json:"nostr_pub"`
			DR          int      `json:"dr"`
			Addrs       []string `json:"addrs"`
		}
		if err := json.Unmarshal([]byte(env.Content), &payload); err == nil {
			if corestore.ValidNostrPub(payload.NostrPub) {
				_ = corestore.SaveContactNostrPub(senderID.String(), payload.NostrPub)
			}
			if len(payload.Addrs) > 0 {
				addrs, ts := payload.Addrs, env.Timestamp
				emitReceivedEffect(ctx, func() { noteContactDirectAddrs(h, senderID, addrs, ts) })
			}
			if payload.DR > 0 {
				// Runs after the envelope is durably committed, so the
				// upgrade handshake cannot race this receive.
				version := payload.DR
				emitReceivedEffect(ctx, func() { notePeerRatchetVersion(h, senderID, version) })
			}
			_, _, _, path, _ := corestore.GetPeerProfile(senderID.String())
			// Gate on the publish timestamp so delayed mailbox delivery of an
			// older profile update cannot clobber a newer one.
			applied, err := corestore.SavePeerProfileUpdate(senderID.String(), payload.DisplayName, payload.AvatarCID, payload.AvatarKey, path, env.Timestamp/int64(time.Second))
			if err != nil {
				return false
			}
			if applied && payload.AvatarCID != "" && payload.AvatarKey != "" {
				TriggerAvatarDownload(senderID.String(), payload.AvatarCID, payload.AvatarKey)
			}
		}
		// Notify Dart UI of profile update
		if ProfileUpdateCallback != nil {
			ProfileUpdateCallback(senderID.String())
		}
		return true

	case MsgTypeHandshakeAck:
		// Silent: X3DH bidirectional handshake completed. No UI display.
		// Receiving this ACK means both sides now have a fully operational
		// Double Ratchet session in both directions.
		logger.Info().Str("peerID", senderID.String()).Msg("X3DH handshake ACK received: bidirectional session established")
		// Automatically send profile key share back to the sender
		go func() {
			if !waitForContext(ctx, 100*time.Millisecond) {
				return
			}
			if err := SendProfileKeyShare(ctx, h, senderID); err != nil {
				logger.Warn().Err(err).Str("targetID", senderID.String()).Msg("Failed to auto-send profile key share on ACK receipt")
			}
		}()
		return true

	case MsgTypeStatus:
		logger.Displayf("[Status Report] Peer %s marked your message %s as: %s\n",
			FormatPeerID(senderID.String()), env.RefID, env.Status)
		// Forward to Flutter via StatusCallback
		if StatusCallback != nil {
			StatusCallback(StatusEvent{
				RefID:  env.RefID,
				Status: env.Status,
				Sender: senderID.String(),
			})
		}
		return true

	case MsgTypeText:
		// Check for Group Key Request (GCMD:GREQ:groupID)
		if strings.HasPrefix(env.Content, "GCMD:GREQ:") {
			parts := strings.SplitN(env.Content, ":", 3)
			if len(parts) == 3 {
				groupID := parts[2]
				if !isGroupMember(groupID, senderID.String()) || !isGroupMember(groupID, h.ID().String()) {
					return false
				}
				logger.Info().
					Str("group", groupID).
					Str("requester", FormatPeerID(senderID.String())).
					Msg("[GREQ] Received direct key request, sharing local key")

				localKey, err := corestore.GetGroupLocalKey(groupID)
				if err == nil {
					go shareKeyWithMember(ctx, h, h.Peerstore().PrivKey(h.ID()), groupID, senderID.String(), localKey)
				}
				return true
			}
		}

		// Check for Group Key sharing (GKEY:groupID:base64Key1,base64Key2,...)
		if strings.HasPrefix(env.Content, "GKEY:") {
			parts := strings.SplitN(env.Content, ":", 3)
			if len(parts) == 3 {
				groupID := parts[1]
				if !isGroupMember(groupID, senderID.String()) || !isGroupMember(groupID, h.ID().String()) {
					return false
				}
				keysStr := parts[2]
				keyB64s := strings.Split(keysStr, ",")
				if len(keyB64s) == 0 || len(keyB64s) > 20 {
					return false
				}
				for _, encoded := range keyB64s {
					key, err := base64.StdEncoding.DecodeString(encoded)
					if err != nil || len(key) != 32 {
						return false
					}
				}

				// Payload is ordered oldest→newest; process in order so the
				// NEWEST (last) key becomes the active key while every key
				// is still saved to history.
				savedCount := 0
				for i := 0; i < len(keyB64s); i++ {
					keyBytes, errDec := base64.StdEncoding.DecodeString(keyB64s[i])
					if errDec == nil {
						if err := corestore.SaveGroupSenderKey(groupID, senderID.String(), keyBytes); err != nil {
							return false
						}
						savedCount++
					}
				}

				logger.Info().
					Str("group", groupID).
					Str("peerID", senderID.String()).
					Int("keysCount", savedCount).
					Msg("Received and saved Group Session Key(s) (via Double Ratchet)")
				// Flush any buffered messages that were waiting for this key
				go FlushPendingGroupMessages(groupID, senderID.String())
				return true
			}
		}

		// Check for Group Invitation (GINVITE:<json>)
		if strings.HasPrefix(env.Content, "GINVITE:") {
			inviteStr := strings.TrimPrefix(env.Content, "GINVITE:")
			logger.Debug().Str("inviteStr", inviteStr).Msg("Received GINVITE message, parsing...")
			var invite struct {
				Meta    corestore.GroupMetadata `json:"meta"`
				Members []string                `json:"members"`
				GKey    string                  `json:"gkey"`
			}
			if err := json.Unmarshal([]byte(inviteStr), &invite); err != nil {
				logger.Error().Err(err).Msg("Failed to unmarshal GINVITE JSON")
				return false
			}

			// Verify Creator Signature
			creatorID, errDec := peer.Decode(invite.Meta.CreatorID)
			if errDec != nil || creatorID != senderID || invite.Meta.GroupID == "" || (invite.Meta.GroupType != "SECURE" && invite.Meta.GroupType != "UNSECURE") {
				logger.Error().Err(errDec).Str("creator", invite.Meta.CreatorID).Msg("Failed to decode creator peer ID")
				return false
			}
			pubKey := h.Peerstore().PubKey(creatorID)
			var errExtract error
			if pubKey == nil {
				pubKey, errExtract = creatorID.ExtractPublicKey()
				if errExtract != nil {
					logger.Error().Err(errExtract).Str("creator", invite.Meta.CreatorID).Msg("Failed to extract creator public key")
					return false
				}
			}

			dataToVerify := GroupMetadataSigningData(invite.Meta.GroupID, invite.Meta.GroupAlias, invite.Meta.CreatorID, invite.Meta.GroupType, invite.Meta.CreatedAt)
			sigBytes, _ := base64.StdEncoding.DecodeString(invite.Meta.Signature)
			valid, errVerify := pubKey.Verify(dataToVerify, sigBytes)
			if errVerify != nil {
				logger.Error().Err(errVerify).Msg("Error verifying GINVITE signature")
				return false
			}
			if !valid {
				logger.Error().Str("group", invite.Meta.GroupAlias).Msg("Received GINVITE with INVALID signature!")
				return false
			}
			invited := false
			for _, member := range invite.Members {
				if member == h.ID().String() {
					invited = true
				}
			}
			if !invited {
				return false
			}

			if invite.GKey != "" {
				key, err := base64.StdEncoding.DecodeString(invite.GKey)
				if err != nil || len(key) != 32 {
					return false
				}
			}

			errJoin := JoinGroupProper(ctx, h, h.Peerstore().PrivKey(h.ID()),
				invite.Meta.GroupID, invite.Meta.GroupAlias, invite.Meta.CreatorID, invite.Meta.GroupType, invite.Meta.Signature, invite.Meta.CreatedAt, invite.Members)
			if errJoin != nil {
				logger.Error().Err(errJoin).Str("group", invite.Meta.GroupAlias).Msg("Failed to join group in GINVITE handler")
				return false
			}

			if invite.GKey != "" {
				keyBytes, keyErr := base64.StdEncoding.DecodeString(invite.GKey)
				if keyErr != nil || len(keyBytes) != 32 {
					return false
				}
				if err := corestore.SaveGroupSenderKey(invite.Meta.GroupID, invite.Meta.CreatorID, keyBytes); err != nil {
					return false
				}
				// Flush any buffered messages waiting for the creator's key
				go FlushPendingGroupMessages(invite.Meta.GroupID, invite.Meta.CreatorID)
			}
			return true
		}

		// Check for Group Message prefix (Offline Fan-out)
		if strings.HasPrefix(env.Content, "GRPM:") {
			parts := strings.SplitN(env.Content, ":", 3)
			if len(parts) == 3 {
				return ProcessGroupMessage(parts[1], []byte(parts[2]), msgHash)
			}
		}

		// Chats are ordered by the sender's timestamp; one from the future
		// (wrong clock or forged) would pin the message below newer ones.
		env.Timestamp = clampSenderTimestamp(env.Timestamp, time.Now())

		// Persist to SQLite only for actual user-visible chat messages
		if isCallSignal(env.Content) {
			content, keep := expireStaleCallSignal(env.Content, env.Timestamp)
			if !keep {
				logger.Info().Str("senderID", senderID.String()).Str("msgID", env.ID).Msg("Dropped stale call signaling")
				return true
			}
			env.Content = content
		} else {
			if err := corestore.SaveMessage(senderID.String(), h.ID().String(), env.Content, env.ID, msgHash, "direct", "unread", env.Timestamp); err != nil {
				return false
			}
		}

		logger.Info().Str("senderID", senderID.String()).Str("msgID", env.ID).Msg("Received standard text message successfully")
		TrackMsgRecv() // Track incoming message

		var sentTime time.Time
		if env.Timestamp > 0 {
			sentTime = time.Unix(env.Timestamp/1e9, env.Timestamp%1e9)
		} else {
			sentTime = time.Now()
		}
		ts := sentTime.Local().Format("02/01 15:04:05")

		logger.Displayf("\033[92m[%s] [Message from %s]: %s\033[0m\n", ts, FormatSender(senderID.String()), env.Content)

		emitReceivedEffect(ctx, func() {
			if MessageCallback != nil {
				MessageCallback(MessageEvent{
					Type:      "direct",
					MsgID:     env.ID,
					Timestamp: ts,
					Sender:    senderID.String(),
					Content:   env.Content,
					UnixTime:  env.Timestamp / 1e6,
				})
				// OTOMATIS: Kirim status "delivered" (Centang 2)
				if ctx.Err() == nil {
					go SendStatusUpdate(ctx, h, senderID, env.ID, StatusDelivered)
				}
			} else {
				logger.Info().Msg("Callback is nil for message")
			}
		})
		return true

	case MsgTypeFile:
		// Persist to SQLite
		if err := corestore.SaveMessage(senderID.String(), h.ID().String(), env.Content, env.ID, msgHash, "file", "unread", env.Timestamp); err != nil {
			return false
		}

		parts := strings.Split(env.Content, ":")
		if len(parts) >= 4 {
			var fileSentTime time.Time
			if env.Timestamp > 0 {
				fileSentTime = time.Unix(env.Timestamp/1e9, env.Timestamp%1e9)
			} else {
				fileSentTime = time.Now()
			}
			ts := fileSentTime.Local().Format("02/01 15:04:05")

			logger.Displayf("\033[92m[%s] [FILE from %s]: %s (%s bytes)\033[0m\n", ts, FormatSender(senderID.String()), parts[2], parts[3])
			logger.Displayf("\033[33m>> To download, use: /download %s %s\033[0m\n", parts[0], parts[1])
			emitReceivedEffect(ctx, func() {
				if MessageCallback != nil {
					MessageCallback(MessageEvent{
						Type:      "file",
						Timestamp: ts,
						Sender:    senderID.String(),
						Content:   env.Content,
						UnixTime:  env.Timestamp / 1e6,
					})
				} else {
					logger.Info().Msg("Callback is nil for file")
				}
			})
		}
		return true

	case MsgTypeGroup:
		return ProcessGroupMessage(env.RefID, []byte(env.Content), "")
	default:
		logger.Warn().Str("type", env.Type).Str("msgID", env.ID).Msg("handleIncomingPayload: received message with unknown or unhandled type")
		return true
	}
}

// maxSenderClockSkew is how far ahead of our clock a sender's timestamp may
// be before it is replaced by the receive time.
const maxSenderClockSkew = 5 * time.Minute

// clampSenderTimestamp keeps the sender's timestamp (so mailbox messages
// sort by when they were sent) unless it is missing or in the future.
func clampSenderTimestamp(ts int64, now time.Time) int64 {
	if ts <= 0 || ts > now.Add(maxSenderClockSkew).UnixNano() {
		return now.UnixNano()
	}
	return ts
}

// maxMessageIDLen bounds sender-chosen message IDs. Real IDs are short hex.
const maxMessageIDLen = 128

// safeMessageID rejects sender-chosen IDs that could act as a path component
// (clients build media file names from the message ID) or are oversized.
func safeMessageID(id string) bool {
	if len(id) > maxMessageIDLen || strings.Contains(id, "..") {
		return false
	}
	return !strings.ContainsAny(id, "/\\\x00")
}

// unboundMailboxEnvelopeKey marks a receive context whose envelope came from a
// mailbox without a recipient binding (sent by an older client).
type unboundMailboxEnvelopeKey struct{}
