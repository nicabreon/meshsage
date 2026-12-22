package protocol

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

type timeTrackedDuration struct {
	duration  time.Duration
	updatedAt time.Time
}

var (
	customDialTimeouts   sync.Map // map[string]timeTrackedDuration
	customDialRTTs       sync.Map // map[string]timeTrackedDuration
	x3dhInitiateCooldown sync.Map // map[string]time.Time
)

const x3dhInitiateInterval = 5 * time.Second

// pendingDirectQueue holds envelopes that failed direct delivery due to
// a stale or transitioning connection (e.g. WiFi → mobile data switch).
// They are retried via DrainPendingDirectQueue when the peer reconnects.
type pendingDirectEntry struct {
	envelope   string // finalWireEnvelope ready to transmit
	enqueuedAt time.Time
}

const (
	pendingDirectTTL       = 5 * time.Minute // max age for in-memory fallback when DB is unavailable
	pendingDirectMaxPeer   = 20              // max in-memory fallback entries per peer
	quickDirectDialTimeout = 2500 * time.Millisecond
)

var (
	pendingDirectMu    sync.Mutex
	pendingDirectQueue = make(map[string][]pendingDirectEntry) // peerID → []entry (fallback when DB is nil)
)

// ErrMessageQueued indicates that immediate direct and mailbox delivery could
// not reach any remote node, so the encrypted envelope was safely persisted in
// SQLite pending_outbox for automatic retry on reconnect.
var ErrMessageQueued = errors.New("message queued in local persistent outbox")

// enqueuePendingDirect persists an undelivered encrypted envelope to SQLite
// pending_outbox (surviving app restarts), falling back to an in-memory queue
// only when the database has not been initialized. It returns true if persisted
// in SQLite.
func enqueuePendingDirect(peerID string, envelope string) bool {
	return enqueuePendingDirectWithMsgID(peerID, "", envelope)
}

func enqueuePendingDirectWithMsgID(peerID, msgID, envelope string) bool {
	if peerID == "" || envelope == "" {
		return false
	}
	if corestore.DB() != nil {
		if err := corestore.SaveOutboxEntryWithMsgID(peerID, msgID, envelope, corestore.DefaultOutboxTTL); err == nil {
			return true
		}
	}

	pendingDirectMu.Lock()
	defer pendingDirectMu.Unlock()
	list := pendingDirectQueue[peerID]
	now := time.Now()
	// Prune expired entries
	filtered := list[:0]
	for _, e := range list {
		if now.Sub(e.enqueuedAt) < pendingDirectTTL {
			filtered = append(filtered, e)
		}
	}
	// Cap the queue size
	if len(filtered) >= pendingDirectMaxPeer {
		filtered = filtered[1:]
	}
	filtered = append(filtered, pendingDirectEntry{envelope: envelope, enqueuedAt: now})
	pendingDirectQueue[peerID] = filtered
	return false
}

func init() {
	corestore.OutboxDroppedHook = notifyOutboxDropped
}

// notifyOutboxDropped marks messages whose queued copy expired or was pushed
// out by the outbox cap as failed, so the chat shows them as not sent (with
// the retry action) instead of "queued" forever.
func notifyOutboxDropped(msgIDs []string) {
	changed, err := corestore.MarkQueuedMessagesFailed(msgIDs)
	if err != nil {
		logger.Warn().Err(err).Msg("Outbox: failed to mark dropped messages as failed")
	}
	for _, id := range changed {
		logger.Info().Str("msgID", id).Msg("Outbox: queued message expired undelivered; marked failed")
		if StatusCallback != nil {
			StatusCallback(StatusEvent{RefID: id, Status: StatusFailed})
		}
	}
}

func notifyOutboxDelivered(peerID, msgID string) {
	if msgID == "" {
		return
	}
	if StatusCallback != nil {
		StatusCallback(StatusEvent{
			RefID:  msgID,
			Status: StatusSent,
			Sender: peerID,
		})
	} else {
		_ = corestore.UpdateMessageStatus(msgID, StatusSent)
	}
}

// DrainPendingDirectQueue is called when a peer reconnects.
// It retries all persisted SQLite outbox entries (and any in-memory fallback
// entries) for targetID, deleting each row only after confirmed delivery.
func DrainPendingDirectQueue(ctx context.Context, h host.Host, targetID peer.ID) {
	if h == nil || targetID == "" {
		return
	}
	peerID := targetID.String()

	drainPersistedOutbox(ctx, h, targetID)

	pendingDirectMu.Lock()
	list, ok := pendingDirectQueue[peerID]
	if !ok || len(list) == 0 {
		pendingDirectMu.Unlock()
		return
	}
	now := time.Now()
	toSend := make([]string, 0, len(list))
	for _, e := range list {
		if now.Sub(e.enqueuedAt) < pendingDirectTTL {
			toSend = append(toSend, e.envelope)
		}
	}
	delete(pendingDirectQueue, peerID)
	pendingDirectMu.Unlock()

	if len(toSend) == 0 {
		return
	}

	logger.Info().
		Str("peerID", FormatPeerID(peerID)).
		Int("count", len(toSend)).
		Msg("DrainPendingDirectQueue: retrying in-memory fallback envelopes after reconnect")

	for _, env := range toSend {
		// Small delay between retries to let the new connection stabilise
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
		if err := transmitEnvelopeWithOptions(ctx, h, targetID, env, "", false); err != nil {
			logger.Warn().
				Err(err).
				Str("peerID", FormatPeerID(peerID)).
				Msg("DrainPendingDirectQueue: in-memory fallback retry failed")
		} else {
			logger.Info().
				Str("peerID", FormatPeerID(peerID)).
				Msg("DrainPendingDirectQueue: in-memory envelope re-delivered successfully")
		}
	}
}

// DrainAllPendingOutbox retries persisted SQLite outbox entries across all
// target peers (e.g. after an infrastructure/relay peer becomes reachable so
// offline recipients can receive queued envelopes via mailbox).
func DrainAllPendingOutbox(ctx context.Context, h host.Host) {
	if h == nil || corestore.DB() == nil {
		return
	}
	entries, err := corestore.LoadOutboxEntries("")
	if err != nil || len(entries) == 0 {
		return
	}

	logger.Info().Int("count", len(entries)).Msg("DrainAllPendingOutbox: flushing persisted outbox entries")
	seen := make(map[string]struct{})
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if _, done := seen[entry.PeerID]; done {
			continue
		}
		seen[entry.PeerID] = struct{}{}
		targetID, err := peer.Decode(entry.PeerID)
		if err != nil {
			_ = corestore.DeleteOutboxEntry(entry.ID)
			delete(seen, entry.PeerID)
			continue
		}
		drainPersistedOutbox(ctx, h, targetID)
	}
}

// outboxDrainLocks holds one single-slot semaphore per target peer.
var outboxDrainLocks sync.Map // peerID → chan struct{}

// drainPersistedOutbox retries the SQLite outbox of one peer in FIFO order.
// Drains for the same peer are serialized: several relays usually connect
// within seconds and each triggers a drain, which used to send every queued
// envelope once per relay. Rows are loaded only after the lock is held, so a
// waiting drain sees just what the previous one could not deliver.
func drainPersistedOutbox(ctx context.Context, h host.Host, targetID peer.ID) {
	peerID := targetID.String()
	if corestore.DB() == nil {
		return
	}
	if queued, err := corestore.LoadOutboxEntries(peerID); err != nil || len(queued) == 0 {
		return
	}
	v, _ := outboxDrainLocks.LoadOrStore(peerID, make(chan struct{}, 1))
	lock := v.(chan struct{})
	select {
	case lock <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-lock }()

	entries, err := corestore.LoadOutboxEntries(peerID)
	if err != nil || len(entries) == 0 {
		return
	}
	logger.Info().
		Str("peerID", FormatPeerID(peerID)).
		Int("count", len(entries)).
		Msg("Outbox drain: retrying persisted envelopes")
	for _, entry := range entries {
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
		if err := transmitEnvelopeWithOptions(ctx, h, targetID, entry.Envelope, entry.MsgID, false); err != nil {
			_ = corestore.IncrementOutboxAttempts(entry.ID)
			logger.Warn().
				Err(err).
				Int64("outbox_id", entry.ID).
				Str("peerID", FormatPeerID(peerID)).
				Msg("Outbox drain: retry failed, keeping envelope queued")
			continue
		}
		_ = corestore.DeleteOutboxEntry(entry.ID)
		notifyOutboxDelivered(peerID, entry.MsgID)
		logger.Info().
			Int64("outbox_id", entry.ID).
			Str("msgID", entry.MsgID).
			Str("peerID", FormatPeerID(peerID)).
			Msg("Outbox drain: persisted envelope delivered")
	}
}

func init() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()

			// Clean up x3dhInitiateCooldown (older than 10 seconds, since cooldown limit is 5 seconds)
			x3dhInitiateCooldown.Range(func(key, val interface{}) bool {
				if lastTime, ok := val.(time.Time); ok {
					if now.Sub(lastTime) > 10*time.Second {
						x3dhInitiateCooldown.Delete(key)
					}
				} else {
					x3dhInitiateCooldown.Delete(key)
				}
				return true
			})

			// Clean up customDialTimeouts (older than 1 hour)
			customDialTimeouts.Range(func(key, val interface{}) bool {
				if tracked, ok := val.(timeTrackedDuration); ok {
					if now.Sub(tracked.updatedAt) > 1*time.Hour {
						customDialTimeouts.Delete(key)
					}
				} else {
					customDialTimeouts.Delete(key)
				}
				return true
			})

			// Clean up customDialRTTs (older than 1 hour)
			customDialRTTs.Range(func(key, val interface{}) bool {
				if tracked, ok := val.(timeTrackedDuration); ok {
					if now.Sub(tracked.updatedAt) > 1*time.Hour {
						customDialRTTs.Delete(key)
					}
				} else {
					customDialRTTs.Delete(key)
				}
				return true
			})
		}
	}()
}

// newMessageID returns a random 128-bit hex ID. The old 32-bit ID derived
// from text+time could collide, and receivers drop a colliding message as a
// duplicate without any error. Receivers accept IDs up to maxMessageIDLen,
// so older clients interoperate.
func newMessageID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("message ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func SendMessage(ctx context.Context, h host.Host, priv crypto.PrivKey, target peer.ID, msg string) (string, error) {
	msg = strings.TrimSuffix(msg, "\n")
	virtualTime := GetVirtualTime()
	msgID, err := newMessageID()
	if err != nil {
		return "", err
	}
	dataToSign := []byte(msg + msgID)
	if priv == nil {
		return "", fmt.Errorf("local identity key unavailable")
	}
	sigBytes, err := priv.Sign(dataToSign)
	if err != nil {
		return "", err
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	senderAlias, _ := corestore.FindAliasByPeerID(h.ID().String())

	env := MessageEnvelope{
		ID:        msgID,
		Type:      MsgTypeText,
		Content:   msg,
		Timestamp: virtualTime.UnixNano(),
		Sender:    senderAlias,
		Signature: sigB64,
	}

	// Mine PoW difficulty 16 for spam prevention
	env.MinePoW(16)

	// Simpan pesan ke sent-message buffer per-peer.
	// Jika receiver mengalami masalah sesi dan mengirim REQUEST_X3DH,
	// pesan ini akan di-kirim ulang setelah X3DH baru selesai.
	trackSentMessage(target.String(), env)

	return msgID, sendSecureEnvelope(ctx, h, priv, target, env)
}

// errX3DHCooldown means another X3DH initiation to the same peer started less
// than x3dhInitiateInterval ago (usually still in flight).
var errX3DHCooldown = errors.New("X3DH handshake cooldown active")

// x3dhCooldownMaxWait bounds how long a send waits for a concurrent handshake.
const x3dhCooldownMaxWait = 15 * time.Second

// PrepareSecureEnvelope encrypts jsonPayload for targetID, running X3DH when
// there is no session yet. A second message sent while the first handshake to
// a new contact is still running used to fail at once with a cooldown error;
// it now waits for that handshake (or for the cooldown to expire and retries).
func PrepareSecureEnvelope(ctx context.Context, h host.Host, priv crypto.PrivKey, targetID peer.ID, jsonPayload []byte) (string, error) {
	deadline := time.Now().Add(x3dhCooldownMaxWait)
	for {
		env, err := prepareSecureEnvelopeOnce(ctx, h, priv, targetID, jsonPayload)
		if !errors.Is(err, errX3DHCooldown) || time.Now().After(deadline) {
			return env, err
		}
		if !waitForContext(ctx, 250*time.Millisecond) {
			return "", ctx.Err()
		}
	}
}

func prepareSecureEnvelopeOnce(ctx context.Context, h host.Host, priv crypto.PrivKey, targetID peer.ID, jsonPayload []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if h == nil || targetID == "" || len(jsonPayload) > corecrypto.MaxPlaintextSize {
		return "", fmt.Errorf("invalid secure envelope input")
	}
	startPrep := time.Now()
	defer func() {
		logger.Info().Str("target", targetID.String()).Dur("elapsed", time.Since(startPrep)).Msg("LOG_STEP: PrepareSecureEnvelope completed")
	}()

	// BUG-03: Lock per-peer agar tidak ada race condition pada session state
	sessionMu := getSessionLock(targetID.String())
	sessionMu.Lock()
	if err := ctx.Err(); err != nil {
		sessionMu.Unlock()
		return "", err
	}

	// 1. Cek apakah sudah punya sesi aktif (Session Cache)
	stored, err := corestore.LoadSessionState(targetID.String())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		sessionMu.Unlock()
		return "", err
	}
	forceNew := forceNewSessionFrom(ctx)
	if err == nil && stored.RootKey != "" && !skipSessionReuse(forceNew, stored, targetID) {
		defer sessionMu.Unlock()
		session, err := decodeStoredRatchet(stored)
		if err != nil {
			return "", err
		}
		if len(session.SendChainKey) == 0 {
			session.SendChainKey = session.RootKey
		}
		ciphertext, err := session.EncryptWithRatchet(string(jsonPayload))
		if err != nil {
			return "", err
		}
		finalWireEnvelope := fmt.Sprintf("DR:%s", base64.StdEncoding.EncodeToString([]byte(ciphertext)))
		if len(finalWireEnvelope) > MaxMessageSize {
			return "", fmt.Errorf("secure envelope exceeds maximum size")
		}
		if err := corestore.SaveSessionState(*updatedStoredRatchet(stored, session)); err != nil {
			return "", err
		}
		return finalWireEnvelope, nil
	}

	// 2. Jika tidak ada sesi, lakukan alur X3DH. The per-peer lock must NOT be
	// held across the FetchPreKey relay dials below (up to N×4s per relay):
	// receivers of the same peer starve and mailbox ACKs time out. Release for
	// the network phase; only the session install at the end re-acquires it.
	// The cooldown below already guarantees at most one X3DH initiation per
	// interval, so the unlocked window cannot stampede handshakes.
	now := time.Now()
	if lastVal, ok := x3dhInitiateCooldown.Load(targetID.String()); ok {
		if lastTime, ok := lastVal.(time.Time); ok && now.Sub(lastTime) < x3dhInitiateInterval {
			logger.Debug().Str("target", targetID.String()).Msg("X3DH handshake skipped (cooldown active to prevent spam)")
			sessionMu.Unlock()
			return "", errX3DHCooldown
		}
	}
	x3dhInitiateCooldown.Store(targetID.String(), now)
	sessionMu.Unlock()

	var keyID, pubKeyB64 string
	preKeyFound := false
	candidatePeers := orderedPreKeySources(h, targetID)
	logger.Info().
		Str("target", targetID.String()).
		Int("peers", len(candidatePeers)).
		Msg("No session found. Initiating X3DH Handshake flow")

	for _, relayPeer := range candidatePeers {
		// Optimization: Check if peer supports the pre-key protocol before attempting to dial.
		// For a directly connected target, still allow a direct attempt if Identify has not
		// populated protocols yet so relayless P2P handshakes do not stall.
		protos, err := h.Peerstore().GetProtocols(relayPeer)
		if err != nil {
			continue
		}
		supportsPreKey := false
		for _, proto := range protos {
			if string(proto) == PreKeyProtocolID {
				supportsPreKey = true
				break
			}
		}
		if !supportsPreKey && !(relayPeer == targetID && len(protos) == 0) {
			continue
		}

		logger.Info().Str("target", targetID.String()).Str("relay", relayPeer.String()).Msg("LOG_STEP: X3DH HANDSHAKE: Fetching Pre-Key starting...")
		startFetch := time.Now()
		id, pub, _, err := FetchPreKey(ctx, h, relayPeer, targetID.String())
		logger.Info().Str("target", targetID.String()).Str("relay", relayPeer.String()).Dur("elapsed", time.Since(startFetch)).Err(err).Msg("LOG_STEP: X3DH HANDSHAKE: FetchPreKey finished")
		if err == nil && pub != "" {
			keyID = id
			pubKeyB64 = pub
			preKeyFound = true
			logger.Info().Str("target", targetID.String()).Str("relay", relayPeer.String()).Msg("X3DH SUCCESS: Pre-Key found")
			break
		}
		logger.Debug().
			Err(err).
			Str("target", targetID.String()).
			Str("relay", relayPeer.String()).
			Msg("X3DH: FetchPreKey failed from this peer (not a relay, or no key available)")
	}
	if !preKeyFound && corestore.DB() != nil {
		// Seedless offline fallback: check if we already cached a verified
		// Pre-Key for targetID from an imported signed Contact Card (QR/link).
		if cachedID, cachedPub, cachedSig, errCached := corestore.FetchOnePreKey(targetID.String(), h.ID().String()); errCached == nil && cachedPub != "" {
			if ownerPub, errOwner := cachedPreKeyOwnerPubKey(targetID); errOwner == nil {
				if verifyPreKey(ownerPub, OneTimeKey{KeyID: cachedID, PublicKey: cachedPub, Signature: cachedSig}) == nil {
					keyID = cachedID
					pubKeyB64 = cachedPub
					preKeyFound = true
					logger.Info().Str("target", targetID.String()).Msg("X3DH SUCCESS: Using locally cached verified Pre-Key (from Contact Card)")
				}
			}
		}
	}
	if !preKeyFound {
		logger.Warn().
			Str("target", targetID.String()).
			Int("peers_tried", len(candidatePeers)).
			Msg("X3DH FAILED: no pre-key found for target on any connected peer")
		return "", fmt.Errorf("no pre-key found")
	}

	logger.Debug().Msg("X3DH HANDSHAKE: Generating Ephemeral Keypair & Deriving Shared Secret")
	ePriv, ePub, err := corecrypto.GenerateEphemeralKeypair()
	if err != nil {
		return "", err
	}

	peerPubKeyBytes, err := base64.StdEncoding.Strict().DecodeString(pubKeyB64)
	if err != nil {
		return "", err
	}
	aesKey, err := corecrypto.DeriveSharedSecret(ePriv, peerPubKeyBytes)
	if err != nil {
		return "", err
	}

	ePubB64 := base64.StdEncoding.EncodeToString(ePub)
	version := x3dhRatchetVersion(targetID.String(), keyID)

	var localRatchetPriv, localRatchetPub, initRootKey, initSendChainKey []byte
	if version >= corecrypto.RatchetV2 {
		// v2: the session starts from the X3DH secret, bound to both peers
		// and this handshake, and the root key is chained from then on.
		root0, err := corecrypto.X3DHRootV2(aesKey, h.ID().String(), targetID.String(), keyID, ePubB64)
		if err != nil {
			return "", err
		}
		st, err := corecrypto.NewV2InitiatorSession(root0, peerPubKeyBytes)
		if err != nil {
			return "", err
		}
		localRatchetPriv, localRatchetPub = st.LocalRatchetPrivkey, st.LocalRatchetPubkey
		initRootKey, initSendChainKey = st.RootKey, st.SendChainKey
	} else {
		// Inisialisasi Double Ratchet: Generate ratchet keypair lokal
		localRatchetPriv, localRatchetPub, err = corecrypto.GenerateEphemeralKeypair()
		if err != nil {
			return "", err
		}

		// Lakukan DH Send Step awal menggunakan localRatchetPriv dan pubKeyB64 (Pre-key Bob)
		sharedSecret, err := corecrypto.DeriveSharedSecret(localRatchetPriv, peerPubKeyBytes)
		if err != nil {
			return "", err
		}
		res, err := corecrypto.HKDFExpand(sharedSecret, "p2p-core-dh-ratchet", 64)
		if err != nil {
			return "", err
		}
		initRootKey = res[:32]
		initSendChainKey = res[32:]
	}

	senderRootKeyB64 := base64.StdEncoding.EncodeToString(initRootKey)
	senderSendChainB64 := base64.StdEncoding.EncodeToString(initSendChainKey)
	senderRatchetPrivB64 := base64.StdEncoding.EncodeToString(localRatchetPriv)
	senderRatchetPubB64Out := base64.StdEncoding.EncodeToString(localRatchetPub)

	logger.Info().Str("peerID", FormatPeerID(targetID.String())).Msg("X3DH HANDSHAKE: Saving Initial Session with Ratchet Keys")
	TrackHandshake() // Track X3DH handshake
	// A new handshake has its own skipped-key namespace. Other authenticated
	// epochs remain available for messages that are still in flight.

	// Sertakan localRatchetPub di dalam payload agar receiver bisa init RecvChainKey
	var payloadAD []byte
	if version >= corecrypto.RatchetV2 {
		payloadAD = []byte(corecrypto.X3DHV2AD)
	}
	encryptedBytes, err := corecrypto.EncryptMessageRawAD(aesKey, jsonPayload, payloadAD)
	if err != nil {
		return "", err
	}

	// Re-acquire the per-peer lock for the session install: concurrent session
	// state mutations for this peer must stay serialized.
	sessionMu.Lock()
	defer sessionMu.Unlock()

	// Double-checked install: while the lock was released for the relay dials,
	// an incoming handshake (or another sender) may have established a session
	// for this peer. Re-read the stored session and, if one now exists, encrypt
	// with it instead of silently overwriting the active epoch with our
	// prepared handshake — the receiver never sees our handshake, so no epoch
	// conflict can arise and archive ordering stays consistent.
	storedNow, storedErr := corestore.LoadSessionState(targetID.String())
	if storedErr == nil && storedNow.RootKey != "" && !skipSessionReuse(forceNew, storedNow, targetID) {
		existing, decErr := decodeStoredRatchet(storedNow)
		if decErr == nil {
			if len(existing.SendChainKey) == 0 {
				existing.SendChainKey = existing.RootKey
			}
			if ciphertext, encErr := existing.EncryptWithRatchet(string(jsonPayload)); encErr == nil {
				drEnvelope := fmt.Sprintf("DR:%s", base64.StdEncoding.EncodeToString([]byte(ciphertext)))
				if len(drEnvelope) <= MaxMessageSize {
					if saveErr := corestore.SaveSessionState(*updatedStoredRatchet(storedNow, existing)); saveErr == nil {
						return drEnvelope, nil
					}
				}
			}
		}
		// Any failure above falls through to installing our prepared handshake,
		// which remains correct (the receiver archives/conflicts resolve by
		// epoch preference).
	}

	// Format: X3DH:keyID:ePub:senderRatchetPub:encryptedPayload (v2: X3DH2:)
	prefix := "X3DH"
	if version >= corecrypto.RatchetV2 {
		prefix = x3dhV2Prefix[:len(x3dhV2Prefix)-1]
	}
	finalWireEnvelope := fmt.Sprintf("%s:%s:%s:%s:%s", prefix, keyID, ePubB64, senderRatchetPubB64Out, base64.StdEncoding.EncodeToString(encryptedBytes))
	if len(finalWireEnvelope) > MaxMessageSize {
		return "", fmt.Errorf("secure envelope exceeds maximum size")
	}
	if err := corestore.SaveNewSession(corestore.StoredSession{
		PeerID: targetID.String(), RemoteIdentityKey: pubKeyB64, RootKey: senderRootKeyB64, SendChainKey: senderSendChainB64,
		RemoteRatchetPub: pubKeyB64, LocalRatchetPriv: senderRatchetPrivB64, LocalRatchetPub: senderRatchetPubB64Out,
		EpochID: x3dhEpochID(h.ID(), targetID, keyID, ePubB64, senderRatchetPubB64Out), InitiatorID: h.ID().String(),
		Version: version,
	}); err != nil {
		return "", err
	}
	return finalWireEnvelope, nil
}

// orderedPreKeySources returns connected peers with targetID placed first when
// directly connected, so relayless direct P2P X3DH handshakes fetch directly
// from the recipient before querying relays.
func orderedPreKeySources(h host.Host, targetID peer.ID) []peer.ID {
	if h == nil {
		return nil
	}
	connected := h.Network().Peers()
	ordered := make([]peer.ID, 0, len(connected))
	targetFirst := false
	if targetID != "" && targetID != h.ID() && len(h.Network().ConnsToPeer(targetID)) > 0 {
		ordered = append(ordered, targetID)
		targetFirst = true
	}
	for _, p := range connected {
		if p == h.ID() || (targetFirst && p == targetID) {
			continue
		}
		ordered = append(ordered, p)
	}
	return ordered
}

func sendSecureEnvelope(ctx context.Context, h host.Host, priv crypto.PrivKey, targetID peer.ID, env MessageEnvelope) error {
	jsonPayload, err := json.Marshal(env)
	if err != nil {
		return err
	}
	finalWireEnvelope, err := PrepareSecureEnvelope(ctx, h, priv, targetID, jsonPayload)
	if err != nil {
		return err
	}
	// Call signaling is only meaningful while the caller is waiting. Persisting
	// it in the outbox would ring the callee up to a week after the caller was
	// already told the peer is unreachable, so fail it instead of queueing.
	return transmitEnvelopeWithOptions(ctx, h, targetID, finalWireEnvelope, env.ID, !isCallSignal(env.Content))
}

// getRelayRTT returns the minimum stream dial RTT to any currently connected dedicated relay.
// If no dedicated relay is connected or measured, it returns 0.
func getRelayRTT(h host.Host) time.Duration {
	if h == nil {
		return 0
	}
	var bestRTT time.Duration = 0
	for _, p := range h.Network().Peers() {
		// Verify if peer is a dedicated relay
		protos, err := h.Peerstore().GetProtocols(p)
		if err != nil {
			continue
		}
		isDedicated := false
		for _, proto := range protos {
			if string(proto) == "/p2p-core/infra/dedicated/1.1.0" {
				isDedicated = true
				break
			}
		}
		if isDedicated {
			if val, ok := customDialRTTs.Load(p.String()); ok {
				if tracked, ok := val.(timeTrackedDuration); ok {
					rtt := tracked.duration
					if bestRTT == 0 || rtt < bestRTT {
						bestRTT = rtt
					}
				}
			}
		}
	}
	return bestRTT
}

// MeasureAndRecordDialTimeout measures stream creation latency to a newly connected peer
// and saves a custom adaptive dial timeout for it.
func MeasureAndRecordDialTimeout(ctx context.Context, h host.Host, target peer.ID) {
	go func() {
		// Wait a moment for connection handshakes (QUIC/TCP, security, muxer) to settle down.
		time.Sleep(1 * time.Second)

		logger.Info().Str("target", target.String()).Msg("LOG_STEP: MeasureAndRecordDialTimeout: Initiating test stream to measure latency...")
		start := time.Now()
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		s, err := openMeshsageStream(dialCtx, h, target, "/ipfs/ping/1.0.0")
		cancel()

		if err == nil {
			elapsed := time.Since(start)
			s.Close()

			now := time.Now()
			customDialRTTs.Store(target.String(), timeTrackedDuration{duration: elapsed, updatedAt: now})

			// Calculate adaptive timeout: 3 * elapsed + 1 second buffer (longer buffer to handle spikes or relay routes)
			timeout := 3*elapsed + 1*time.Second
			if timeout < 500*time.Millisecond {
				timeout = 500 * time.Millisecond
			}
			maxAllowedTimeout := 5 * time.Second
			isTargetRelayed := false
			for _, addr := range h.Peerstore().Addrs(target) {
				if strings.Contains(addr.String(), "/p2p-circuit") {
					isTargetRelayed = true
					break
				}
			}
			if isTargetRelayed {
				maxAllowedTimeout = 15 * time.Second
			}
			if timeout > maxAllowedTimeout {
				timeout = maxAllowedTimeout
			}

			customDialTimeouts.Store(target.String(), timeTrackedDuration{duration: timeout, updatedAt: now})
			logger.Info().
				Str("target", target.String()).
				Dur("stream_dial_rtt", elapsed).
				Dur("dial_timeout", timeout).
				Msg("LOG_STEP: MeasureAndRecordDialTimeout: Successfully measured stream creation time and saved custom dial timeout")
		} else {
			logger.Warn().
				Str("target", target.String()).
				Err(err).
				Msg("LOG_STEP: MeasureAndRecordDialTimeout: Failed to open test stream to measure latency")
		}
	}()
}

func getPeerDialTimeout(ctx context.Context, h host.Host, target peer.ID) time.Duration {
	// Establish maximum timeout limit. Hard cap is 5 seconds for direct, 15 seconds for relayed.
	maxLimit := 5 * time.Second

	// Check if target is connected/configured via relay
	isRelayed := false
	conns := h.Network().ConnsToPeer(target)
	for _, conn := range conns {
		if strings.Contains(conn.RemoteMultiaddr().String(), "/p2p-circuit") {
			isRelayed = true
			break
		}
	}
	if !isRelayed {
		for _, addr := range h.Peerstore().Addrs(target) {
			if strings.Contains(addr.String(), "/p2p-circuit") {
				isRelayed = true
				break
			}
		}
	}

	if isRelayed {
		maxLimit = 15 * time.Second
	} else {
		// If we are connected to a dedicated relay, scale maxLimit dynamically based on the relay's RTT.
		// Since relay routing takes at least 1 relay RTT (plus stream negotiation/handshakes),
		// we scale the limit to 3 * relayRTT + 1 second.
		if relayRTT := getRelayRTT(h); relayRTT > 0 {
			adaptiveLimit := 3*relayRTT + 1*time.Second
			if adaptiveLimit > maxLimit {
				maxLimit = adaptiveLimit
			}
		}
	}

	// First, check if we have a measured custom dial timeout
	if val, ok := customDialTimeouts.Load(target.String()); ok {
		if tracked, ok := val.(timeTrackedDuration); ok {
			timeout := tracked.duration
			if timeout > maxLimit {
				timeout = maxLimit
			}
			logger.Debug().
				Str("target", target.String()).
				Dur("dial_timeout", timeout).
				Dur("max_limit", maxLimit).
				Msg("LOG_STEP: getPeerDialTimeout: Using custom recorded dial timeout (capped by limit)")
			return timeout
		}
	}

	// Retrieve EWMA latency from Peerstore
	ewma := h.Peerstore().LatencyEWMA(target)
	if ewma > 0 {
		// Calculate adaptive timeout: 4x RTT + 500ms safety buffer
		timeout := 4*ewma + 500*time.Millisecond
		// Bound it between 300ms and maxLimit
		if timeout < 300*time.Millisecond {
			timeout = 300 * time.Millisecond
		}
		if timeout > maxLimit {
			timeout = maxLimit
		}
		logger.Debug().
			Str("target", target.String()).
			Dur("ewma_rtt", ewma).
			Dur("calculated_timeout", timeout).
			Dur("max_limit", maxLimit).
			Msg("LOG_STEP: getPeerDialTimeout: Calculated timeout using stored EWMA latency")
		return timeout
	}

	// Fallback to active ping measurement if no EWMA latency is stored
	logger.Debug().Str("target", target.String()).Msg("LOG_STEP: getPeerDialTimeout: No EWMA latency stored, performing active ping...")
	pingCtx, pingCancel := context.WithTimeout(ctx, 1*time.Second)
	defer pingCancel()
	pings := ping.Ping(pingCtx, h, target)
	select {
	case res, ok := <-pings:
		if ok && res.Error == nil && res.RTT > 0 {
			timeout := 4*res.RTT + 500*time.Millisecond
			if timeout < 300*time.Millisecond {
				timeout = 300 * time.Millisecond
			}
			if timeout > maxLimit {
				timeout = maxLimit
			}
			logger.Debug().
				Str("target", target.String()).
				Dur("ping_rtt", res.RTT).
				Dur("calculated_timeout", timeout).
				Dur("max_limit", maxLimit).
				Msg("LOG_STEP: getPeerDialTimeout: Calculated timeout using active ping")
			return timeout
		}
	case <-pingCtx.Done():
	}

	// Default fallback timeout
	fallback := 3 * time.Second
	if fallback > maxLimit {
		fallback = maxLimit
	}
	logger.Debug().Str("target", target.String()).Dur("fallback", fallback).Msg("LOG_STEP: getPeerDialTimeout: Active ping failed or timed out, falling back to default")
	return fallback
}

func transmitEnvelope(ctx context.Context, h host.Host, target peer.ID, finalWireEnvelope string) error {
	return transmitEnvelopeWithOptions(ctx, h, target, finalWireEnvelope, "", true)
}

func transmitEnvelopeWithOptions(ctx context.Context, h host.Host, target peer.ID, finalWireEnvelope string, msgID string, enqueueOnFailure bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || target == "" || len(finalWireEnvelope) == 0 || len(finalWireEnvelope) > MaxMessageSize {
		return fmt.Errorf("invalid envelope or maximum message size exceeded")
	}
	startTransmit := time.Now()
	defer func() {
		logger.Info().Str("target", target.String()).Dur("elapsed", time.Since(startTransmit)).Msg("LOG_STEP: transmitEnvelope completed")
	}()

	if target == h.ID() {
		logger.Info().Msg("transmitEnvelope: Self-message detected, processing locally without network dial")
		if !ProcessSecureEnvelope(ctx, h, h.ID(), finalWireEnvelope, "") {
			return fmt.Errorf("local envelope processing failed")
		}
		return nil
	}

	// Cek apakah ada koneksi aktif ke peer tersebut (direct maupun via relay).
	// Jika belum terhubung namun Peerstore menyimpan alamat cache, lakukan quick
	// direct dial singkat sebelum fallback ke offline mailbox.
	isConnected := len(h.Network().ConnsToPeer(target)) > 0
	if !isConnected {
		cachedAddrs := h.Peerstore().Addrs(target)
		if len(cachedAddrs) > 0 {
			quickCtx, cancelQuick := context.WithTimeout(ctx, quickDirectDialTimeout)
			dialErr := h.Connect(quickCtx, peer.AddrInfo{ID: target, Addrs: cachedAddrs})
			cancelQuick()
			if dialErr == nil && len(h.Network().ConnsToPeer(target)) > 0 {
				isConnected = true
				logger.Info().Str("target", target.String()).Msg("transmitEnvelope: Quick direct dial succeeded via cached Peerstore addresses")
			} else {
				logger.Debug().Err(dialErr).Str("target", target.String()).Msg("transmitEnvelope: Quick direct dial failed, falling back to mailbox")
			}
		}
	}

	// FIX: Network switch — save the original (pre-signature-wrap) envelope
	// so we can retry direct delivery if the send fails on a stale connection
	// or if no offline mailbox relay is reachable.
	originalEnvelope := finalWireEnvelope
	directSendFailed := false

	var s network.Stream
	var err error

	if isConnected {
		logger.Info().Str("target", target.String()).Msg("LOG_STEP: transmitEnvelope: Active connection found, attempting direct stream dial...")
		dialTimeout := getPeerDialTimeout(ctx, h, target)
		logger.Info().Str("target", target.String()).Dur("timeout", dialTimeout).Msg("LOG_STEP: transmitEnvelope: Using calculated dial timeout")

		startDial := time.Now()
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		s, err = openMeshsageStream(dialCtx, h, target, MessagingProtocolID)
		cancel()
		logger.Info().Str("target", target.String()).Dur("elapsed", time.Since(startDial)).Err(err).Msg("LOG_STEP: transmitEnvelope: NewStream dial finished")

		if err == nil {
			logger.Debug().Str("target", target.String()).Msg("transmitEnvelope: Direct stream succeeded, writing envelope")
			s.SetWriteDeadline(time.Now().Add(1 * time.Second))
			startWrite := time.Now()
			errWrite := binary.Write(s, binary.LittleEndian, uint32(len(finalWireEnvelope)))
			if errWrite == nil {
				_, errWrite = io.Copy(s, strings.NewReader(finalWireEnvelope))
			}
			logger.Info().Str("target", target.String()).Dur("elapsed", time.Since(startWrite)).Err(errWrite).Msg("LOG_STEP: transmitEnvelope: stream Write finished")

			if errWrite == nil {
				// Read ACK
				respReader := bufio.NewReader(s)
				s.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				startAck := time.Now()
				resp, errRead := readBoundedLine(respReader, 4096)
				logger.Info().Str("target", target.String()).Dur("elapsed", time.Since(startAck)).Err(errRead).Msg("LOG_STEP: transmitEnvelope: stream Read ACK finished")
				if errRead != nil || strings.TrimSpace(resp) != "OK" {
					errWrite = fmt.Errorf("did not receive ACK from target: %v", errRead)
				}
			}
			s.Close()
			if errWrite == nil {
				// Track outgoing bytes (4-byte length prefix + envelope payload)
				AddBytesSent(4 + len(finalWireEnvelope))

				// Determine connection type for routing logs
				routeType := "DIRECT (QUIC/UDP)"
				connType := "direct_quic"
				relayVia := ""
				conns := h.Network().ConnsToPeer(target)
				if len(conns) > 0 {
					addrStr := conns[0].RemoteMultiaddr().String()
					if strings.Contains(addrStr, "p2p-circuit") {
						routeType = "RELAYED (Circuit)"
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
					} else if strings.Contains(addrStr, "webrtc-direct") {
						routeType = "DIRECT (WebRTC)"
						connType = "direct_webrtc"
					}
				}
				UpdatePeerActivity(target.String(), connType, relayVia)

				logger.Info().
					Str("peerID", target.String()).
					Str("route", routeType).
					Msg(">>> MESSAGE DELIVERED ONLINE")

				return nil
			}
			logger.Warn().Err(errWrite).Str("target", target.String()).Msg("transmitEnvelope: Direct write failed, falling back to mailbox")
			err = errWrite
			directSendFailed = true
		} else {
			logger.Warn().Err(err).Str("target", target.String()).Msg("transmitEnvelope: Dial stream failed, falling back to mailbox")
			directSendFailed = true
		}
	} else {
		logger.Info().Str("target", target.String()).Msg("transmitEnvelope: No active connection found, skipping dial and sending via offline mailbox")
	}

	// FIX: Network switch — if a connected peer's direct send failed (stale QUIC
	// connection during WiFi→mobile transition), persist the original envelope
	// before attempting mailbox upload so it can still be retried on reconnect.
	enqueued := false
	persistedOutbox := false
	if enqueueOnFailure && isConnected && directSendFailed {
		persistedOutbox = enqueuePendingDirectWithMsgID(target.String(), msgID, originalEnvelope)
		enqueued = true
		logger.Info().
			Str("peerID", FormatPeerID(target.String())).
			Msg("transmitEnvelope: Stale-connection failure — envelope queued in persistent outbox for reconnect retry")
	}

	// Wrap envelope with standard signature for spam-proof mailbox storage
	priv := h.Peerstore().PrivKey(h.ID())
	if priv == nil {
		return fmt.Errorf("local identity key unavailable for mailbox signing")
	}
	sigWrapped, errSig := WrapEnvelopeForRecipient(priv, finalWireEnvelope, target)
	if errSig != nil {
		return fmt.Errorf("failed to sign mailbox envelope: %w", errSig)
	}
	finalWireEnvelope = sigWrapped
	if len(finalWireEnvelope) > MaxMessageSize {
		return fmt.Errorf("signed envelope exceeds maximum message size")
	}

	encodedEnvelope := base64.StdEncoding.EncodeToString([]byte(finalWireEnvelope))
	// Pass the actual marshalled public key (not the peer ID string) so the
	// receiver can correctly reconstruct the sender peer ID when fetching from mailbox.
	pub := h.Peerstore().PubKey(h.ID())
	if pub == nil {
		return fmt.Errorf("local identity public key unavailable")
	}
	pubKeyBytes, errMarshal := crypto.MarshalPublicKey(pub)
	if errMarshal != nil {
		return fmt.Errorf("failed to marshal sender identity: %w", errMarshal)
	}
	senderPubkeyB64 := base64.StdEncoding.EncodeToString(pubKeyBytes)

	logger.Info().
		Str("peerID", target.String()).
		Msg(">>> TARGET OFFLINE/UNREACHABLE: Storing message in offline mailbox")

	// Return the actual storage outcome so callers do not mark a message sent
	// while a background upload fails. If no relay is reachable, persist the
	// envelope in SQLite outbox and wrap with ErrMessageQueued so callers can
	// display a queued/pending state until automatic drain emits StatusSent.
	mailboxCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := StoreOfflineMessage(mailboxCtx, h, target, senderPubkeyB64, encodedEnvelope); err != nil {
		if enqueueOnFailure && !enqueued {
			persistedOutbox = enqueuePendingDirectWithMsgID(target.String(), msgID, originalEnvelope)
			logger.Info().
				Str("peerID", FormatPeerID(target.String())).
				Str("msgID", msgID).
				Msg("transmitEnvelope: Offline mailbox unavailable — envelope persisted to local SQLite outbox")
		}
		if persistedOutbox {
			KickNostrFallback()
			return fmt.Errorf("%w: %v", ErrMessageQueued, err)
		}
		return err
	}
	logger.Info().Str("peerID", target.String()).Msg(">>> OFFLINE MAILBOX UPLOAD SUCCESSFUL")
	return nil
}

func resolveTargetPeerID(ctx context.Context, h host.Host, targetStr string) (peer.ID, error) {
	// First, if it doesn't look like an alias (doesn't start with @), try to decode it directly
	if !strings.HasPrefix(targetStr, "@") {
		if targetID, err := peer.Decode(targetStr); err == nil {
			return targetID, nil
		}
	}

	// Otherwise, treat it as an alias (prepend @ if missing)
	aliasToResolve := targetStr
	if !strings.HasPrefix(aliasToResolve, "@") {
		aliasToResolve = "@" + aliasToResolve
	}

	// Exclude group aliases
	if _, errMeta := corestore.LoadGroupMetadata(aliasToResolve); errMeta == nil {
		return "", fmt.Errorf("'%s' is a group alias, cannot send private messages to it", aliasToResolve)
	}
	if meta, errGroup := ResolveGroupMetadata(ctx, h, aliasToResolve); errGroup == nil && meta.GroupID != "" {
		return "", fmt.Errorf("'%s' is a group alias, cannot send private messages to it", aliasToResolve)
	}

	resolved, err := ResolveAlias(ctx, h, aliasToResolve)
	if err != nil {
		return "", fmt.Errorf("failed to resolve alias %s: %w", aliasToResolve, err)
	}

	return peer.Decode(resolved)
}
