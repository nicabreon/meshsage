package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// An epoch is an index of the authenticated handshake transcript, not a new
// authentication mechanism. The existing wire format and cryptography remain
// unchanged. Both participants derive the same index without exposing secrets.
func x3dhEpochID(initiator, recipient peer.ID, keyID, ephemeral, ratchet string) string {
	transcript, _ := json.Marshal([]string{"meshsage-x3dh-epoch-v1", initiator.String(), recipient.String(), keyID, ephemeral, ratchet})
	hash := sha256.Sum256(transcript)
	return hex.EncodeToString(hash[:])
}

func preferIncomingEpoch(current, incoming corestore.StoredSession, localID peer.ID) (bool, error) {
	if current.InitiatorID == "" {
		// A pre-upgrade session has no initiation metadata. Retain its full
		// ratchet in the archive when installing an authenticated new session.
		return true, nil
	}
	if current.InitiatorID != localID.String() && current.InitiatorID != incoming.PeerID {
		return false, fmt.Errorf("stored session initiator does not match either participant")
	}
	if current.InitiatorID != incoming.InitiatorID {
		return incoming.InitiatorID < current.InitiatorID, nil
	}
	// A public, immutable tie-break keeps delayed handshakes from making the
	// peers choose according to arrival order or an untrusted application clock.
	return incoming.EpochID < current.EpochID, nil
}

func decodeStoredRatchet(stored corestore.StoredSession) (*corecrypto.SessionState, error) {
	encoded := []string{stored.RootKey, stored.SendChainKey, stored.RecvChainKey, stored.RemoteRatchetPub, stored.LocalRatchetPriv, stored.LocalRatchetPub}
	keys := make([][]byte, len(encoded))
	for i, value := range encoded {
		key, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || (len(key) != 32 && !((i == 1 || i == 2) && len(key) == 0)) {
			return nil, fmt.Errorf("invalid stored session key %d", i)
		}
		keys[i] = key
	}
	public, err := corecrypto.DerivePublicKey(keys[4])
	if err != nil || !bytes.Equal(public, keys[5]) {
		return nil, fmt.Errorf("stored local ratchet keypair does not match")
	}
	if err := corecrypto.ValidateX25519PublicKey(keys[3]); err != nil {
		return nil, err
	}
	return &corecrypto.SessionState{
		PeerID: stored.PeerID, RemoteIdentityKey: []byte(stored.RemoteIdentityKey),
		RootKey: keys[0], SendChainKey: keys[1], RecvChainKey: keys[2],
		RemoteRatchetPubkey: keys[3], LocalRatchetPrivkey: keys[4], LocalRatchetPubkey: keys[5],
		N: stored.N, M: stored.M, PN: stored.PN, OutboundMessagesSinceRatchet: stored.OutboundMsgsSinceRatchet,
	}, nil
}

func updatedStoredRatchet(stored corestore.StoredSession, ratchet *corecrypto.SessionState) *corestore.StoredSession {
	updated := receivedStoredSession(stored.PeerID, stored.RemoteIdentityKey, ratchet)
	updated.EpochID, updated.InitiatorID, updated.HandshakeTime = stored.EpochID, stored.InitiatorID, stored.HandshakeTime
	return updated
}

func processRatchetEnvelope(ctx context.Context, h host.Host, senderID peer.ID, envelope, envHash string, deliver func(MessageEnvelope) bool) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(envelope, "DR:"))
	if err != nil {
		return false
	}
	payload := string(raw)
	parts := strings.SplitN(payload, "|", 4)
	if len(parts) != 4 {
		return false
	}
	pub, err := base64.StdEncoding.Strict().DecodeString(parts[0])
	if err != nil || corecrypto.ValidateX25519PublicKey(pub) != nil {
		return false
	}
	counter, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || counter == math.MaxUint32 || strconv.FormatUint(counter, 10) != parts[2] {
		return false
	}
	pn, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || strconv.FormatUint(pn, 10) != parts[1] || len(parts[3]) > base64.StdEncoding.EncodedLen(corecrypto.MaxCiphertextSize) {
		return false
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(parts[3]); err != nil {
		return false
	}

	candidates, err := corestore.LoadSessionCandidates(senderID.String())
	if err != nil {
		logger.Error().Err(err).Msg("Cannot load receive session epochs")
		return false
	}
	if len(candidates) == 0 {
		// Old installations can retain an out-of-order key without a complete
		// active ratchet. It still requires successful AEAD authentication.
		candidates = []corestore.StoredSession{{PeerID: senderID.String()}}
	}
	for _, stored := range candidates {
		key, keyErr := corestore.PeekSkippedKeyForEpoch(senderID.String(), stored.EpochID, pub, uint32(counter))
		if keyErr != nil && !errors.Is(keyErr, sql.ErrNoRows) {
			return false
		}
		if keyErr == nil {
			plaintext, decryptErr := corecrypto.DecryptMessage(key, parts[3])
			if decryptErr == nil {
				env, validateErr := validateDecryptedPayload(h, senderID, []byte(plaintext))
				if validateErr != nil {
					return false
				}
				if err := corestore.CommitReceivedEnvelope(corestore.ReceiveCommit{
					EnvelopeHash: envHash, PeerID: senderID.String(), Plaintext: plaintext, SessionEpochID: stored.EpochID,
					ConsumeSkipped: &corestore.ReceivedSkippedKey{RatchetPub: pub, Counter: uint32(counter), Key: key},
				}); err != nil {
					return false
				}
				return deliver(env)
			}
		}
		if stored.RootKey == "" {
			continue
		}
		ratchet, decodeErr := decodeStoredRatchet(stored)
		if decodeErr != nil {
			// A corrupted or truncated archive row must not abort the whole
			// candidate sweep: other archived epochs may still decrypt this
			// message. The old `return false` here let one bad row permanently
			// block delivery of every message the remaining epochs could have
			// decrypted.
			continue
		}
		if len(ratchet.RecvChainKey) == 0 {
			ratchet.RecvChainKey = ratchet.RootKey
		}
		// Each bounded candidate is a detached copy. Failed authentication never
		// changes persisted state, consumes a skipped key, or promotes an epoch.
		plaintext, skipped, decryptErr := ratchet.DecryptWithRatchet(payload)
		if decryptErr != nil {
			continue
		}
		env, validateErr := validateDecryptedPayload(h, senderID, []byte(plaintext))
		if validateErr != nil {
			return false
		}
		keys := make([]corestore.ReceivedSkippedKey, 0, len(skipped))
		for _, key := range skipped {
			keys = append(keys, corestore.ReceivedSkippedKey{RatchetPub: key.RatchetPub, Counter: key.Counter, Key: key.MsgKey})
		}
		if err := corestore.CommitReceivedEnvelope(corestore.ReceiveCommit{
			EnvelopeHash: envHash, PeerID: senderID.String(), Plaintext: plaintext,
			Session: updatedStoredRatchet(stored, ratchet), SessionEpochID: stored.EpochID, SkippedKeys: keys,
		}); err != nil {
			return false
		}
		logger.Info().Msg("Double Ratchet envelope authenticated and committed")
		return deliver(env)
	}
	logger.Warn().Str("peerID", senderID.String()).Msg("DR decryption rejected by all bounded session epochs; retaining state")
	go sendRequestX3DH(ctx, h, senderID)
	return false
}
