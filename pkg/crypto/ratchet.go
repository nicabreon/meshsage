package crypto

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// MaxSkippedKeys bounds the total work and memory required by one receive.
// Messages farther ahead must establish a fresh session rather than allocate
// attacker-selected numbers of out-of-order keys.
const MaxSkippedKeys = 1000

// SessionState represents the current state of a Double Ratchet session with a peer.
type SessionState struct {
	PeerID                       string
	RemoteIdentityKey            []byte
	RootKey                      []byte
	SendChainKey                 []byte
	RecvChainKey                 []byte
	RemoteRatchetPubkey          []byte
	LocalRatchetPrivkey          []byte
	LocalRatchetPubkey           []byte
	N                            uint32 // Message counter for current send chain
	M                            uint32 // Message counter for current receive chain
	PN                           uint32 // Number of messages in previous send chain
	OutboundMessagesSinceRatchet uint32 // Counter for proactive ratchet rotation
}

// SkippedKey stores an out-of-order message key and its associated Ratchet Public Key.
type SkippedKey struct {
	RatchetPub []byte
	Counter    uint32
	MsgKey     []byte
}

// EncryptWithRatchet advances the send chain and returns an encrypted message.
// In a full implementation, this would also include the current Ratchet Public Key in the header.
func (s *SessionState) EncryptWithRatchet(plaintext string) (string, error) {
	if s == nil || s.N == math.MaxUint32 {
		return "", fmt.Errorf("invalid or exhausted send ratchet")
	}
	if err := ValidateX25519PublicKey(s.LocalRatchetPubkey); err != nil {
		return "", err
	}
	msgKey, nextChainKey, err := RatchetStep(s.SendChainKey)
	if err != nil {
		return "", err
	}

	headerN := s.N
	headerPN := s.PN

	// Encrypt using the derived message key
	ciphertext, err := EncryptMessage(msgKey, plaintext)
	if err != nil {
		return "", err
	}
	s.SendChainKey = nextChainKey
	s.N++
	if s.OutboundMessagesSinceRatchet < 5 {
		s.OutboundMessagesSinceRatchet++
	}

	// Header: RatchetPub|PN|N
	header := fmt.Sprintf("%s|%d|%d", base64.StdEncoding.EncodeToString(s.LocalRatchetPubkey), headerPN, headerN)
	return fmt.Sprintf("%s|%s", header, ciphertext), nil
}

// DecryptWithRatchet advances the receive chain and returns the decrypted plaintext.
// It returns (plaintext, skippedKeys, error). skippedKeys is a slice of skipped keys containing their ratchet pub keys.
func (s *SessionState) DecryptWithRatchet(payload string) (string, []SkippedKey, error) {
	if s == nil {
		return "", nil, fmt.Errorf("nil receive ratchet")
	}
	parts := strings.SplitN(payload, "|", 4)
	if len(parts) != 4 {
		return "", nil, fmt.Errorf("invalid ratchet message format (expected 4 parts)")
	}

	if len(parts[0]) != base64.StdEncoding.EncodedLen(32) {
		return "", nil, fmt.Errorf("invalid ratchet public key length")
	}
	remoteRatchetPub, err := base64.StdEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return "", nil, fmt.Errorf("invalid ratchet public key encoding: %w", err)
	}
	if err := ValidateX25519PublicKey(remoteRatchetPub); err != nil {
		return "", nil, err
	}
	pn, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || strconv.FormatUint(pn, 10) != parts[1] {
		return "", nil, fmt.Errorf("invalid previous ratchet counter")
	}
	n, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || strconv.FormatUint(n, 10) != parts[2] || n == math.MaxUint32 {
		return "", nil, fmt.Errorf("invalid or exhausted ratchet counter")
	}
	ciphertext := parts[3]

	newRatchet := !bytes.Equal(remoteRatchetPub, s.RemoteRatchetPubkey)
	var gap uint64
	if newRatchet {
		if pn < uint64(s.M) {
			return "", nil, fmt.Errorf("previous ratchet counter predates receive state")
		}
		gap = pn - uint64(s.M) + n
	} else {
		if n < uint64(s.M) {
			return "", nil, fmt.Errorf("message counter already received")
		}
		gap = n - uint64(s.M)
	}
	if gap > MaxSkippedKeys {
		return "", nil, fmt.Errorf("ratchet skip limit exceeded")
	}

	// All derivations use a candidate state. Authentication and decompression
	// must succeed before any receive/send chain or counter is committed.
	next := *s
	var skippedKeys []SkippedKey
	if gap > 0 {
		skippedKeys = make([]SkippedKey, 0, int(gap))
	}
	skipUntil := func(until uint32) error {
		for next.M < until {
			msgKey, nextChainKey, err := RatchetStep(next.RecvChainKey)
			if err != nil {
				return err
			}
			skippedKeys = append(skippedKeys, SkippedKey{
				RatchetPub: next.RemoteRatchetPubkey,
				Counter:    next.M,
				MsgKey:     msgKey,
			})
			next.RecvChainKey = nextChainKey
			next.M++
		}
		return nil
	}

	// 1. Handle DH Ratchet
	if newRatchet {
		// 1.1 Skip remaining keys in current receive chain
		if err := skipUntil(uint32(pn)); err != nil {
			return "", nil, err
		}

		// 1.2 Advance DH Ratchet
		next.RemoteRatchetPubkey = remoteRatchetPub
		next.PN = next.N
		next.N = 0
		next.M = 0

		sharedSecret, err := DeriveSharedSecret(next.LocalRatchetPrivkey, next.RemoteRatchetPubkey)
		if err != nil {
			return "", nil, err
		}
		res, err := HKDFExpand(sharedSecret, "p2p-core-dh-ratchet", 64)
		if err != nil {
			return "", nil, err
		}
		next.RootKey = res[:32]
		next.RecvChainKey = res[32:]

		newPriv, newPub, err := GenerateEphemeralKeypair()
		if err != nil {
			return "", nil, err
		}
		next.LocalRatchetPrivkey = newPriv
		next.LocalRatchetPubkey = newPub

		// Send DH step
		sharedSecretSend, err := DeriveSharedSecret(next.LocalRatchetPrivkey, next.RemoteRatchetPubkey)
		if err != nil {
			return "", nil, err
		}
		resSend, err := HKDFExpand(sharedSecretSend, "p2p-core-dh-ratchet", 64)
		if err != nil {
			return "", nil, err
		}
		next.RootKey = resSend[:32]
		next.SendChainKey = resSend[32:]
	}

	// 2. Skip keys in current symmetric ratchet if n > s.M
	if err := skipUntil(uint32(n)); err != nil {
		return "", nil, err
	}

	// 3. Current message key
	msgKey, nextChainKey, err := RatchetStep(next.RecvChainKey)
	if err != nil {
		return "", nil, err
	}
	next.RecvChainKey = nextChainKey
	next.M++

	plaintext, err := DecryptMessage(msgKey, ciphertext)
	if err != nil {
		return "", nil, err
	}
	next.OutboundMessagesSinceRatchet = 0
	*s = next
	return plaintext, skippedKeys, nil
}
