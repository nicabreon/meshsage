package crypto

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math"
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
	Version                      uint8  // Ratchet protocol version; 0 or 1 = legacy, 2 = Signal-style (see ratchet_v2.go)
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

	// Header: RatchetPub|PN|N (v2: "v2|" prefix, authenticated as AD)
	header := fmt.Sprintf("%s|%d|%d", base64.StdEncoding.EncodeToString(s.LocalRatchetPubkey), headerPN, headerN)
	var ad []byte
	if s.EffectiveVersion() >= RatchetV2 {
		header = v2PayloadPrefix + header
		ad = []byte(v2HeaderAD + header)
	}

	// Encrypt using the derived message key
	ciphertext, err := EncryptMessageAD(msgKey, plaintext, ad)
	if err != nil {
		return "", err
	}
	s.SendChainKey = nextChainKey
	s.N++
	if s.OutboundMessagesSinceRatchet < 5 {
		s.OutboundMessagesSinceRatchet++
	}
	return fmt.Sprintf("%s|%s", header, ciphertext), nil
}

// DecryptWithRatchet advances the receive chain and returns the decrypted plaintext.
// It returns (plaintext, skippedKeys, error). skippedKeys is a slice of skipped keys containing their ratchet pub keys.
func (s *SessionState) DecryptWithRatchet(payload string) (string, []SkippedKey, error) {
	if s == nil {
		return "", nil, fmt.Errorf("nil receive ratchet")
	}
	parsed, err := ParseRatchetPayload(payload)
	if err != nil {
		return "", nil, err
	}
	// A session only accepts payloads of its own version: no downgrade of a
	// v2 session to the unauthenticated v1 format, and no v2 header on v1.
	if parsed.Version != s.EffectiveVersion() {
		return "", nil, fmt.Errorf("ratchet version mismatch")
	}
	v2 := parsed.Version >= RatchetV2
	remoteRatchetPub := parsed.RatchetPub
	pn, n := uint64(parsed.PN), uint64(parsed.N)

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
		if v2 {
			next.RootKey, next.RecvChainKey, err = kdfRootV2(next.RootKey, sharedSecret)
			if err != nil {
				return "", nil, err
			}
		} else {
			res, err := HKDFExpand(sharedSecret, "p2p-core-dh-ratchet", 64)
			if err != nil {
				return "", nil, err
			}
			next.RootKey = res[:32]
			next.RecvChainKey = res[32:]
		}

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
		if v2 {
			next.RootKey, next.SendChainKey, err = kdfRootV2(next.RootKey, sharedSecretSend)
			if err != nil {
				return "", nil, err
			}
		} else {
			resSend, err := HKDFExpand(sharedSecretSend, "p2p-core-dh-ratchet", 64)
			if err != nil {
				return "", nil, err
			}
			next.RootKey = resSend[:32]
			next.SendChainKey = resSend[32:]
		}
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

	plaintext, err := parsed.Decrypt(msgKey)
	if err != nil {
		return "", nil, err
	}
	next.OutboundMessagesSinceRatchet = 0
	*s = next
	return plaintext, skippedKeys, nil
}
