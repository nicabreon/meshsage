package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Ratchet protocol versions.
//
// Version 1 (legacy) derives every DH ratchet step from the DH output alone,
// never mixes in the previous root key, does not derive the session from the
// X3DH secret, and does not authenticate the message header.
//
// Version 2 follows the Signal Double Ratchet: the root key is chained
// (KDF_RK(rk, dh) with rk as HKDF salt), the first root key comes from the
// X3DH shared secret bound to both peer IDs, and the header is AEAD
// associated data.
const (
	RatchetV1 = 1
	RatchetV2 = 2
)

const (
	v2PayloadPrefix = "v2|"
	v2HeaderAD      = "meshsage-dr-v2|"
	v2RootInfo      = "meshsage-dr-v2-root"
	v2X3DHInfo      = "meshsage-x3dh-v2"
	// X3DHV2AD authenticates the version of a v2 handshake payload, so a
	// handshake cannot be relabelled as v1 (or the reverse) in transit.
	X3DHV2AD = "meshsage-x3dh-v2-payload"
)

// EffectiveVersion treats unset (0) as the legacy protocol.
func (s *SessionState) EffectiveVersion() int {
	if s == nil || s.Version < RatchetV2 {
		return RatchetV1
	}
	return int(s.Version)
}

// kdfRootV2 is KDF_RK: (new root key, chain key) = HKDF(salt=rk, ikm=dh).
func kdfRootV2(rootKey, dhOut []byte) (newRoot, chainKey []byte, err error) {
	if len(rootKey) != 32 || len(dhOut) != 32 {
		return nil, nil, fmt.Errorf("invalid root KDF input")
	}
	out := make([]byte, 64)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dhOut, rootKey, []byte(v2RootInfo)), out); err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

// X3DHRootV2 derives the initial v2 root key from the X3DH shared secret and
// the handshake transcript (both peer IDs, pre-key ID, ephemeral key), so the
// whole session is bound to that handshake and those identities.
func X3DHRootV2(x3dhSecret []byte, transcript ...string) ([]byte, error) {
	if len(x3dhSecret) != 32 {
		return nil, fmt.Errorf("invalid X3DH secret")
	}
	info := v2X3DHInfo + "|" + strings.Join(transcript, "|")
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, x3dhSecret, nil, []byte(info)), out); err != nil {
		return nil, err
	}
	return out, nil
}

// NewV2InitiatorSession creates the initiator's state after X3DH: a fresh
// ratchet key pair and a send chain from KDF_RK(root0, DH(ratchet, preKey)).
func NewV2InitiatorSession(root0, remotePreKeyPub []byte) (*SessionState, error) {
	if err := ValidateX25519PublicKey(remotePreKeyPub); err != nil {
		return nil, err
	}
	priv, pub, err := GenerateEphemeralKeypair()
	if err != nil {
		return nil, err
	}
	dh, err := DeriveSharedSecret(priv, remotePreKeyPub)
	if err != nil {
		return nil, err
	}
	root, send, err := kdfRootV2(root0, dh)
	if err != nil {
		return nil, err
	}
	return &SessionState{
		Version: RatchetV2, RootKey: root, SendChainKey: send,
		RemoteRatchetPubkey: append([]byte(nil), remotePreKeyPub...),
		LocalRatchetPrivkey: priv, LocalRatchetPubkey: pub,
	}, nil
}

// NewV2ResponderSession creates the responder's state: receive chain from
// KDF_RK(root0, DH(preKey, initiatorRatchet)), then a fresh ratchet key pair
// and send chain from KDF_RK(root1, DH(newRatchet, initiatorRatchet)).
func NewV2ResponderSession(root0, localPreKeyPriv, initiatorRatchetPub []byte) (*SessionState, error) {
	if err := ValidateX25519PublicKey(initiatorRatchetPub); err != nil {
		return nil, err
	}
	dhRecv, err := DeriveSharedSecret(localPreKeyPriv, initiatorRatchetPub)
	if err != nil {
		return nil, err
	}
	root1, recv, err := kdfRootV2(root0, dhRecv)
	if err != nil {
		return nil, err
	}
	priv, pub, err := GenerateEphemeralKeypair()
	if err != nil {
		return nil, err
	}
	dhSend, err := DeriveSharedSecret(priv, initiatorRatchetPub)
	if err != nil {
		return nil, err
	}
	root2, send, err := kdfRootV2(root1, dhSend)
	if err != nil {
		return nil, err
	}
	return &SessionState{
		Version: RatchetV2, RootKey: root2, SendChainKey: send, RecvChainKey: recv,
		RemoteRatchetPubkey: append([]byte(nil), initiatorRatchetPub...),
		LocalRatchetPrivkey: priv, LocalRatchetPubkey: pub,
	}, nil
}

// RatchetPayload is a parsed Double Ratchet wire payload.
//
//	v1: pub|PN|N|ciphertext
//	v2: v2|pub|PN|N|ciphertext   (header "v2|pub|PN|N" is AEAD associated data)
type RatchetPayload struct {
	Version    int
	RatchetPub []byte
	PN, N      uint32
	Ciphertext string
	header     string
}

// AD returns the associated data that authenticates this payload's header
// (nil for v1, which has none).
func (p *RatchetPayload) AD() []byte {
	if p.Version < RatchetV2 {
		return nil
	}
	return []byte(v2HeaderAD + p.header)
}

// Decrypt opens the payload with a message key (e.g. a stored skipped key).
func (p *RatchetPayload) Decrypt(msgKey []byte) (string, error) {
	return DecryptMessageAD(msgKey, p.Ciphertext, p.AD())
}

// ParseRatchetPayload validates and splits a ratchet payload of either version.
func ParseRatchetPayload(payload string) (*RatchetPayload, error) {
	p := &RatchetPayload{Version: RatchetV1}
	body := payload
	if strings.HasPrefix(payload, v2PayloadPrefix) {
		p.Version = RatchetV2
		body = strings.TrimPrefix(payload, v2PayloadPrefix)
	}
	parts := strings.SplitN(body, "|", 4)
	if len(parts) != 4 {
		return nil, fmt.Errorf("invalid ratchet message format (expected 4 parts)")
	}
	if len(parts[0]) != base64.StdEncoding.EncodedLen(32) {
		return nil, fmt.Errorf("invalid ratchet public key length")
	}
	pub, err := base64.StdEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid ratchet public key encoding: %w", err)
	}
	if err := ValidateX25519PublicKey(pub); err != nil {
		return nil, err
	}
	pn, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || strconv.FormatUint(pn, 10) != parts[1] {
		return nil, fmt.Errorf("invalid previous ratchet counter")
	}
	n, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || strconv.FormatUint(n, 10) != parts[2] || n == math.MaxUint32 {
		return nil, fmt.Errorf("invalid or exhausted ratchet counter")
	}
	if len(parts[3]) > base64.StdEncoding.EncodedLen(MaxCiphertextSize) {
		return nil, fmt.Errorf("ciphertext exceeds maximum size")
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(parts[3]); err != nil {
		return nil, fmt.Errorf("invalid ciphertext encoding: %w", err)
	}
	p.RatchetPub, p.PN, p.N, p.Ciphertext = pub, uint32(pn), uint32(n), parts[3]
	p.header = v2PayloadPrefix + strings.Join(parts[:3], "|")
	return p, nil
}
