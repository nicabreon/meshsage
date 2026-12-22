package crypto

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// v2Pair runs the v2 X3DH setup both ways and returns (initiator, responder).
func v2Pair(t *testing.T) (*SessionState, *SessionState) {
	t.Helper()
	preKeyPriv, preKeyPub, err := GenerateEphemeralKeypair()
	require.NoError(t, err)
	ePriv, ePub, err := GenerateEphemeralKeypair()
	require.NoError(t, err)
	secretA, err := DeriveSharedSecret(ePriv, preKeyPub)
	require.NoError(t, err)
	secretB, err := DeriveSharedSecret(preKeyPriv, ePub)
	require.NoError(t, err)
	rootA, err := X3DHRootV2(secretA, "alice", "bob", "key-1", "epub")
	require.NoError(t, err)
	rootB, err := X3DHRootV2(secretB, "alice", "bob", "key-1", "epub")
	require.NoError(t, err)
	require.Equal(t, rootA, rootB)

	alice, err := NewV2InitiatorSession(rootA, preKeyPub)
	require.NoError(t, err)
	bob, err := NewV2ResponderSession(rootB, preKeyPriv, alice.LocalRatchetPubkey)
	require.NoError(t, err)
	return alice, bob
}

func send(t *testing.T, s *SessionState, msg string) string {
	t.Helper()
	out, err := s.EncryptWithRatchet(msg)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(out, "v2|"))
	return out
}

func recv(t *testing.T, s *SessionState, payload string) string {
	t.Helper()
	pt, _, err := s.DecryptWithRatchet(payload)
	require.NoError(t, err)
	return pt
}

func TestRatchetV2ConversationAcrossManyDHSteps(t *testing.T) {
	alice, bob := v2Pair(t)
	for round := 0; round < 5; round++ {
		for i := 0; i < 3; i++ {
			m := fmt.Sprintf("a%d-%d", round, i)
			require.Equal(t, m, recv(t, bob, send(t, alice, m)))
		}
		m := fmt.Sprintf("b%d", round)
		require.Equal(t, m, recv(t, alice, send(t, bob, m)))
	}
	// Each DH step moves the root key forward.
	before := append([]byte(nil), bob.RootKey...)
	require.Equal(t, "last", recv(t, bob, send(t, alice, "last")))
	require.NotEqual(t, before, bob.RootKey)
}

func TestRatchetV2RootKeyIsChained(t *testing.T) {
	// Same DH outputs but a different starting root (different handshake)
	// must give different chain keys: v1 ignored the root key entirely.
	r1 := bytes.Repeat([]byte{1}, 32)
	r2 := bytes.Repeat([]byte{2}, 32)
	dh := bytes.Repeat([]byte{9}, 32)
	_, c1, err := kdfRootV2(r1, dh)
	require.NoError(t, err)
	_, c2, err := kdfRootV2(r2, dh)
	require.NoError(t, err)
	require.NotEqual(t, c1, c2)

	// The X3DH root is bound to the transcript (peer IDs, key IDs).
	secret := bytes.Repeat([]byte{7}, 32)
	a, _ := X3DHRootV2(secret, "alice", "bob", "k", "e")
	b, _ := X3DHRootV2(secret, "mallory", "bob", "k", "e")
	require.NotEqual(t, a, b)
}

func TestRatchetV2OutOfOrderWithSkippedKeys(t *testing.T) {
	alice, bob := v2Pair(t)
	p0 := send(t, alice, "m0")
	p1 := send(t, alice, "m1")
	p2 := send(t, alice, "m2")

	pt, skipped, err := bob.DecryptWithRatchet(p2)
	require.NoError(t, err)
	require.Equal(t, "m2", pt)
	require.Len(t, skipped, 2)

	for i, p := range []string{p0, p1} {
		parsed, err := ParseRatchetPayload(p)
		require.NoError(t, err)
		var key []byte
		for _, k := range skipped {
			if k.Counter == parsed.N && bytes.Equal(k.RatchetPub, parsed.RatchetPub) {
				key = k.MsgKey
			}
		}
		require.NotNil(t, key)
		got, err := parsed.Decrypt(key)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("m%d", i), got)
	}
}

func TestRatchetV2RejectsTamperedHeader(t *testing.T) {
	alice, bob := v2Pair(t)
	first := send(t, alice, "hello")
	require.Equal(t, "hello", recv(t, bob, first))
	second := send(t, alice, "second")

	// Same ciphertext with a modified PN: the AEAD must reject it.
	parts := strings.SplitN(second, "|", 5)
	parts[2] = "7"
	tampered := strings.Join(parts, "|")
	before := *bob
	_, _, err := bob.DecryptWithRatchet(tampered)
	require.Error(t, err)
	require.Equal(t, before.M, bob.M, "failed decrypt must not change state")
	require.Equal(t, "second", recv(t, bob, second))
}

func TestRatchetVersionMismatchIsRejected(t *testing.T) {
	alice, bob := v2Pair(t)
	payload := send(t, alice, "hi")

	// Stripping the v2 marker (downgrade to the unauthenticated format) fails.
	_, _, err := bob.DecryptWithRatchet(strings.TrimPrefix(payload, "v2|"))
	require.Error(t, err)

	// A v1 session never accepts a v2 payload.
	v1 := *bob
	v1.Version = 0
	_, _, err = v1.DecryptWithRatchet(payload)
	require.Error(t, err)
	require.Equal(t, "hi", recv(t, bob, payload))
}

func TestParseRatchetPayloadAcceptsBothVersions(t *testing.T) {
	_, pub, err := GenerateEphemeralKeypair()
	require.NoError(t, err)
	ct := base64.StdEncoding.EncodeToString([]byte("ciphertext-bytes"))
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	v1, err := ParseRatchetPayload(pubB64 + "|0|3|" + ct)
	require.NoError(t, err)
	require.Equal(t, RatchetV1, v1.Version)
	require.Nil(t, v1.AD())

	v2, err := ParseRatchetPayload("v2|" + pubB64 + "|1|3|" + ct)
	require.NoError(t, err)
	require.Equal(t, RatchetV2, v2.Version)
	require.Equal(t, uint32(1), v2.PN)
	require.Equal(t, "meshsage-dr-v2|v2|"+pubB64+"|1|3", string(v2.AD()))
}
