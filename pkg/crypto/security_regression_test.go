package crypto

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func ratchetTestPair(t testing.TB) (SessionState, SessionState) {
	t.Helper()
	alicePriv := bytes.Repeat([]byte{1}, 32)
	bobPriv := bytes.Repeat([]byte{2}, 32)
	alicePub, err := DerivePublicKey(alicePriv)
	require.NoError(t, err)
	bobPub, err := DerivePublicKey(bobPriv)
	require.NoError(t, err)
	chain := bytes.Repeat([]byte{3}, 32)
	alice := SessionState{RootKey: chain, SendChainKey: chain, RecvChainKey: chain, LocalRatchetPrivkey: alicePriv, LocalRatchetPubkey: alicePub, RemoteRatchetPubkey: bobPub}
	bob := SessionState{RootKey: chain, SendChainKey: chain, RecvChainKey: chain, LocalRatchetPrivkey: bobPriv, LocalRatchetPubkey: bobPub, RemoteRatchetPubkey: alicePub}
	return alice, bob
}

func TestRatchetOutOfOrderKeysAndReplay(t *testing.T) {
	alice, bob := ratchetTestPair(t)
	wire := make([]string, 5)
	for i := range wire {
		var err error
		wire[i], err = alice.EncryptWithRatchet(fmt.Sprintf("message-%d", i))
		require.NoError(t, err)
	}
	plain, skipped, err := bob.DecryptWithRatchet(wire[4])
	require.NoError(t, err)
	require.Equal(t, "message-4", plain)
	require.Len(t, skipped, 4)
	for i, key := range skipped {
		require.Equal(t, uint32(i), key.Counter)
		require.Equal(t, alice.LocalRatchetPubkey, key.RatchetPub)
		parts := strings.SplitN(wire[i], "|", 4)
		plain, err := DecryptMessage(key.MsgKey, parts[3])
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("message-%d", i), plain)
	}
	before := bob
	_, skipped, err = bob.DecryptWithRatchet(wire[4])
	require.Error(t, err)
	require.Nil(t, skipped)
	require.Equal(t, before, bob)
}

func TestRatchetRejectsMalformedHeadersWithoutAdvancing(t *testing.T) {
	alice, original := ratchetTestPair(t)
	pub := base64.StdEncoding.EncodeToString(alice.LocalRatchetPubkey)
	otherPub, err := DerivePublicKey(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, wire string
	}{
		{"missing-fields", "invalid"},
		{"invalid-base64", strings.Repeat("!", 44) + "|0|0|AA=="},
		{"short-public-key", base64.StdEncoding.EncodeToString([]byte{1}) + "|0|0|AA=="},
		{"zero-public-key", base64.StdEncoding.EncodeToString(make([]byte, 32)) + "|0|0|AA=="},
		{"invalid-previous-counter", pub + "|NaN|0|AA=="},
		{"negative-previous-counter", pub + "|-1|0|AA=="},
		{"overflow-previous-counter", pub + "|4294967296|0|AA=="},
		{"invalid-counter", pub + "|0|NaN|AA=="},
		{"noncanonical-counter", pub + "|0|00|AA=="},
		{"exhausted-counter", pub + "|0|4294967295|AA=="},
		{"skip-limit", pub + "|0|1001|AA=="},
		{"combined-skip-limit", base64.StdEncoding.EncodeToString(otherPub) + "|501|500|AA=="},
		{"invalid-ciphertext", pub + "|0|0|!!!!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bob := original
			_, skipped, err := bob.DecryptWithRatchet(tc.wire)
			require.Error(t, err)
			require.Nil(t, skipped)
			require.Equal(t, original, bob)
		})
	}
}

func TestRatchetAuthenticationAndDHFailurePreserveState(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotate=%v", rotate), func(t *testing.T) {
			alice, bob := ratchetTestPair(t)
			if rotate {
				alice.LocalRatchetPrivkey = bytes.Repeat([]byte{7}, 32)
				var err error
				alice.LocalRatchetPubkey, err = DerivePublicKey(alice.LocalRatchetPrivkey)
				require.NoError(t, err)
				secret, err := DeriveSharedSecret(alice.LocalRatchetPrivkey, bob.LocalRatchetPubkey)
				require.NoError(t, err)
				keys, err := HKDFExpand(secret, "p2p-core-dh-ratchet", 64)
				require.NoError(t, err)
				alice.RootKey, alice.SendChainKey = keys[:32], keys[32:]
			}
			wire, err := alice.EncryptWithRatchet("authenticated")
			require.NoError(t, err)
			parts := strings.SplitN(wire, "|", 4)
			raw, err := base64.StdEncoding.DecodeString(parts[3])
			require.NoError(t, err)
			raw[len(raw)-1] ^= 1
			parts[3] = base64.StdEncoding.EncodeToString(raw)
			before := bob
			_, skipped, err := bob.DecryptWithRatchet(strings.Join(parts, "|"))
			require.Error(t, err)
			require.Nil(t, skipped)
			require.Equal(t, before, bob)
			if rotate {
				invalid := bob
				invalid.LocalRatchetPrivkey = []byte{1}
				beforeInvalid := invalid
				_, _, err := invalid.DecryptWithRatchet(wire)
				require.Error(t, err)
				require.Equal(t, beforeInvalid, invalid)
			}
			plain, _, err := bob.DecryptWithRatchet(wire)
			require.NoError(t, err)
			require.Equal(t, "authenticated", plain)
		})
	}
}

func TestRatchetSendFailurePreservesState(t *testing.T) {
	alice, _ := ratchetTestPair(t)
	before := alice
	_, err := alice.EncryptWithRatchet(strings.Repeat("x", MaxPlaintextSize+1))
	require.Error(t, err)
	require.Equal(t, before, alice)
	alice.N = math.MaxUint32
	before = alice
	_, err = alice.EncryptWithRatchet("message")
	require.Error(t, err)
	require.Equal(t, before, alice)
}

func TestDecryptMessageBoundsAndLegacyCompatibility(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, err := zw.Write(bytes.Repeat([]byte{'x'}, MaxPlaintextSize+1))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"decompression-limit", compressed.Bytes()},
		{"truncated-gzip", compressed.Bytes()[:compressed.Len()-8]},
		{"invalid-gzip-header", []byte{0x1f, 0x8b, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ciphertext, err := EncryptMessageRaw(key, tc.data)
			require.NoError(t, err)
			_, err = DecryptMessage(key, base64.StdEncoding.EncodeToString(ciphertext))
			require.Error(t, err)
		})
	}
	legacy, err := EncryptMessageRaw(key, []byte("legacy uncompressed text"))
	require.NoError(t, err)
	plain, err := DecryptMessage(key, base64.StdEncoding.EncodeToString(legacy))
	require.NoError(t, err)
	require.Equal(t, "legacy uncompressed text", plain)
	for _, ciphertext := range []string{"!", "AA==", strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxCiphertextSize)+1)} {
		_, err := DecryptMessage(key, ciphertext)
		require.Error(t, err)
	}
	_, err = DecryptMessageRaw(key, make([]byte, MaxCiphertextSize+1))
	require.Error(t, err)
	_, err = HKDFExpand(key, "test", -1)
	require.Error(t, err)
	_, _, err = RatchetStep(nil)
	require.Error(t, err)
}

func FuzzRatchetMalformedMessage(f *testing.F) {
	alice, original := ratchetTestPair(f)
	valid, err := alice.EncryptWithRatchet("seed")
	require.NoError(f, err)
	f.Add(valid)
	f.Add(strings.Repeat("A", 44) + "|0|4294967295|AA==")
	f.Add("not-a-ratchet")
	f.Fuzz(func(t *testing.T, wire string) {
		receiver := original
		_, skipped, err := receiver.DecryptWithRatchet(wire)
		if err != nil && (!reflect.DeepEqual(original, receiver) || len(skipped) != 0) {
			t.Fatal("failed receive advanced ratchet or exposed skipped keys")
		}
		if len(skipped) > MaxSkippedKeys {
			t.Fatal("ratchet exceeded skipped-key limit")
		}
	})
}
