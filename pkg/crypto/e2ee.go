package crypto

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	// Bound authenticated plaintext too: a small gzip ciphertext can otherwise
	// expand to an arbitrarily large message after successful authentication.
	MaxPlaintextSize  = 1024 * 1024
	MaxCiphertextSize = MaxPlaintextSize + 64*1024
)

// ValidateX25519PublicKey rejects malformed and low-order public keys before
// callers accept them as signed prekeys or ratchet headers.
func ValidateX25519PublicKey(publicKey []byte) error {
	var scalar [32]byte
	scalar[0] = 1
	if _, err := curve25519.X25519(scalar[:], publicKey); err != nil {
		return fmt.Errorf("invalid X25519 public key: %w", err)
	}
	return nil
}

// GenerateEphemeralKeypair creates a new X25519 keypair for a session.
func GenerateEphemeralKeypair() (privateKey []byte, publicKey []byte, err error) {
	privateKey = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, privateKey); err != nil {
		return nil, nil, err
	}
	publicKey, err = curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	return privateKey, publicKey, nil
}

// DerivePublicKey computes the X25519 public key from a given private key.
func DerivePublicKey(privateKey []byte) ([]byte, error) {
	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("failed to derive public key: %w", err)
	}
	return publicKey, nil
}

// DeriveSharedSecret computes the X25519 shared secret and derives a 32-byte AES key using HKDF.
func DeriveSharedSecret(privateKey []byte, peerPublicKey []byte) ([]byte, error) {
	sharedSecret, err := curve25519.X25519(privateKey, peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute shared secret: %w", err)
	}

	// Use HKDF to expand the shared secret into a robust 32-byte AES key
	hkdfReader := hkdf.New(sha256.New, sharedSecret, nil, []byte("p2p-core-e2ee-v1"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive AES key: %w", err)
	}

	return aesKey, nil
}

// EncryptMessage encrypts a plaintext string using AES-GCM and a 32-byte key.
func EncryptMessage(key []byte, plaintext string) (string, error) {
	return EncryptMessageAD(key, plaintext, nil)
}

// EncryptMessageAD is EncryptMessage with associated data that is
// authenticated but not encrypted (e.g. a ratchet header).
func EncryptMessageAD(key []byte, plaintext string, ad []byte) (string, error) {
	if len(plaintext) > MaxPlaintextSize {
		return "", fmt.Errorf("plaintext exceeds maximum size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, aesGCM.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	// 1. Compress the plaintext using gzip
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(plaintext)); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	compressedPlaintext := b.Bytes()

	// 2. Encrypt
	ciphertext := aesGCM.Seal(nonce, nonce, compressedPlaintext, ad)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptMessage decrypts a base64 encoded string using AES-GCM and a 32-byte key.
func DecryptMessage(key []byte, b64Ciphertext string) (string, error) {
	return DecryptMessageAD(key, b64Ciphertext, nil)
}

// DecryptMessageAD is DecryptMessage for ciphertexts sealed with associated
// data; a different ad fails authentication.
func DecryptMessageAD(key []byte, b64Ciphertext string, ad []byte) (string, error) {
	if len(b64Ciphertext) > base64.StdEncoding.EncodedLen(MaxCiphertextSize) {
		return "", fmt.Errorf("ciphertext exceeds maximum size")
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(b64Ciphertext)
	if err != nil {
		return "", fmt.Errorf("invalid base64: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize+aesGCM.Overhead() {
		return "", errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	// 1. Decrypt
	compressedPlaintext, err := aesGCM.Open(nil, nonce, ciphertext, ad)
	if err != nil {
		return "", err
	}

	// Older peers encrypted uncompressed text. Preserve that format only when
	// the payload does not claim to be gzip; malformed gzip must fail closed.
	if !bytes.HasPrefix(compressedPlaintext, []byte{0x1f, 0x8b}) {
		if len(compressedPlaintext) > MaxPlaintextSize {
			return "", fmt.Errorf("plaintext exceeds maximum size")
		}
		return string(compressedPlaintext), nil
	}

	// 2. Decompress using gzip
	b := bytes.NewReader(compressedPlaintext)
	gz, err := gzip.NewReader(b)
	if err != nil {
		return "", fmt.Errorf("invalid compressed plaintext: %w", err)
	}
	defer gz.Close()

	plaintext, err := io.ReadAll(io.LimitReader(gz, MaxPlaintextSize+1))
	if err != nil {
		return "", fmt.Errorf("invalid compressed plaintext: %w", err)
	}
	if len(plaintext) > MaxPlaintextSize {
		return "", fmt.Errorf("decompressed plaintext exceeds maximum size")
	}

	return string(plaintext), nil
}

// DeriveKeyFromPassword generates a 32-byte AES key from a password string using Argon2id.
func DeriveKeyFromPassword(password string) []byte {
	salt := []byte("meshsage-argon2id-stable-salt-32bytes")
	return argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
}

// HKDFExpand generates a key of desired length from a secret.
func HKDFExpand(secret []byte, info string, length int) ([]byte, error) {
	if length <= 0 || length > 255*sha256.Size {
		return nil, fmt.Errorf("invalid HKDF output length")
	}
	hkdfReader := hkdf.New(sha256.New, secret, nil, []byte(info))
	key := make([]byte, length)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// RatchetStep advances a chain key to produce a message key and a new chain key.
// This is the core of the Symmetric-Key Ratchet in Double Ratchet.
func RatchetStep(chainKey []byte) (messageKey []byte, nextChainKey []byte, err error) {
	if len(chainKey) != 32 {
		return nil, nil, fmt.Errorf("invalid ratchet chain key length")
	}
	// HKDF(ChainKey) -> [MessageKey (32 bytes), NextChainKey (32 bytes)]
	res, err := HKDFExpand(chainKey, "p2p-core-ratchet-v1", 64)
	if err != nil {
		return nil, nil, err
	}
	return res[:32], res[32:], nil
}

// EncryptMessageRaw encrypts plaintext using AES-GCM and returns raw bytes
func EncryptMessageRaw(key, plaintext []byte) ([]byte, error) {
	return EncryptMessageRawAD(key, plaintext, nil)
}

// EncryptMessageRawAD is EncryptMessageRaw with associated data.
func EncryptMessageRawAD(key, plaintext, ad []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, fmt.Errorf("plaintext exceeds maximum size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return gcm.Seal(nonce, nonce, plaintext, ad), nil
}

// DecryptMessageRaw decrypts raw ciphertext using AES-GCM
func DecryptMessageRaw(key, ciphertext []byte) ([]byte, error) {
	return DecryptMessageRawAD(key, ciphertext, nil)
}

// DecryptMessageRawAD is DecryptMessageRaw with associated data.
func DecryptMessageRawAD(key, ciphertext, ad []byte) ([]byte, error) {
	if len(ciphertext) > MaxCiphertextSize {
		return nil, fmt.Errorf("ciphertext exceeds maximum size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, actualCiphertext, ad)
	if err != nil {
		return nil, err
	}
	if len(plaintext) > MaxPlaintextSize {
		return nil, fmt.Errorf("plaintext exceeds maximum size")
	}
	return plaintext, nil
}
