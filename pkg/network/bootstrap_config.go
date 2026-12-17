package network

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

const (
	// MaxBEP44PayloadBytes enforces a strict ceiling below BitTorrent BEP-44's
	// 1,000-byte mutable value limit so DHT nodes never reject oversized records.
	MaxBEP44PayloadBytes = 900
	// MaxBEP44SaltBytes matches the official BEP-44 maximum salt length.
	MaxBEP44SaltBytes = 64
	// DefaultBEP44Salt namespaces Meshsage bootstrap records inside Mainline DHT.
	DefaultBEP44Salt = "meshsage-seeds-v1"
	// MaxDynamicBootstrapSeeds bounds the number of seeds accepted from remote configs.
	MaxDynamicBootstrapSeeds = 16

	// BEP44CacheTTL caches verified remote seed lists locally for at least 6 hours.
	BEP44CacheTTL = 6 * time.Hour
	// BEP44MinLookupCooldown prevents frequent remote DHT/DNS fallback polling.
	BEP44MinLookupCooldown = 15 * time.Minute

	seedBundleDomain     = "meshsage-bootstrap-v1"
	dnsTXTPrefix         = "v=meshsage-seeds1;b="
	bootstrapCacheFile   = "bootstrap_cache.json"
	maxSeedBundleDecompr = 4096
)

var (
	ErrSeedBundleOversized   = errors.New("signed seed payload exceeds 900-byte BEP-44 cap")
	ErrSeedBundleInvalidSig  = errors.New("invalid Ed25519 signature on seed bundle")
	ErrSeedBundleExpired     = errors.New("signed seed bundle has expired")
	ErrSeedBundleRollback    = errors.New("signed seed bundle version rollback rejected")
	ErrSeedBundleEmpty       = errors.New("signed seed bundle contains no valid supported seeds")
	ErrBEP44SaltTooLong      = errors.New("BEP-44 salt exceeds 64-byte specification limit")
	ErrBootstrapCooldown     = errors.New("bootstrap fallback lookup cooldown active")
	ErrPublicBackupDisabled  = errors.New("public backup networks (BEP-44 DHT / Nostr) disabled by privacy setting")
)

var publicBackupEnabled atomic.Bool

func init() {
	publicBackupEnabled.Store(true)
}

// SetPublicBackupEnabled controls whether emergency third-party public backup
// networks (BitTorrent Mainline DHT BEP-44 and Nostr public relays) may be
// contacted when all Meshsage seeds are unreachable. When false, zero packets
// are sent to third-party public backup networks.
func SetPublicBackupEnabled(enabled bool) {
	publicBackupEnabled.Store(enabled)
}

// IsPublicBackupEnabled reports whether public backup networks are permitted.
func IsPublicBackupEnabled() bool {
	return publicBackupEnabled.Load()
}

// SignedSeedBundle carries a signed, versioned list of bootstrap seed multiaddrs
// (supporting /dns4, /dns6, /ip4, /ip6 over QUIC/WebRTC Direct) so relay
// addresses can rotate as pure configuration data without native binary updates.
type SignedSeedBundle struct {
	Version   uint64   `json:"v"`
	ExpiresAt int64    `json:"exp"`
	Seeds     []string `json:"s"`
	Signature string   `json:"sig,omitempty"`
}

// IsSupportedBootstrapMultiaddr validates that raw is a well-formed p2p
// multiaddr using a transport supported by Meshsage (QUIC or WebRTC Direct)
// over /ip4, /ip6, /dns4, or /dns6 — never /tcp or /p2p-circuit.
func IsSupportedBootstrapMultiaddr(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "/tcp/") || strings.Contains(trimmed, "/p2p-circuit") {
		return false
	}
	ma, err := multiaddr.NewMultiaddr(trimmed)
	if err != nil {
		return false
	}
	info, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil || info.ID == "" || len(info.Addrs) == 0 {
		return false
	}
	hasSupportedTransport := strings.Contains(trimmed, "/quic-v1/") || strings.Contains(trimmed, "/webrtc-direct/")
	if !hasSupportedTransport {
		return false
	}
	return HasPublicAddr(info.Addrs)
}

func canonicalSeedBundleMessage(b *SignedSeedBundle) []byte {
	var buf bytes.Buffer
	buf.WriteString(seedBundleDomain)
	buf.WriteByte('\n')
	fmt.Fprintf(&buf, "%d\n%d\n", b.Version, b.ExpiresAt)
	for _, s := range b.Seeds {
		buf.WriteString(strings.TrimSpace(s))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// SignSeedBundle builds and signs a SignedSeedBundle using an Ed25519 private key.
func SignSeedBundle(priv ed25519.PrivateKey, version uint64, expiresAt time.Time, seeds []string) (*SignedSeedBundle, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length")
	}
	if version == 0 {
		return nil, fmt.Errorf("seed bundle version must be > 0")
	}
	validSeeds := filterSupportedBootstrapSeeds(seeds)
	if len(validSeeds) == 0 {
		return nil, ErrSeedBundleEmpty
	}
	bundle := &SignedSeedBundle{
		Version:   version,
		ExpiresAt: expiresAt.UTC().Unix(),
		Seeds:     validSeeds,
	}
	sig := ed25519.Sign(priv, canonicalSeedBundleMessage(bundle))
	bundle.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return bundle, nil
}

// VerifySeedBundle checks Ed25519 signature, expiry, anti-rollback version, and
// transport compatibility for every seed in the bundle.
func VerifySeedBundle(pub ed25519.PublicKey, bundle *SignedSeedBundle, minVersion uint64, now time.Time) error {
	if len(pub) != ed25519.PublicKeySize || bundle == nil {
		return ErrSeedBundleInvalidSig
	}
	if bundle.Version == 0 || bundle.Version < minVersion {
		return ErrSeedBundleRollback
	}
	if bundle.ExpiresAt <= now.UTC().Unix() {
		return ErrSeedBundleExpired
	}
	if len(bundle.Seeds) == 0 || len(bundle.Seeds) > MaxDynamicBootstrapSeeds {
		return ErrSeedBundleEmpty
	}
	for _, s := range bundle.Seeds {
		if !IsSupportedBootstrapMultiaddr(s) {
			return fmt.Errorf("unsupported bootstrap multiaddr: %s", s)
		}
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(bundle.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrSeedBundleInvalidSig
	}
	if !ed25519.Verify(pub, canonicalSeedBundleMessage(bundle), sigBytes) {
		return ErrSeedBundleInvalidSig
	}
	return nil
}

func filterSupportedBootstrapSeeds(seeds []string) []string {
	seen := make(map[string]struct{}, len(seeds))
	out := make([]string, 0, len(seeds))
	for _, s := range seeds {
		trimmed := strings.TrimSpace(s)
		if !IsSupportedBootstrapMultiaddr(trimmed) {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
		if len(out) >= MaxDynamicBootstrapSeeds {
			break
		}
	}
	return out
}

// EncodeCompactBEP44Payload compresses a SignedSeedBundle with zlib and
// strictly enforces the <= 900-byte BEP-44 compliance cap.
func EncodeCompactBEP44Payload(bundle *SignedSeedBundle) ([]byte, error) {
	if bundle == nil {
		return nil, fmt.Errorf("nil seed bundle")
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	compressed := buf.Bytes()
	if len(compressed) > MaxBEP44PayloadBytes {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrSeedBundleOversized, len(compressed), MaxBEP44PayloadBytes)
	}
	return compressed, nil
}

// DecodeCompactBEP44Payload enforces the <= 900-byte BEP-44 cap before
// decompressing and decoding a SignedSeedBundle.
func DecodeCompactBEP44Payload(data []byte) (*SignedSeedBundle, error) {
	if len(data) == 0 || len(data) > MaxBEP44PayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrSeedBundleOversized, len(data))
	}
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	limited := io.LimitReader(zr, maxSeedBundleDecompr+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSeedBundleDecompr {
		return nil, fmt.Errorf("decompressed seed bundle exceeds safety limit")
	}
	var bundle SignedSeedBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

// EncodeDNSTXTSeedRecord encodes a SignedSeedBundle as a single DNS TXT string.
func EncodeDNSTXTSeedRecord(bundle *SignedSeedBundle) (string, error) {
	compact, err := EncodeCompactBEP44Payload(bundle)
	if err != nil {
		return "", err
	}
	return dnsTXTPrefix + base64.RawURLEncoding.EncodeToString(compact), nil
}

// ParseDNSTXTSeedRecord parses a Meshsage signed DNS TXT record.
func ParseDNSTXTSeedRecord(txt string) (*SignedSeedBundle, error) {
	trimmed := strings.TrimSpace(txt)
	if !strings.HasPrefix(trimmed, dnsTXTPrefix) {
		return nil, fmt.Errorf("not a meshsage seed TXT record")
	}
	payloadB64 := strings.TrimPrefix(trimmed, dnsTXTPrefix)
	compact, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, err
	}
	return DecodeCompactBEP44Payload(compact)
}

type cachedBootstrapState struct {
	CachedAt   int64            `json:"cached_at"`
	MinVersion uint64           `json:"min_version"`
	Bundle     SignedSeedBundle `json:"bundle"`
}

func saveBootstrapCache(dataDir string, bundle *SignedSeedBundle, now time.Time) error {
	if dataDir == "" || bundle == nil {
		return nil
	}
	state := cachedBootstrapState{
		CachedAt:   now.UTC().Unix(),
		MinVersion: bundle.Version,
		Bundle:     *bundle,
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataDir, bootstrapCacheFile), encoded, 0644)
}

func loadBootstrapCache(dataDir string) (*cachedBootstrapState, error) {
	if dataDir == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(filepath.Join(dataDir, bootstrapCacheFile))
	if err != nil {
		return nil, err
	}
	var state cachedBootstrapState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}
