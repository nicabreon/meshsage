package network

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/nicabreon/meshsage/pkg/logger"
)

// DefaultMainlineDHTRouters are standard public BitTorrent Mainline DHT entry
// routers queried ONLY as a read-only fallback when all Meshsage seeds fail.
var DefaultMainlineDHTRouters = []string{
	"router.bittorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"router.utorrent.com:6881",
}

// ComputeBEP44Target computes the 20-byte SHA-1 target ID per BEP-44:
// sha1(ed25519_public_key || salt).
func ComputeBEP44Target(pub ed25519.PublicKey, salt []byte) ([20]byte, error) {
	var zero [20]byte
	if len(pub) != ed25519.PublicKeySize {
		return zero, fmt.Errorf("invalid Ed25519 public key length")
	}
	if len(salt) > MaxBEP44SaltBytes {
		return zero, ErrBEP44SaltTooLong
	}
	h := sha1.New()
	h.Write(pub)
	h.Write(salt)
	var out [20]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// BEP44SignBuffer builds the exact bencoded signing payload mandated by BEP-44:
// [4:salt<len>:<salt>]3:seqi<seq>e1:v<len>:<value>
func BEP44SignBuffer(salt []byte, seq int64, value []byte) ([]byte, error) {
	if len(salt) > MaxBEP44SaltBytes {
		return nil, ErrBEP44SaltTooLong
	}
	if len(value) > MaxBEP44PayloadBytes {
		return nil, ErrSeedBundleOversized
	}
	var buf bytes.Buffer
	if len(salt) > 0 {
		fmt.Fprintf(&buf, "4:salt%d:", len(salt))
		buf.Write(salt)
	}
	fmt.Fprintf(&buf, "3:seqi%de1:v%d:", seq, len(value))
	buf.Write(value)
	return buf.Bytes(), nil
}

// SignBEP44Mutable signs a mutable value per BitTorrent BEP-44.
func SignBEP44Mutable(priv ed25519.PrivateKey, salt []byte, seq int64, value []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key")
	}
	toSign, err := BEP44SignBuffer(salt, seq, value)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, toSign), nil
}

// VerifyBEP44Mutable verifies a BEP-44 Ed25519 signature over (salt, seq, value).
func VerifyBEP44Mutable(pub ed25519.PublicKey, salt []byte, seq int64, value, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	toSign, err := BEP44SignBuffer(salt, seq, value)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, toSign, sig)
}

// FetchBEP44Mutable performs a bounded, read-only BitTorrent Mainline DHT
// KRPC `get` query (control plane only) for the mutable record owned by `pub`.
func FetchBEP44Mutable(ctx context.Context, routers []string, pub ed25519.PublicKey, salt []byte) ([]byte, int64, error) {
	if !IsPublicBackupEnabled() {
		return nil, 0, ErrPublicBackupDisabled
	}
	target, err := ComputeBEP44Target(pub, salt)
	if err != nil {
		return nil, 0, err
	}
	if len(routers) == 0 {
		routers = DefaultMainlineDHTRouters
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	var selfID [20]byte
	_, _ = rand.Read(selfID[:])

	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	queried := make(map[string]bool)
	queue := make([]string, 0, len(routers)+16)
	queue = append(queue, routers...)

	const maxHops = 16
	hops := 0
	var bestVal []byte
	var bestSeq int64 = -1
	buf := make([]byte, 2048)

	for len(queue) > 0 && hops < maxHops && ctx.Err() == nil && time.Now().Before(deadline) {
		addrStr := queue[0]
		queue = queue[1:]
		if queried[addrStr] {
			continue
		}
		queried[addrStr] = true

		udpAddr, err := net.ResolveUDPAddr("udp4", addrStr)
		if err != nil {
			continue
		}
		hops++

		txID := []byte{byte(hops), byte(hops >> 8)}
		req := encodeKRPCGet(txID, selfID[:], target[:])
		if _, err := conn.WriteToUDP(req, udpAddr); err != nil {
			continue
		}

		// Read one bounded response per hop (up to 700ms per node).
		hopDeadline := time.Now().Add(700 * time.Millisecond)
		if hopDeadline.After(deadline) {
			hopDeadline = deadline
		}
		_ = conn.SetReadDeadline(hopDeadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil || n == 0 {
			continue
		}

		val, seq, sig, kBytes, nodes, ok := decodeKRPCGetResponse(buf[:n])
		if !ok {
			continue
		}
		if len(val) > 0 && len(val) <= MaxBEP44PayloadBytes && bytes.Equal(kBytes, pub) {
			if VerifyBEP44Mutable(pub, salt, seq, val, sig) && seq > bestSeq {
				bestSeq = seq
				bestVal = append([]byte(nil), val...)
			}
		}
		for _, nodeAddr := range nodes {
			if !queried[nodeAddr] && len(queue) < 32 {
				queue = append(queue, nodeAddr)
			}
		}
	}

	if bestVal == nil {
		return nil, 0, fmt.Errorf("BEP-44 record not found on Mainline DHT")
	}
	return bestVal, bestSeq, nil
}

// BootstrapFallbackResolver coordinates read-only fallback seed discovery via
// DNS TXT and BitTorrent Mainline DHT (BEP-44), strictly enforcing:
//   - Fallback-only execution (skips when >= 1 active seed is connected)
//   - >= 6-hour local cache with persisted anti-rollback minVersion
//   - >= 15-minute cooldown between remote lookups
type BootstrapFallbackResolver struct {
	mu           sync.Mutex
	publisherPub ed25519.PublicKey
	dnsDomain    string
	bep44Salt    []byte
	bep44Routers []string
	dataDir      string

	lastLookup time.Time
	cachedAt   time.Time
	minVersion uint64
	cached     *SignedSeedBundle

	nowFn     func() time.Time
	dnsLookup func(ctx context.Context, host string) ([]string, error)
	bep44Get  func(ctx context.Context, routers []string, pub ed25519.PublicKey, salt []byte) ([]byte, int64, error)
}

// NewBootstrapFallbackResolver constructs a compliant fallback resolver.
func NewBootstrapFallbackResolver(publisherPub ed25519.PublicKey, dnsDomain, dataDir string) *BootstrapFallbackResolver {
	r := &BootstrapFallbackResolver{
		publisherPub: publisherPub,
		dnsDomain:    dnsDomain,
		bep44Salt:    []byte(DefaultBEP44Salt),
		bep44Routers: DefaultMainlineDHTRouters,
		dataDir:      dataDir,
		nowFn:        time.Now,
		dnsLookup: func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupTXT(ctx, host)
		},
		bep44Get: FetchBEP44Mutable,
	}
	r.loadDiskCache()
	return r
}

func (r *BootstrapFallbackResolver) loadDiskCache() {
	state, err := loadBootstrapCache(r.dataDir)
	if err != nil {
		return
	}
	r.minVersion = state.MinVersion
	if len(r.publisherPub) == ed25519.PublicKeySize &&
		VerifySeedBundle(r.publisherPub, &state.Bundle, state.MinVersion, r.nowFn()) == nil {
		bundleCopy := state.Bundle
		r.cached = &bundleCopy
		r.cachedAt = time.Unix(state.CachedAt, 0).UTC()
	}
}

// CachedSeeds returns currently valid locally cached seeds without touching the network.
func (r *BootstrapFallbackResolver) CachedSeeds() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached == nil {
		return nil
	}
	if VerifySeedBundle(r.publisherPub, r.cached, r.minVersion, r.nowFn()) != nil {
		return nil
	}
	return append([]string(nil), r.cached.Seeds...)
}

// ResolveIfNeeded fetches a fresh Ed25519-signed seed list via DNS TXT and
// BitTorrent Mainline DHT (BEP-44) ONLY when activeSeedCount == 0, local cache
// is stale/missing, and the >= 15-minute lookup cooldown has elapsed.
func (r *BootstrapFallbackResolver) ResolveIfNeeded(ctx context.Context, activeSeedCount int) ([]string, error) {
	if activeSeedCount > 0 {
		return r.CachedSeeds(), nil
	}
	if len(r.publisherPub) != ed25519.PublicKeySize {
		return nil, nil
	}
	if !IsPublicBackupEnabled() {
		return r.CachedSeeds(), ErrPublicBackupDisabled
	}

	r.mu.Lock()
	now := r.nowFn()
	if r.cached != nil && now.Sub(r.cachedAt) < BEP44CacheTTL &&
		VerifySeedBundle(r.publisherPub, r.cached, r.minVersion, now) == nil {
		seeds := append([]string(nil), r.cached.Seeds...)
		r.mu.Unlock()
		return seeds, nil
	}
	if !r.lastLookup.IsZero() && now.Sub(r.lastLookup) < BEP44MinLookupCooldown {
		cached := r.cached
		r.mu.Unlock()
		if cached != nil {
			return append([]string(nil), cached.Seeds...), ErrBootstrapCooldown
		}
		return nil, ErrBootstrapCooldown
	}
	r.lastLookup = now
	minVer := r.minVersion
	dnsDomain := r.dnsDomain
	routers := r.bep44Routers
	salt := r.bep44Salt
	r.mu.Unlock()

	var verified *SignedSeedBundle

	// 1. Try DNS TXT signed bootstrap record first (fast, lightweight).
	if dnsDomain != "" && r.dnsLookup != nil {
		if records, err := r.dnsLookup(ctx, "_meshsage-seeds."+dnsDomain); err == nil {
			for _, rec := range records {
				candidate, err := ParseDNSTXTSeedRecord(rec)
				if err != nil {
					continue
				}
				if VerifySeedBundle(r.publisherPub, candidate, minVer, now) == nil {
					if verified == nil || candidate.Version > verified.Version {
						verified = candidate
					}
				}
			}
		}
	}

	// 2. Fallback to BitTorrent Mainline DHT (BEP-44) read-only mutable lookup.
	if verified == nil && r.bep44Get != nil {
		if payload, _, err := r.bep44Get(ctx, routers, r.publisherPub, salt); err == nil {
			if candidate, err := DecodeCompactBEP44Payload(payload); err == nil {
				if VerifySeedBundle(r.publisherPub, candidate, minVer, now) == nil {
					verified = candidate
				}
			}
		} else {
			logger.Debug().Err(err).Msg("BEP-44 bootstrap fallback lookup returned no record")
		}
	}

	if verified == nil {
		return r.CachedSeeds(), fmt.Errorf("no valid signed bootstrap seed bundle discovered")
	}

	r.mu.Lock()
	r.cached = verified
	r.cachedAt = now
	if verified.Version > r.minVersion {
		r.minVersion = verified.Version
	}
	seeds := append([]string(nil), verified.Seeds...)
	r.mu.Unlock()

	_ = saveBootstrapCache(r.dataDir, verified, now)
	logger.Info().Uint64("version", verified.Version).Int("seeds", len(seeds)).Msg("Updated dynamic signed bootstrap seed list")
	return seeds, nil
}

// --- Minimal Zero-Dependency Bencode Helpers for BEP-44 KRPC ---

func encodeKRPCGet(txID, selfID, target []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("d1:ad2:id20:")
	buf.Write(selfID[:20])
	buf.WriteString("6:target20:")
	buf.Write(target[:20])
	buf.WriteString("e1:q3:get1:t")
	fmt.Fprintf(&buf, "%d:", len(txID))
	buf.Write(txID)
	buf.WriteString("1:y1:qe")
	return buf.Bytes()
}

// encodeKRPCGetResponse builds a standard BEP-44 KRPC `get` response dict
// (used by tests and optional DHT publishers).
func encodeKRPCGetResponse(txID, nodeID, pubKey, sig, val []byte, seq int64, nodes []byte) []byte {
	rFields := map[string][]byte{
		"id":  bencodeBytes(nodeID),
		"k":   bencodeBytes(pubKey),
		"seq": []byte(fmt.Sprintf("i%de", seq)),
		"sig": bencodeBytes(sig),
		"v":   bencodeBytes(val),
	}
	if len(nodes) > 0 {
		rFields["nodes"] = bencodeBytes(nodes)
	}
	top := map[string][]byte{
		"r": bencodeDictRaw(rFields),
		"t": bencodeBytes(txID),
		"y": bencodeBytes([]byte("r")),
	}
	return bencodeDictRaw(top)
}

func bencodeBytes(b []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%d:", len(b))
	buf.Write(b)
	return buf.Bytes()
}

func bencodeDictRaw(fields map[string][]byte) []byte {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	buf.WriteByte('d')
	for _, k := range keys {
		fmt.Fprintf(&buf, "%d:%s", len(k), k)
		buf.Write(fields[k])
	}
	buf.WriteByte('e')
	return buf.Bytes()
}

func decodeKRPCGetResponse(data []byte) (val []byte, seq int64, sig []byte, pubKey []byte, nodes []string, ok bool) {
	top, _, err := parseBencodeDict(data, 0)
	if err != nil {
		return nil, 0, nil, nil, nil, false
	}
	rRaw, exists := top["r"]
	if !exists {
		return nil, 0, nil, nil, nil, false
	}
	rDict, isMap := rRaw.(map[string]any)
	if !isMap {
		return nil, 0, nil, nil, nil, false
	}
	if v, okV := rDict["v"].([]byte); okV {
		val = v
	}
	if s, okS := rDict["seq"].(int64); okS {
		seq = s
	}
	if sg, okSg := rDict["sig"].([]byte); okSg {
		sig = sg
	}
	if k, okK := rDict["k"].([]byte); okK {
		pubKey = k
	}
	if compactNodes, okN := rDict["nodes"].([]byte); okN {
		for i := 0; i+26 <= len(compactNodes); i += 26 {
			ip := net.IPv4(compactNodes[i+20], compactNodes[i+21], compactNodes[i+22], compactNodes[i+23])
			port := binary.BigEndian.Uint16(compactNodes[i+24 : i+26])
			if port > 0 {
				nodes = append(nodes, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			}
		}
	}
	return val, seq, sig, pubKey, nodes, true
}

func parseBencodeValue(data []byte, pos int) (any, int, error) {
	if pos >= len(data) {
		return nil, pos, fmt.Errorf("unexpected EOF")
	}
	switch data[pos] {
	case 'i':
		end := bytes.IndexByte(data[pos+1:], 'e')
		if end < 0 {
			return nil, pos, fmt.Errorf("unterminated integer")
		}
		n, err := strconv.ParseInt(string(data[pos+1:pos+1+end]), 10, 64)
		if err != nil {
			return nil, pos, err
		}
		return n, pos + 2 + end, nil
	case 'l':
		pos++
		var list []any
		for pos < len(data) && data[pos] != 'e' {
			v, next, err := parseBencodeValue(data, pos)
			if err != nil {
				return nil, pos, err
			}
			list = append(list, v)
			pos = next
		}
		if pos >= len(data) {
			return nil, pos, fmt.Errorf("unterminated list")
		}
		return list, pos + 1, nil
	case 'd':
		return parseBencodeDict(data, pos)
	default:
		colon := bytes.IndexByte(data[pos:], ':')
		if colon <= 0 {
			return nil, pos, fmt.Errorf("invalid byte string length")
		}
		length, err := strconv.Atoi(string(data[pos : pos+colon]))
		if err != nil || length < 0 || pos+colon+1+length > len(data) {
			return nil, pos, fmt.Errorf("out-of-bounds byte string")
		}
		start := pos + colon + 1
		return append([]byte(nil), data[start:start+length]...), start + length, nil
	}
}

func parseBencodeDict(data []byte, pos int) (map[string]any, int, error) {
	if pos >= len(data) || data[pos] != 'd' {
		return nil, pos, fmt.Errorf("expected dict")
	}
	pos++
	out := make(map[string]any)
	for pos < len(data) && data[pos] != 'e' {
		keyVal, next, err := parseBencodeValue(data, pos)
		if err != nil {
			return nil, pos, err
		}
		keyBytes, ok := keyVal.([]byte)
		if !ok {
			return nil, pos, fmt.Errorf("dict key must be byte string")
		}
		val, next2, err := parseBencodeValue(data, next)
		if err != nil {
			return nil, pos, err
		}
		out[string(keyBytes)] = val
		pos = next2
	}
	if pos >= len(data) {
		return nil, pos, fmt.Errorf("unterminated dict")
	}
	return out, pos + 1, nil
}
