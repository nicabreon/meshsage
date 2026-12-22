package protocol

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gorilla/websocket"
	"github.com/libp2p/go-libp2p/core/crypto"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
)

const (
	// NostrKindGiftWrap follows NIP-59 Gift Wrap for metadata-protected delivery.
	NostrKindGiftWrap = 1059

	// Strict provider compliance ceilings for Nostr public relays:
	MaxNostrEmergencyEnvelopeBytes = 8 * 1024 // <= 8 KB hard cap
	MaxNostrFanout                 = 3        // <= 3 public relays per publish
	MaxNostrPoWBits                = 20       // mobile battery cap for NIP-13 PoW
	NostrMaxEventsPerMinute        = 10       // local rate-limit per minute
	NostrMaxEventsPerHour          = 60       // local rate-limit per hour
	NostrTextExpirationTTL         = 48 * time.Hour
	NostrSignalingExpirationTTL    = 5 * time.Minute
	NostrIdleDisconnectTimeout     = 2 * time.Minute
	maxNIP11BodyBytes              = 32 * 1024
)

// NostrPayloadClass identifies the emergency payload type. Only small text and
// WebRTC/QUIC signaling are permitted over public Nostr relays.
type NostrPayloadClass string

const (
	NostrPayloadText      NostrPayloadClass = "text"
	NostrPayloadSignaling NostrPayloadClass = "signaling"
	NostrPayloadMedia     NostrPayloadClass = "media"
)

var (
	ErrNostrNotEmergency     = errors.New("nostr fallback disabled while Meshsage relays are healthy")
	ErrNostrEnvelopeTooLarge = errors.New("nostr emergency envelope exceeds 8 KB compliance cap")
	ErrNostrMediaDisallowed  = errors.New("media/file payloads are prohibited on Nostr public relays")
	ErrNostrRateLimited      = errors.New("nostr emergency client rate limit exceeded")
	ErrNostrNoEligibleRelay  = errors.New("no compliant public Nostr relay accepted the event")
)

// DefaultNostrFallbackRelays is a small starter pool of open community relays
// used ONLY as Tier 3 emergency fallback when 0 Meshsage relays are reachable.
// Public relays come and go, so the pool is larger than the publish fan-out:
// a publish stops after MaxNostrFanout relays accepted the event. All of these
// accepted and served back kind-1059 events in a live check (2026-12-22).
var DefaultNostrFallbackRelays = []string{
	"wss://relay.primal.net",
	"wss://nostr.mom",
	"wss://offchain.pub",
	"wss://nos.lol",
	"wss://relay.damus.io",
	"wss://relay.snort.social",
}

// NostrEvent follows NIP-01 canonical JSON event format.
type NostrEvent struct {
	ID        string     `json:"id"`
	PubKey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

// NostrNIP11Info captures the relay limitations documented in NIP-11.
type NostrNIP11Info struct {
	Name       string `json:"name"`
	Limitation struct {
		MaxMessageLength int  `json:"max_message_length"`
		MaxContentLength int  `json:"max_content_length"`
		MinPoWDifficulty int  `json:"min_pow_difficulty"`
		AuthRequired     bool `json:"auth_required"`
		PaymentRequired  bool `json:"payment_required"`
	} `json:"limitation"`
}

// DeriveNostrRoutingKey derives a domain-separated secp256k1 routing keypair
// from the local libp2p identity key so Nostr routing pubkeys stay decoupled
// from libp2p PeerIDs.
func DeriveNostrRoutingKey(priv crypto.PrivKey) (*secp256k1.PrivateKey, string, error) {
	if priv == nil {
		return nil, "", fmt.Errorf("missing identity private key")
	}
	raw, err := priv.Raw()
	if err != nil {
		return nil, "", err
	}
	derived, err := corecrypto.HKDFExpand(raw, "meshsage-nostr-routing-v1", 32)
	if err != nil {
		return nil, "", err
	}
	sk := secp256k1.PrivKeyFromBytes(derived)
	pubHex := hex.EncodeToString(sk.PubKey().SerializeCompressed()[1:])
	return sk, pubHex, nil
}

// ValidateNostrPayload enforces the hard 8 KB size ceiling and bans media/files.
func ValidateNostrPayload(class NostrPayloadClass, payload []byte) error {
	if class != NostrPayloadText && class != NostrPayloadSignaling {
		return ErrNostrMediaDisallowed
	}
	if len(payload) == 0 {
		return fmt.Errorf("empty payload")
	}
	if len(payload) > MaxNostrEmergencyEnvelopeBytes {
		return fmt.Errorf("%w: %d > %d bytes", ErrNostrEnvelopeTooLarge, len(payload), MaxNostrEmergencyEnvelopeBytes)
	}
	return nil
}

// WrapNostrGiftWrap wraps a Meshsage E2EE text or signaling payload in a
// NIP-59 Gift Wrap (kind: 1059) with an ephemeral sender key, randomized
// created_at (+/-48h), NIP-40 expiration tag, optional NIP-13 PoW, and
// standard BIP-340 Schnorr signature.
func WrapNostrGiftWrap(recipientPubHex string, class NostrPayloadClass, payload []byte, powBits int, now time.Time) (*NostrEvent, error) {
	if err := ValidateNostrPayload(class, payload); err != nil {
		return nil, err
	}
	if powBits < 0 || powBits > MaxNostrPoWBits {
		return nil, fmt.Errorf("NIP-13 PoW target %d exceeds mobile ceiling %d", powBits, MaxNostrPoWBits)
	}
	recipientPub, err := parseXOnlyPubKey(recipientPubHex)
	if err != nil {
		return nil, err
	}

	ephemPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	ephemPubHex := hex.EncodeToString(ephemPriv.PubKey().SerializeCompressed()[1:])

	ciphertextB64, err := encryptNostrPayload(ephemPriv, recipientPub, payload)
	if err != nil {
		return nil, err
	}

	ttl := NostrTextExpirationTTL
	if class == NostrPayloadSignaling {
		ttl = NostrSignalingExpirationTTL
	}
	expirationUnix := now.UTC().Add(ttl).Unix()
	randomizedCreatedAt := randomizeGiftWrapTimestamp(now.UTC()).Unix()

	ev := &NostrEvent{
		PubKey:    ephemPubHex,
		CreatedAt: randomizedCreatedAt,
		Kind:      NostrKindGiftWrap,
		Tags: [][]string{
			{"p", strings.ToLower(recipientPubHex)},
			{"expiration", strconv.FormatInt(expirationUnix, 10)},
		},
		Content: ciphertextB64,
	}

	if powBits > 0 {
		MineNostrNIP13PoW(ev, powBits)
	} else {
		ev.ID = ComputeNostrEventID(ev)
	}
	if err := SignNostrEvent(ev, ephemPriv); err != nil {
		return nil, err
	}
	return ev, nil
}

// UnwrapNostrGiftWrap verifies the BIP-340 signature and event ID, then
// decrypts the inner Meshsage envelope using the recipient's Nostr routing key.
func UnwrapNostrGiftWrap(recipientPriv *secp256k1.PrivateKey, ev *NostrEvent) ([]byte, error) {
	if recipientPriv == nil || ev == nil {
		return nil, fmt.Errorf("missing recipient key or event")
	}
	if ev.Kind != NostrKindGiftWrap {
		return nil, fmt.Errorf("unexpected Nostr event kind %d", ev.Kind)
	}
	if !VerifyNostrEvent(ev) {
		return nil, fmt.Errorf("invalid Nostr event ID or BIP-340 signature")
	}
	ephemPub, err := parseXOnlyPubKey(ev.PubKey)
	if err != nil {
		return nil, err
	}
	plaintext, err := decryptNostrPayload(recipientPriv, ephemPub, ev.Content)
	if err != nil {
		return nil, err
	}
	if len(plaintext) > MaxNostrEmergencyEnvelopeBytes {
		return nil, ErrNostrEnvelopeTooLarge
	}
	return plaintext, nil
}

func encryptNostrPayload(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey, plaintext []byte) (string, error) {
	sharedX := secp256k1.GenerateSharedSecret(priv, pub)
	key, err := corecrypto.HKDFExpand(sharedX, "meshsage-nip59-wrap-v1", 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptNostrPayload(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey, contentB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(contentB64)
	if err != nil {
		return nil, err
	}
	sharedX := secp256k1.GenerateSharedSecret(priv, pub)
	key, err := corecrypto.HKDFExpand(sharedX, "meshsage-nip59-wrap-v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
}

func randomizeGiftWrapTimestamp(now time.Time) time.Time {
	// NIP-59 recommends randomizing created_at within the past 2 days.
	const twoDaysSec = 48 * 3600
	n, err := rand.Int(rand.Reader, big.NewInt(twoDaysSec))
	if err != nil {
		return now
	}
	return now.Add(-time.Duration(n.Int64()) * time.Second)
}

// ComputeNostrEventID computes the NIP-01 SHA-256 event ID over
// [0, pubkey, created_at, kind, tags, content].
func ComputeNostrEventID(ev *NostrEvent) string {
	tags := ev.Tags
	if tags == nil {
		tags = [][]string{}
	}
	serialized, _ := json.Marshal([]any{0, ev.PubKey, ev.CreatedAt, ev.Kind, tags, ev.Content})
	sum := sha256.Sum256(serialized)
	return hex.EncodeToString(sum[:])
}

// CountLeadingZeroBits returns the number of leading zero bits of a hex digest (NIP-13).
func CountLeadingZeroBits(hexID string) int {
	b, err := hex.DecodeString(hexID)
	if err != nil {
		return 0
	}
	bits := 0
	for _, v := range b {
		if v == 0 {
			bits += 8
			continue
		}
		for mask := byte(0x80); mask > 0; mask >>= 1 {
			if v&mask != 0 {
				return bits
			}
			bits++
		}
	}
	return bits
}

// MineNostrNIP13PoW appends/updates a NIP-13 nonce tag until ev.ID satisfies targetBits.
func MineNostrNIP13PoW(ev *NostrEvent, targetBits int) {
	if targetBits <= 0 {
		ev.ID = ComputeNostrEventID(ev)
		return
	}
	if targetBits > MaxNostrPoWBits {
		targetBits = MaxNostrPoWBits
	}
	targetStr := strconv.Itoa(targetBits)
	nonceIdx := -1
	for i, t := range ev.Tags {
		if len(t) > 0 && t[0] == "nonce" {
			nonceIdx = i
			break
		}
	}
	if nonceIdx == -1 {
		ev.Tags = append(ev.Tags, []string{"nonce", "0", targetStr})
		nonceIdx = len(ev.Tags) - 1
	}
	for n := uint64(0); ; n++ {
		ev.Tags[nonceIdx] = []string{"nonce", strconv.FormatUint(n, 10), targetStr}
		id := ComputeNostrEventID(ev)
		if CountLeadingZeroBits(id) >= targetBits {
			ev.ID = id
			return
		}
	}
}

// FetchRelayNIP11 queries a relay's NIP-11 document to inspect limitations.
func FetchRelayNIP11(ctx context.Context, httpClient *http.Client, wsURL string) (*NostrNIP11Info, error) {
	httpURL := strings.Replace(strings.Replace(wsURL, "wss://", "https://", 1), "ws://", "http://", 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/nostr+json")
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("NIP-11 HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNIP11BodyBytes))
	if err != nil {
		return nil, err
	}
	var info NostrNIP11Info
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// RelayAcceptsEmergencyFallback returns true if NIP-11 limitations allow free,
// unauthenticated, battery-safe emergency publishing.
func RelayAcceptsEmergencyFallback(info *NostrNIP11Info, eventBytes int) (bool, int) {
	if info == nil {
		return true, 0
	}
	lim := info.Limitation
	if lim.PaymentRequired || lim.AuthRequired {
		return false, 0
	}
	if lim.MinPoWDifficulty > MaxNostrPoWBits {
		return false, 0
	}
	if lim.MaxMessageLength > 0 && eventBytes > lim.MaxMessageLength {
		return false, 0
	}
	if lim.MaxContentLength > 0 && eventBytes > lim.MaxContentLength {
		return false, 0
	}
	return true, lim.MinPoWDifficulty
}

// NostrFallbackClient enforces all Tier 3 emergency compliance guardrails:
// emergency-only gating, fan-out <= 3, local rate limiting (10/min, 60/hr),
// NIP-11 filtering, NIP-13 PoW, and NIP-40 expiration.
type NostrFallbackClient struct {
	mu         sync.Mutex
	relays     []string
	sentTimes  []time.Time
	httpClient *http.Client
	dialer     *websocket.Dialer
	nowFn      func() time.Time
	nip11Fn    func(ctx context.Context, wsURL string) (*NostrNIP11Info, error)
}

func NewNostrFallbackClient(relays []string) *NostrFallbackClient {
	if len(relays) == 0 {
		relays = append([]string(nil), DefaultNostrFallbackRelays...)
	}
	hc := &http.Client{Timeout: 3 * time.Second}
	return &NostrFallbackClient{
		relays:     relays,
		httpClient: hc,
		dialer:     &websocket.Dialer{HandshakeTimeout: 4 * time.Second},
		nowFn:      time.Now,
		nip11Fn: func(ctx context.Context, wsURL string) (*NostrNIP11Info, error) {
			return FetchRelayNIP11(ctx, hc, wsURL)
		},
	}
}

func (c *NostrFallbackClient) allowRateLocked(now time.Time) bool {
	hourCutoff := now.Add(-time.Hour)
	minCutoff := now.Add(-time.Minute)
	kept := c.sentTimes[:0]
	inLastMin := 0
	for _, ts := range c.sentTimes {
		if ts.After(hourCutoff) {
			kept = append(kept, ts)
			if ts.After(minCutoff) {
				inLastMin++
			}
		}
	}
	c.sentTimes = kept
	return inLastMin < NostrMaxEventsPerMinute && len(c.sentTimes) < NostrMaxEventsPerHour
}

// PublishEmergency publishes a Tier 3 emergency text or signaling envelope to
// at most MaxNostrFanout (3) compliant public relays ONLY when
// healthyMeshsageRelays == 0.
func (c *NostrFallbackClient) PublishEmergency(
	ctx context.Context,
	healthyMeshsageRelays int,
	recipientPubHex string,
	class NostrPayloadClass,
	payload []byte,
) (int, error) {
	if !corenet.IsPublicBackupEnabled() {
		return 0, corenet.ErrPublicBackupDisabled
	}
	if healthyMeshsageRelays > 0 {
		return 0, ErrNostrNotEmergency
	}
	if err := ValidateNostrPayload(class, payload); err != nil {
		return 0, err
	}

	c.mu.Lock()
	now := c.nowFn()
	if !c.allowRateLocked(now) {
		c.mu.Unlock()
		return 0, ErrNostrRateLimited
	}
	c.sentTimes = append(c.sentTimes, now)
	relays := append([]string(nil), c.relays...)
	c.mu.Unlock()

	successes := 0
	attempted := 0
	for _, relayURL := range relays {
		if successes >= MaxNostrFanout {
			break
		}
		if ctx.Err() != nil {
			break
		}

		// Inspect NIP-11 when available (gracefully tolerate relays without NIP-11).
		var powRequired int
		if c.nip11Fn != nil {
			if info, err := c.nip11Fn(ctx, relayURL); err == nil && info != nil {
				ok, reqPoW := RelayAcceptsEmergencyFallback(info, len(payload)+512)
				if !ok {
					logger.Debug().Str("relay", relayURL).Msg("Nostr fallback: skipping non-compliant/paid/auth relay per NIP-11")
					continue
				}
				powRequired = reqPoW
			}
		}

		ev, err := WrapNostrGiftWrap(recipientPubHex, class, payload, powRequired, now)
		if err != nil {
			return successes, err
		}
		attempted++
		if err := c.publishOne(ctx, relayURL, ev); err == nil {
			successes++
		} else {
			logger.Debug().Str("relay", relayURL).Err(err).Msg("Nostr fallback: publish rejected or failed")
		}
	}

	if successes == 0 {
		return 0, ErrNostrNoEligibleRelay
	}
	logger.Info().Int("relays", successes).Str("class", string(class)).Msg("Nostr Tier-3 emergency fallback published")
	return successes, nil
}

func (c *NostrFallbackClient) publishOne(ctx context.Context, relayURL string, ev *NostrEvent) error {
	dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	conn, _, err := c.dialer.DialContext(dialCtx, relayURL, nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := conn.WriteJSON([]any{"EVENT", ev}); err != nil {
		return err
	}

	// Relays may send AUTH challenges or NOTICEs before the OK for our event.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		var resp []json.RawMessage
		if err := conn.ReadJSON(&resp); err != nil {
			return err
		}
		if len(resp) < 1 {
			continue
		}
		var msgType string
		if err := json.Unmarshal(resp[0], &msgType); err != nil {
			return err
		}
		if msgType != "OK" {
			continue
		}
		if len(resp) < 3 {
			return fmt.Errorf("malformed relay response")
		}
		var id string
		if json.Unmarshal(resp[1], &id) == nil && id != ev.ID {
			continue
		}
		var accepted bool
		if err := json.Unmarshal(resp[2], &accepted); err != nil || !accepted {
			var reason string
			if len(resp) > 3 {
				_ = json.Unmarshal(resp[3], &reason)
			}
			return fmt.Errorf("relay rejected event: %s", reason)
		}
		return nil
	}
}

// --- Standard BIP-340 Schnorr Signatures over secp256k1 (NIP-01 compliant) ---

var (
	secp256k1N, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	secp256k1P, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
)

func taggedHash(tag string, msgs ...[]byte) [32]byte {
	tagHash := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(tagHash[:])
	h.Write(tagHash[:])
	for _, m := range msgs {
		h.Write(m)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func parseXOnlyPubKey(hexStr string) (*secp256k1.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid 32-byte x-only pubkey")
	}
	comp := make([]byte, 33)
	comp[0] = 0x02 // BIP-340 lift_x always chooses even Y
	copy(comp[1:], b)
	return secp256k1.ParsePubKey(comp)
}

func bip340Sign(priv *secp256k1.PrivateKey, msg32 []byte, auxRand32 []byte) ([]byte, error) {
	if len(msg32) != 32 || len(auxRand32) != 32 {
		return nil, fmt.Errorf("BIP-340 requires 32-byte message and aux randomness")
	}
	d0 := new(big.Int).SetBytes(priv.Serialize())
	if d0.Sign() == 0 || d0.Cmp(secp256k1N) >= 0 {
		return nil, fmt.Errorf("invalid private key scalar")
	}
	var pJac secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&priv.Key, &pJac)
	pJac.ToAffine()
	d := new(big.Int).Set(d0)
	if pJac.Y.IsOdd() {
		d.Sub(secp256k1N, d)
	}
	var px [32]byte
	pJac.X.PutBytes(&px)

	dBytes := make([]byte, 32)
	d.FillBytes(dBytes)

	auxHash := taggedHash("BIP0340/aux", auxRand32)
	t := make([]byte, 32)
	for i := 0; i < 32; i++ {
		t[i] = dBytes[i] ^ auxHash[i]
	}
	nonceHash := taggedHash("BIP0340/nonce", t, px[:], msg32)
	k0 := new(big.Int).SetBytes(nonceHash[:])
	k0.Mod(k0, secp256k1N)
	if k0.Sign() == 0 {
		return nil, fmt.Errorf("zero nonce")
	}
	var k0Scalar secp256k1.ModNScalar
	k0Bytes := make([]byte, 32)
	k0.FillBytes(k0Bytes)
	k0Scalar.SetByteSlice(k0Bytes)

	var rJac secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&k0Scalar, &rJac)
	rJac.ToAffine()
	k := new(big.Int).Set(k0)
	if rJac.Y.IsOdd() {
		k.Sub(secp256k1N, k)
	}
	var rx [32]byte
	rJac.X.PutBytes(&rx)

	eHash := taggedHash("BIP0340/challenge", rx[:], px[:], msg32)
	e := new(big.Int).SetBytes(eHash[:])
	e.Mod(e, secp256k1N)

	// s = (k + e * d) mod n
	s := new(big.Int).Mul(e, d)
	s.Add(s, k)
	s.Mod(s, secp256k1N)

	sig := make([]byte, 64)
	copy(sig[:32], rx[:])
	s.FillBytes(sig[32:])
	return sig, nil
}

func bip340Verify(pubX32, msg32, sig64 []byte) bool {
	if len(pubX32) != 32 || len(msg32) != 32 || len(sig64) != 64 {
		return false
	}
	pub, err := parseXOnlyPubKey(hex.EncodeToString(pubX32))
	if err != nil {
		return false
	}
	rInt := new(big.Int).SetBytes(sig64[:32])
	sInt := new(big.Int).SetBytes(sig64[32:])
	if rInt.Cmp(secp256k1P) >= 0 || sInt.Cmp(secp256k1N) >= 0 {
		return false
	}

	eHash := taggedHash("BIP0340/challenge", sig64[:32], pubX32, msg32)
	eInt := new(big.Int).SetBytes(eHash[:])
	eInt.Mod(eInt, secp256k1N)

	// R = s*G - e*P = s*G + (n - e)*P
	negE := new(big.Int).Sub(secp256k1N, eInt)
	negE.Mod(negE, secp256k1N)

	var sScalar, negEScalar secp256k1.ModNScalar
	sScalar.SetByteSlice(sig64[32:])
	negEBytes := make([]byte, 32)
	negE.FillBytes(negEBytes)
	negEScalar.SetByteSlice(negEBytes)

	var sG, negEP, pJac, rJac secp256k1.JacobianPoint
	pub.AsJacobian(&pJac)
	secp256k1.ScalarBaseMultNonConst(&sScalar, &sG)
	secp256k1.ScalarMultNonConst(&negEScalar, &pJac, &negEP)
	secp256k1.AddNonConst(&sG, &negEP, &rJac)

	if (rJac.X.IsZero() && rJac.Y.IsZero()) || rJac.Z.IsZero() {
		return false
	}
	rJac.ToAffine()
	if rJac.Y.IsOdd() {
		return false
	}
	var gotRX [32]byte
	rJac.X.PutBytes(&gotRX)
	return hex.EncodeToString(gotRX[:]) == hex.EncodeToString(sig64[:32])
}

// SignNostrEvent computes ev.ID if empty and signs it with BIP-340 Schnorr.
func SignNostrEvent(ev *NostrEvent, priv *secp256k1.PrivateKey) error {
	if ev.ID == "" {
		ev.ID = ComputeNostrEventID(ev)
	}
	idBytes, err := hex.DecodeString(ev.ID)
	if err != nil || len(idBytes) != 32 {
		return fmt.Errorf("invalid event ID")
	}
	aux := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, aux); err != nil {
		return err
	}
	sig, err := bip340Sign(priv, idBytes, aux)
	if err != nil {
		return err
	}
	ev.Sig = hex.EncodeToString(sig)
	return nil
}

// VerifyNostrEvent validates the NIP-01 event ID hash and BIP-340 Schnorr signature.
func VerifyNostrEvent(ev *NostrEvent) bool {
	if ev == nil || ev.ID != ComputeNostrEventID(ev) {
		return false
	}
	pubBytes, err := hex.DecodeString(ev.PubKey)
	if err != nil || len(pubBytes) != 32 {
		return false
	}
	idBytes, err := hex.DecodeString(ev.ID)
	if err != nil || len(idBytes) != 32 {
		return false
	}
	sigBytes, err := hex.DecodeString(ev.Sig)
	if err != nil || len(sigBytes) != 64 {
		return false
	}
	return bip340Verify(pubBytes, idBytes, sigBytes)
}
