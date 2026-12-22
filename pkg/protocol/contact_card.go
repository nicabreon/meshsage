package protocol

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/multiformats/go-multiaddr"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const (
	ContactCardURIPrefix    = "meshsage://contact/"
	contactCardDomain       = "meshsage-contact-card-v1"
	MaxContactCardURILength = 4096
	maxContactCardDecompr   = 8192
	maxContactCardAddrs     = 4
	maxContactCardAliasLen  = 64
)

// ContactCard is a self-authenticating, Ed25519-signed offline invite bundle
// suitable for QR codes or deep links. It allows two Meshsage clients to pair
// and initiate E2EE chat without any bootstrap seed or relay.
type ContactCard struct {
	Version   int         `json:"v"`
	PeerID    string      `json:"p"`
	PubKeyB64 string      `json:"k"`
	Alias     string      `json:"a,omitempty"`
	Addrs     []string    `json:"m,omitempty"`
	NostrPub  string      `json:"n,omitempty"`
	PreKey    *OneTimeKey `json:"pk,omitempty"`
	IssuedAt  int64       `json:"t"`
	Signature string      `json:"sig"`
}

func canonicalContactCardBytes(c *ContactCard) []byte {
	var buf bytes.Buffer
	buf.WriteString(contactCardDomain)
	buf.WriteByte('\n')
	fmt.Fprintf(&buf, "%d\n%s\n%s\n%s\n%s\n%d\n", c.Version, c.PeerID, c.PubKeyB64, c.Alias, c.NostrPub, c.IssuedAt)
	for _, a := range c.Addrs {
		buf.WriteString(a)
		buf.WriteByte('\n')
	}
	if c.PreKey != nil {
		buf.WriteString(c.PreKey.KeyID)
		buf.WriteByte('\n')
		buf.WriteString(c.PreKey.PublicKey)
		buf.WriteByte('\n')
		buf.WriteString(c.PreKey.Signature)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// ExportContactCard creates a signed, compressed `meshsage://contact/...` URI
// carrying the local identity, alias, up to 4 active non-TCP multiaddrs,
// derived Nostr emergency routing pubkey, and 1 signed X3DH Pre-Key (if DB is open).
func ExportContactCard(h host.Host, priv crypto.PrivKey, alias string) (string, error) {
	if priv == nil {
		return "", fmt.Errorf("missing local private key")
	}
	pub := priv.GetPublic()
	if pub == nil {
		return "", fmt.Errorf("missing local public key")
	}
	localID, err := peer.IDFromPublicKey(pub)
	if err != nil {
		return "", err
	}
	pubBytes, err := crypto.MarshalPublicKey(pub)
	if err != nil {
		return "", err
	}

	cleanAlias := strings.TrimSpace(alias)
	if len(cleanAlias) > maxContactCardAliasLen {
		cleanAlias = cleanAlias[:maxContactCardAliasLen]
	}

	var addrs []string
	if h != nil {
		seen := make(map[string]struct{})
		for _, ma := range h.Addrs() {
			if len(addrs) >= maxContactCardAddrs {
				break
			}
			s := ma.String()
			if strings.Contains(s, "/tcp/") || strings.Contains(s, "127.0.0.1") || strings.Contains(s, "::1") {
				continue
			}
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			addrs = append(addrs, s)
		}
	}

	_, nostrPubHex, _ := DeriveNostrRoutingKey(priv)

	var embeddedPreKey *OneTimeKey
	if corestore.DB() != nil {
		_, _ = EnsureLocalPreKeyStock(localID, priv, DefaultMinLocalPreKeys)
		if keyID, pkPub, pkSig, err := corestore.FetchOnePreKey(localID.String(), localID.String()); err == nil && pkPub != "" {
			embeddedPreKey = &OneTimeKey{
				KeyID:     keyID,
				PublicKey: pkPub,
				Signature: pkSig,
			}
		}
	}

	card := &ContactCard{
		Version:   1,
		PeerID:    localID.String(),
		PubKeyB64: base64.StdEncoding.EncodeToString(pubBytes),
		Alias:     cleanAlias,
		Addrs:     addrs,
		NostrPub:  nostrPubHex,
		PreKey:    embeddedPreKey,
		IssuedAt:  time.Now().UTC().Unix(),
	}

	sigBytes, err := priv.Sign(canonicalContactCardBytes(card))
	if err != nil {
		return "", err
	}
	card.Signature = base64.RawURLEncoding.EncodeToString(sigBytes)

	raw, err := json.Marshal(card)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}

	uri := ContactCardURIPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes())
	if len(uri) > MaxContactCardURILength {
		return "", fmt.Errorf("contact card URI exceeds maximum length")
	}
	return uri, nil
}

// ParseAndVerifyContactCard decodes and cryptographically verifies a
// `meshsage://contact/...` URI including PeerID binding, signature, multiaddrs,
// and embedded Pre-Key signature.
func ParseAndVerifyContactCard(uri string) (*ContactCard, error) {
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, ContactCardURIPrefix) {
		return nil, fmt.Errorf("invalid contact card URI prefix")
	}
	if len(trimmed) > MaxContactCardURILength {
		return nil, fmt.Errorf("contact card URI too large")
	}

	compressed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, ContactCardURIPrefix))
	if err != nil {
		return nil, fmt.Errorf("invalid contact card encoding: %w", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("invalid contact card compression: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxContactCardDecompr+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxContactCardDecompr {
		return nil, fmt.Errorf("contact card payload exceeds safety limit")
	}

	var card ContactCard
	if err := decodeSingleJSON(raw, &card); err != nil {
		return nil, fmt.Errorf("invalid contact card JSON: %w", err)
	}
	if card.Version != 1 || card.PeerID == "" || card.PubKeyB64 == "" || card.Signature == "" {
		return nil, fmt.Errorf("incomplete contact card fields")
	}
	if len(card.Alias) > maxContactCardAliasLen || len(card.Addrs) > maxContactCardAddrs {
		return nil, fmt.Errorf("contact card field limits exceeded")
	}

	pid, err := peer.Decode(card.PeerID)
	if err != nil {
		return nil, fmt.Errorf("invalid peer ID in contact card: %w", err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(card.PubKeyB64)
	if err != nil {
		return nil, fmt.Errorf("invalid public key encoding: %w", err)
	}
	pub, err := crypto.UnmarshalPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	derivedID, err := peer.IDFromPublicKey(pub)
	if err != nil || derivedID != pid {
		return nil, fmt.Errorf("contact card public key does not match peer ID")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(card.Signature)
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding: %w", err)
	}
	ok, err := pub.Verify(canonicalContactCardBytes(&card), sigBytes)
	if err != nil || !ok {
		return nil, fmt.Errorf("invalid contact card signature")
	}

	for _, a := range card.Addrs {
		if strings.Contains(a, "/tcp/") {
			return nil, fmt.Errorf("unsupported TCP address in contact card")
		}
		if _, err := multiaddr.NewMultiaddr(a); err != nil {
			return nil, fmt.Errorf("invalid multiaddr in contact card: %w", err)
		}
	}

	if card.PreKey != nil {
		if err := verifyPreKey(pub, *card.PreKey); err != nil {
			return nil, fmt.Errorf("invalid pre-key in contact card: %w", err)
		}
	}

	return &card, nil
}

// ImportContactCard verifies a signed contact card, whitelists the peer in
// SQLite profile_store, registers their multiaddrs in Peerstore, and caches
// their verified Pre-Key locally for instant seedless X3DH initiation.
func ImportContactCard(h host.Host, uri string) (*ContactCard, error) {
	card, err := ParseAndVerifyContactCard(uri)
	if err != nil {
		return nil, err
	}
	pid, err := peer.Decode(card.PeerID)
	if err != nil {
		return nil, err
	}

	if h != nil {
		var maddrs []multiaddr.Multiaddr
		for _, a := range card.Addrs {
			if ma, err := multiaddr.NewMultiaddr(a); err == nil {
				maddrs = append(maddrs, ma)
			}
		}
		if len(maddrs) > 0 {
			h.Peerstore().AddAddrs(pid, maddrs, peerstore.AddressTTL)
		}
	}

	if corestore.DB() != nil {
		_ = corestore.EnsurePeerProfileRow(card.PeerID)
		if corestore.ValidNostrPub(card.NostrPub) {
			_ = corestore.SaveContactNostrPub(card.PeerID, card.NostrPub)
		}
		if card.PreKey != nil {
			_ = corestore.SavePreKeyOwnerPublicKey(card.PeerID, card.PubKeyB64)
			_ = corestore.SavePreKey(card.PeerID, card.PreKey.KeyID, card.PreKey.PublicKey, "", card.PreKey.Signature)
		}
	}

	return card, nil
}

func cachedPreKeyOwnerPubKey(targetID peer.ID) (crypto.PubKey, error) {
	if pub, err := targetID.ExtractPublicKey(); err == nil && pub != nil {
		return pub, nil
	}
	pubB64, err := corestore.LoadPreKeyOwnerPublicKey(targetID.String())
	if err != nil {
		return nil, err
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, err
	}
	pub, err := crypto.UnmarshalPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	derived, err := peer.IDFromPublicKey(pub)
	if err != nil || derived != targetID {
		return nil, fmt.Errorf("cached pre-key owner public key mismatch")
	}
	return pub, nil
}
