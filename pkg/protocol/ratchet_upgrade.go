package protocol

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// LocalRatchetVersion is the highest Double Ratchet version this build
// speaks. It is announced to contacts in the (end-to-end encrypted) profile
// update, so a relay cannot strip it to force the legacy protocol.
const LocalRatchetVersion = corecrypto.RatchetV2

// x3dhV2Prefix marks a v2 handshake. Older builds do not know it, so it is
// only ever sent to contacts that announced v2.
const x3dhV2Prefix = "X3DH2:"

// ratchetUpgradeInterval bounds automatic upgrade handshakes per contact.
const ratchetUpgradeInterval = 6 * time.Hour

var lastRatchetUpgrade sync.Map // peer ID -> time.Time

type forceNewSessionKey struct{}

// withForceNewSession makes the next secure envelope start a fresh X3DH
// handshake even when a session exists (the old one is archived, so
// messages still in flight under it can be decrypted).
func withForceNewSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, forceNewSessionKey{}, true)
}

func forceNewSessionFrom(ctx context.Context) bool {
	v, _ := ctx.Value(forceNewSessionKey{}).(bool)
	return v
}

// skipSessionReuse reports whether an upgrade handshake must replace the
// stored session: only when forced and the session is older than what a new
// handshake would use. A session that is already current (for example one
// the peer's own upgrade just installed) is reused instead.
func skipSessionReuse(force bool, stored corestore.StoredSession, target peer.ID) bool {
	return force && max(stored.Version, corecrypto.RatchetV1) < handshakeRatchetVersion(target.String())
}

// isX3DHEnvelope reports whether a wire envelope is a handshake of any version.
func isX3DHEnvelope(envelope string) bool {
	return strings.HasPrefix(envelope, "X3DH:") || strings.HasPrefix(envelope, x3dhV2Prefix)
}

// preKeyV2Prefix marks pre-keys of an owner that speaks ratchet v2, so the
// very first handshake can already be v2 (no v1 session followed by an
// upgrade). Pre-key IDs are opaque to relays and older clients, which keep
// storing and serving them unchanged. The ID is not signed, but altering it
// already breaks the handshake (the owner cannot find the key), so a relay
// gains nothing it could not do by dropping the message.
const preKeyV2Prefix = "dr2-"

func newPreKeyID(pub []byte) string {
	id := fmt.Sprintf("%x", sha256.Sum256(pub))[:12]
	if LocalRatchetVersion >= corecrypto.RatchetV2 {
		id = preKeyV2Prefix + id
	}
	return id
}

// x3dhRatchetVersion is the version for a handshake that uses pre-key
// keyID: v2 when the peer announced it or the pre-key advertises it.
func x3dhRatchetVersion(target, keyID string) int {
	if v := handshakeRatchetVersion(target); v >= corecrypto.RatchetV2 {
		return v
	}
	if LocalRatchetVersion >= corecrypto.RatchetV2 && strings.HasPrefix(keyID, preKeyV2Prefix) {
		return corecrypto.RatchetV2
	}
	return corecrypto.RatchetV1
}

// handshakeRatchetVersion is the version a new handshake with target uses:
// v2 only when target has announced it.
func handshakeRatchetVersion(target string) int {
	if corestore.GetPeerRatchetVersion(target) >= corecrypto.RatchetV2 && LocalRatchetVersion >= corecrypto.RatchetV2 {
		return corecrypto.RatchetV2
	}
	return corecrypto.RatchetV1
}

// notePeerRatchetVersion stores a version announced by peer and, when both
// sides support v2 but the active session is still v1, upgrades it.
func notePeerRatchetVersion(h host.Host, peerID peer.ID, version int) {
	if version < corecrypto.RatchetV1 {
		return
	}
	if version > 255 {
		version = 255
	}
	if err := corestore.SavePeerRatchetVersion(peerID.String(), version); err != nil {
		logger.Warn().Err(err).Str("peerID", peerID.String()).Msg("Failed to store peer ratchet version")
		return
	}
	maybeUpgradeSession(h, peerID)
}

// needsRatchetUpgrade reports whether the active session with peerID is
// older than what both sides support. No session means the next handshake
// already uses the right version.
func needsRatchetUpgrade(peerID string) bool {
	if handshakeRatchetVersion(peerID) < corecrypto.RatchetV2 {
		return false
	}
	stored, err := corestore.LoadSessionState(peerID)
	if err != nil || stored.RootKey == "" {
		return false
	}
	return stored.Version < corecrypto.RatchetV2
}

func maybeUpgradeSession(h host.Host, peerID peer.ID) {
	if h == nil || !needsRatchetUpgrade(peerID.String()) {
		return
	}
	now := time.Now()
	if last, ok := lastRatchetUpgrade.Load(peerID.String()); ok {
		if t, ok := last.(time.Time); ok && now.Sub(t) < ratchetUpgradeInterval {
			return
		}
	}
	lastRatchetUpgrade.Store(peerID.String(), now)
	go func() {
		defer logger.RecoverLoop("ratchetUpgrade")
		// Not tied to the receive that triggered it, which ends right away.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := upgradeSession(ctx, h, peerID); err != nil {
			logger.Warn().Err(err).Str("peerID", peerID.String()).Msg("Ratchet upgrade handshake failed; will retry later")
			lastRatchetUpgrade.Delete(peerID.String())
			return
		}
		logger.Info().Str("peerID", peerID.String()).Msg("Ratchet upgrade: sent v2 handshake")
	}()
}

// upgradeSession starts a v2 handshake carrying a silent handshake ack.
func upgradeSession(ctx context.Context, h host.Host, peerID peer.ID) error {
	priv := h.Peerstore().PrivKey(h.ID())
	if priv == nil {
		return fmt.Errorf("local private key not found in peerstore")
	}
	id, err := newMessageID()
	if err != nil {
		return err
	}
	env := MessageEnvelope{ID: "hshk-" + id[:12], Type: MsgTypeHandshakeAck, Timestamp: time.Now().UnixNano()}
	return sendSecureEnvelope(withForceNewSession(ctx), h, priv, peerID, env)
}
