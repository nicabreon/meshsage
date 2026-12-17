package network

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"
)

func TestIsSupportedBootstrapMultiaddrSupportsDNSAndRejectsTCP(t *testing.T) {
	const pid = "12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"
	require.True(t, IsSupportedBootstrapMultiaddr("/ip4/103.127.138.103/udp/4004/quic-v1/p2p/"+pid))
	require.True(t, IsSupportedBootstrapMultiaddr("/dns4/seed1.meshsage.example/udp/4004/quic-v1/p2p/"+pid))
	require.True(t, IsSupportedBootstrapMultiaddr("/dns6/seed2.meshsage.example/udp/4004/quic-v1/p2p/"+pid))
	require.False(t, IsSupportedBootstrapMultiaddr("/ip4/103.127.138.103/tcp/4004/p2p/"+pid))
	require.False(t, IsSupportedBootstrapMultiaddr("/ip4/192.168.1.5/udp/4004/quic-v1/p2p/"+pid))
	require.False(t, IsSupportedBootstrapMultiaddr("/dns4/localhost/udp/4004/quic-v1/p2p/"+pid))
}

func TestSignedSeedBundleVerifyTamperExpiryRollbackAndCap(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()

	seeds := []string{
		"/dns4/seed1.meshsage.example/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
		"/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
	}

	bundle, err := SignSeedBundle(priv, 5, now.Add(24*time.Hour), seeds)
	require.NoError(t, err)
	require.NoError(t, VerifySeedBundle(pub, bundle, 1, now))

	// Rollback must be rejected.
	require.ErrorIs(t, VerifySeedBundle(pub, bundle, 6, now), ErrSeedBundleRollback)

	// Expired bundle must be rejected.
	require.ErrorIs(t, VerifySeedBundle(pub, bundle, 1, now.Add(25*time.Hour)), ErrSeedBundleExpired)

	// Tampering seeds breaks Ed25519 signature.
	tampered := *bundle
	tampered.Seeds = []string{"/dns4/evil.example/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"}
	require.ErrorIs(t, VerifySeedBundle(pub, &tampered, 1, now), ErrSeedBundleInvalidSig)

	// Compact BEP-44 payload stays well under 900 bytes and round-trips cleanly.
	compact, err := EncodeCompactBEP44Payload(bundle)
	require.NoError(t, err)
	require.LessOrEqual(t, len(compact), MaxBEP44PayloadBytes)
	decoded, err := DecodeCompactBEP44Payload(compact)
	require.NoError(t, err)
	require.NoError(t, VerifySeedBundle(pub, decoded, 5, now))

	// Oversized payload > 900 bytes must be rejected before decompression.
	oversized := make([]byte, MaxBEP44PayloadBytes+1)
	_, err = DecodeCompactBEP44Payload(oversized)
	require.ErrorIs(t, err, ErrSeedBundleOversized)

	// DNS TXT round-trip.
	txt, err := EncodeDNSTXTSeedRecord(bundle)
	require.NoError(t, err)
	fromTXT, err := ParseDNSTXTSeedRecord(txt)
	require.NoError(t, err)
	require.NoError(t, VerifySeedBundle(pub, fromTXT, 5, now))
}

func TestBEP44LiveLoopbackFetchAndComplianceGuardrails(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	salt := []byte(DefaultBEP44Salt)
	now := time.Now().UTC()

	seeds := []string{
		"/dns4/seed-a.meshsage.example/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
	}
	bundle, err := SignSeedBundle(priv, 10, now.Add(48*time.Hour), seeds)
	require.NoError(t, err)
	compact, err := EncodeCompactBEP44Payload(bundle)
	require.NoError(t, err)

	bep44Sig, err := SignBEP44Mutable(priv, salt, 10, compact)
	require.NoError(t, err)
	require.True(t, VerifyBEP44Mutable(pub, salt, 10, compact, bep44Sig))

	// Stand up a local loopback UDP mock BEP-44 KRPC node.
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = serverConn.Close() })

	var nodeID [20]byte
	copy(nodeID[:], "12345678901234567890")
	go func() {
		buf := make([]byte, 2048)
		for {
			n, remote, err := serverConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			top, _, err := parseBencodeDict(buf[:n], 0)
			if err != nil {
				continue
			}
			txID, _ := top["t"].([]byte)
			resp := encodeKRPCGetResponse(txID, nodeID[:], pub, bep44Sig, compact, 10, nil)
			_, _ = serverConn.WriteToUDP(resp, remote)
		}
	}()

	gotVal, gotSeq, err := FetchBEP44Mutable(context.Background(), []string{serverConn.LocalAddr().String()}, pub, salt)
	require.NoError(t, err)
	require.EqualValues(t, 10, gotSeq)
	require.Equal(t, compact, gotVal)

	// Verify BootstrapFallbackResolver compliance guardrails:
	// 1. Skips remote lookup when activeSeedCount > 0.
	// 2. Falls back to BEP-44 when DNS fails & activeSeedCount == 0.
	// 3. Caches result >= 6 hours and respects >= 15 min cooldown.
	dir := t.TempDir()
	currentTime := now
	var remoteCalls atomic.Int32
	resolver := NewBootstrapFallbackResolver(pub, "meshsage.example", dir)
	resolver.nowFn = func() time.Time { return currentTime }
	resolver.bep44Routers = []string{serverConn.LocalAddr().String()}
	resolver.dnsLookup = func(ctx context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("dns blocked")
	}
	resolver.bep44Get = func(ctx context.Context, routers []string, p ed25519.PublicKey, s []byte) ([]byte, int64, error) {
		remoteCalls.Add(1)
		return FetchBEP44Mutable(ctx, routers, p, s)
	}

	// Active seeds connected -> MUST NOT query BEP-44.
	_, err = resolver.ResolveIfNeeded(context.Background(), 1)
	require.NoError(t, err)
	require.Zero(t, remoteCalls.Load(), "BEP-44 fallback must not fire when >=1 seed is connected")

	// 0 active seeds -> queries BEP-44 once and caches result.
	gotSeeds, err := resolver.ResolveIfNeeded(context.Background(), 0)
	require.NoError(t, err)
	require.Equal(t, seeds, gotSeeds)
	require.EqualValues(t, 1, remoteCalls.Load())

	// Within 6-hour cache TTL -> returns cached seeds without another DHT lookup.
	currentTime = currentTime.Add(2 * time.Hour)
	gotSeeds, err = resolver.ResolveIfNeeded(context.Background(), 0)
	require.NoError(t, err)
	require.Equal(t, seeds, gotSeeds)
	require.EqualValues(t, 1, remoteCalls.Load())

	// Simulate cache cleared but within 15-minute cooldown -> cooldown blocks spam.
	resolver.mu.Lock()
	resolver.cached = nil
	resolver.lastLookup = currentTime
	resolver.mu.Unlock()
	currentTime = currentTime.Add(5 * time.Minute)
	_, err = resolver.ResolveIfNeeded(context.Background(), 0)
	require.ErrorIs(t, err, ErrBootstrapCooldown)
	require.EqualValues(t, 1, remoteCalls.Load())

	// Salt > 64 bytes rejected.
	_, err = ComputeBEP44Target(pub, make([]byte, MaxBEP44SaltBytes+1))
	require.ErrorIs(t, err, ErrBEP44SaltTooLong)
}

func TestPublicBackupDisabledBlocksBEP44AndResolver(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	prev := IsPublicBackupEnabled()
	SetPublicBackupEnabled(false)
	t.Cleanup(func() { SetPublicBackupEnabled(prev) })

	_, _, err = FetchBEP44Mutable(context.Background(), []string{"127.0.0.1:1"}, pub, []byte(DefaultBEP44Salt))
	require.ErrorIs(t, err, ErrPublicBackupDisabled)

	var called atomic.Int32
	resolver := NewBootstrapFallbackResolver(pub, "seeds.example", t.TempDir())
	resolver.dnsLookup = func(context.Context, string) ([]string, error) {
		called.Add(1)
		return nil, nil
	}
	resolver.bep44Get = func(context.Context, []string, ed25519.PublicKey, []byte) ([]byte, int64, error) {
		called.Add(1)
		return nil, 0, nil
	}
	_, err = resolver.ResolveIfNeeded(context.Background(), 0)
	require.ErrorIs(t, err, ErrPublicBackupDisabled)
	require.Zero(t, called.Load(), "zero remote packets allowed when public backup is disabled")
}

func TestGaterTrustedRelayAllowRevokeAndEviction(t *testing.T) {
	prevClientOnly := IsClientOnly()
	SetIsClientOnly(true)
	t.Cleanup(func() {
		SetIsClientOnly(prevClientOnly)
		ClearEvictedRelays()
	})

	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	h, err := mn.GenPeer()
	require.NoError(t, err)
	trustedPeer, err := mn.GenPeer()
	require.NoError(t, err)
	evictedPeer, err := mn.GenPeer()
	require.NoError(t, err)

	gater := NewRestrictedConnectionGater(nil)
	gater.h = h
	gater.connectedRelaysCount = 1 // disable 0-relay open fallback so gater enforces rules

	require.False(t, gater.isAllowed(trustedPeer.ID()))
	AllowTrustedRelay(trustedPeer.ID())
	require.True(t, gater.isAllowed(trustedPeer.ID()), "trusted dynamic/custom relay must be allowed by gater")

	RevokeTrustedRelay(trustedPeer.ID())
	require.False(t, gater.isAllowed(trustedPeer.ID()), "revoked relay must no longer be whitelisted")

	MarkRelayEvicted(evictedPeer.ID())
	require.True(t, IsRelayEvicted(evictedPeer.ID()))
	require.False(t, gater.isAllowed(evictedPeer.ID()), "evicted PEX relay must be blocked by gater")

	AllowTrustedRelay(evictedPeer.ID())
	require.False(t, IsRelayEvicted(evictedPeer.ID()), "explicitly trusting a relay clears eviction mark")
	require.True(t, gater.isAllowed(evictedPeer.ID()))
}
