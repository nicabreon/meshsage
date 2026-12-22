package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	corenet "github.com/nicabreon/meshsage/pkg/network"
	"github.com/stretchr/testify/require"
)

func resetSeedResolver(t *testing.T) {
	t.Cleanup(func() {
		seedResolverMu.Lock()
		seedResolver, lastDynamicSeeds = nil, ""
		seedResolverMu.Unlock()
		setDynamicBootstrapSeeds(nil)
	})
}

// With no relay connected, a relay list signed by the publisher is fetched
// from the DHT, installed as trusted seeds, and triggers a reconnect.
func TestDHTRelayListUsedOnlyWhenNoRelayConnected(t *testing.T) {
	resetSeedResolver(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	relay := "/ip4/203.0.113.7/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"
	bundle, err := corenet.SignSeedBundle(priv, 10, time.Now().Add(time.Hour), []string{relay})
	require.NoError(t, err)
	payload, err := corenet.EncodeCompactBEP44Payload(bundle)
	require.NoError(t, err)

	r := initSeedResolver(hex.EncodeToString(pub), t.TempDir())
	require.NotNil(t, r)
	lookups := 0
	r.SetBEP44Fetcher(func(context.Context, []string, ed25519.PublicKey, []byte) ([]byte, int64, error) {
		lookups++
		return payload, 10, nil
	})

	// A connected relay: no lookup.
	maybeResolveDynamicSeeds(context.Background(), 1, func() { t.Fatal("unexpected reconnect") })
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, lookups)

	done := make(chan struct{})
	maybeResolveDynamicSeeds(context.Background(), 0, func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay list from DHT was not applied")
	}
	targets := buildBootstrapTargets(nil, "", "")
	require.Len(t, targets, 1)
	require.Equal(t, "12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95", targets[0].ID.String())
}

// A list signed by anyone other than the embedded publisher is ignored.
func TestDHTRelayListWithWrongSignatureIsIgnored(t *testing.T) {
	resetSeedResolver(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, attacker, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	bundle, err := corenet.SignSeedBundle(attacker, 10, time.Now().Add(time.Hour),
		[]string{"/ip4/203.0.113.9/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"})
	require.NoError(t, err)
	payload, err := corenet.EncodeCompactBEP44Payload(bundle)
	require.NoError(t, err)

	r := initSeedResolver(hex.EncodeToString(pub), t.TempDir())
	r.SetBEP44Fetcher(func(context.Context, []string, ed25519.PublicKey, []byte) ([]byte, int64, error) {
		return payload, 10, nil
	})
	maybeResolveDynamicSeeds(context.Background(), 0, func() { t.Fatal("forged relay list applied") })
	require.Eventually(t, func() bool { return !seedResolverBusy.Load() }, 5*time.Second, 10*time.Millisecond)
	require.Empty(t, buildBootstrapTargets(nil, "", ""))
}

// Without an embedded publisher key the lookup is disabled.
func TestDHTRelayListDisabledWithoutPublisherKey(t *testing.T) {
	resetSeedResolver(t)
	require.Nil(t, initSeedResolver("", t.TempDir()))
	maybeResolveDynamicSeeds(context.Background(), 0, func() { t.Fatal("lookup without publisher key") })
}

// The embedded publisher key must be a valid Ed25519 public key, or the DHT
// relay-list lookup silently stays off in release builds.
func TestEmbeddedPublisherKeyIsValid(t *testing.T) {
	resetSeedResolver(t)
	require.NotNil(t, initSeedResolver(BootstrapPublisherKey, t.TempDir()))
}
