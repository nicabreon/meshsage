package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
)

// The DHT relay-list lookup runs only when no relay is connected; the
// resolver itself enforces a 15-minute lookup cooldown and a 6-hour cache.
var (
	seedResolverMu   sync.Mutex
	seedResolver     *corenet.BootstrapFallbackResolver
	seedResolverBusy atomic.Bool
	lastDynamicSeeds string
)

const seedResolveTimeout = 90 * time.Second

// initSeedResolver sets up the resolver for publisherHex and applies any
// relay list cached from an earlier lookup.
func initSeedResolver(publisherHex, dataDir string) *corenet.BootstrapFallbackResolver {
	pub, err := hex.DecodeString(strings.TrimSpace(publisherHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil
	}
	r := corenet.NewBootstrapFallbackResolver(ed25519.PublicKey(pub), "", dataDir)
	seedResolverMu.Lock()
	seedResolver = r
	seedResolverMu.Unlock()
	if cached := r.CachedSeeds(); len(cached) > 0 {
		applyDynamicSeeds(cached)
	}
	return r
}

// applyDynamicSeeds installs seeds and reports whether the set changed.
func applyDynamicSeeds(seeds []string) bool {
	sorted := append([]string(nil), seeds...)
	sort.Strings(sorted)
	key := strings.Join(sorted, "\n")
	seedResolverMu.Lock()
	changed := key != lastDynamicSeeds
	lastDynamicSeeds = key
	seedResolverMu.Unlock()
	if changed {
		setDynamicBootstrapSeeds(seeds)
	}
	return changed
}

// maybeResolveDynamicSeeds starts one background lookup when no relay is
// connected and calls onNew if it produced a different relay list.
func maybeResolveDynamicSeeds(ctx context.Context, connectedRelays int, onNew func()) {
	seedResolverMu.Lock()
	r := seedResolver
	seedResolverMu.Unlock()
	if r == nil || connectedRelays > 0 || !corenet.IsPublicBackupEnabled() {
		return
	}
	if !seedResolverBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer seedResolverBusy.Store(false)
		defer logger.RecoverLoop("seedResolver")
		lookupCtx, cancel := context.WithTimeout(ctx, seedResolveTimeout)
		defer cancel()
		seeds, err := r.ResolveIfNeeded(lookupCtx, 0)
		if len(seeds) == 0 {
			if err != nil {
				logger.Debug().Err(err).Msg("DHT relay list lookup returned nothing")
			}
			return
		}
		if applyDynamicSeeds(seeds) {
			logger.Info().Int("relays", len(seeds)).Msg("Relay list from DHT applied; reconnecting")
			if onNew != nil {
				onNew()
			}
		}
	}()
}
