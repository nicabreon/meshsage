package protocol

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/nicabreon/meshsage/pkg/logger"
)

var (
	activeSyncs         = make(map[peer.ID]mailboxSyncOwner)
	activeSyncsMutex    sync.Mutex
	activeSyncSequence  uint64
	activeFetches       = make(map[peer.ID]mailboxFetchOwner)
	activeFetchesMutex  sync.Mutex
	activeFetchSequence uint64
)

type mailboxSyncOwner struct {
	token      uint64
	ctx        context.Context
	fetchWake  chan struct{}
	preKeyWake chan struct{}
	configWake chan struct{}
}

type mailboxFetchOwner struct {
	token uint64
	ctx   context.Context
}

const (
	mailboxFallbackUnavailable = time.Minute
	mailboxFallbackHealthy     = 5 * time.Minute
	mailboxFallbackJitter      = 10
	preKeyCheckMinInterval     = 30 * time.Second
	preKeyCheckMaxInterval     = 5 * time.Minute
)

var mailboxPollingIntervalSeconds atomic.Int64

func init() {
	mailboxPollingIntervalSeconds.Store(60)
}

// NativeMailboxPollingSupported reports that the native runtime owns bounded
// mailbox fallback polling. Clients can use this to avoid a second poller.
func NativeMailboxPollingSupported() bool { return true }

// SetMailboxPollingInterval configures native fallback polling. Zero disables
// periodic fallback while preserving connection, push, and explicit fetches.
func SetMailboxPollingInterval(seconds int) error {
	if seconds != 0 && (seconds < 30 || seconds > 3600) {
		return fmt.Errorf("mailbox polling interval must be 0 or between 30 and 3600 seconds")
	}
	mailboxPollingIntervalSeconds.Store(int64(seconds))
	activeSyncsMutex.Lock()
	for _, owner := range activeSyncs {
		notifyMailboxWorker(owner.configWake)
	}
	activeSyncsMutex.Unlock()
	return nil
}

func mailboxFallbackInterval(subscribed bool) time.Duration {
	seconds := mailboxPollingIntervalSeconds.Load()
	if seconds <= 0 {
		return 0
	}
	base := time.Duration(seconds) * time.Second
	if subscribed && base < mailboxFallbackHealthy {
		return mailboxFallbackHealthy
	}
	return base
}

func jitteredInterval(base time.Duration, percent int) time.Duration {
	if base <= 0 || percent <= 0 {
		return base
	}
	spread := int64(base) * int64(percent) / 100
	if spread == 0 {
		return base
	}
	return base + time.Duration(rand.Int63n(2*spread+1)-spread)
}

func nextPreKeyCheckInterval(current time.Duration, healthy bool) time.Duration {
	if !healthy {
		return preKeyCheckMinInterval
	}
	if current < preKeyCheckMinInterval {
		current = preKeyCheckMinInterval
	}
	if current >= preKeyCheckMaxInterval/2 {
		return preKeyCheckMaxInterval
	}
	return current * 2
}

func releaseMailboxSync(relayID peer.ID, owner uint64) bool {
	activeSyncsMutex.Lock()
	defer activeSyncsMutex.Unlock()
	current, ok := activeSyncs[relayID]
	if !ok || current.token != owner {
		return false
	}
	delete(activeSyncs, relayID)
	return true
}

func StartMailboxSync(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey) {
	startMailboxSync(ctx, h, relayID, privKey, false)
}

// WakeMailboxSync starts synchronization for a newly connected relay or
// wakes an existing relay worker to fetch mail and check pre-key stock now.
// StartMailboxSync remains a quiet registration API for periodic discovery.
func WakeMailboxSync(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey) {
	startMailboxSync(ctx, h, relayID, privKey, true)
}

func startMailboxSync(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey, wake bool) {
	if ctx == nil || h == nil || relayID == "" {
		return
	}
	// Quick non-blocking guard check before spawning goroutines.
	activeSyncsMutex.Lock()
	if existing, exists := activeSyncs[relayID]; exists && existing.ctx.Err() == nil {
		if wake {
			notifyMailboxWorker(existing.fetchWake)
			notifyMailboxWorker(existing.preKeyWake)
		}
		activeSyncsMutex.Unlock()
		logger.Debug().Str("peerID", relayID.String()).Msg("Mailbox sync already running for relay, skipping duplicate setup")
		return
	}
	// A generation token prevents a late canceled worker from clearing a newer
	// worker's guard after a node restart.
	activeSyncSequence++
	owner := mailboxSyncOwner{
		token:      activeSyncSequence,
		ctx:        ctx,
		fetchWake:  make(chan struct{}, 1),
		preKeyWake: make(chan struct{}, 1),
		configWake: make(chan struct{}, 1),
	}
	activeSyncs[relayID] = owner
	activeSyncsMutex.Unlock()

	go runMailboxSync(ctx, h, relayID, privKey, owner)
}

func notifyMailboxWorker(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func mailboxSyncOwnerIsCurrent(relayID peer.ID, owner uint64) bool {
	activeSyncsMutex.Lock()
	defer activeSyncsMutex.Unlock()
	current, ok := activeSyncs[relayID]
	return ok && current.token == owner && current.ctx.Err() == nil
}

func runMailboxSync(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey, owner mailboxSyncOwner) {
	defer func() {
		releaseMailboxSync(relayID, owner.token)
		logger.Debug().Str("peerID", relayID.String()).Msg("Mailbox sync loop exited, guard released")
	}()

	// Connect-time work is immediate. FetchMailboxMessages retains its
	// per-relay overlap guard, so push/manual/fallback triggers can safely race.
	go FetchMailboxMessages(ctx, h, relayID, privKey)
	go runPreKeyCheckLoop(ctx, h, relayID, privKey, owner.preKeyWake)

	statusChan := make(chan bool, 8)
	go runMailboxSubscriptionLoop(ctx, h, relayID, statusChan)
	runMailboxFallbackLoop(ctx, h, relayID, privKey, owner.token, statusChan, owner.fetchWake, owner.configWake)
}

func runMailboxSubscriptionLoop(ctx context.Context, h host.Host, relayID peer.ID, statusChan chan<- bool) {
	backoff := 15 * time.Second
	for ctx.Err() == nil {
		attempt := make(chan bool, 2)
		go SubscribeNotifications(ctx, h, relayID, attempt)
		var subscribed bool
		select {
		case <-ctx.Done():
			return
		case subscribed = <-attempt:
		}
		select {
		case statusChan <- subscribed:
		case <-ctx.Done():
			return
		}
		if subscribed {
			backoff = 15 * time.Second
			select {
			case <-ctx.Done():
				return
			case <-attempt:
			}
			select {
			case statusChan <- false:
			case <-ctx.Done():
				return
			}
		} else {
			backoff *= 2
			if backoff > mailboxFallbackUnavailable {
				backoff = mailboxFallbackUnavailable
			}
		}
		timer := time.NewTimer(jitteredInterval(backoff, mailboxFallbackJitter))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func runMailboxFallbackLoop(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey, owner uint64, statusChan <-chan bool, wakeChan, configWake <-chan struct{}) {
	runMailboxFallbackLoopWith(ctx, relayID, owner, statusChan, wakeChan, configWake, func(d time.Duration) mailboxFallbackTimer {
		return realMailboxFallbackTimer{timer: time.NewTimer(d)}
	},
		func(d time.Duration, percent int) time.Duration { return jitteredInterval(d, percent) },
		func() { go FetchMailboxMessages(ctx, h, relayID, privKey) },
		func(active bool) {
			if SubscriptionStatusCallback != nil {
				SubscriptionStatusCallback(SubscriptionStatusEvent{RelayID: relayID.String(), Active: active})
			}
		})
}

type mailboxFallbackTimer interface {
	Chan() <-chan time.Time
	Stop() bool
	Reset(time.Duration) bool
}

type realMailboxFallbackTimer struct{ timer *time.Timer }

func (t realMailboxFallbackTimer) Chan() <-chan time.Time { return t.timer.C }
func (t realMailboxFallbackTimer) Stop() bool             { return t.timer.Stop() }
func (t realMailboxFallbackTimer) Reset(d time.Duration) bool {
	return t.timer.Reset(d)
}

type mailboxFallbackTimerFactory func(time.Duration) mailboxFallbackTimer
type mailboxFallbackJitterFunc func(time.Duration, int) time.Duration

func runMailboxFallbackLoopWith(ctx context.Context, relayID peer.ID, owner uint64, statusChan <-chan bool, wakeChan, configWake <-chan struct{}, newTimer mailboxFallbackTimerFactory, jitter mailboxFallbackJitterFunc, fetch func(), onStatus func(bool)) {
	subscribed := false
	knownStatus := false
	var timer mailboxFallbackTimer
	timer = scheduleMailboxFallbackTimer(timer, mailboxFallbackInterval(false), newTimer, jitter)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		var timerChan <-chan time.Time
		if timer != nil {
			timerChan = timer.Chan()
		}
		select {
		case <-ctx.Done():
			return
		case active := <-statusChan:
			if ctx.Err() != nil || (owner != 0 && !mailboxSyncOwnerIsCurrent(relayID, owner)) {
				return
			}
			changed := !knownStatus || active != subscribed
			if !changed {
				continue
			}
			if knownStatus && subscribed && !active {
				fetch()
			}
			knownStatus = true
			subscribed = active
			if onStatus != nil {
				onStatus(active)
			}
			timer = scheduleMailboxFallbackTimer(timer, mailboxFallbackInterval(subscribed), newTimer, jitter)
		case <-wakeChan:
			if ctx.Err() != nil || (owner != 0 && !mailboxSyncOwnerIsCurrent(relayID, owner)) {
				return
			}
			fetch()
			timer = scheduleMailboxFallbackTimer(timer, mailboxFallbackInterval(subscribed), newTimer, jitter)
		case <-configWake:
			if ctx.Err() != nil || (owner != 0 && !mailboxSyncOwnerIsCurrent(relayID, owner)) {
				return
			}
			timer = scheduleMailboxFallbackTimer(timer, mailboxFallbackInterval(subscribed), newTimer, jitter)
		case <-timerChan:
			if ctx.Err() != nil || (owner != 0 && !mailboxSyncOwnerIsCurrent(relayID, owner)) {
				return
			}
			fetch()
			timer = scheduleMailboxFallbackTimer(timer, mailboxFallbackInterval(subscribed), newTimer, jitter)
		}
	}
}

func scheduleMailboxFallbackTimer(timer mailboxFallbackTimer, interval time.Duration, newTimer mailboxFallbackTimerFactory, jitter mailboxFallbackJitterFunc) mailboxFallbackTimer {
	if interval <= 0 {
		if timer != nil {
			timer.Stop()
		}
		return nil
	}
	delay := jitter(interval, mailboxFallbackJitter)
	if timer == nil {
		return newTimer(delay)
	}
	if !timer.Stop() {
		select {
		case <-timer.Chan():
		default:
		}
	}
	timer.Reset(delay)
	return timer
}

func runPreKeyCheckLoop(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey, wake <-chan struct{}) {
	interval := preKeyCheckMinInterval
	for ctx.Err() == nil {
		healthy, err := checkAndRefillPreKeys(ctx, h, relayID, privKey)
		if err != nil {
			logger.Debug().Str("peerID", relayID.String()).Err(err).Msg("Pre-key stock check failed")
		}
		if err == nil {
			interval = nextPreKeyCheckInterval(interval, healthy)
		} else if interval < preKeyCheckMaxInterval/2 {
			interval *= 2
		} else {
			interval = preKeyCheckMaxInterval
		}
		timer := time.NewTimer(jitteredInterval(interval, mailboxFallbackJitter))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-wake:
			timer.Stop()
		}
	}
}

func ReplicateFileToRelays(ctx context.Context, h host.Host, manifestCID string) {
	// Find all connected dedicated relays
	var relays []peer.ID
	for _, p := range h.Network().Peers() {
		protos, err := h.Peerstore().GetProtocols(p)
		if err != nil {
			continue
		}
		isDedicated := false
		for _, proto := range protos {
			if string(proto) == DedicatedProtocolID {
				isDedicated = true
				break
			}
		}
		if isDedicated {
			relays = append(relays, p)
		}
	}

	if len(relays) == 0 {
		logger.Warn().Msg("[Replication] No connected Dedicated Relays found to replicate file")
		return
	}

	logger.Info().Str("cid", manifestCID).Int("count", len(relays)).Msg("[Replication] Requesting file replication to dedicated relays...")

	for _, relayID := range relays {
		go func(rID peer.ID) {
			sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()

			s, err := openMeshsageStream(sCtx, h, rID, protocol.ID(MailboxProtocolID))
			if err != nil {
				logger.Warn().Str("relay", rID.String()).Err(err).Msg("[Replication] Failed to open mailbox stream to relay")
				return
			}
			defer s.Close()

			cmd := fmt.Sprintf("REPLICATE %s\n", manifestCID)
			_, err = s.Write([]byte(cmd))
			if err != nil {
				logger.Warn().Str("relay", rID.String()).Err(err).Msg("[Replication] Failed to write REPLICATE command to relay")
				return
			}

			buf := bufio.NewReader(s)
			resp, err := buf.ReadString('\n')
			if err != nil {
				logger.Warn().Str("relay", rID.String()).Err(err).Msg("[Replication] Failed to read response from relay")
				return
			}

			if strings.TrimSpace(resp) == "OK" {
				logger.Info().Str("relay", rID.String()).Msg("[Replication] Dedicated Relay accepted replication request")
			} else {
				logger.Warn().Str("relay", rID.String()).Str("resp", resp).Msg("[Replication] Dedicated Relay returned non-OK status")
			}
		}(relayID)
	}
}

func StartGlobalMailboxSyncManager(ctx context.Context, h host.Host, privKey crypto.PrivKey) {
	logger.Info().Msg("Starting Global Mailbox Sync Manager (relay discovery)...")
	// Run once at startup so relays which connected before the manager do not
	// wait for the next discovery interval. The per-relay worker owns mailbox
	// fallback and push subscription; this loop only registers newly connected
	// infrastructure peers.
	registerConnectedMailboxRelays(ctx, h, privKey)
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			registerConnectedMailboxRelays(ctx, h, privKey)
		}
	}
}

func registerConnectedMailboxRelays(ctx context.Context, h host.Host, privKey crypto.PrivKey) {
	if h == nil || ctx.Err() != nil {
		return
	}
	for _, relayID := range h.Network().Peers() {
		protos, err := h.Peerstore().GetProtocols(relayID)
		if err != nil {
			continue
		}
		for _, proto := range protos {
			if string(proto) == InfrastructureProtocolID {
				StartMailboxSync(ctx, h, relayID, privKey)
				break
			}
		}
	}
}
