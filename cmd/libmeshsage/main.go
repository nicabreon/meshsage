package main

/*
#cgo CFLAGS: -I/opt/homebrew/Caskroom/flutter/3.38.9/flutter/bin/cache/dart-sdk/include
#include <stdlib.h>
#include "dart_api_dl.h"

// Helper function to post string messages via Dart_PostCObject_DL
static int post_string_to_dart(int64_t port_id, const char* str) {
    if (Dart_PostCObject_DL == NULL) {
        return 0;
    }
    Dart_CObject obj;
    obj.type = Dart_CObject_kString;
    obj.value.as_string = str;
    return Dart_PostCObject_DL(port_id, &obj) ? 1 : 0;
}
*/
import "C"

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/multiformats/go-multiaddr"

	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

var (
	globalPortIDs []int64
	portMutex     sync.RWMutex
)

// BootstrapPublisherKey is the hex Ed25519 public key that signs the relay
// list published on the BitTorrent DHT (see cmd/seed-publisher). Empty
// disables the DHT relay-list lookup.
var BootstrapPublisherKey = "302ce694ac482260440b0e7fab0d4e33ba81f3ba7bd237618c96f6f6ead26c62"

var DefaultSeeds = []string{
	"/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
}

// -----------------------------------------------------------------------------
// THREAD-SAFE EVENT QUEUE (Go -> Dart FFI Bridge)
// -----------------------------------------------------------------------------

type Queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	events []string
	closed bool
	// lastDropWarn rate-limits the overflow warning to once per minute.
	lastDropWarn time.Time
}

// maxQueuedEvents bounds events buffered while no Dart port is registered;
// the oldest event is dropped on overflow so Push never blocks and the queue
// cannot grow without limit.
const maxQueuedEvents = 5000

func NewQueue() *Queue {
	q := &Queue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func removeFailedPorts(failed []int64) {
	portMutex.Lock()
	defer portMutex.Unlock()

	var active []int64
	for _, p := range globalPortIDs {
		keep := true
		for _, f := range failed {
			if p == f {
				keep = false
				break
			}
		}
		if keep {
			active = append(active, p)
		}
	}
	globalPortIDs = active
}

func (q *Queue) Push(event string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}

	portMutex.RLock()
	ports := make([]int64, len(globalPortIDs))
	copy(ports, globalPortIDs)
	portMutex.RUnlock()

	if len(ports) > 0 {
		cStr := C.CString(event)
		var failed []int64
		for _, portID := range ports {
			ok := C.post_string_to_dart(C.int64_t(portID), cStr)
			if ok == 0 {
				failed = append(failed, portID)
			}
		}
		C.free(unsafe.Pointer(cStr))

		if len(failed) > 0 {
			go removeFailedPorts(failed)
		}
	} else {
		if len(q.events) >= maxQueuedEvents {
			// No Dart port is consuming: drop the OLDEST event to stay bounded.
			q.events = q.events[1:]
			if time.Since(q.lastDropWarn) > time.Minute {
				q.lastDropWarn = time.Now()
				// Must NOT use logger here: the logger writes through EventWriter,
				// which calls Push again and would re-acquire q.mu (deadlock).
				fmt.Fprintf(os.Stderr, "[Go EventQueue] overflow: dropped oldest queued event (cap %d, no Dart port registered)\n", maxQueuedEvents)
			}
		}
		q.events = append(q.events, event)
		q.cond.Signal()
	}
}

func (q *Queue) FlushPending(portID int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.events) == 0 {
		return
	}
	// Use raw stdout print to avoid recursive logging deadlocks
	fmt.Printf("[Go EventQueue] Flushing %d pending events to registered Dart Port %d\n", len(q.events), portID)
	cStrList := make([]*C.char, len(q.events))
	for i, event := range q.events {
		cStrList[i] = C.CString(event)
	}

	ok := 1
	for _, cStr := range cStrList {
		if ok == 1 {
			ok = int(C.post_string_to_dart(C.int64_t(portID), cStr))
		}
		C.free(unsafe.Pointer(cStr))
	}
	q.events = nil

	if ok == 0 {
		go removeFailedPorts([]int64{portID})
	}
}

// Close wakes up all blocked Pop() callers so they can exit cleanly.
func (q *Queue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.cond.Broadcast()
}

// Pop returns the next event, or empty string after ~500ms timeout or if queue is closed.
// This prevents the Dart isolate from blocking forever when the app restarts.
func (q *Queue) Pop() string {
	q.mu.Lock()
	defer q.mu.Unlock()

	timedOut := false
	timer := time.AfterFunc(500*time.Millisecond, func() {
		q.mu.Lock()
		timedOut = true
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	for len(q.events) == 0 && !q.closed && !timedOut {
		q.cond.Wait()
	}

	if len(q.events) == 0 {
		return "" // queue closed or timeout
	}
	event := q.events[0]
	q.events = q.events[1:]
	return event
}

var eventQueue = newQueueSlot()

// EventWriter redirects log & system messages directly to our Event Queue
type EventWriter struct {
	original io.Writer
}

func (ew *EventWriter) Write(p []byte) (n int, err error) {
	n, err = ew.original.Write(p)
	cleanStr := string(p)

	// Wrap in log JSON event
	logEv := map[string]string{
		"type":    "log",
		"content": cleanStr,
	}
	data, _ := json.Marshal(logEv)
	eventQueue.Push(string(data))
	return
}

func isKnownChatPeer(peerID string) bool {
	// 1. Check if they have an alias
	if _, err := corestore.FindAliasByPeerID(peerID); err == nil {
		return true
	}
	// 2. Check if they have a profile
	if disp, _, _, _, err := corestore.GetPeerProfile(peerID); err == nil && disp != "" {
		return true
	}
	// 3. Check if there are messages with this peer in messages table
	if corestore.DB() != nil {
		var count int
		err := corestore.DB().QueryRow(`SELECT COUNT(1) FROM messages WHERE sender_id = ? OR recipient_id = ? LIMIT 1`, peerID, peerID).Scan(&count)
		if err == nil && count > 0 {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// EXPORTED C FUNCTIONS
// -----------------------------------------------------------------------------

//export StartNode
func StartNode(dbPathStr, idPathStr *C.char, port C.int, isClientOnlyVal C.int, enableRelayVal C.int) (ret *C.char) {
	defer RecoverFFIPanic("StartNode", &ret)

	nodeLifecycleMu.Lock()
	defer nodeLifecycleMu.Unlock()
	stopNodeRuntime()
	eventQueue.Reset()

	// Reset the globalPortIDs so pending startup events are queued until Dart registers its new Port ID.
	// This prevents Go from pushing events to the dead port ID from the pre-restart Dart VM session.
	portMutex.Lock()
	globalPortIDs = nil
	portMutex.Unlock()

	dbPath := C.GoString(dbPathStr)
	idPath := C.GoString(idPathStr)
	isClientOnly := isClientOnlyVal != 0

	// Initialize global network modes early so NewNode can access them
	corenet.IsDedicated = false
	corenet.SetIsClientOnly(isClientOnly)
	corenet.SetForceClientOnly(isClientOnly)

	// 1. Direct standard log output & logger output to our JSON event queue
	errWriter := &EventWriter{original: os.Stderr}
	logger.SetOutput(errWriter)
	logger.SetDisplayWriter(&EventWriter{original: os.Stdout})

	logger.Info().Msg("Starting embedded Go Meshsage Node...")

	// 2. Create directories
	for _, path := range []string{idPath, dbPath} {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return C.CString("Failed to create folder " + dir + ": " + err.Error())
		}
	}

	// 3. Identity Setup
	var priv crypto.PrivKey
	var err error
	if _, err = os.Stat(idPath); os.IsNotExist(err) {
		logger.Info().Msg("Generating new P2P identity key...")
		priv, _, err = corecrypto.GenerateKeyPair()
		if err != nil {
			return C.CString("Failed to generate keys: " + err.Error())
		}
		if err := corestore.SavePrivateKey(priv, idPath); err != nil {
			return C.CString("Failed to save private key: " + err.Error())
		}
	} else {
		logger.Info().Msg("Loading existing P2P identity...")
		priv, err = corestore.LoadPrivateKey(idPath)
		if err != nil {
			return C.CString("Failed to load private key: " + err.Error())
		}
	}

	// Initialize SQLite encryption key before initializing database
	if priv != nil {
		if rawKeyBytes, err := priv.Raw(); err == nil {
			corestore.SetDBEncryptionKey(rawKeyBytes)
		}
	}

	// 4. Database Setup
	if err := corestore.InitDatabase(dbPath); err != nil {
		return C.CString("Failed to init SQLite: " + err.Error())
	}
	localPeerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return C.CString("Failed to read local peer identity: " + err.Error())
	}
	// Rehydrate protocol memory from this identity's profile before services
	// can answer profile requests or send E2EE key shares. This also clears any
	// values left by a previous identity or a database without a profile row.
	if err := coreproto.RestoreLocalProfileInfo(localPeerID.String()); err != nil {
		logger.Info().Err(err).Str("peerID", localPeerID.String()).Msg("No saved local profile to restore")
	}
	if err := corestore.EnsureOutgoingGroupMessageIDs(localPeerID.String()); err != nil {
		return C.CString("Failed to restore outgoing group message IDs: " + err.Error())
	}
	coreproto.InitStats()

	// Inject database check callback to networking package to break import cycle
	corenet.HasActiveSessionFn = func(peerID string) bool {
		var count int
		// 1. Check if has active E2EE session
		err := corestore.DB().QueryRow("SELECT COUNT(1) FROM sessions WHERE peer_id = ? AND root_key != ''", peerID).Scan(&count)
		if err == nil && count > 0 {
			return true
		}
		// 2. Check if peer exists in profile_store (added contact)
		err = corestore.DB().QueryRow("SELECT COUNT(1) FROM profile_store WHERE peer_id = ?", peerID).Scan(&count)
		if err == nil && count > 0 {
			return true
		}
		// 3. Check if peer exists in alias_store (resolved alias contact)
		err = corestore.DB().QueryRow("SELECT COUNT(1) FROM alias_store WHERE peer_id = ?", peerID).Scan(&count)
		if err == nil && count > 0 {
			return true
		}
		return false
	}

	// 5. Setup Host Context & Relays
	globalCtx, globalCancel := context.WithCancel(context.Background())
	started := false
	var startedHost host.Host
	defer func() {
		if !started {
			globalCancel()
			if startedHost != nil {
				_ = startedHost.Close()
			}
		}
	}()

	var staticRelays []peer.AddrInfo
	for _, s := range DefaultSeeds {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			continue
		}
		pinfo, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		staticRelays = append(staticRelays, *pinfo)
	}

	relaySource := make(chan peer.AddrInfo, 10)

	enableRelay := enableRelayVal != 0

	// NewNode also starts address monitoring and peer persistence workers.
	// Their context must remain alive until StopNode cancels the runtime.
	host, err := corenet.NewNode(globalCtx, corenet.Config{
		ListenAddr:   fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", port),
		PrivateKey:   priv,
		DataDir:      filepath.Dir(dbPath),
		StaticRelays: staticRelays,
		RelaySource:  relaySource,
		ForcePublic:  false,
		IsDedicated:  false,
		IsClientOnly: isClientOnly,
		EnableRelay:  enableRelay,
	})
	if err != nil {
		// Port might be busy from old session. Retry with random port (0).
		logger.Warn().Err(err).Msg("NewNode failed with requested port, retrying with random port...")
		host, err = corenet.NewNode(globalCtx, corenet.Config{
			ListenAddr:   "/ip4/0.0.0.0/tcp/0",
			PrivateKey:   priv,
			DataDir:      filepath.Dir(dbPath),
			StaticRelays: staticRelays,
			RelaySource:  relaySource,
			ForcePublic:  false,
			IsDedicated:  false,
			IsClientOnly: isClientOnly,
			EnableRelay:  enableRelay,
		})
		if err != nil {
			return C.CString("Failed to build host: " + err.Error())
		}
	}
	startedHost = host

	// 7. Initialize Protocols
	dhtRouting, err := corenet.SetupDHT(globalCtx, host)
	if err != nil {
		return C.CString("Failed to init DHT: " + err.Error())
	}
	if errBitswap := corenet.SetupBitswap(globalCtx, host, dhtRouting, filepath.Dir(dbPath)); errBitswap != nil {
		logger.Error().Err(errBitswap).Msg("Failed to setup Bitswap")
	}
	if errPubSub := corenet.SetupPubSub(globalCtx, host); errPubSub != nil {
		logger.Error().Err(errPubSub).Msg("Failed to setup PubSub")
	}
	if errDiscovery := corenet.SetupDiscovery(globalCtx, host); errDiscovery != nil {
		logger.Error().Err(errDiscovery).Msg("Failed to setup Discovery")
	}

	coreproto.SetupMessaging(host)
	startDirectPath(globalCtx, host)
	coreproto.SetupMailbox(host, isClientOnly)
	coreproto.SetupPreKeyService(host)
	if _, errPreKey := coreproto.EnsureLocalPreKeyStock(host.ID(), priv, coreproto.DefaultMinLocalPreKeys); errPreKey != nil {
		logger.Warn().Err(errPreKey).Msg("Failed to initialize local X3DH pre-key stock on startup")
	}
	coreproto.SetupPEXService(host)
	coreproto.SetupAliasService(host)
	coreproto.SetupProfileService(host)
	coreproto.SetupTimeService(host, !isClientOnly)
	coreproto.InitializeBlockchain(globalCtx, host)

	// Start the global sequential mailbox sync manager
	go func() {
		defer logger.RecoverLoop("mailboxSyncManager")
		coreproto.StartGlobalMailboxSyncManager(globalCtx, host, priv)
	}()

	// Emergency public backup (Nostr): only acts while the setting is on.
	if isClientOnly {
		if errNostr := coreproto.InitNostrIdentity(priv); errNostr != nil {
			logger.Warn().Err(errNostr).Msg("Nostr backup identity unavailable")
		} else {
			coreproto.StartNostrFallback(globalCtx, host, nil)
		}
	}

	// Synchronize virtual time with seed relays on startup
	var seedIDs []peer.ID
	for _, r := range staticRelays {
		seedIDs = append(seedIDs, r.ID)
	}
	go func() {
		// Wait a moment for connections to seeds to settle before querying time
		if !waitForNodeContext(globalCtx, 2*time.Second) {
			return
		}
		coreproto.SyncTimeWithRelays(globalCtx, host, seedIDs)
	}()

	// Hook the structured message callback to send JSON events to the queue
	coreproto.MessageCallback = func(event coreproto.MessageEvent) {
		data, err := json.Marshal(map[string]interface{}{
			"type":      "message",
			"msg_type":  event.Type,
			"msg_id":    event.MsgID,
			"timestamp": event.Timestamp,
			"sender":    event.Sender,
			"group_id":  event.GroupID,
			"content":   event.Content,
			"unix_time": event.UnixTime,
		})
		if err == nil {
			eventQueue.Push(string(data))
		}
	}

	// Hook the profile update callback to forward profile notifications to Flutter
	coreproto.ProfileUpdateCallback = func(peerID string) {
		event := map[string]string{
			"type":   "profile_updated",
			"sender": peerID,
		}
		data, err := json.Marshal(event)
		if err == nil {
			eventQueue.Push(string(data))
		}
	}

	// Hook the status callback to forward delivery receipts to Flutter
	coreproto.StatusCallback = func(event coreproto.StatusEvent) {
		_ = corestore.UpdateMessageStatus(event.RefID, event.Status)
		data, err := json.Marshal(map[string]interface{}{
			"type":   "delivery_status",
			"ref_id": event.RefID,
			"status": event.Status,
			"sender": event.Sender,
		})
		if err == nil {
			eventQueue.Push(string(data))
		}
	}

	// Hook the subscription status callback to forward push notification status to Flutter
	coreproto.SubscriptionStatusCallback = func(event coreproto.SubscriptionStatusEvent) {
		data, err := json.Marshal(map[string]interface{}{
			"type":     "push_subscription_status",
			"relay_id": event.RelayID,
			"active":   event.Active,
		})
		if err == nil {
			eventQueue.Push(string(data))
		}
	}

	// Subscriptions are local state: restore them before exposing the runtime to
	// Dart, even offline. Waiting for a peer made visible, persisted rooms fail
	// with "not in group" during startup or whenever the seeds were unreachable.
	if errRestore := coreproto.RestoreGroups(globalCtx, host, priv); errRestore != nil {
		logger.Error().Err(errRestore).Msg("Group restoration failed")
	}

	// Set connection notifications
	peerEvents := newPeerEventTracker()
	resumeCoordinator := &resumeCoordinator{}
	host.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(n network.Network, conn network.Conn) {
			remoteID := conn.RemotePeer()
			eventType := peerConnectionTransition(peerEvents, remoteID, peerHasConnections(n, remoteID))
			if eventType == "" {
				return
			}
			pushPeerConnectionEvent(eventType, remoteID)
			if eventType != "peer_connected" {
				return
			}

			logger.Info().Str("peerID", remoteID.String()).Msg(">>> NEW PEER CONNECTED")

			// Measure and record the peer's custom dial timeout
			coreproto.MeasureAndRecordDialTimeout(globalCtx, host, remoteID)

			// FIX: Network switch — retry any envelopes that failed direct delivery
			// on this peer's previous (stale) connection, e.g. during a WiFi→mobile
			// handover. We wait 2s for the new connection to fully stabilise first.
			go func(peerID peer.ID) {
				if !waitForNodeContext(globalCtx, 2*time.Second) {
					return
				}
				coreproto.DrainPendingDirectQueue(globalCtx, host, peerID)
			}(remoteID)

			go func() {
				var protos []protocol.ID
				var err error
				for i := 0; i < 5; i++ {
					if !waitForNodeContext(globalCtx, 2*time.Second) {
						return
					}
					protos, err = host.Peerstore().GetProtocols(remoteID)
					if err == nil && len(protos) > 0 {
						break
					}
				}
				if len(protos) == 0 {
					logger.Debug().Str("peerID", remoteID.String()).Msg("Failed to negotiate protocols (no protocols found after timeout)")
					return
				}

				isInfra := false
				for _, p := range protos {
					if string(p) == "/p2p-core/infra/1.1.0" {
						isInfra = true
						break
					}
				}
				if isInfra {
					logger.Info().Str("peerID", remoteID.String()).Msg("IDENTIFIED INFRASTRUCTURE: Triggering Mailbox Sync Manager")
					go coreproto.WakeMailboxSync(globalCtx, host, remoteID, priv)
					go coreproto.DrainAllPendingOutbox(globalCtx, host)

					// We are connected to it right now, so any eviction is obsolete.
					corenet.UnmarkRelayEvicted(remoteID)
					coreproto.GlobalRelayHealth.ForgiveFailures(remoteID)
					if pinfo := host.Peerstore().PeerInfo(remoteID); len(pinfo.Addrs) > 0 {
						addLearnedBootstrapRelay(pinfo)
					}
					go func(infraPeer peer.ID, dataDir string, rSrc chan peer.AddrInfo) {
						relays, errPEX := coreproto.FetchPEXRelays(globalCtx, host, infraPeer)
						if errPEX != nil || len(relays) == 0 {
							return
						}
						for _, relayInfo := range relays {
							addLearnedBootstrapRelay(relayInfo)
							if rSrc != nil {
								select {
								case rSrc <- relayInfo:
								default:
								}
							}
						}
						if dataDir != "" {
							corenet.SavePeers(host, dataDir)
						}
					}(remoteID, filepath.Dir(dbPath), relaySource)
				} else {
					logger.Info().Str("peerID", remoteID.String()).Msg("Peer is a standard node (not infrastructure), checking if session setup is needed")
					go func(targetID peer.ID) {
						if isKnownChatPeer(targetID.String()) {
							if corestore.HasSession(targetID.String()) {
								logger.Info().Str("peerID", targetID.String()).Msg("Session exists, warming up session...")
								coreproto.ProbeSessionWarmup(globalCtx, host, priv, targetID)
							} else {
								logger.Info().Str("peerID", targetID.String()).Msg("No session exists, initiating session...")
								_ = coreproto.InitiateSession(globalCtx, host, priv, targetID)
							}
						} else {
							logger.Debug().Str("peerID", targetID.String()).Msg("Peer is standard node but not a known contact, skipping session setup")
						}
					}(remoteID)

					// Hybrid avatar download: peer is online now — best time to download their avatar.
					// Only triggers if we have their CID in DB but the local file is missing.
					go func(pid string) {
						_, avatarCID, avatarKey, localPath, err := corestore.GetPeerProfile(pid)
						if err != nil || avatarCID == "" || avatarKey == "" {
							return // No avatar CID known yet — resolve will happen via DHT later
						}
						fileMissing := localPath == ""
						if !fileMissing {
							if _, statErr := os.Stat(localPath); statErr != nil {
								fileMissing = true
							}
						}
						if fileMissing {
							logger.Info().Str("peerID", pid).Msg("peer_connected: peer is online, triggering avatar download")
							coreproto.TriggerAvatarDownload(pid, avatarCID, avatarKey)
						}
					}(remoteID.String())
				}
			}()
		},
		DisconnectedF: func(n network.Network, conn network.Conn) {
			remoteID := conn.RemotePeer()
			eventType := peerConnectionTransition(peerEvents, remoteID, peerHasConnections(n, remoteID))
			if eventType != "" {
				pushPeerConnectionEvent(eventType, remoteID)
			}
		},
	})

	// Start periodic reconnection checks. ResumeNetwork and this loop share a
	// single-flight coordinator so overlapping lifecycle wakeups never fight.
	dataDir := filepath.Dir(dbPath)
	if isClientOnly {
		initSeedResolver(BootstrapPublisherKey, dataDir)
	}
	go func() {
		defer logger.RecoverLoop("seedRecoveryLoop")

		for {
			// With no relay connected, look up the signed relay list on the
			// DHT; new addresses trigger an immediate reconnect.
			maybeResolveDynamicSeeds(globalCtx, corenet.ConnectedInfrastructurePeers(host), func() {
				targets := buildBootstrapTargets(DefaultSeeds, dataDir, host.ID())
				resumeCoordinator.Start(globalCtx, func(ctx context.Context) {
					reconnectDefaultSeeds(ctx, host, targets, defaultResumeRetryDelays())
				})
			})
			seedsInfo := buildBootstrapTargets(DefaultSeeds, dataDir, host.ID())
			quorumMet := hasHealthyRelayQuorum(seedsInfo, func(id peer.ID) bool {
				return peerHasConnections(host.Network(), id)
			}, defaultTargetHealthyRelays)
			if periodicSeedRecoveryDue(isClientOnly, quorumMet, resumeCoordinator.LastStarted(), time.Now()) {
				targets := seedsInfo
				resumeCoordinator.Start(globalCtx, func(ctx context.Context) {
					reconnectDefaultSeeds(ctx, host, targets, defaultResumeRetryDelays())
				})
			}

			if !waitForNodeContext(globalCtx, seedRecoveryCheckDelay()) {
				return
			}
		}
	}()

	// Monitor threads
	go func() {
		defer logger.RecoverLoop("detailedPeerMonitor")
		corenet.RunDetailedPeerMonitor(globalCtx, host, relaySource)
	}()
	go func() {
		defer logger.RecoverLoop("networkMonitor")
		corenet.StartNetworkMonitor(globalCtx, host)
	}()

	publishNodeRuntime(nodeRuntime{host: host, priv: priv, ctx: globalCtx, cancel: globalCancel, resumeCoordinator: resumeCoordinator, clientOnly: isClientOnly, dataDir: dataDir, relaySource: relaySource})
	started = true
	logger.Info().Msg("Meshsage P2P Embedded Node successfully booted!")

	// Return null (nil) to represent success
	return nil
}

func pushPeerConnectionEvent(eventType string, id peer.ID) {
	data, _ := json.Marshal(map[string]string{
		"type":    eventType,
		"peer_id": id.String(),
	})
	eventQueue.Push(string(data))
}

//export SendDirectMessage
func SendDirectMessage(targetStr, contentStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SendDirectMessage", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalPriv := runtime.priv
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Go node not started yet")
	}
	target := C.GoString(targetStr)
	content := C.GoString(contentStr)

	if strings.HasPrefix(target, "@") {
		// 1. Check local DB first for group metadata
		if _, errMeta := corestore.LoadGroupMetadata(target); errMeta == nil {
			return C.CString("Failed to resolve alias: " + target + " is a group alias, cannot send private messages to it")
		}
		// 2. Check remote group metadata
		if meta, errGroup := coreproto.ResolveGroupMetadata(globalCtx, globalHost, target); errGroup == nil && meta.GroupID != "" {
			return C.CString("Failed to resolve alias: " + target + " is a group alias, cannot send private messages to it")
		}

		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, target)
		if err != nil {
			return C.CString("Failed to resolve alias " + target + ": " + err.Error())
		}
		target = resolved
	}

	targetID, err := peer.Decode(target)
	if err != nil {
		return C.CString("Invalid peer ID: " + err.Error())
	}

	// Use the msgID returned directly from SendMessage (single source of truth)
	msgID, err := coreproto.SendMessage(globalCtx, globalHost, globalPriv, targetID, content)
	if err != nil {
		if errors.Is(err, coreproto.ErrMessageQueued) && msgID != "" {
			coreproto.TrackMsgSent()
			return C.CString("queued:" + msgID)
		}
		return C.CString("Failed to send: " + err.Error())
	}
	coreproto.TrackMsgSent() // Track outgoing logical message
	// Return msgID prefixed with "ok:" so Flutter can distinguish success from error
	return C.CString("ok:" + msgID)
}

//export InitiateSession
func InitiateSession(targetStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("InitiateSession", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalPriv := runtime.priv
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Go node not started yet")
	}
	target := C.GoString(targetStr)

	if strings.HasPrefix(target, "@") {
		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, target)
		if err != nil {
			return C.CString("Failed to resolve alias " + target + ": " + err.Error())
		}
		target = resolved
	}

	targetID, err := peer.Decode(target)
	if err != nil {
		return C.CString("Invalid peer ID: " + err.Error())
	}

	// Whitelist the peer ID in Connection Gater with a placeholder row. Must
	// not overwrite an existing profile: SavePeerProfile (INSERT OR REPLACE)
	// resets publish_ts to 0, which silently disabled profile replay
	// protection until the next newer-than-0 update arrived.
	if errProfile := corestore.EnsurePeerProfileRow(targetID.String()); errProfile != nil {
		logger.Error().Err(errProfile).Str("peerID", targetID.String()).Msg("Failed to whitelist peer profile")
	}

	// Run session initiation / warmup in background to avoid blocking Dart UI thread
	go func() {
		err = coreproto.InitiateSession(globalCtx, globalHost, globalPriv, targetID)
		if err != nil {
			logger.Warn().Err(err).Str("targetID", targetID.String()).Msg("Proactive InitiateSession failed in background")
		} else {
			logger.Info().Str("targetID", targetID.String()).Msg("Proactive InitiateSession succeeded in background")
		}
	}()

	return nil
}

//export SendReadReceipt
func SendReadReceipt(targetStr, msgIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SendReadReceipt", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Go node not started yet")
	}
	target := C.GoString(targetStr)
	msgID := C.GoString(msgIDStr)

	if strings.HasPrefix(target, "@") {
		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, target)
		if err != nil {
			return C.CString("Failed to resolve alias: " + err.Error())
		}
		target = resolved
	}

	targetID, err := peer.Decode(target)
	if err != nil {
		return C.CString("Invalid peer ID: " + err.Error())
	}

	err = coreproto.SendStatusUpdate(globalCtx, globalHost, targetID, msgID, coreproto.StatusRead)
	if err != nil {
		return C.CString("Failed to send read receipt: " + err.Error())
	}
	return nil
}

//export ResetPeerSession
func ResetPeerSession(peerIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ResetPeerSession", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	peerIDRaw := C.GoString(peerIDStr)
	if globalHost == nil || peerIDRaw == "" {
		return C.CString("Host not initialized")
	}

	if strings.HasPrefix(peerIDRaw, "@") {
		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, peerIDRaw)
		if err != nil {
			return C.CString("Failed to resolve alias: " + err.Error())
		}
		peerIDRaw = resolved
	}

	peerID, err := peer.Decode(peerIDRaw)
	if err != nil {
		return C.CString("Invalid peer ID: " + err.Error())
	}

	err = coreproto.SendSessionReset(globalCtx, globalHost, peerID)
	if err != nil {
		return C.CString("Failed to send session reset: " + err.Error())
	}
	return nil
}

//export SendGroupChat
func SendGroupChat(groupIDStr, contentStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SendGroupChat", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Go node not started yet")
	}
	groupID := C.GoString(groupIDStr)
	content := C.GoString(contentStr)

	err := coreproto.SendGroupMessage(globalCtx, globalHost, groupID, content)
	if err != nil {
		return C.CString("Failed to send group message: " + err.Error())
	}
	// Note: SendGroupMessage already calls TrackMsgSent when publishing to GossipSub.
	return nil
}

//export JoinGroup
func JoinGroup(groupIDStr, membersStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("JoinGroup", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalPriv := runtime.priv
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Go node not started yet")
	}
	groupID := C.GoString(groupIDStr)
	membersCSV := C.GoString(membersStr)

	var members []string
	if membersCSV != "" {
		parts := strings.Split(membersCSV, ",")
		for _, m := range parts {
			trimmed := strings.TrimSpace(m)
			if trimmed != "" {
				members = append(members, trimmed)
			}
		}
	}

	err := coreproto.JoinGroup(globalCtx, globalHost, globalPriv, groupID, members)
	if err != nil {
		return C.CString("Failed to join group: " + err.Error())
	}
	return nil
}

//export CreateGroup
func CreateGroup(membersStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("CreateGroup", &ret)

	b := make([]byte, 8)
	_, err := rand.Read(b)
	if err != nil {
		return C.CString("Failed to generate random group ID: " + err.Error())
	}
	groupID := fmt.Sprintf("group-%x", b)

	groupIDC := C.CString(groupID)
	defer C.free(unsafe.Pointer(groupIDC))
	errStr := JoinGroup(groupIDC, membersStr)
	if errStr != nil {
		return errStr
	}
	return C.CString(groupID)
}

//export SetAlias
func SetAlias(peerIDStr, aliasStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SetAlias", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	peerID := C.GoString(peerIDStr)
	alias := C.GoString(aliasStr)

	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}

	err := coreproto.RegisterAlias(globalCtx, globalHost, alias, peerID)
	if err != nil {
		return C.CString("Failed to set alias: " + err.Error())
	}
	return nil
}

//export GetAliasByPeerID
func GetAliasByPeerID(peerIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GetAliasByPeerID", &ret)

	peerID := C.GoString(peerIDStr)
	alias, err := corestore.FindAliasByPeerID(peerID)
	if err != nil {
		return C.CString("")
	}
	return C.CString(alias)
}

//export SearchLocalAliases
func SearchLocalAliases(queryStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SearchLocalAliases", &ret)

	query := C.GoString(queryStr)
	results, err := corestore.SearchAliases(query)
	if err != nil {
		return C.CString("[]")
	}
	if results == nil {
		results = []corestore.AliasSearchResult{}
	}
	data, err := json.Marshal(results)
	if err != nil {
		return C.CString("[]")
	}
	return C.CString(string(data))
}

//export ResolveAlias
func ResolveAlias(aliasStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ResolveAlias", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	alias := C.GoString(aliasStr)
	peerID, err := coreproto.ResolveAlias(globalCtx, globalHost, alias)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return C.CString(peerID)
}

//export ReverseResolveAlias
func ReverseResolveAlias(peerIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ReverseResolveAlias", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	peerID := C.GoString(peerIDStr)
	alias, err := coreproto.ReverseResolveAlias(globalCtx, globalHost, peerID)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return C.CString(alias)
}

//export GetLocalPeerID
func GetLocalPeerID() (ret *C.char) {
	defer RecoverFFIPanic("GetLocalPeerID", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("Node not started")
	}
	return C.CString(globalHost.ID().String())
}

//export PollEvent
func PollEvent() (ret *C.char) {
	defer RecoverFFIPanic("PollEvent", &ret)

	// Pop() now returns "" after 500ms timeout — never blocks forever
	event := eventQueue.Pop()
	return C.CString(event)
}

//export FreeString
func FreeString(ptr *C.char) {
	defer RecoverFFIPanic("FreeString", nil)

	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

//export StopNode
func StopNode() {
	defer RecoverFFIPanic("StopNode", nil)

	nodeLifecycleMu.Lock()
	defer nodeLifecycleMu.Unlock()
	stopNodeRuntime()
	// Close the database once the node is stopped. The app deletes or
	// replaces the database files right after StopNode (reset / key import);
	// previously they were deleted while still open, leaving -wal/-shm files
	// behind and letting late goroutines write into a deleted file. Late
	// callers now get "database is closed" errors instead.
	if err := corestore.CloseDatabase(); err != nil {
		logger.Warn().Err(err).Msg("StopNode: failed to close database")
	}
	portMutex.Lock()
	globalPortIDs = nil
	portMutex.Unlock()
	eventQueue.Reset()
}

func stopNodeRuntime() {
	old := detachNodeRuntime()
	corenet.StopMDNS()
	if old.cancel != nil {
		old.cancel()
	}
	coreproto.CloseAllGroupSessions()
	if old.host != nil {
		coreproto.SaveStatsNow()
		coreproto.ShutdownBlockchain()
		_ = old.host.Close()
	}
}

func reconnectDefaultSeeds(ctx context.Context, h host.Host, seeds []peer.AddrInfo, retryDelays []time.Duration) {
	if h == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	opts := defaultClientReconnectOptions()
	if s, ok := h.Network().(*swarm.Swarm); ok {
		reconnectPeersWithOptions(ctx, seeds, retryDelays, opts,
			func(id peer.ID) bool { return resumePeerHealthy(ctx, h, id) },
			s.Backoff().Clear,
			func(ctx context.Context, info peer.AddrInfo) error {
				dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				logger.Info().Str("peer", info.ID.String()).Msg("Attempting to reconnect to seed peer")
				startDial := time.Now()
				err := h.Connect(dialCtx, info)
				recordRelayDial(h, info.ID, time.Since(startDial), err)
				if err != nil {
					logger.Warn().Err(err).Str("peer", info.ID.String()).Msg("Failed to reconnect to seed peer")
					return err
				}
				logger.Info().Str("peer", info.ID.String()).Msg("Successfully reconnected to seed peer")
				return nil
			},
		)
		return
	}
	reconnectPeersWithOptions(ctx, seeds, retryDelays, opts,
		func(id peer.ID) bool { return resumePeerHealthy(ctx, h, id) }, nil,
		func(ctx context.Context, info peer.AddrInfo) error {
			dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			startDial := time.Now()
			err := h.Connect(dialCtx, info)
			recordRelayDial(h, info.ID, time.Since(startDial), err)
			return err
		},
	)
}

func resumePeerHealthy(ctx context.Context, h host.Host, id peer.ID) bool {
	if !peerHasConnections(h.Network(), id) {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stream, err := h.NewStream(network.WithAllowLimitedConn(probeCtx, "resume connection health check"), id, "/ipfs/ping/1.0.0")
	if err == nil {
		_ = stream.Close()
		return true
	}
	// Cancellation belongs to this resume attempt, not to the peer's socket.
	// Preserve the connection if StopNode or a newer runtime canceled the probe.
	if ctx.Err() != nil {
		return peerHasConnections(h.Network(), id)
	}
	logger.Warn().Err(err).Str("peer", id.String()).Msg("Stale peer connection detected during resume; reconnecting")
	if ctx.Err() != nil {
		return peerHasConnections(h.Network(), id)
	}
	_ = h.Network().ClosePeer(id)
	return false
}

//export ResumeNetwork
func ResumeNetwork() {
	defer RecoverFFIPanic("ResumeNetwork", nil)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		logger.Warn().Msg("ResumeNetwork called but globalHost is nil")
		return
	}
	logger.Info().Msg("Resuming network connections...")
	seeds := buildBootstrapTargets(DefaultSeeds, runtime.dataDir, globalHost.ID())
	if runtime.resumeCoordinator == nil {
		logger.Warn().Msg("ResumeNetwork called without a reconnect coordinator")
		return
	}
	if !runtime.resumeCoordinator.Start(globalCtx, func(ctx context.Context) {
		reconnectDefaultSeeds(ctx, globalHost, seeds, defaultResumeRetryDelays())
	}) {
		logger.Debug().Msg("Resume reconnect already in progress; coalescing duplicate request")
	}
}

//export SetCustomRelays
func SetCustomRelays(relaysCSV *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SetCustomRelays", &ret)

	rawInput := ""
	if relaysCSV != nil {
		rawInput = C.GoString(relaysCSV)
	}
	var rawList []string
	for _, part := range strings.FieldsFunc(rawInput, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	}) {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			rawList = append(rawList, trimmed)
		}
	}

	parsed := setCustomBootstrapSeeds(rawList)
	runtime := nodeRuntimeSnapshot()
	if runtime.host != nil {
		for _, info := range parsed {
			corenet.AllowPeerExplicitly(info.ID)
			runtime.host.Peerstore().AddAddrs(info.ID, info.Addrs, 1*time.Hour)
			if runtime.relaySource != nil {
				select {
				case runtime.relaySource <- info:
				default:
				}
			}
		}
		if len(parsed) > 0 && runtime.resumeCoordinator != nil && runtime.ctx != nil {
			targets := buildBootstrapTargets(DefaultSeeds, runtime.dataDir, runtime.host.ID())
			runtime.resumeCoordinator.Start(runtime.ctx, func(ctx context.Context) {
				reconnectDefaultSeeds(ctx, runtime.host, targets, defaultResumeRetryDelays())
			})
		}
	}
	return nil
}

//export SetMDNSEnabled
func SetMDNSEnabled(enabledVal C.int) (ret *C.char) {
	defer RecoverFFIPanic("SetMDNSEnabled", &ret)

	runtime := nodeRuntimeSnapshot()
	if err := corenet.SetMDNSEnabled(runtime.host, enabledVal != 0); err != nil {
		return C.CString("Failed to update mDNS discovery: " + err.Error())
	}
	return nil
}

//export SetPublicBackupEnabled
func SetPublicBackupEnabled(enabledVal C.int) (ret *C.char) {
	defer RecoverFFIPanic("SetPublicBackupEnabled", &ret)

	corenet.SetPublicBackupEnabled(enabledVal != 0)
	return nil
}

//export ExportContactCard
func ExportContactCard(aliasStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ExportContactCard", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.priv == nil {
		return C.CString("Error: Go node not started yet")
	}
	alias := ""
	if aliasStr != nil {
		alias = C.GoString(aliasStr)
	}
	uri, err := coreproto.ExportContactCard(runtime.host, runtime.priv, alias)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return C.CString("ok:" + uri)
}

//export ImportContactCard
func ImportContactCard(uriStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ImportContactCard", &ret)

	runtime := nodeRuntimeSnapshot()
	if uriStr == nil {
		return C.CString("Error: empty contact card URI")
	}
	card, err := coreproto.ImportContactCard(runtime.host, C.GoString(uriStr))
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	if pid, err := peer.Decode(card.PeerID); err == nil {
		corenet.AllowPeerExplicitly(pid)
	}
	encoded, err := json.Marshal(map[string]any{
		"peer_id":    card.PeerID,
		"alias":      card.Alias,
		"addrs":      card.Addrs,
		"nostr_pub":  card.NostrPub,
		"has_prekey": card.PreKey != nil,
	})
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return C.CString(string(encoded))
}

//export InitializeDartApi
func InitializeDartApi(data unsafe.Pointer) (ret C.int) {
	defer RecoverFFIPanic("InitializeDartApi", &ret)

	return C.int(C.Dart_InitializeApiDL(data))
}

//export RegisterPort
func RegisterPort(portID C.int64_t) {
	defer RecoverFFIPanic("RegisterPort", nil)

	portMutex.Lock()
	id := int64(portID)
	found := false
	for _, p := range globalPortIDs {
		if p == id {
			found = true
			break
		}
	}
	if !found {
		globalPortIDs = append(globalPortIDs, id)
	}
	portCount := len(globalPortIDs)
	portMutex.Unlock()

	logger.Info().Int64("portID", id).Int("portCount", portCount).Msg("Registered Dart Native Port ID in Go")
	eventQueue.FlushPending(id)
}

//export UnregisterPort
func UnregisterPort(portID C.int64_t) {
	defer RecoverFFIPanic("UnregisterPort", nil)

	portMutex.Lock()
	id := int64(portID)
	var active []int64
	found := false
	for _, p := range globalPortIDs {
		if p == id {
			found = true
			continue
		}
		active = append(active, p)
	}
	if found {
		globalPortIDs = active
	}
	portMutex.Unlock()

	if found {
		logger.Info().Int64("portID", id).Msg("Unregistered Dart Native Port ID from Go")
	}
}

//export GetNetworkStats
func GetNetworkStats() (ret *C.char) {
	defer RecoverFFIPanic("GetNetworkStats", &ret)

	runtime := nodeRuntimeSnapshot()
	return C.CString(networkStatsWithRuntime(coreproto.GetNetworkStatsJSON(), runtime))
}

//export GetVirtualTime
func GetVirtualTime() (ret C.int64_t) {
	defer RecoverFFIPanic("GetVirtualTime", &ret)

	return C.int64_t(coreproto.GetVirtualTime().UnixNano() / int64(time.Millisecond))
}

//export TriggerTimeSync
func TriggerTimeSync() {
	defer RecoverFFIPanic("TriggerTimeSync", nil)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return
	}
	var seedIDs []peer.ID
	for _, seedStr := range DefaultSeeds {
		ma, err := multiaddr.NewMultiaddr(seedStr)
		if err != nil {
			continue
		}
		pinfo, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		seedIDs = append(seedIDs, pinfo.ID)
	}

	go coreproto.SyncTimeWithRelays(globalCtx, globalHost, seedIDs)
}

//export GetChatHistory
func GetChatHistory(targetIDVal *C.char, isGroupVal C.int, limit C.int, offset C.int) (ret *C.char) {
	defer RecoverFFIPanic("GetChatHistory", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("[]")
	}
	targetID := C.GoString(targetIDVal)
	isGroup := isGroupVal != 0
	myID := globalHost.ID().String()

	messages, err := corestore.GetChatMessages(myID, targetID, isGroup, int(limit), int(offset))
	if err != nil {
		logger.Error().Err(err).Str("targetID", targetID).Msg("GetChatHistory: failed to query messages")
		return C.CString("[]")
	}

	if messages == nil {
		messages = []corestore.ChatMessageResult{}
	}

	data, err := json.Marshal(messages)
	if err != nil {
		logger.Error().Err(err).Msg("GetChatHistory: failed to marshal JSON")
		return C.CString("[]")
	}
	return C.CString(string(data))
}

//export GetChatMetadata
func GetChatMetadata() (ret *C.char) {
	defer RecoverFFIPanic("GetChatMetadata", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("[]")
	}
	myID := globalHost.ID().String()

	metadataList, err := corestore.GetChatMetadataList(myID)
	if err != nil {
		logger.Error().Err(err).Msg("GetChatMetadata: failed to query metadata list")
		return C.CString("[]")
	}

	if metadataList == nil {
		metadataList = []corestore.ChatMetadata{}
	}

	data, err := json.Marshal(metadataList)
	if err != nil {
		logger.Error().Err(err).Msg("GetChatMetadata: failed to marshal JSON")
		return C.CString("[]")
	}
	return C.CString(string(data))
}

//export MarkMessagesAsRead
func MarkMessagesAsRead(targetIDVal *C.char, isGroupVal C.int) (ret *C.char) {
	defer RecoverFFIPanic("MarkMessagesAsRead", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("Error: host not initialized")
	}
	targetID := C.GoString(targetIDVal)
	isGroup := isGroupVal != 0
	myID := globalHost.ID().String()

	err := corestore.MarkChatAsRead(myID, targetID, isGroup)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return nil
}

//export DeleteMessageFFI
func DeleteMessageFFI(msgIDVal *C.char) (ret *C.char) {
	defer RecoverFFIPanic("DeleteMessageFFI", &ret)

	msgID := C.GoString(msgIDVal)
	err := corestore.DeleteMessageByID(msgID)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return nil
}

//export ClearChatHistoryFFI
func ClearChatHistoryFFI(targetIDVal *C.char, isGroupVal C.int) (ret *C.char) {
	defer RecoverFFIPanic("ClearChatHistoryFFI", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("Error: host not initialized")
	}
	targetID := C.GoString(targetIDVal)
	isGroup := isGroupVal != 0
	myID := globalHost.ID().String()

	err := corestore.ClearChatHistory(myID, targetID, isGroup)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return nil
}

//export ImportLegacyMessage
func ImportLegacyMessage(senderVal, recipientVal, contentVal, msgIDVal, msgTypeVal, statusVal *C.char, timestampMs C.int64_t) (ret *C.char) {
	defer RecoverFFIPanic("ImportLegacyMessage", &ret)

	sender := C.GoString(senderVal)
	recipient := C.GoString(recipientVal)
	content := C.GoString(contentVal)
	msgID := C.GoString(msgIDVal)
	msgType := C.GoString(msgTypeVal)
	status := C.GoString(statusVal)

	if corestore.DB() == nil {
		return C.CString("Error: database not initialized")
	}

	// Skip WebRTC signaling and decryption error messages — these must never be stored in SQLite
	if strings.Contains(content, `"msg_type":"call_signal"`) ||
		strings.HasPrefix(content, "[Error:") ||
		strings.HasPrefix(content, `{"type":"offer"`) ||
		strings.HasPrefix(content, `{"type":"answer"`) ||
		strings.HasPrefix(content, `{"type":"candidate"`) {
		logger.Debug().Str("msgID", msgID).Msg("ImportLegacyMessage: skipping signaling/error content")
		return nil // silently skip, not an error
	}

	t := time.Unix(int64(timestampMs)/1000, (int64(timestampMs)%1000)*1000000)
	timestampStr := t.UTC().Format("2006-01-02 15:04:05")

	query := `INSERT INTO messages (sender_id, recipient_id, content, msg_id, msg_hash, msg_type, status, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	msgHash := msgID

	_, err := corestore.DB().Exec(query, sender, recipient, content, msgID, msgHash, msgType, status, timestampStr)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return nil
}

//export SaveOutgoingMessage
func SaveOutgoingMessage(senderIDVal, recipientIDVal, contentVal, msgIDVal, msgHashVal, msgTypeVal, statusVal *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SaveOutgoingMessage", &ret)

	senderID := C.GoString(senderIDVal)
	recipientID := C.GoString(recipientIDVal)
	content := C.GoString(contentVal)
	msgID := C.GoString(msgIDVal)
	msgHash := C.GoString(msgHashVal)
	msgType := C.GoString(msgTypeVal)
	status := C.GoString(statusVal)

	err := corestore.SaveOutgoingMessage(senderID, recipientID, content, msgID, msgHash, msgType, status)
	if err != nil {
		return C.CString("Error: " + err.Error())
	}
	return nil
}

//export CreateGroupProper
func CreateGroupProper(aliasStr, groupTypeStr, membersStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("CreateGroupProper", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	alias := C.GoString(aliasStr)
	groupType := strings.ToUpper(C.GoString(groupTypeStr))
	membersCSV := C.GoString(membersStr)

	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}

	if groupType != "SECURE" && groupType != "UNSECURE" {
		return C.CString("Error: Invalid group type. Must be SECURE or UNSECURE.")
	}

	var members []string
	if membersCSV != "" {
		parts := strings.Split(membersCSV, ",")
		for _, m := range parts {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			if strings.HasPrefix(m, "@") {
				resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, m)
				if err == nil {
					m = resolved
				} else {
					return C.CString("Error: Failed to resolve alias " + m + ": " + err.Error())
				}
			}
			members = append(members, m)
		}
	}

	// Generate Group ID
	hSum := sha256.Sum256([]byte(globalHost.ID().String() + fmt.Sprintf("%d", time.Now().UnixNano())))
	groupID := fmt.Sprintf("group_%x", hSum)[:32]

	// Sign Metadata
	privKey := globalHost.Peerstore().PrivKey(globalHost.ID())
	createdAt := time.Now().Unix()
	dataToSign := coreproto.GroupMetadataSigningData(groupID, alias, globalHost.ID().String(), groupType, createdAt)
	sigBytes, err := privKey.Sign(dataToSign)
	if err != nil {
		return C.CString("Error: Failed to sign metadata: " + err.Error())
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	// Register Group Alias to DHT
	errReg := coreproto.RegisterAlias(globalCtx, globalHost, alias, globalHost.ID().String())
	if errReg != nil {
		return C.CString("Error: Failed to register group alias " + alias + ": " + errReg.Error())
	}

	// Join Group locally
	errJoin := coreproto.JoinGroupProper(globalCtx, globalHost, privKey, groupID, alias, globalHost.ID().String(), groupType, sigB64, createdAt, members)
	if errJoin != nil {
		return C.CString("Error: Failed to join group locally: " + errJoin.Error())
	}

	// Send invitations to members (GINVITE)
	for _, m := range members {
		if m != globalHost.ID().String() {
			inviteMsg, err := coreproto.BuildGroupInvitation(globalHost, groupID, m)
			if err != nil {
				return C.CString("Error: Failed to prepare group invitation: " + err.Error())
			}
			targetID, errDec := peer.Decode(m)
			if errDec == nil {
				go func(t peer.ID) {
					if _, errSend := coreproto.SendMessage(globalCtx, globalHost, privKey, t, inviteMsg); errSend != nil {
						logger.Error().Err(errSend).Str("targetID", t.String()).Msg("Failed to send group invite")
					}
				}(targetID)
			}
		}
	}

	return C.CString(groupID)
}

//export JoinGroupProper
func JoinGroupProper(aliasStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("JoinGroupProper", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	alias := C.GoString(aliasStr)
	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}

	// Resolve metadata
	meta, err := coreproto.ResolveGroupMetadata(globalCtx, globalHost, alias)
	if err != nil {
		return C.CString("Error: Failed to resolve group metadata: " + err.Error())
	}

	if meta.GroupType == "SECURE" {
		return C.CString("Error: This group is SECURE. You must be invited by the Creator.")
	}

	privKey := globalHost.Peerstore().PrivKey(globalHost.ID())

	// Join locally
	errJoin := coreproto.JoinGroupProper(globalCtx, globalHost, privKey, meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.Signature, meta.CreatedAt, []string{})
	if errJoin != nil {
		return C.CString("Error: Failed to join group: " + errJoin.Error())
	}

	// Broadcast GCMD:JOIN to the group
	errCtrl := coreproto.SendGroupControlMessage(globalCtx, globalHost, meta.GroupID, "JOIN", globalHost.ID().String())
	if errCtrl != nil {
		return C.CString("Error: Failed to broadcast join command: " + errCtrl.Error())
	}

	return C.CString(meta.GroupID)
}

//export GroupAddMember
func GroupAddMember(aliasOrIDStr, memberStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GroupAddMember", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	aliasOrID := C.GoString(aliasOrIDStr)
	member := C.GoString(memberStr)

	meta, err := corestore.LoadGroupMetadata(aliasOrID)
	if err != nil {
		aliasName := aliasOrID
		if !strings.HasPrefix(aliasName, "@") {
			aliasName = "@" + aliasName
		}
		meta, err = corestore.LoadGroupMetadata(aliasName)
		if err != nil {
			return C.CString("Error: Group metadata not found: " + err.Error())
		}
	}

	if meta.CreatorID != globalHost.ID().String() {
		return C.CString("Error: Only the Creator can add members.")
	}

	if meta.GroupType != "SECURE" {
		return C.CString("Error: This group is public/open. Members join themselves.")
	}

	if strings.HasPrefix(member, "@") {
		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, member)
		if err == nil {
			member = resolved
		} else {
			return C.CString("Error: Failed to resolve member alias " + member + ": " + err.Error())
		}
	}

	if err := coreproto.SendGroupControlMessage(globalCtx, globalHost, meta.GroupID, "ADD", member); err != nil {
		return C.CString("Error: Failed to add member: " + err.Error())
	}

	// Send GINVITE to new member
	privKey := globalHost.Peerstore().PrivKey(globalHost.ID())
	inviteMsg, err := coreproto.BuildGroupInvitation(globalHost, meta.GroupID, member)
	if err != nil {
		return C.CString("Error: Failed to prepare group invitation: " + err.Error())
	}

	targetID, errDec := peer.Decode(member)
	if errDec != nil {
		return C.CString("Error: Invalid member peer ID: " + errDec.Error())
	}

	go func() {
		if _, errSend := coreproto.SendMessage(globalCtx, globalHost, privKey, targetID, inviteMsg); errSend != nil {
			logger.Error().Err(errSend).Str("targetID", targetID.String()).Msg("Failed to send group invite to new member")
		}
	}()

	return nil
}

//export GroupRemoveMember
func GroupRemoveMember(aliasOrIDStr, memberStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GroupRemoveMember", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	aliasOrID := C.GoString(aliasOrIDStr)
	member := C.GoString(memberStr)

	meta, err := corestore.LoadGroupMetadata(aliasOrID)
	if err != nil {
		aliasName := aliasOrID
		if !strings.HasPrefix(aliasName, "@") {
			aliasName = "@" + aliasName
		}
		meta, err = corestore.LoadGroupMetadata(aliasName)
		if err != nil {
			return C.CString("Error: Group metadata not found: " + err.Error())
		}
	}

	if meta.CreatorID != globalHost.ID().String() {
		return C.CString("Error: Only the Creator can remove members.")
	}

	if strings.HasPrefix(member, "@") {
		resolved, err := coreproto.ResolveAlias(globalCtx, globalHost, member)
		if err == nil {
			member = resolved
		} else {
			return C.CString("Error: Failed to resolve member alias: " + err.Error())
		}
	}

	// Broadcast GCMD:REMOVE
	errCtrl := coreproto.SendGroupControlMessage(globalCtx, globalHost, meta.GroupID, "REMOVE", member)
	if errCtrl != nil {
		return C.CString("Error: Failed to broadcast remove command: " + errCtrl.Error())
	}

	return nil
}

//export GroupExit
func GroupExit(aliasOrIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GroupExit", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	aliasOrID := C.GoString(aliasOrIDStr)

	meta, err := corestore.LoadGroupMetadata(aliasOrID)
	if err != nil {
		aliasName := aliasOrID
		if !strings.HasPrefix(aliasName, "@") {
			aliasName = "@" + aliasName
		}
		meta, err = corestore.LoadGroupMetadata(aliasName)
		if err != nil {
			return C.CString("Error: Group metadata not found: " + err.Error())
		}
	}

	if meta.CreatorID == globalHost.ID().String() {
		return C.CString("Error: Creator cannot exit the group. Use GroupDisband instead.")
	}

	// Broadcast GCMD:EXIT
	errCtrl := coreproto.SendGroupControlMessage(globalCtx, globalHost, meta.GroupID, "EXIT", globalHost.ID().String())
	if errCtrl != nil {
		return C.CString("Error: Failed to exit group: " + errCtrl.Error())
	}

	return nil
}

//export GroupDisband
func GroupDisband(aliasOrIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GroupDisband", &ret)

	runtime := nodeRuntimeSnapshot()
	if runtime.host == nil {
		return C.CString("Error: Node not started")
	}
	globalHost := runtime.host
	globalCtx := runtime.ctx
	aliasOrID := C.GoString(aliasOrIDStr)

	meta, err := corestore.LoadGroupMetadata(aliasOrID)
	if err != nil {
		aliasName := aliasOrID
		if !strings.HasPrefix(aliasName, "@") {
			aliasName = "@" + aliasName
		}
		meta, err = corestore.LoadGroupMetadata(aliasName)
		if err != nil {
			return C.CString("Error: Group metadata not found: " + err.Error())
		}
	}

	if meta.CreatorID != globalHost.ID().String() {
		return C.CString("Error: Only the Creator can disband the group.")
	}

	// Broadcast GCMD:DISBAND
	errCtrl := coreproto.SendGroupControlMessage(globalCtx, globalHost, meta.GroupID, "DISBAND", "")
	if errCtrl != nil {
		return C.CString("Error: Failed to broadcast disband command: " + errCtrl.Error())
	}

	return nil
}

//export GetGroupInfo
func GetGroupInfo(aliasOrIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GetGroupInfo", &ret)

	aliasOrID := C.GoString(aliasOrIDStr)

	// Try reading by alias first
	aliasName := aliasOrID
	if !strings.HasPrefix(aliasName, "@") {
		aliasName = "@" + aliasName
	}
	meta, err := corestore.LoadGroupMetadata(aliasName)
	if err != nil {
		// If fails, try reading directly by GroupID
		meta, err = corestore.LoadGroupMetadata(aliasOrID)
		if err != nil {
			return C.CString("Error: Group metadata not found: " + err.Error())
		}
	}

	members, err := corestore.GetGroupMembersV2(meta.GroupID)
	if err != nil {
		members = []corestore.GroupMemberV2{}
	}

	type MemberJSON struct {
		PeerID string `json:"peer_id"`
		Role   string `json:"role"`
	}

	memberList := []MemberJSON{}
	for _, m := range members {
		memberList = append(memberList, MemberJSON{
			PeerID: m.PeerID,
			Role:   m.Role,
		})
	}

	info := struct {
		GroupID    string       `json:"group_id"`
		GroupAlias string       `json:"group_alias"`
		CreatorID  string       `json:"creator_id"`
		GroupType  string       `json:"group_type"`
		CreatedAt  int64        `json:"created_at"`
		Members    []MemberJSON `json:"members"`
	}{
		GroupID:    meta.GroupID,
		GroupAlias: meta.GroupAlias,
		CreatorID:  meta.CreatorID,
		GroupType:  meta.GroupType,
		CreatedAt:  meta.CreatedAt,
		Members:    memberList,
	}

	bytes, err := json.Marshal(info)
	if err != nil {
		return C.CString("Error: Failed to serialize group info: " + err.Error())
	}

	return C.CString(string(bytes))
}

//export GetJoinedGroups
func GetJoinedGroups() (ret *C.char) {
	defer RecoverFFIPanic("GetJoinedGroups", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("[]")
	}

	rows, err := corestore.DB().Query(`SELECT DISTINCT group_id FROM group_members_v2 WHERE peer_id = ?`, globalHost.ID().String())
	if err != nil {
		return C.CString("[]")
	}
	defer rows.Close()

	var groupIDs []string
	for rows.Next() {
		var gid string
		if err := rows.Scan(&gid); err == nil {
			groupIDs = append(groupIDs, gid)
		}
	}
	rows.Close() // Close rows early to release database connection in connection pool

	type GroupJSON struct {
		GroupID    string `json:"group_id"`
		GroupAlias string `json:"group_alias"`
		CreatorID  string `json:"creator_id"`
		GroupType  string `json:"group_type"`
		CreatedAt  int64  `json:"created_at"`
	}

	groups := []GroupJSON{}
	for _, gid := range groupIDs {
		meta, err := corestore.LoadGroupMetadata(gid)
		if err == nil {
			groups = append(groups, GroupJSON{
				GroupID:    meta.GroupID,
				GroupAlias: meta.GroupAlias,
				CreatorID:  meta.CreatorID,
				GroupType:  meta.GroupType,
				CreatedAt:  meta.CreatedAt,
			})
		}
	}

	bytes, err := json.Marshal(groups)
	if err != nil {
		return C.CString("[]")
	}

	return C.CString(string(bytes))
}

//export SetMailboxPollingInterval
func SetMailboxPollingInterval(seconds C.int) (ret *C.char) {
	defer RecoverFFIPanic("SetMailboxPollingInterval", &ret)

	if nodeRuntimeSnapshot().host == nil {
		return C.CString("Error: Node not started")
	}
	if err := coreproto.SetMailboxPollingInterval(int(seconds)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export TriggerMailboxFetch
func TriggerMailboxFetch() (ret *C.char) {
	defer RecoverFFIPanic("TriggerMailboxFetch", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString("Error: Node not started")
	}
	priv := globalHost.Peerstore().PrivKey(globalHost.ID())
	fetchedCount := 0
	for _, p := range globalHost.Network().Peers() {
		protos, _ := globalHost.Peerstore().GetProtocols(p)
		isRelay := false
		for _, proto := range protos {
			if string(proto) == coreproto.InfrastructureProtocolID {
				isRelay = true
				break
			}
		}
		if isRelay {
			logger.Info().Str("peerID", p.String()).Msg("FFI: Triggering manual mailbox fetch")
			go coreproto.FetchMailboxMessages(globalCtx, globalHost, p, priv)
			fetchedCount++
		}
	}
	return C.CString(fmt.Sprintf("Triggered fetch on %d relays", fetchedCount))
}

//export UploadFile
func UploadFile(filePathStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("UploadFile", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString(`{"error":"Node not started"}`)
	}

	filePath := C.GoString(filePathStr)
	data, err := os.ReadFile(filePath)
	if err != nil {
		return C.CString(fmt.Sprintf(`{"error":"Failed to read file: %s"}`, err.Error()))
	}
	filename := filepath.Base(filePath)

	manifestCID, key, thumbnail, err := corestore.UploadFile(globalCtx, data, filename)
	if err != nil {
		return C.CString(fmt.Sprintf(`{"error":"Failed to upload file: %s"}`, err.Error()))
	}
	coreproto.AddFileSent(int64(len(data))) // Track file sent bytes

	// Trigger replication of media file blocks to connected Dedicated Relays
	go coreproto.ReplicateFileToRelays(globalCtx, globalHost, manifestCID)

	resp := struct {
		ManifestCID string `json:"manifest_cid"`
		Key         string `json:"key"`
		Thumbnail   string `json:"thumbnail"`
	}{
		ManifestCID: manifestCID,
		Key:         key,
		Thumbnail:   thumbnail,
	}

	bytes, _ := json.Marshal(resp)
	return C.CString(string(bytes))
}

//export DownloadFile
func DownloadFile(manifestCIDStr, keyB64Str, savePathStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("DownloadFile", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return C.CString(`{"error":"Node not started"}`)
	}

	manifestCID := C.GoString(manifestCIDStr)
	keyB64 := C.GoString(keyB64Str)
	savePath := C.GoString(savePathStr)

	// Create a 30-second timeout context for download operation to prevent permanent hangs
	downloadCtx, cancel := context.WithTimeout(globalCtx, 30*time.Second)
	defer cancel()

	data, filename, err := corestore.DownloadFile(downloadCtx, manifestCID, keyB64)
	if err != nil {
		return C.CString(fmt.Sprintf(`{"error":"Failed to download file: %s"}`, err.Error()))
	}
	coreproto.AddFileRecv(int64(len(data))) // Track file received bytes

	// Create directories if they do not exist
	dir := filepath.Dir(savePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return C.CString(fmt.Sprintf(`{"error":"Failed to create directory: %s"}`, err.Error()))
	}

	err = os.WriteFile(savePath, data, 0644)
	if err != nil {
		return C.CString(fmt.Sprintf(`{"error":"Failed to write decrypted file: %s"}`, err.Error()))
	}

	resp := struct {
		Success  bool   `json:"success"`
		Filename string `json:"filename"`
	}{
		Success:  true,
		Filename: filename,
	}

	bytes, _ := json.Marshal(resp)
	return C.CString(string(bytes))
}

//export GetPeerConnInfo
func GetPeerConnInfo(peerIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GetPeerConnInfo", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	type PeerConnInfoResult struct {
		Type      string `json:"type"` // "direct_quic", "direct_webrtc", "relay", "offline"
		RelayVia  string `json:"relay_via,omitempty"`
		IPAddress string `json:"ip_address,omitempty"`
		// LAN is true when the direct connection uses a local-network address.
		LAN bool `json:"lan,omitempty"`
		// Encryption is the Double Ratchet session state: "v2", "v1" or "none".
		Encryption string `json:"encryption,omitempty"`
		// LastDirectAt (unix seconds) and LastDirectLAN describe the most
		// recent direct connection, kept even while currently on a relay.
		LastDirectAt  int64 `json:"last_direct_at,omitempty"`
		LastDirectLAN bool  `json:"last_direct_lan,omitempty"`
	}

	peerIDRaw := C.GoString(peerIDStr)
	if globalHost == nil || peerIDRaw == "" {
		b, _ := json.Marshal(PeerConnInfoResult{Type: "offline"})
		return C.CString(string(b))
	}

	peerID, err := peer.Decode(peerIDRaw)
	if err != nil {
		b, _ := json.Marshal(PeerConnInfoResult{Type: "offline"})
		return C.CString(string(b))
	}
	finish := func(r PeerConnInfoResult) *C.char {
		sec := coreproto.PeerSecurityInfo(peerIDRaw)
		r.Encryption = sec.Encryption
		r.LastDirectAt, r.LastDirectLAN = sec.LastDirectAt, sec.LastDirectLAN
		if r.Type == "direct_quic" || r.Type == "direct_webrtc" {
			r.LAN = coreproto.IsLANAddress(r.IPAddress)
		}
		b, _ := json.Marshal(r)
		return C.CString(string(b))
	}

	conns := globalHost.Network().ConnsToPeer(peerID)
	if len(conns) == 0 {
		if act, found := coreproto.GetPeerActivity(peerIDRaw); found && time.Since(act.LastSeen) < 5*time.Second {
			// Note: We don't store IP in PeerActivityInfo yet, so it won't be in the fallback cache.
			// But that's okay, it will show up when connection is active.
			return finish(PeerConnInfoResult{
				Type:     act.Type,
				RelayVia: act.RelayVia,
			})
		}

		return finish(PeerConnInfoResult{Type: "offline"})
	}

	// Priority: direct_webrtc = direct_quic > relay
	// Scan all conns; any direct connection wins immediately.
	result := PeerConnInfoResult{Type: "relay"}
	for _, conn := range conns {
		addrStr := conn.RemoteMultiaddr().String()

		// Extract IP address from multiaddr (e.g. /ip4/192.168.1.5/udp/...)
		parts := strings.Split(addrStr, "/")
		var ipAddr string
		if len(parts) >= 3 && (parts[1] == "ip4" || parts[1] == "ip6") {
			ipAddr = parts[2]
		}

		if strings.Contains(addrStr, "p2p-circuit") {
			// Circuit relay connection - extract relay peer ID
			for i, part := range parts {
				if part == "p2p-circuit" && i >= 2 {
					for j := i - 1; j >= 0; j-- {
						if parts[j] == "p2p" && j+1 < i {
							result.RelayVia = parts[j+1]
							break
						}
					}
					break
				}
			}
			if result.Type == "relay" {
				result.Type = "relay"
				result.IPAddress = ipAddr
			}
			// Don't break - keep scanning for a direct connection

		} else if strings.Contains(addrStr, "webrtc-direct") {
			result.Type = "direct_webrtc"
			result.RelayVia = ""
			result.IPAddress = ipAddr
			break // direct wins

		} else {
			result.Type = "direct_quic"
			result.RelayVia = ""
			result.IPAddress = ipAddr
			break // direct wins
		}
	}

	coreproto.UpdatePeerActivity(peerIDRaw, result.Type, result.RelayVia)

	return finish(result)
}

//export ConnectPeer
func ConnectPeer(peerIDStr *C.char) (ret *C.char) {
	defer RecoverFFIPanic("ConnectPeer", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	peerIDRaw := C.GoString(peerIDStr)
	if globalHost == nil || peerIDRaw == "" {
		return C.CString("Host not initialized or empty Peer ID")
	}

	if strings.Contains(peerIDRaw, "/") {
		// It's a multiaddress! e.g. /ip4/192.168.49.1/tcp/4001/p2p/12D3Koo...
		ma, err := multiaddr.NewMultiaddr(peerIDRaw)
		if err != nil {
			return C.CString("Invalid multiaddress: " + err.Error())
		}
		pinfo, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			return C.CString("Failed to extract Peer info from multiaddress: " + err.Error())
		}
		corenet.AllowPeerExplicitly(pinfo.ID)

		go func() {
			// The grant is transient: it only covers this dial attempt.
			defer corenet.RemoveExplicitPeer(pinfo.ID)
			globalHost.Peerstore().AddAddrs(pinfo.ID, pinfo.Addrs, 5*time.Minute)
			logger.Info().Str("target", pinfo.ID.String()).Str("addr", ma.String()).Msg("ConnectPeer: Attempting connection to explicit multiaddr")
			timeout := 5 * time.Second
			if strings.Contains(peerIDRaw, "/p2p-circuit") {
				timeout = 15 * time.Second
			}
			dialCtx, cancel := context.WithTimeout(globalCtx, timeout)
			defer cancel()
			if err := globalHost.Connect(dialCtx, *pinfo); err != nil {
				logger.Warn().Err(err).Str("target", pinfo.ID.String()).Msg("ConnectPeer: Dial with explicit multiaddr failed")
			} else {
				logger.Info().Str("target", pinfo.ID.String()).Msg("ConnectPeer: Connected via explicit multiaddr!")

				// Open a stream to verify
				streamCtx, cancelStream := context.WithTimeout(globalCtx, 5*time.Second)
				defer cancelStream()
				if s, errStream := globalHost.NewStream(network.WithAllowLimitedConn(streamCtx, "meshsage connection proof"), pinfo.ID, "/p2p-core/msg/1.0.0"); errStream == nil {
					s.Close()
				}
			}
		}()
		return nil
	}

	peerID, err := peer.Decode(peerIDRaw)
	if err != nil {
		return C.CString("Invalid Peer ID: " + err.Error())
	}

	// Ensure default seed addresses are in the peerstore if we are connecting to a seed node
	for _, s := range DefaultSeeds {
		ma, err := multiaddr.NewMultiaddr(s)
		if err == nil {
			pinfo, err := peer.AddrInfoFromP2pAddr(ma)
			if err == nil && pinfo.ID == peerID {
				globalHost.Peerstore().AddAddrs(pinfo.ID, pinfo.Addrs, 1*time.Hour)
			}
		}
	}
	corenet.AllowPeerExplicitly(peerID)

	// Run dial in the background so we don't block the UI
	go func() {
		// The grant is transient: it only covers this dial attempt.
		defer corenet.RemoveExplicitPeer(peerID)
		// Clear dial backoff for this specific peer to ensure dial is not blocked
		if s, isSwarm := globalHost.Network().(*swarm.Swarm); isSwarm {
			s.Backoff().Clear(peerID)
		}

		// Pre-fetch mailbox coordinates in the background as preflight
		coreproto.PrefetchMailboxCoords(peerID)

		connected := false

		// 1. Try to connect using cached addresses first if we have them
		cachedAddrs := globalHost.Peerstore().Addrs(peerID)
		logger.Info().Str("target", peerID.String()).Int("cached_count", len(cachedAddrs)).Msg("ConnectPeer: Checked cached addresses")
		if len(cachedAddrs) > 0 {
			logger.Info().Str("target", peerID.String()).Msg("ConnectPeer: Trying cached addresses first...")
			timeout := 5 * time.Second
			for _, addr := range cachedAddrs {
				if strings.Contains(addr.String(), "/p2p-circuit") {
					timeout = 15 * time.Second
					break
				}
			}
			dialCtx, cancel := context.WithTimeout(globalCtx, timeout)
			pinfo := peer.AddrInfo{
				ID:    peerID,
				Addrs: cachedAddrs,
			}
			err := globalHost.Connect(dialCtx, pinfo)
			cancel()
			if err == nil {
				connected = true
				logger.Info().Str("target", peerID.String()).Msg("ConnectPeer: Connected via cached addresses!")
			} else {
				logger.Warn().Err(err).Str("target", peerID.String()).Msg("ConnectPeer: Dial with cached addresses failed")
			}
		}

		// 2. If not connected, query Kademlia DHT to find fresh addresses and try again
		if !connected && corenet.GlobalDHT != nil {
			logger.Info().Str("target", peerID.String()).Msg("ConnectPeer: Querying DHT FindPeer for fresh addresses...")
			findCtx, cancel := context.WithTimeout(globalCtx, 5*time.Second)
			pinfo, err := corenet.GlobalDHT.FindPeer(findCtx, peerID)
			cancel()
			if err == nil {
				logger.Info().Str("target", peerID.String()).Int("addrs", len(pinfo.Addrs)).Msg("ConnectPeer: Found fresh addresses via DHT")
				globalHost.Peerstore().AddAddrs(peerID, pinfo.Addrs, 5*time.Minute)

				timeout := 5 * time.Second
				for _, addr := range pinfo.Addrs {
					if strings.Contains(addr.String(), "/p2p-circuit") {
						timeout = 15 * time.Second
						break
					}
				}
				dialCtx2, cancel2 := context.WithTimeout(globalCtx, timeout)
				defer cancel2()
				if errConnect := globalHost.Connect(dialCtx2, pinfo); errConnect != nil {
					logger.Warn().Err(errConnect).Str("target", peerID.String()).Msg("ConnectPeer: Dial with fresh addresses failed")
				} else {
					logger.Info().Str("target", peerID.String()).Msg("ConnectPeer: Connected via fresh addresses!")
					connected = true
				}
			} else {
				logger.Warn().Err(err).Str("target", peerID.String()).Msg("ConnectPeer: DHT FindPeer failed")
			}
		}

		if connected {
			logger.Info().Str("target", peerID.String()).Msg("ConnectPeer: Proactively opening test stream as connection proof...")
			startStream := time.Now()
			streamCtx, cancelStream := context.WithTimeout(globalCtx, 5*time.Second)
			s, errStream := globalHost.NewStream(network.WithAllowLimitedConn(streamCtx, "meshsage connection proof"), peerID, "/p2p-core/msg/1.0.0")
			cancelStream()

			if errStream == nil {
				elapsed := time.Since(startStream)
				routeType := "DIRECT (QUIC/UDP)"
				conns := globalHost.Network().ConnsToPeer(peerID)
				if len(conns) > 0 {
					addrStr := conns[0].RemoteMultiaddr().String()
					if strings.Contains(addrStr, "p2p-circuit") {
						routeType = "RELAYED (Circuit)"
					} else if strings.Contains(addrStr, "webrtc-direct") {
						routeType = "DIRECT (WebRTC)"
					}
				}
				logger.Info().
					Str("peerID", peerID.String()).
					Dur("elapsed", elapsed).
					Str("route", routeType).
					Msg(">>> CONNECTPEER PROOF: Stream established successfully!")
				s.Close()
			} else {
				logger.Warn().
					Err(errStream).
					Str("target", peerID.String()).
					Msg(">>> CONNECTPEER PROOF: Failed to open test stream")
			}
		}
	}()

	return nil // Success
}

//export GetSeedNodes
func GetSeedNodes() (ret *C.char) {
	defer RecoverFFIPanic("GetSeedNodes", &ret)

	var seeds []string
	for _, s := range DefaultSeeds {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			continue
		}
		pinfo, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		seeds = append(seeds, pinfo.ID.String())
	}

	// Deduplicate seeds
	uniqueSeeds := make(map[string]bool)
	var result []string
	for _, s := range seeds {
		if !uniqueSeeds[s] {
			uniqueSeeds[s] = true
			result = append(result, s)
		}
	}
	return C.CString(strings.Join(result, ","))
}

//export GetIceServers
func GetIceServers() (ret *C.char) {
	defer RecoverFFIPanic("GetIceServers", &ret)

	runtime := nodeRuntimeSnapshot()
	type iceServer struct {
		URLs       []string `json:"urls"`
		Username   string   `json:"username,omitempty"`
		Credential string   `json:"credential,omitempty"`
	}
	servers := []iceServer{{URLs: []string{"stun:103.127.138.103:3478"}}}
	for _, creds := range turnCredentialsFromSeeds(context.Background(), runtime.host, DefaultSeeds, iceCredentialCache) {
		servers = append(servers, iceServer{URLs: creds.URLs, Username: creds.Username, Credential: creds.Credential})
	}
	b, err := json.Marshal(servers)
	if err != nil {
		return C.CString("[]")
	}
	return C.CString(string(b))
}

func extractHostFromMultiaddr(ma multiaddr.Multiaddr) (string, bool) {
	var host string
	multiaddr.ForEach(ma, func(c multiaddr.Component) bool {
		name := c.Protocol().Name
		if name == "ip4" || name == "ip6" || name == "dns" || name == "dns4" || name == "dns6" || name == "dnsaddr" {
			val := c.Value()
			if val != "127.0.0.1" && val != "::1" && val != "0.0.0.0" {
				host = val
				return false // Stop iterating
			}
		}
		return true
	})
	if host != "" {
		return host, true
	}
	return "", false
}

//export SetLocalProfile
func SetLocalProfile(displayNameVal, avatarCIDVal, avatarKeyVal *C.char) {
	defer RecoverFFIPanic("SetLocalProfile", nil)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	globalCtx := runtime.ctx
	if globalHost == nil {
		return
	}
	displayName := C.GoString(displayNameVal)
	avatarCID := C.GoString(avatarCIDVal)
	avatarKey := C.GoString(avatarKeyVal)

	coreproto.SetLocalProfileInfo(displayName, avatarCID, avatarKey)

	// Save our own profile to the database under our peerID
	myPeerID := globalHost.ID().String()
	_, _, _, existingPath, _ := corestore.GetPeerProfile(myPeerID)
	// If existingPath is empty but the file exists, set it
	if existingPath == "" {
		profilesDir := filepath.Join(corestore.DataDir, "profiles")
		checkPath := filepath.Join(profilesDir, myPeerID+".jpg")
		if _, err := os.Stat(checkPath); err == nil {
			existingPath = checkPath
		}
	}
	if errSave := corestore.SavePeerProfile(myPeerID, displayName, avatarCID, avatarKey, existingPath); errSave != nil {
		logger.Error().Err(errSave).Str("peerID", myPeerID).Msg("Failed to save local peer profile")
	}

	// Publish our new profile metadata to the DHT
	go func() {
		ctx, cancel := context.WithTimeout(runtime.ctx, 10*time.Second)
		defer cancel()
		err := coreproto.PublishProfile(ctx, globalHost, displayName, avatarCID)
		if err != nil {
			logger.Warn().Err(err).Msg("FFI: Failed to publish local profile update to DHT")
		}
	}()

	// Replicate avatar image blocks to Dedicated Relays so other peers can
	// download the avatar even when we are offline (same as media files).
	if avatarCID != "" {
		go coreproto.ReplicateFileToRelays(globalCtx, globalHost, avatarCID)
	}

	// Broadcast profile update to all peers with active E2EE sessions
	go func() {
		if corestore.DB() == nil {
			return
		}
		rows, err := corestore.DB().Query("SELECT peer_id FROM sessions")
		if err != nil {
			return
		}
		defer rows.Close()

		var targets []string
		for rows.Next() {
			var pid string
			if err := rows.Scan(&pid); err == nil && pid != "" {
				targets = append(targets, pid)
			}
		}

		if len(targets) > 0 {
			ctx, cancel := context.WithTimeout(runtime.ctx, 15*time.Second)
			defer cancel()
			coreproto.BroadcastProfileUpdate(ctx, globalHost, targets, displayName, avatarCID, avatarKey)
		}
	}()
}

//export GetPeerProfile
func GetPeerProfile(peerIDVal *C.char) (ret *C.char) {
	defer RecoverFFIPanic("GetPeerProfile", &ret)

	peerID := C.GoString(peerIDVal)
	displayName, avatarCID, avatarKey, localPath, err := corestore.GetPeerProfile(peerID)
	if err != nil {
		return C.CString("{}")
	}

	// NOTE: Avatar download is intentionally NOT triggered here.
	// Downloads are triggered either:
	//   (a) automatically when the peer connects (peer_connected handler) — peer is guaranteed online
	//   (b) explicitly by the user via DownloadPeerAvatar FFI — for manual retry
	// This avoids silent background failures and battery drain.

	result := struct {
		DisplayName string `json:"display_name"`
		AvatarCID   string `json:"avatar_cid"`
		AvatarKey   string `json:"avatar_key"`
		LocalPath   string `json:"local_path"`
	}{
		DisplayName: displayName,
		AvatarCID:   avatarCID,
		AvatarKey:   avatarKey,
		LocalPath:   localPath,
	}

	data, err := json.Marshal(result)
	if err != nil {
		return C.CString("{}")
	}
	return C.CString(string(data))
}

//export ResolveOfflineProfile
func ResolveOfflineProfile(peerIDVal *C.char) {
	defer RecoverFFIPanic("ResolveOfflineProfile", nil)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return
	}
	peerID := C.GoString(peerIDVal)
	pid, err := peer.Decode(peerID)
	if err == nil {
		corenet.AllowPeerExplicitly(pid)
	}
	go func() {
		// The grant is transient: it only covers this resolution dial.
		defer corenet.RemoveExplicitPeer(pid)
		ctx, cancel := context.WithTimeout(runtime.ctx, 10*time.Second)
		defer cancel()
		name, _, err := coreproto.ResolveProfile(ctx, globalHost, peerID)
		if err == nil {
			logger.Info().Str("peerID", peerID).Str("name", name).Msg("FFI: Resolved profile from DHT successfully")
			// Notify Dart UI
			event := map[string]string{
				"type":   "profile_updated",
				"sender": peerID,
			}
			data, _ := json.Marshal(event)
			eventQueue.Push(string(data))
		} else {
			logger.Warn().Err(err).Str("peerID", peerID).Msg("FFI: Failed to resolve profile from DHT")
		}
	}()
}

// DownloadPeerAvatar is the user-triggered profile/avatar refresh.
// It resolves current metadata first, then downloads if needed. Returns immediately;
// results arrive asynchronously through profile_updated events.
// Returns: "ok" if download started, "no_cid" if no avatar CID known, "error:<msg>" on failure.
//
//export DownloadPeerAvatar
func DownloadPeerAvatar(peerIDVal *C.char) (ret *C.char) {
	defer RecoverFFIPanic("DownloadPeerAvatar", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("error:node not running")
	}
	peerID := C.GoString(peerIDVal)

	// Clear dedup cache so this re-download is not blocked.
	coreproto.ClearAvatarDownloadAttempt(peerID)

	_, previousCID, previousKey, _, _ := corestore.GetPeerProfile(peerID)
	go func() {
		ctx, cancel := context.WithTimeout(runtime.ctx, 15*time.Second)
		defer cancel()

		// Explicit refresh must ask the network even when we have a cached image:
		// the DHT may know a newer signed CID after a missed profile broadcast.
		name, freshCID, resolveErr := coreproto.ResolveProfileFresh(ctx, globalHost, peerID)
		if resolveErr != nil {
			logger.Warn().Err(resolveErr).Str("peerID", peerID).Msg("DownloadPeerAvatar: fresh profile resolve failed; keeping cached profile")
			// Keep the existing cached image/profile intact. If its file is missing,
			// still try the last known version using its already shared key.
			if previousCID != "" && previousKey != "" {
				coreproto.TriggerAvatarDownload(peerID, previousCID, previousKey)
			}
			// Legacy relays cannot authenticate cached profile records, so the
			// network resolve may fail even while an authenticated mailbox session
			// with the owner is available. Ask over that existing E2EE session for
			// its current key; never fall back to public-key sharing or establish a
			// new session as part of refresh.
			priv := globalHost.Peerstore().PrivKey(globalHost.ID())
			if pid, ok := profileRefreshWarmupTarget(peerID, corestore.HasSession(peerID), priv); ok {
				logger.Info().Str("peerID", peerID).Msg("DownloadPeerAvatar: requesting profile key over existing E2EE session after metadata resolve failure")
				coreproto.ProbeSessionWarmup(ctx, globalHost, priv, pid)
			}
			pushProfileRefreshError(peerID)
			return
		}
		logger.Info().Str("peerID", peerID).Str("name", name).Str("cid", freshCID).Msg("DownloadPeerAvatar: fresh profile metadata resolved")

		_, currentCID, currentKey, _, profileErr := corestore.GetPeerProfile(peerID)
		if profileErr != nil || currentCID == "" {
			logger.Warn().Err(profileErr).Str("peerID", peerID).Msg("DownloadPeerAvatar: refreshed profile has no avatar CID")
			pushProfileRefreshError(peerID)
			return
		}

		// A changed public CID can arrive before its E2EE key. Never try the old
		// key against the new CID; request the key over an existing authenticated
		// session, which can route through the mailbox without a direct connection.
		keyMissingForFreshCID := profileKeyUnavailableForFreshCID(previousCID, previousKey, currentCID, currentKey)
		if keyMissingForFreshCID {
			priv := globalHost.Peerstore().PrivKey(globalHost.ID())
			if pid, ok := profileRefreshWarmupTarget(peerID, corestore.HasSession(peerID), priv); ok {
				logger.Info().Str("peerID", peerID).Msg("DownloadPeerAvatar: requesting missing profile key over existing E2EE session")
				coreproto.ProbeSessionWarmup(ctx, globalHost, priv, pid)
				return
			}
			logger.Warn().Str("peerID", peerID).Str("cid", currentCID).Msg("DownloadPeerAvatar: profile key unavailable and no usable E2EE session exists")
			pushProfileRefreshError(peerID)
			return
		}

		coreproto.TriggerAvatarDownload(peerID, currentCID, currentKey)
	}()
	return C.CString("ok:resolving")
}

func pushProfileRefreshError(peerID string) {
	event := map[string]string{"type": "profile_updated", "sender": peerID, "status": "error"}
	data, _ := json.Marshal(event)
	eventQueue.Push(string(data))
}

func profileKeyUnavailableForFreshCID(previousCID, previousKey, currentCID, currentKey string) bool {
	return currentKey == "" || (currentCID != previousCID && currentKey == previousKey)
}

func profileRefreshWarmupTarget(peerID string, hasSession bool, priv crypto.PrivKey) (peer.ID, bool) {
	if !hasSession || priv == nil {
		return "", false
	}
	pid, err := peer.Decode(peerID)
	if err != nil {
		return "", false
	}
	return pid, true
}

//export SendProfileKeyShare
func SendProfileKeyShare(peerIDVal *C.char) (ret *C.char) {
	defer RecoverFFIPanic("SendProfileKeyShare", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("Node not running")
	}
	peerID := C.GoString(peerIDVal)
	pid, err := peer.Decode(peerID)
	if err != nil {
		return C.CString("Invalid peer ID: " + err.Error())
	}

	ctx, cancel := context.WithTimeout(runtime.ctx, 10*time.Second)
	defer cancel()

	err = coreproto.SendProfileKeyShare(ctx, globalHost, pid)
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export BroadcastProfileUpdate
func BroadcastProfileUpdate(targetsCSV, displayNameVal, avatarCIDVal, avatarKeyVal *C.char) {
	defer RecoverFFIPanic("BroadcastProfileUpdate", nil)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return
	}
	targets := strings.Split(C.GoString(targetsCSV), ",")
	displayName := C.GoString(displayNameVal)
	avatarCID := C.GoString(avatarCIDVal)
	avatarKey := C.GoString(avatarKeyVal)

	// Keep the FFI call non-blocking. The protocol send is bounded and waits for
	// completion, so its context must be owned by this goroutine rather than the
	// caller that returns immediately to Dart.
	go func() {
		ctx, cancel := context.WithTimeout(runtime.ctx, 15*time.Second)
		defer cancel()
		coreproto.BroadcastProfileUpdate(ctx, globalHost, targets, displayName, avatarCID, avatarKey)
	}()
}

//export RegisterFCMToken
func RegisterFCMToken(tokenStr, fcmServicePubKeyB64Str *C.char) (ret *C.char) {
	defer RecoverFFIPanic("RegisterFCMToken", &ret)

	runtime := nodeRuntimeSnapshot()
	globalHost := runtime.host
	if globalHost == nil {
		return C.CString("Error: Node not started")
	}

	token := C.GoString(tokenStr)
	pubKeyB64 := C.GoString(fcmServicePubKeyB64Str)

	if token == "" || pubKeyB64 == "" {
		return C.CString("Error: Empty token or public key")
	}

	// 1. Decode FCM Service Public Key
	fcmPubBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return C.CString("Error: Invalid public key base64: " + err.Error())
	}

	// 2. Generate Ephemeral Keypair for ECIES
	ephemeralPriv, ephemeralPub, err := corecrypto.GenerateEphemeralKeypair()
	if err != nil {
		return C.CString("Error: Failed to generate ephemeral keypair: " + err.Error())
	}

	// 3. Compute Shared Secret via ECDH
	aesKey, err := corecrypto.DeriveSharedSecret(ephemeralPriv, fcmPubBytes)
	if err != nil {
		return C.CString("Error: Failed to derive shared secret: " + err.Error())
	}

	// 4. Encrypt FCM token using AES-GCM
	ciphertext, err := corecrypto.EncryptMessage(aesKey, token)
	if err != nil {
		return C.CString("Error: Failed to encrypt token: " + err.Error())
	}

	// 5. Construct Signed Payload JSON (what the client signs)
	signedPayload := struct {
		EphemeralPub string `json:"ephemeral_pub"`
		Ciphertext   string `json:"ciphertext"`
	}{
		EphemeralPub: base64.StdEncoding.EncodeToString(ephemeralPub),
		Ciphertext:   ciphertext,
	}

	signedPayloadBytes, _ := json.Marshal(signedPayload)
	signedPayloadStr := string(signedPayloadBytes)

	// 6. Sign the payload using P2P Node Private Key to authenticate the register request
	privKey := globalHost.Peerstore().PrivKey(globalHost.ID())
	sigBytes, err := privKey.Sign([]byte(signedPayloadStr))
	if err != nil {
		return C.CString("Error: Failed to sign payload: " + err.Error())
	}

	senderPubBytes, err := crypto.MarshalPublicKey(privKey.GetPublic())
	if err != nil {
		return C.CString("Error: Failed to marshal sender public key: " + err.Error())
	}

	// 7. Construct Final Payload containing client_sig
	finalPayload := struct {
		EphemeralPub string `json:"ephemeral_pub"`
		Ciphertext   string `json:"ciphertext"`
		ClientSig    string `json:"client_sig"`
	}{
		EphemeralPub: base64.StdEncoding.EncodeToString(ephemeralPub),
		Ciphertext:   ciphertext,
		ClientSig:    base64.StdEncoding.EncodeToString(sigBytes),
	}
	finalPayloadBytes, _ := json.Marshal(finalPayload)
	finalPayloadStr := string(finalPayloadBytes)

	// 8. Construct P2P register request object
	regRequest := struct {
		OwnerID   string `json:"owner_id"`
		Payload   string `json:"payload"`
		Sender    string `json:"sender"`
		Signature string `json:"signature"`
	}{
		OwnerID:   globalHost.ID().String(),
		Payload:   finalPayloadStr,
		Sender:    base64.StdEncoding.EncodeToString(senderPubBytes),
		Signature: base64.StdEncoding.EncodeToString(sigBytes),
	}

	regRequestBytes, _ := json.Marshal(regRequest)

	// 8. Open stream asynchronously to all connected peers to broadcast registration
	go func() {
		// Wait up to 30 seconds for at least one peer to be connected
		var connected bool
		for i := 0; i < 30; i++ {
			if len(globalHost.Network().Peers()) > 0 {
				connected = true
				break
			}
			if !waitForNodeContext(runtime.ctx, time.Second) {
				return
			}
		}

		if !connected {
			// Failed to find any peers, aborting background registration
			eventQueue.Push(`{"event":"fcm_status", "status":"failed", "error":"Timeout waiting for node to connect to peers"}`)
			return
		}

		// Try sending to all connected peers that support FCM registration (Dedicated Relays)
		var succeeded bool
		for _, p := range globalHost.Network().Peers() {
			// Check if peer is a Dedicated Relay by checking supported protocols
			protos, err := globalHost.Peerstore().GetProtocols(p)
			if err != nil {
				continue
			}

			isRelay := false
			for _, pr := range protos {
				if string(pr) == coreproto.FCMRegisterProtocolID {
					isRelay = true
					break
				}
			}

			if !isRelay {
				continue // Skip regular clients
			}

			dialCtx, cancel := context.WithTimeout(runtime.ctx, 4*time.Second)
			sStream, errStream := globalHost.NewStream(network.WithAllowLimitedConn(dialCtx, "meshsage FCM registration"), p, protocol.ID(coreproto.FCMRegisterProtocolID))
			if errStream == nil {
				_, _ = sStream.Write(regRequestBytes)
				sStream.Close()
				succeeded = true
			}
			cancel()
		}

		if succeeded {
			eventQueue.Push(`{"event":"fcm_status", "status":"success"}`)
		} else {
			eventQueue.Push(`{"event":"fcm_status", "status":"failed", "error":"All connected relays rejected the FCM registration"}`)
		}
	}()

	return C.CString("Success: FCM registration scheduled in background")
}

func main() {
	// Mandatory main for C-shared libraries, but unused
}

// startNodeGoRepro invokes the StartNode export path with plain Go arguments
// (used by the non-cgo reproduction test).
func startNodeGoRepro(dbPath, idPath string) string {
	dbC := C.CString(dbPath)
	defer C.free(unsafe.Pointer(dbC))
	idC := C.CString(idPath)
	defer C.free(unsafe.Pointer(idC))
	ret := StartNode(dbC, idC, 0, 1, 0)
	if ret == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(ret))
	return C.GoString(ret)
}
