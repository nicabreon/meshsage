package main

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
)

type nodeRuntime struct {
	host              host.Host
	priv              crypto.PrivKey
	ctx               context.Context
	cancel            context.CancelFunc
	resumeCoordinator *resumeCoordinator
	clientOnly        bool
	dataDir           string
	relaySource       chan peer.AddrInfo
}

var (
	// Only lifecycle transitions hold this lock. FFI operations take a brief
	// snapshot and callbacks never wait for a long-running StartNode/StopNode.
	nodeLifecycleMu sync.Mutex
	nodeRuntimeMu   sync.RWMutex
	activeRuntime   nodeRuntime
)

func nodeRuntimeSnapshot() nodeRuntime {
	nodeRuntimeMu.RLock()
	defer nodeRuntimeMu.RUnlock()
	return activeRuntime
}

func publishNodeRuntime(runtime nodeRuntime) {
	nodeRuntimeMu.Lock()
	activeRuntime = runtime
	nodeRuntimeMu.Unlock()
}

func detachNodeRuntime() nodeRuntime {
	nodeRuntimeMu.Lock()
	old := activeRuntime
	activeRuntime = nodeRuntime{}
	nodeRuntimeMu.Unlock()
	return old
}

func waitForNodeContext(ctx context.Context, delay time.Duration) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// peerEventTracker emits one event per peer-level transition, even when the
// peer has multiple direct or relay connections.
type peerEventTracker struct {
	mu        sync.Mutex
	connected map[peer.ID]struct{}
}

func newPeerEventTracker() *peerEventTracker {
	return &peerEventTracker{connected: make(map[peer.ID]struct{})}
}

func (t *peerEventTracker) SetConnected(id peer.ID, connected bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, wasConnected := t.connected[id]
	if connected {
		if wasConnected {
			return false
		}
		t.connected[id] = struct{}{}
		return true
	}
	if !wasConnected {
		return false
	}
	delete(t.connected, id)
	return true
}

func peerConnectionTransition(t *peerEventTracker, id peer.ID, connected bool) string {
	if !t.SetConnected(id, connected) {
		return ""
	}
	if connected {
		return "peer_connected"
	}
	return "peer_disconnected"
}

func peerHasConnections(n network.Network, id peer.ID) bool {
	if n == nil {
		return false
	}
	for _, conn := range n.ConnsToPeer(id) {
		if !conn.IsClosed() {
			return true
		}
	}
	return false
}

func connectedPeerIDs(h host.Host) []string {
	ids := make([]string, 0)
	if h == nil {
		return ids
	}
	for _, id := range h.Network().Peers() {
		if peerHasConnections(h.Network(), id) {
			ids = append(ids, id.String())
		}
	}
	sort.Strings(ids)
	return ids
}

func quicPortFromAddrs(addrs []multiaddr.Multiaddr) int {
	for _, addr := range addrs {
		if addr == nil {
			continue
		}
		s := addr.String()
		if !strings.Contains(s, "/quic-v1") {
			continue
		}
		portStr, err := addr.ValueForProtocol(multiaddr.P_UDP)
		if err != nil {
			continue
		}
		if port, err := strconv.Atoi(portStr); err == nil && port > 0 && port <= 65535 {
			return port
		}
	}
	return 0
}

func localQuicPort(h host.Host) int {
	if h == nil {
		return 0
	}
	if port := quicPortFromAddrs(h.Addrs()); port > 0 {
		return port
	}
	if h.Network() != nil {
		return quicPortFromAddrs(h.Network().ListenAddresses())
	}
	return 0
}

func networkStatsWithRuntime(statsJSON string, runtime nodeRuntime) string {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal([]byte(statsJSON), &payload); err != nil || payload == nil {
		payload = make(map[string]json.RawMessage)
	}
	peerIDs, _ := json.Marshal(connectedPeerIDs(runtime.host))
	isRunning := runtime.host != nil && (runtime.ctx == nil || runtime.ctx.Err() == nil)
	running, _ := json.Marshal(isRunning)
	managed, _ := json.Marshal(isRunning && runtime.clientOnly && coreproto.NativeMailboxPollingSupported())
	quicPort := 0
	if isRunning {
		quicPort = localQuicPort(runtime.host)
	}
	quicPortJSON, _ := json.Marshal(quicPort)
	payload["connected_peer_ids"] = peerIDs
	payload["node_running"] = running
	payload["mailbox_polling_managed"] = managed
	payload["local_quic_port"] = quicPortJSON
	encoded, err := json.Marshal(payload)
	if err != nil {
		return `{"connected_peer_ids":[],"node_running":false,"local_quic_port":0}`
	}
	return string(encoded)
}

// The slot remains stable across restarts. Each operation retains the exact
// queue it observed, and Reset closes that queue to wake blocked pollers.
type queueSlot struct{ current atomic.Pointer[Queue] }

func newQueueSlot() *queueSlot {
	slot := &queueSlot{}
	slot.current.Store(NewQueue())
	return slot
}

func (s *queueSlot) Reset() {
	if old := s.current.Swap(NewQueue()); old != nil {
		old.Close()
	}
}

func (s *queueSlot) Push(event string)         { s.current.Load().Push(event) }
func (s *queueSlot) Pop() string               { return s.current.Load().Pop() }
func (s *queueSlot) FlushPending(portID int64) { s.current.Load().FlushPending(portID) }
