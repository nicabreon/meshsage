package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peerstore"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestTransmitEnvelopeQuickDirectDialUsesCachedPeerstoreAddrs(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	// Link peers so dial can succeed, but do NOT connect them beforehand.
	_, err = mn.LinkPeers(alice.ID(), bob.ID())
	require.NoError(t, err)
	alice.Peerstore().AddAddrs(bob.ID(), bob.Addrs(), peerstore.PermanentAddrTTL)
	require.Empty(t, alice.Network().ConnsToPeer(bob.ID()))

	received := make(chan string, 1)
	bob.SetStreamHandler(MessagingProtocolID, func(s network.Stream) {
		defer s.Close()
		var length uint32
		if err := binary.Read(s, binary.LittleEndian, &length); err != nil {
			return
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		received <- string(buf)
		_, _ = s.Write([]byte("OK\n"))
	})

	err = transmitEnvelope(context.Background(), alice, bob.ID(), "DR:quick-direct-payload")
	require.NoError(t, err)
	select {
	case got := <-received:
		require.Equal(t, "DR:quick-direct-payload", got)
	case <-time.After(2 * time.Second):
		t.Fatal("target did not receive quick-dialed envelope")
	}
}

func TestPersistentOutboxSurvivesRestartAndDrainsOnPeerReconnect(t *testing.T) {
	prevClientOnly := corenet.IsClientOnly()
	corenet.SetIsClientOnly(true)
	t.Cleanup(func() { corenet.SetIsClientOnly(prevClientOnly) })

	dbPath := filepath.Join(t.TempDir(), "protocol_outbox.db")
	_ = corestore.CloseDatabase()
	require.NoError(t, corestore.InitDatabase(dbPath))
	t.Cleanup(func() { _ = corestore.CloseDatabase() })

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })

	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)

	// Neither Bob nor any relay is reachable -> transmitEnvelope returns
	// ErrMessageQueued AND persists the envelope + msg_id in SQLite outbox.
	err = transmitEnvelopeWithOptions(context.Background(), alice, bob.ID(), "DR:queued-while-offline", "msg-queued-1", true)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrMessageQueued))

	entries, err := corestore.LoadOutboxEntries(bob.ID().String())
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "msg-queued-1", entries[0].MsgID)
	require.Equal(t, "DR:queued-while-offline", entries[0].Envelope)

	// Simulate app restart by closing and reopening SQLite.
	require.NoError(t, corestore.CloseDatabase())
	require.NoError(t, corestore.InitDatabase(dbPath))

	// Track StatusCallback emitted when the outbox drains.
	prevStatusCb := StatusCallback
	var statusEvents []StatusEvent
	StatusCallback = func(ev StatusEvent) {
		statusEvents = append(statusEvents, ev)
	}
	t.Cleanup(func() { StatusCallback = prevStatusCb })

	// Bob comes online and connects directly to Alice (still no relay).
	var delivered atomic.Int32
	bob.SetStreamHandler(MessagingProtocolID, func(s network.Stream) {
		defer s.Close()
		var length uint32
		if err := binary.Read(s, binary.LittleEndian, &length); err != nil {
			return
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		if string(buf) == "DR:queued-while-offline" {
			delivered.Add(1)
		}
		_, _ = s.Write([]byte("OK\n"))
	})
	_, err = mn.LinkPeers(alice.ID(), bob.ID())
	require.NoError(t, err)
	_, err = mn.ConnectPeers(alice.ID(), bob.ID())
	require.NoError(t, err)

	DrainPendingDirectQueue(context.Background(), alice, bob.ID())
	require.EqualValues(t, 1, delivered.Load())
	require.Len(t, statusEvents, 1)
	require.Equal(t, "msg-queued-1", statusEvents[0].RefID)
	require.Equal(t, StatusSent, statusEvents[0].Status)
	require.Equal(t, bob.ID().String(), statusEvents[0].Sender)

	remaining, err := corestore.LoadOutboxEntries(bob.ID().String())
	require.NoError(t, err)
	require.Empty(t, remaining, "delivered outbox entry must be deleted from SQLite")
}
