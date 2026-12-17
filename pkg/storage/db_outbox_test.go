package storage

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPendingOutboxPersistsAcrossRestartAndDeduplicates(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "outbox.db")
	SetDBEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() {
		_ = CloseDatabase()
		SetDBEncryptionKey(nil)
	})

	require.NoError(t, InitDatabase(dbPath))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerA", "msg-001", "DR:first", time.Hour))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerA", "msg-002", "DR:second", time.Hour))
	// Duplicate envelope for same peer must not create a second row.
	require.NoError(t, SaveOutboxEntry("peerA", "DR:first", time.Hour))
	require.NoError(t, SaveOutboxEntry("peerB", "X3DH:hello", time.Hour))

	// Simulate app restart: close and reopen the exact same SQLite database.
	require.NoError(t, CloseDatabase())
	require.NoError(t, InitDatabase(dbPath))

	peerAEntries, err := LoadOutboxEntries("peerA")
	require.NoError(t, err)
	require.Len(t, peerAEntries, 2)
	require.Equal(t, "msg-001", peerAEntries[0].MsgID)
	require.Equal(t, "DR:first", peerAEntries[0].Envelope)
	require.Equal(t, "msg-002", peerAEntries[1].MsgID)
	require.Equal(t, "DR:second", peerAEntries[1].Envelope)

	require.NoError(t, IncrementOutboxAttempts(peerAEntries[0].ID))
	reloaded, err := LoadOutboxEntries("peerA")
	require.NoError(t, err)
	require.Equal(t, 1, reloaded[0].Attempts)

	require.NoError(t, DeleteOutboxEntry(peerAEntries[0].ID))
	allEntries, err := LoadOutboxEntries("")
	require.NoError(t, err)
	require.Len(t, allEntries, 2)
	require.Equal(t, "peerA", allEntries[0].PeerID)
	require.Equal(t, "peerB", allEntries[1].PeerID)
}

func TestPendingOutboxCapsPerPeerAndPrunesExpired(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "outbox_caps.db")
	t.Cleanup(func() { _ = CloseDatabase() })
	require.NoError(t, InitDatabase(dbPath))

	for i := 0; i < MaxOutboxPerPeer+10; i++ {
		require.NoError(t, SaveOutboxEntry("peerC", fmt.Sprintf("DR:msg-%d", i), time.Hour))
	}
	entries, err := LoadOutboxEntries("peerC")
	require.NoError(t, err)
	require.Len(t, entries, MaxOutboxPerPeer)
	require.Equal(t, fmt.Sprintf("DR:msg-%d", 10), entries[0].Envelope, "oldest entries above cap must be evicted first")

	// Insert an already-expired entry via direct SQL update and verify pruning.
	_, err = DB().Exec(`UPDATE pending_outbox SET expires_at = datetime('now', '-1 hour') WHERE id = ?`, entries[0].ID)
	require.NoError(t, err)
	pruned, err := PruneExpiredOutbox()
	require.NoError(t, err)
	require.EqualValues(t, 1, pruned)
}
