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

// Expired or capped outbox rows report their message IDs once no queued copy
// is left, and only still-queued messages turn 'failed'.
func TestOutboxDropReportsAndMarksOnlyQueuedFailed(t *testing.T) {
	require.NoError(t, InitDatabase(filepath.Join(t.TempDir(), "outbox_drop.db")))
	var reported []string
	prev := OutboxDroppedHook
	OutboxDroppedHook = func(ids []string) { reported = append(reported, ids...) }
	t.Cleanup(func() { OutboxDroppedHook = prev; _ = CloseDatabase() })

	now := time.Now().UnixNano()
	require.NoError(t, SaveMessage("me", "peerA", "hi", "m-queued", "h1", "text", "queued", now))
	require.NoError(t, SaveMessage("me", "peerA", "hi", "m-sent", "h2", "text", "sent", now))
	require.NoError(t, SaveMessage("me", "peerA", "hi", "m-twice", "h3", "text", "queued", now))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerA", "m-queued", "DR:1", time.Hour))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerA", "m-sent", "DR:2", time.Hour))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerA", "m-twice", "DR:3", time.Hour))
	require.NoError(t, SaveOutboxEntryWithMsgID("peerB", "m-twice", "DR:4", time.Hour))

	_, err := DB().Exec(`UPDATE pending_outbox SET expires_at = datetime('now', '-1 hour') WHERE envelope_hash IN (
		SELECT envelope_hash FROM pending_outbox WHERE peer_id = 'peerA')`)
	require.NoError(t, err)
	n, err := PruneExpiredOutbox()
	require.NoError(t, err)
	require.EqualValues(t, 3, n)
	// m-twice still has a queued copy for peerB.
	require.ElementsMatch(t, []string{"m-queued", "m-sent"}, reported)

	changed, err := MarkQueuedMessagesFailed(reported)
	require.NoError(t, err)
	require.Equal(t, []string{"m-queued"}, changed, "a message already sent must not become failed")
	status := func(id string) string {
		var s string
		require.NoError(t, DB().QueryRow(`SELECT status FROM messages WHERE msg_id = ?`, id).Scan(&s))
		return s
	}
	require.Equal(t, "failed", status("m-queued"))
	require.Equal(t, "sent", status("m-sent"))
	require.Equal(t, "queued", status("m-twice"))

	// The per-peer cap reports the message it pushes out.
	reported = nil
	for i := 0; i < MaxOutboxPerPeer; i++ {
		require.NoError(t, SaveOutboxEntryWithMsgID("peerB", fmt.Sprintf("fill-%d", i), fmt.Sprintf("DR:fill-%d", i), time.Hour))
	}
	require.Contains(t, reported, "m-twice")
}
