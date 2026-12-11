package storage

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOutgoingGroupRetryUpdatesOnePersistedMessage(t *testing.T) {
	require.NoError(t, InitDatabase(":memory:"))
	t.Cleanup(func() { _ = DB().Close() })
	require.NoError(t, SaveOutgoingMessage("self", "group", "hello", "gr-one", "gr-one", "group", "failed"))
	_, err := DB().Exec(`UPDATE messages SET timestamp = '2026-10-15 01:02:03' WHERE msg_id = 'gr-one'`)
	require.NoError(t, err)
	require.NoError(t, SaveOutgoingMessage("self", "group", "hello", "gr-one", "gr-one", "group", "failed"))
	require.NoError(t, SaveOutgoingMessage("self", "group", "hello", "gr-one", "gr-one", "group", "sent"))
	var count int
	var status, timestamp string
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*), MAX(status), MAX(timestamp) FROM messages WHERE msg_id = 'gr-one'`).Scan(&count, &status, &timestamp))
	require.Equal(t, 1, count)
	require.Equal(t, "sent", status)
	require.Equal(t, "2026-10-15 01:02:03", timestamp)
	require.NoError(t, SaveOutgoingMessage("self", "group", "hello", "gr-two", "gr-two", "group", "failed"))
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&count))
	require.Equal(t, 2, count)
}

func TestOutgoingSavePreservesReceiptThatArrivedBeforeSendResult(t *testing.T) {
	require.NoError(t, InitDatabase(":memory:"))
	t.Cleanup(func() { _ = DB().Close() })
	for _, receipt := range []string{"delivered", "read"} {
		require.NoError(t, SaveMessage("self", "peer", "hello", receipt, receipt, "direct", receipt, 0))
		for _, lateStatus := range []string{"sending", "sent", "failed"} {
			require.NoError(t, SaveOutgoingMessage("self", "peer", "hello", receipt, receipt, "direct", lateStatus))
			var status string
			require.NoError(t, DB().QueryRow(`SELECT status FROM messages WHERE msg_id = ?`, receipt).Scan(&status))
			require.Equal(t, receipt, status)
		}
	}
}

func TestLegacyOutgoingGroupIDsUpgradeInPlaceBeforeRetry(t *testing.T) {
	require.NoError(t, InitDatabase(":memory:"))
	t.Cleanup(func() { _ = DB().Close() })
	for i := 0; i < 2; i++ {
		require.NoError(t, SaveMessage("self", "group", "same text", "", "", "group", "failed", 0))
	}
	require.NoError(t, SaveMessage("other", "group", "incoming", "", "", "group", "read", 0))
	require.NoError(t, EnsureOutgoingGroupMessageIDs("self"))
	require.NoError(t, EnsureOutgoingGroupMessageIDs("self"))
	var count, distinctIDs int
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*), COUNT(DISTINCT msg_id) FROM messages WHERE sender_id = 'self' AND msg_id != ''`).Scan(&count, &distinctIDs))
	require.Equal(t, 2, count)
	require.Equal(t, 2, distinctIDs)
	var firstID, incomingID string
	require.NoError(t, DB().QueryRow(`SELECT msg_id FROM messages WHERE sender_id = 'self' ORDER BY id LIMIT 1`).Scan(&firstID))
	require.NoError(t, SaveOutgoingMessage("self", "group", "same text", firstID, firstID, "group", "sent"))
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&count))
	require.Equal(t, 3, count, "retry must reuse the old history row")
	require.NoError(t, DB().QueryRow(`SELECT msg_id FROM messages WHERE sender_id = 'other'`).Scan(&incomingID))
	require.Empty(t, incomingID)
}

func TestReadingGroupDoesNotTurnOwnFailedOrSentMessagesIntoRead(t *testing.T) {
	require.NoError(t, InitDatabase(":memory:"))
	t.Cleanup(func() { _ = DB().Close() })
	for _, status := range []string{"failed", "sending", "sent", "delivered"} {
		require.NoError(t, SaveOutgoingMessage("self", "group", "outgoing", status, status, "group", status))
	}
	require.NoError(t, SaveMessage("other", "group", "incoming", "incoming", "incoming", "group", "unread", 0))
	require.NoError(t, MarkChatAsRead("self", "group", true))
	for _, expected := range []string{"failed", "sending", "sent", "delivered"} {
		var status string
		require.NoError(t, DB().QueryRow(`SELECT status FROM messages WHERE msg_id = ?`, expected).Scan(&status))
		require.Equal(t, expected, status)
	}
	var incomingStatus string
	require.NoError(t, DB().QueryRow(`SELECT status FROM messages WHERE msg_id = 'incoming'`).Scan(&incomingStatus))
	require.Equal(t, "read", incomingStatus)
}
