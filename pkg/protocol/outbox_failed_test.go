package protocol

import (
	"path/filepath"
	"regexp"
	"testing"
	"time"

	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestNewMessageIDIsRandom128Bit(t *testing.T) {
	seen := map[string]bool{}
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	for i := 0; i < 1000; i++ {
		id, err := newMessageID()
		require.NoError(t, err)
		require.Regexp(t, hex32, id)
		require.LessOrEqual(t, len(id), maxMessageIDLen)
		require.False(t, seen[id], "duplicate message ID")
		seen[id] = true
	}
}

// A queued message whose outbox copy expires is reported to the app as failed.
func TestExpiredQueuedMessageIsReportedFailed(t *testing.T) {
	require.NoError(t, corestore.InitDatabase(filepath.Join(t.TempDir(), "expiry.db")))
	t.Cleanup(func() { _ = corestore.CloseDatabase() })
	var events []StatusEvent
	prev := StatusCallback
	StatusCallback = func(ev StatusEvent) { events = append(events, ev) }
	t.Cleanup(func() { StatusCallback = prev })

	require.NoError(t, corestore.SaveMessage("me", "peerA", "hi", "m1", "h1", "text", StatusQueued, time.Now().UnixNano()))
	require.NoError(t, corestore.SaveOutboxEntryWithMsgID("peerA", "m1", "DR:1", time.Hour))
	_, err := corestore.DB().Exec(`UPDATE pending_outbox SET expires_at = datetime('now', '-1 minute')`)
	require.NoError(t, err)

	_, err = corestore.PruneExpiredOutbox()
	require.NoError(t, err)
	require.Equal(t, []StatusEvent{{RefID: "m1", Status: StatusFailed}}, events)

	// Pruning again reports nothing new.
	_, err = corestore.PruneExpiredOutbox()
	require.NoError(t, err)
	require.Len(t, events, 1)
}

func TestClampSenderTimestamp(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	hourAgo := now.Add(-time.Hour).UnixNano()
	require.Equal(t, hourAgo, clampSenderTimestamp(hourAgo, now), "past send time is kept for ordering")
	slightlyAhead := now.Add(time.Minute).UnixNano()
	require.Equal(t, slightlyAhead, clampSenderTimestamp(slightlyAhead, now), "small clock skew is tolerated")
	require.Equal(t, now.UnixNano(), clampSenderTimestamp(now.Add(48*time.Hour).UnixNano(), now))
	require.Equal(t, now.UnixNano(), clampSenderTimestamp(0, now))
	require.Equal(t, now.UnixNano(), clampSenderTimestamp(-5, now))
}
