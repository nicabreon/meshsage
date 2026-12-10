package integration

import (
	"bufio"
	"fmt"
	"strings"
	"testing"

	protocol "github.com/nicabreon/meshsage/pkg/protocol"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestMailboxPaginationBypassesRetainedFailuresAndCyclesForRetry(t *testing.T) {
	ctx, relay, client := mailboxFixture(t)
	coord := protocol.GetMailboxCoordinate(client.ID())
	for i := 1; i <= 200; i++ {
		// Spread over senders: one sender may hold at most
		// store.MaxMailboxMessagesPerSender rows in a mailbox.
		require.NoError(t, store.SaveMailboxMessage(fmt.Sprintf("failed-%03d", i), coord, fmt.Sprintf("bad-key-%d", i%4), "unprocessable"))
	}
	require.NoError(t, store.SaveMailboxMessage("valid-201", coord, "sender-key", "valid-payload"))

	type page struct {
		lines []string
		done  string
	}
	readPage := func(after int, ack string) page {
		t.Helper()
		s := mailboxStream(t, ctx, client, relay, coord, fmt.Sprintf(" ACK AFTER=%d", after))
		r := bufio.NewReader(s)
		var result page
		for {
			line, err := r.ReadString('\n')
			require.NoError(t, err)
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "DONE") {
				result.done = line
				break
			}
			result.lines = append(result.lines, line)
		}
		_, err := fmt.Fprintln(s, ack)
		require.NoError(t, err)
		_, _ = r.ReadString('\n') // Wait for the relay to apply the ACK.
		return result
	}

	first := readPage(0, "ACK_NONE")
	require.Len(t, first.lines, 200)
	require.Equal(t, "DONE 200", first.done)
	rows, err := store.GetMailboxMessages(coord)
	require.NoError(t, err)
	require.Len(t, rows, 201, "failed rows remain available for retry")

	second := readPage(200, "ACK valid-201")
	require.Len(t, second.lines, 1, "the valid row after 200 failures is reachable")
	require.Contains(t, second.lines[0], "valid-201")
	require.Equal(t, "DONE 201", second.done)
	rows, err = store.GetMailboxMessages(coord)
	require.NoError(t, err)
	require.Len(t, rows, 200, "only the accepted row is purged")

	empty := readPage(201, "ACK_NONE")
	require.Empty(t, empty.lines)
	require.Equal(t, "DONE 0", empty.done, "empty pages reset the cursor for a later retry pass")
	retry := readPage(0, "ACK_NONE")
	require.Len(t, retry.lines, 200)
	require.Contains(t, retry.lines[0], "failed-001")
}
