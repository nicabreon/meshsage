package integration

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	lp "github.com/libp2p/go-libp2p/core/protocol"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	protocol "github.com/nicabreon/meshsage/pkg/protocol"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func mailboxFixture(t *testing.T) (context.Context, host.Host, host.Host) {
	t.Helper()
	require.NoError(t, store.InitDatabase(filepath.Join(t.TempDir(), "mailbox.db")))
	t.Cleanup(func() { _ = store.DB().Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })
	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	corenet.SetIsClientOnly(false)
	corenet.IsNetworkWeak = false
	protocol.SetupMailbox(relay, false)
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
	return ctx, relay, client
}

func mailboxStream(t *testing.T, ctx context.Context, client, relay host.Host, coord, suffix string) network.Stream {
	t.Helper()
	protocol.ResetMailboxRateLimiter()
	s, err := client.NewStream(ctx, relay.ID(), lp.ID(protocol.MailboxProtocolID))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	require.NoError(t, s.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = fmt.Fprintf(s, "FETCH %s%s\n", coord, suffix)
	require.NoError(t, err)
	return s
}

func TestMailboxRequiresRecipientIdentity(t *testing.T) {
	ctx, relay, client := mailboxFixture(t)
	victim, err := libp2p.New(libp2p.NoListenAddrs)
	require.NoError(t, err)
	defer victim.Close()
	coord := protocol.GetMailboxCoordinate(victim.ID())
	require.NoError(t, store.SaveMailboxMessage("victim-message", coord, "pubkey", "ciphertext"))
	for _, suffix := range []string{"", " ACK"} {
		s := mailboxStream(t, ctx, client, relay, coord, suffix)
		line, err := bufio.NewReader(s).ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "ERROR_UNAUTHORIZED\n", line)
		messages, err := store.GetMailboxMessages(coord)
		require.NoError(t, err)
		require.Len(t, messages, 1)
	}
}

func TestMailboxAcknowledgmentDeletesOnlyAcceptedSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name, ack string
		remaining int
	}{
		{"legacy ack", "ACK\n", 1}, {"selective ack", "ACK original-message\n", 1},
		{"nothing processed", "ACK_NONE\n", 2}, {"unknown hash", "ACK not-in-snapshot\n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, relay, client := mailboxFixture(t)
			coord := protocol.GetMailboxCoordinate(client.ID())
			require.NoError(t, store.SaveMailboxMessage("original-message", coord, "pubkey", "ciphertext"))
			s := mailboxStream(t, ctx, client, relay, coord, " ACK")
			r := bufio.NewReader(s)
			line, err := r.ReadString('\n')
			require.NoError(t, err)
			require.Contains(t, line, "original-message")
			done, err := r.ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "DONE\n", done)
			require.NoError(t, store.SaveMailboxMessage("new-arrival", coord, "pubkey", "new-ciphertext"))
			_, err = fmt.Fprint(s, tc.ack)
			require.NoError(t, err)
			_, _ = r.ReadString('\n') // Wait for server to close after handling the ACK.
			messages, err := store.GetMailboxMessages(coord)
			require.NoError(t, err)
			require.Len(t, messages, tc.remaining)
			found := false
			for _, msg := range messages {
				if msg.MsgHash == "new-arrival" {
					found = true
				}
			}
			require.True(t, found, "an unseen arrival must never be deleted")
		})
	}
}

func TestMailboxMissingAckRetainsSnapshot(t *testing.T) {
	ctx, relay, client := mailboxFixture(t)
	coord := protocol.GetMailboxCoordinate(client.ID())
	require.NoError(t, store.SaveMailboxMessage("pending", coord, "pubkey", "ciphertext"))
	s := mailboxStream(t, ctx, client, relay, coord, " ACK")
	r := bufio.NewReader(s)
	_, err := r.ReadString('\n')
	require.NoError(t, err)
	_, err = r.ReadString('\n')
	require.NoError(t, err)
	require.NoError(t, s.CloseWrite())
	_, _ = r.ReadString('\n')
	messages, err := store.GetMailboxMessages(coord)
	require.NoError(t, err)
	require.Len(t, messages, 1)
}

func TestMailboxInvalidEnvelopeIsNotAcknowledged(t *testing.T) {
	ctx, relay, client := mailboxFixture(t)
	coord := protocol.GetMailboxCoordinate(client.ID())
	require.NoError(t, store.SaveMailboxMessage("invalid-payload", coord, "bad-pubkey", "bad-base64"))
	protocol.ResetMailboxRateLimiter()
	protocol.ResetProcessedMailboxMessages()
	protocol.FetchMailboxMessages(ctx, client, relay.ID(), client.Peerstore().PrivKey(client.ID()))
	require.Eventually(t, func() bool { messages, err := store.GetMailboxMessages(coord); return err == nil && len(messages) == 1 }, time.Second, 10*time.Millisecond)
}

func TestMessagingFrameRejectsOversizeLength(t *testing.T) {
	ctx, relay, client := mailboxFixture(t)
	protocol.SetupMessaging(relay)
	s, err := client.NewStream(ctx, relay.ID(), lp.ID(protocol.MessagingProtocolID))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.SetDeadline(time.Now().Add(2*time.Second)))
	require.NoError(t, binary.Write(s, binary.LittleEndian, uint32(protocol.MaxMessageSize+1)))
	line, err := bufio.NewReader(s).ReadString('\n')
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(line, "ERROR_INVALID_SIZE"))
}
