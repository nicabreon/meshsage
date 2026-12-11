package storage

import (
	"fmt"
	"testing"
)

func countMailbox(t *testing.T, recipient, sender string) int {
	t.Helper()
	var n int
	q := `SELECT COUNT(*) FROM mailbox WHERE recipient_id = ?`
	args := []any{recipient}
	if sender != "" {
		q += ` AND sender_pubkey = ?`
		args = append(args, sender)
	}
	if err := DB().QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A single flooding sender must not be able to evict other senders' messages
// from a recipient's mailbox.
func TestMailboxFloodDoesNotEvictOtherSenders(t *testing.T) {
	if err := InitDatabase(":memory:"); err != nil {
		t.Fatal(err)
	}
	defer DB().Close()
	const rcpt = "coord-victim"
	for i := 0; i < 5; i++ {
		if err := SaveMailboxMessage(fmt.Sprintf("real-%d", i), rcpt, "friend", "p"); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3*MaxMailboxMessagesPerSender; i++ {
		if err := SaveMailboxMessage(fmt.Sprintf("spam-%d", i), rcpt, "flooder", "p"); err != nil {
			t.Fatal(err)
		}
	}
	if got := countMailbox(t, rcpt, "friend"); got != 5 {
		t.Fatalf("friend's messages = %d, want 5", got)
	}
	if got := countMailbox(t, rcpt, "flooder"); got != MaxMailboxMessagesPerSender {
		t.Fatalf("flooder's messages = %d, want %d", got, MaxMailboxMessagesPerSender)
	}
	// The flooder keeps its NEWEST messages.
	var oldest string
	if err := DB().QueryRow(`SELECT msg_hash FROM mailbox WHERE sender_pubkey='flooder' ORDER BY rowid LIMIT 1`).Scan(&oldest); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("spam-%d", 2*MaxMailboxMessagesPerSender); oldest != want {
		t.Fatalf("oldest kept flood message = %s, want %s", oldest, want)
	}
}

// When many senders together exceed the coordinate cap, eviction hits the
// sender with the most messages, not the oldest message overall.
func TestMailboxCoordQuotaEvictsLargestSender(t *testing.T) {
	if err := InitDatabase(":memory:"); err != nil {
		t.Fatal(err)
	}
	defer DB().Close()
	const rcpt = "coord-busy"
	if err := SaveMailboxMessage("real-0", rcpt, "friend", "p"); err != nil {
		t.Fatal(err)
	}
	// 6 sybil senders x 100 = 600 > 500.
	for s := 0; s < 6; s++ {
		for i := 0; i < MaxMailboxMessagesPerSender; i++ {
			if err := SaveMailboxMessage(fmt.Sprintf("s%d-%d", s, i), rcpt, fmt.Sprintf("sybil-%d", s), "p"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := countMailbox(t, rcpt, ""); got != MaxMailboxMessagesPerCoord {
		t.Fatalf("total = %d, want %d", got, MaxMailboxMessagesPerCoord)
	}
	if got := countMailbox(t, rcpt, "friend"); got != 1 {
		t.Fatalf("friend's oldest message was evicted (count %d)", got)
	}
}

func TestUpdateMessageStatusNeverDowngrades(t *testing.T) {
	if err := InitDatabase(":memory:"); err != nil {
		t.Fatal(err)
	}
	defer DB().Close()
	if err := SaveOutgoingMessage("me", "you", "hi", "m1", "m1", "direct", "sent"); err != nil {
		t.Fatal(err)
	}
	status := func() string {
		var s string
		if err := DB().QueryRow(`SELECT status FROM messages WHERE msg_id='m1'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, step := range []struct{ set, want string }{
		{"delivered", "delivered"}, {"read", "read"}, {"delivered", "read"}, {"sent", "read"},
	} {
		if err := UpdateMessageStatus("m1", step.set); err != nil {
			t.Fatal(err)
		}
		if got := status(); got != step.want {
			t.Fatalf("after %s: status %s, want %s", step.set, got, step.want)
		}
	}
}
