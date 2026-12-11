package storage

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func prepareReceiveCommit(t *testing.T) ReceiveCommit {
	t.Helper()
	initCorrectnessDB(t)
	if err := SaveSession("peer", "identity", "old-root", "old-send", "old-recv", "old-remote-pub", "old-private", "old-local-pub", 2, 3, 1, 4); err != nil {
		t.Fatal(err)
	}
	if err := SavePreKey("local", "receive-prekey", "public", "private", "signature"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []struct {
		peer    string
		counter uint32
		key     string
	}{{"peer", 2, "consume-key"}, {"peer", 3, "stale-key"}, {"other-peer", 3, "other-key"}} {
		if err := SaveSkippedKey(key.peer, []byte("old-ratchet"), key.counter, []byte(key.key)); err != nil {
			t.Fatal(err)
		}
	}
	return ReceiveCommit{
		EnvelopeHash: "authenticated-envelope", PeerID: "peer", Plaintext: `{"msg_id":"message","content":"authenticated plaintext"}`,
		Session:          &StoredSession{PeerID: "peer", RemoteIdentityKey: "identity", RootKey: "new-root", SendChainKey: "new-send", RecvChainKey: "new-recv", RemoteRatchetPub: "new-remote-pub", LocalRatchetPriv: "new-private", LocalRatchetPub: "new-local-pub", N: 5, M: 6, PN: 2, OutboundMsgsSinceRatchet: 0},
		ClearSkippedKeys: true, ConsumePreKeyID: "receive-prekey",
		ConsumeSkipped: &ReceivedSkippedKey{RatchetPub: []byte("old-ratchet"), Counter: 2, Key: []byte("consume-key")},
		SkippedKeys:    []ReceivedSkippedKey{{RatchetPub: []byte("new-ratchet"), Counter: 9, Key: []byte("new-message-key")}},
	}
}

func assertReceiveRolledBack(t *testing.T, commit ReceiveCommit) {
	t.Helper()
	if _, err := LoadPendingReceivedEnvelope(commit.EnvelopeHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("failed receive left pending plaintext: %v", err)
	}
	_, root, _, _, _, private, _, n, _, _, _, err := LoadSession("peer")
	if err != nil || root != "old-root" || private != "old-private" || n != 2 {
		t.Fatalf("failed receive advanced session: %v", err)
	}
	if private, err := FindPrivateKeyByID("receive-prekey"); err != nil || private != "private" {
		t.Fatalf("failed receive consumed prekey: %v", err)
	}
	for _, counter := range []uint32{2, 3} {
		if _, err := PeekSkippedKey("peer", []byte("old-ratchet"), counter); err != nil {
			t.Fatalf("failed receive lost skipped key %d: %v", counter, err)
		}
	}
	if _, err := PeekSkippedKey("peer", []byte("new-ratchet"), 9); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("failed receive left new skipped key: %v", err)
	}
	if IsEnvelopeProcessed(commit.EnvelopeHash) {
		t.Fatal("failed receive marked envelope processed")
	}
}

func TestReceiveCommitPreservesAuthenticatedPlaintextForRetry(t *testing.T) {
	commit := prepareReceiveCommit(t)
	if err := CommitReceivedEnvelope(commit); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadPendingReceivedEnvelope(commit.EnvelopeHash); err != nil || got != commit.Plaintext {
		t.Fatalf("pending plaintext unavailable: %v", err)
	}
	var stored string
	if err := DB().QueryRow("SELECT plaintext FROM pending_received_envelopes WHERE envelope_hash = ?", commit.EnvelopeHash).Scan(&stored); err != nil || !strings.HasPrefix(stored, "enc:") || strings.Contains(stored, "authenticated plaintext") {
		t.Fatalf("pending plaintext not encrypted: %v", err)
	}
	_, root, _, _, _, private, _, n, _, _, _, err := LoadSession("peer")
	if err != nil || root != "new-root" || private != "new-private" || n != 5 {
		t.Fatalf("session commit failed: %v", err)
	}
	if _, err := FindPrivateKeyByID("receive-prekey"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("prekey not consumed: %v", err)
	}
	for _, counter := range []uint32{2, 3} {
		if _, err := PeekSkippedKey("peer", []byte("old-ratchet"), counter); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("old skipped key survived commit: %v", err)
		}
	}
	if got, err := PeekSkippedKey("peer", []byte("new-ratchet"), 9); err != nil || string(got) != "new-message-key" {
		t.Fatalf("new skipped key unavailable: %v", err)
	}
	if _, err := PeekSkippedKey("other-peer", []byte("old-ratchet"), 3); err != nil {
		t.Fatal("receive cleared another peer's key")
	}
	// A handler failure leaves the pending record intact. Repeating the commit
	// does not require the now consumed prekey or skipped key.
	if err := CommitReceivedEnvelope(commit); err != nil {
		t.Fatalf("pending receive was not idempotent: %v", err)
	}
	dbPath := filepath.Join(DataDir, "storage.db")
	if err := DB().Close(); err != nil {
		t.Fatal(err)
	}
	SetDB(nil)
	if err := InitDatabase(dbPath); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadPendingReceivedEnvelope(commit.EnvelopeHash); err != nil || got != commit.Plaintext {
		t.Fatalf("restart lost authenticated pending plaintext: %v", err)
	}
	if err := CompleteReceivedEnvelope(commit.EnvelopeHash); err != nil {
		t.Fatal(err)
	}
	if !IsEnvelopeProcessed(commit.EnvelopeHash) {
		t.Fatal("completed receive was not marked processed")
	}
	if _, err := LoadPendingReceivedEnvelope(commit.EnvelopeHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("completion retained pending plaintext")
	}
	if err := CompleteReceivedEnvelope(commit.EnvelopeHash); err != nil {
		t.Fatalf("completion not idempotent: %v", err)
	}
	if err := CommitReceivedEnvelope(commit); !errors.Is(err, ErrEnvelopeAlreadyProcessed) {
		t.Fatalf("completed receive accepted again: %v", err)
	}
}

func TestReceiveCommitRollsBackEveryMutationFailure(t *testing.T) {
	for _, tc := range []struct{ name, trigger string }{
		{"pending insert", `BEFORE INSERT ON pending_received_envelopes`},
		{"skipped consume", `BEFORE DELETE ON skipped_keys_v2 WHEN OLD.peer_id = 'peer' AND OLD.counter = 2`},
		{"skipped clear", `BEFORE DELETE ON skipped_keys_v2 WHEN OLD.peer_id = 'peer' AND OLD.counter = 3`},
		{"skipped insert", `BEFORE INSERT ON skipped_keys_v2 WHEN NEW.counter = 9`},
		{"session insert", `BEFORE INSERT ON sessions`},
		{"prekey consume", `BEFORE DELETE ON prekeys`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commit := prepareReceiveCommit(t)
			if _, err := DB().Exec("CREATE TRIGGER fail_receive " + tc.trigger + " BEGIN SELECT RAISE(ABORT,'receive mutation failed'); END"); err != nil {
				t.Fatal(err)
			}
			if err := CommitReceivedEnvelope(commit); err == nil {
				t.Fatal("receive mutation failure ignored")
			}
			assertReceiveRolledBack(t, commit)
			if _, err := DB().Exec("DROP TRIGGER fail_receive"); err != nil {
				t.Fatal(err)
			}
			if err := CommitReceivedEnvelope(commit); err != nil {
				t.Fatalf("rollback prevented valid retry: %v", err)
			}
		})
	}
}

func TestReceiveCommitRejectsReplacedSkippedKey(t *testing.T) {
	commit := prepareReceiveCommit(t)
	commit.ConsumeSkipped.Key = []byte("wrong-key")
	if err := CommitReceivedEnvelope(commit); !errors.Is(err, ErrSkippedKeyNotAvailable) {
		t.Fatalf("mismatched skipped key accepted: %v", err)
	}
	assertReceiveRolledBack(t, commit)
}

func TestReceiveCompletionRollsBackOnFailure(t *testing.T) {
	for _, trigger := range []string{`BEFORE INSERT ON processed_envelopes`, `BEFORE DELETE ON pending_received_envelopes`} {
		t.Run(trigger, func(t *testing.T) {
			commit := prepareReceiveCommit(t)
			if err := CommitReceivedEnvelope(commit); err != nil {
				t.Fatal(err)
			}
			if _, err := DB().Exec("CREATE TRIGGER fail_completion " + trigger + " BEGIN SELECT RAISE(ABORT,'completion failed'); END"); err != nil {
				t.Fatal(err)
			}
			if err := CompleteReceivedEnvelope(commit.EnvelopeHash); err == nil {
				t.Fatal("completion failure ignored")
			}
			if got, err := LoadPendingReceivedEnvelope(commit.EnvelopeHash); err != nil || got != commit.Plaintext || IsEnvelopeProcessed(commit.EnvelopeHash) {
				t.Fatalf("completion failure lost retriable plaintext: %v", err)
			}
			if _, err := DB().Exec("DROP TRIGGER fail_completion"); err != nil {
				t.Fatal(err)
			}
			if err := CompleteReceivedEnvelope(commit.EnvelopeHash); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPreKeyIDCollisionCannotChangeOwner(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("victim", "collision", "victim-public", "", "victim-signature"); err != nil {
		t.Fatal(err)
	}
	if err := SavePreKey("attacker", "old-attacker-key", "old-public", "", "signature"); err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"", "attacker-private"} {
		if err := SavePreKey("attacker", "collision", "attacker-public", private, "signature"); !errors.Is(err, ErrPreKeyOwnerConflict) {
			t.Fatalf("cross-owner prekey update allowed: %v", err)
		}
	}
	err := SavePublicPreKeyBatch("attacker", []PublicPreKey{{KeyID: "new-attacker-key", PublicKey: "public", Signature: "sig"}, {KeyID: "collision", PublicKey: "attacker-public", Signature: "sig"}})
	if !errors.Is(err, ErrPreKeyOwnerConflict) {
		t.Fatalf("cross-owner batch accepted: %v", err)
	}
	if id, pub, _, err := FetchOnePreKey("victim", "local"); err != nil || id != "collision" || pub != "victim-public" {
		t.Fatalf("collision changed victim key: %v", err)
	}
	if id, _, _, err := FetchOnePreKey("attacker", "local"); err != nil || id != "old-attacker-key" {
		t.Fatalf("batch collision did not restore old cache: %v", err)
	}
}

func TestSaveMessageRetriesAreIdempotent(t *testing.T) {
	initCorrectnessDB(t)
	var wg sync.WaitGroup
	errorsFound := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := SaveMessage("sender", "recipient", "original", "message", "hash", "text", "unread", 1); err != nil {
				errorsFound <- err
			}
		}()
	}
	wg.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	if err := SaveMessage("sender", "recipient", "replacement", "message", "new-hash", "text", "read", 2); err != nil {
		t.Fatal(err)
	}
	messages, err := GetChatMessages("recipient", "sender", false, 20, 0)
	if err != nil || len(messages) != 1 || messages[0].Content != "original" || messages[0].Status != "unread" {
		t.Fatalf("message retry duplicated or changed stored content: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := SaveMessage("sender", "recipient", "legacy", "", "", "text", "unread", 3); err != nil {
			t.Fatal(err)
		}
	}
	if messages, err := GetChatMessages("recipient", "sender", false, 20, 0); err != nil || len(messages) != 3 {
		t.Fatalf("empty legacy IDs were deduplicated: %v", err)
	}
	for _, IDs := range [][2]string{{"other-sender", "recipient"}, {"sender", "other-recipient"}} {
		if err := SaveMessage(IDs[0], IDs[1], "other conversation", "message", "hash", "text", "unread", 4); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := DB().QueryRow("SELECT COUNT(*) FROM messages").Scan(&count); err != nil || count != 5 {
		t.Fatalf("message id dedup crossed conversation boundaries: count=%d err=%v", count, err)
	}
	metadata, err := GetChatMetadataList("recipient")
	if err != nil || len(metadata) != 2 {
		t.Fatalf("chat metadata query failed: %v", err)
	}
}
