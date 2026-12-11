package storage

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func epochSession(peer, epoch, root string) StoredSession {
	return StoredSession{PeerID: peer, EpochID: epoch, InitiatorID: "initiator", HandshakeTime: 1234,
		RemoteIdentityKey: "identity", RootKey: root, SendChainKey: "send-" + root, RecvChainKey: "recv-" + root,
		RemoteRatchetPub: "remote-" + root, LocalRatchetPriv: "private-" + root, LocalRatchetPub: "local-" + root}
}

func TestLegacySessionArchiveMigratesSkippedKeysEncryptedAndSurvivesReopen(t *testing.T) {
	initCorrectnessDB(t)
	legacy := epochSession("peer", "", "legacy-root")
	if err := SaveSessionState(legacy); err != nil {
		t.Fatal(err)
	}
	if err := SaveSkippedKey("peer", []byte("ratchet"), 7, []byte("secret-message-key")); err != nil {
		t.Fatal(err)
	}
	if err := SaveNewSession(epochSession("peer", "epoch-2", "new-root")); err != nil {
		t.Fatal(err)
	}
	candidates, err := LoadSessionCandidates("peer")
	if err != nil || len(candidates) != 2 {
		t.Fatalf("candidates=%d err=%v", len(candidates), err)
	}
	if candidates[0].EpochID != "epoch-2" || candidates[1].EpochID != legacyEpochID(legacy) {
		t.Fatalf("unexpected epochs: %#v", candidates)
	}
	if got, err := PeekSkippedKeyForEpoch("peer", candidates[1].EpochID, []byte("ratchet"), 7); err != nil || string(got) != "secret-message-key" {
		t.Fatalf("migrated skipped key=%q err=%v", got, err)
	}
	if _, err := PeekSkippedKey("peer", []byte("ratchet"), 7); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy skipped-key row remained: %v", err)
	}
	var root, local, key string
	if err := DB().QueryRow(`SELECT root_key,local_ratchet_privkey FROM session_epochs WHERE peer_id='peer' AND epoch_id=?`, candidates[1].EpochID).Scan(&root, &local); err != nil {
		t.Fatal(err)
	}
	if err := DB().QueryRow(`SELECT msg_key FROM skipped_keys_epochs WHERE peer_id='peer'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"root": root, "private ratchet": local, "skipped key": key} {
		if !strings.HasPrefix(value, "enc:") || strings.Contains(value, "legacy-root") || strings.Contains(value, "secret-message-key") {
			t.Errorf("%s is not encrypted at rest: %q", name, value)
		}
	}
	path := filepath.Join(DataDir, "storage.db")
	if err := DB().Close(); err != nil {
		t.Fatal(err)
	}
	if err := InitDatabase(path); err != nil {
		t.Fatal(err)
	}
	state, err := LoadSessionState("peer")
	if err != nil || state.RootKey != "new-root" || state.EpochID != "epoch-2" {
		t.Fatalf("reopened active session=%+v err=%v", state, err)
	}
	if got, err := PeekSkippedKeyForEpoch("peer", candidates[1].EpochID, []byte("ratchet"), 7); err != nil || string(got) != "secret-message-key" {
		t.Fatalf("reopened archived key=%q err=%v", got, err)
	}
}

func TestReceiveArchiveCapacityEvictsOldestArchive(t *testing.T) {
	initCorrectnessDB(t)
	if err := SaveSessionState(epochSession("peer", "active-0", "root-0")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxArchivedSessions; i++ {
		if err := SaveNewSession(epochSession("peer", "active-"+string(rune('0'+i)), "root-"+string(rune('0'+i)))); err != nil {
			t.Fatal(err)
		}
	}
	// Overflow handshake: the archive is already at cap, so the oldest epoch
	// must be evicted instead of rejecting the handshake (which used to wedge
	// the peer until a manual reset).
	var oldest string
	if err := DB().QueryRow(`SELECT epoch_id FROM session_epochs WHERE peer_id='peer' ORDER BY archived_at ASC, rowid ASC LIMIT 1`).Scan(&oldest); err != nil {
		t.Fatal(err)
	}
	if err := SavePreKey("local", "handshake-prekey", "pub", "prekey-private", "sig"); err != nil {
		t.Fatal(err)
	}
	commit := ReceiveCommit{EnvelopeHash: "capacity-envelope", PeerID: "peer", Plaintext: "authenticated",
		Session: ptrSession(epochSession("peer", "overflow", "overflow-root")), NewSession: true, ActivateSession: true,
		SessionEpochID: "overflow", ConsumePreKeyID: "handshake-prekey"}
	if err := CommitReceivedEnvelope(commit); err != nil {
		t.Fatalf("overflow handshake should succeed via eviction, got %v", err)
	}
	state, err := LoadSessionState("peer")
	if err != nil || state.EpochID != "overflow" || state.RootKey != "overflow-root" {
		t.Fatalf("active session not replaced by handshake: %+v err=%v", state, err)
	}
	if _, err := FindPrivateKeyByID("handshake-prekey"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("prekey not consumed by accepted handshake: %v", err)
	}
	var archived int
	if err := DB().QueryRow(`SELECT COUNT(*) FROM session_epochs WHERE peer_id='peer'`).Scan(&archived); err != nil || archived != maxArchivedSessions {
		t.Fatalf("archive count=%d err=%v", archived, err)
	}
	var exists int
	if err := DB().QueryRow(`SELECT 1 FROM session_epochs WHERE peer_id='peer' AND epoch_id=?`, oldest).Scan(&exists); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("oldest archive %q not evicted: %v", oldest, err)
	}
}

func TestNewSessionRejectsActiveEpochReuseWithoutRewindingState(t *testing.T) {
	initCorrectnessDB(t)
	active := epochSession("peer", "same-epoch", "advanced-root")
	active.N, active.M = 91, 37
	if err := SaveSessionState(active); err != nil {
		t.Fatal(err)
	}
	if err := SavePreKey("local", "reuse-prekey", "pub", "private", "sig"); err != nil {
		t.Fatal(err)
	}
	replay := epochSession("peer", "same-epoch", "old-root")
	commit := ReceiveCommit{EnvelopeHash: "reuse-envelope", PeerID: "peer", Plaintext: "authenticated",
		Session: &replay, NewSession: true, ActivateSession: true, SessionEpochID: replay.EpochID, ConsumePreKeyID: "reuse-prekey"}
	if err := CommitReceivedEnvelope(commit); err == nil {
		t.Fatal("active epoch reuse was accepted")
	}
	got, err := LoadSessionState("peer")
	if err != nil || got.RootKey != "advanced-root" || got.N != 91 || got.M != 37 {
		t.Fatalf("active state rewound: %+v err=%v", got, err)
	}
	if key, err := FindPrivateKeyByID("reuse-prekey"); err != nil || key != "private" {
		t.Fatalf("prekey changed: %q %v", key, err)
	}
	if _, err := LoadPendingReceivedEnvelope("reuse-envelope"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("pending plaintext survived: %v", err)
	}
	var archived int
	if err := DB().QueryRow(`SELECT COUNT(*) FROM session_epochs WHERE peer_id='peer'`).Scan(&archived); err != nil || archived != 0 {
		t.Fatalf("active epoch was copied to archive: count=%d err=%v", archived, err)
	}
}

func TestNewSessionMutationFailuresRollbackArchiveActiveStateAndPrekey(t *testing.T) {
	for _, test := range []struct{ name, trigger string }{
		{"archive insert", `CREATE TRIGGER reject_archive BEFORE INSERT ON session_epochs BEGIN SELECT RAISE(ABORT,'archive rejected'); END`},
		{"active write", `CREATE TRIGGER reject_active BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT,'active rejected'); END`},
		{"prekey consume", `CREATE TRIGGER reject_prekey BEFORE DELETE ON prekeys WHEN OLD.key_id='atomic-prekey' BEGIN SELECT RAISE(ABORT,'prekey rejected'); END`},
	} {
		t.Run(test.name, func(t *testing.T) {
			initCorrectnessDB(t)
			active := epochSession("peer", "old-epoch", "old-root")
			active.N = 14
			if err := SaveSessionState(active); err != nil {
				t.Fatal(err)
			}
			if err := SavePreKey("local", "atomic-prekey", "pub", "private", "sig"); err != nil {
				t.Fatal(err)
			}
			if _, err := DB().Exec(test.trigger); err != nil {
				t.Fatal(err)
			}
			incoming := epochSession("peer", "incoming-epoch", "incoming-root")
			commit := ReceiveCommit{EnvelopeHash: "atomic-envelope", PeerID: "peer", Plaintext: "authenticated",
				Session: &incoming, NewSession: true, ActivateSession: true, SessionEpochID: incoming.EpochID, ConsumePreKeyID: "atomic-prekey"}
			if err := CommitReceivedEnvelope(commit); err == nil {
				t.Fatal("trigger did not reject the receive commit")
			}
			got, err := LoadSessionState("peer")
			if err != nil || got.EpochID != "old-epoch" || got.RootKey != "old-root" || got.N != 14 {
				t.Fatalf("active state changed: %+v err=%v", got, err)
			}
			if key, err := FindPrivateKeyByID("atomic-prekey"); err != nil || key != "private" {
				t.Fatalf("prekey changed: %q %v", key, err)
			}
			if _, err := LoadPendingReceivedEnvelope("atomic-envelope"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("pending plaintext survived: %v", err)
			}
			var archived int
			if err := DB().QueryRow(`SELECT COUNT(*) FROM session_epochs WHERE peer_id='peer'`).Scan(&archived); err != nil || archived != 0 {
				t.Fatalf("archive changed: %d err=%v", archived, err)
			}
		})
	}
}

func TestReceiveSkippedKeyLimitAllows1000AndRejects1001Atomically(t *testing.T) {
	initCorrectnessDB(t)
	active := epochSession("peer", "epoch", "root")
	if err := SaveSessionState(active); err != nil {
		t.Fatal(err)
	}
	keys := make([]ReceivedSkippedKey, MaxStoredSkippedKeysPerEpoch)
	for i := range keys {
		keys[i] = ReceivedSkippedKey{RatchetPub: []byte("ratchet"), Counter: uint32(i), Key: []byte("message-key")}
	}
	first := ReceiveCommit{EnvelopeHash: "skip-limit-1000", PeerID: "peer", Plaintext: "first", Session: &active,
		SessionEpochID: active.EpochID, SkippedKeys: keys}
	if err := CommitReceivedEnvelope(first); err != nil {
		t.Fatalf("1000 keys should be accepted: %v", err)
	}
	second := ReceiveCommit{EnvelopeHash: "skip-limit-1001", PeerID: "peer", Plaintext: "second", Session: &active,
		SessionEpochID: active.EpochID, SkippedKeys: []ReceivedSkippedKey{{RatchetPub: []byte("ratchet"), Counter: 1000, Key: []byte("extra-key")}}}
	if err := CommitReceivedEnvelope(second); err == nil {
		t.Fatal("1001st skipped key was accepted")
	}
	var count int
	if err := DB().QueryRow(`SELECT COUNT(*) FROM skipped_keys_epochs WHERE peer_id='peer' AND epoch_id='epoch'`).Scan(&count); err != nil || count != MaxStoredSkippedKeysPerEpoch {
		t.Fatalf("stored skipped-key count=%d err=%v", count, err)
	}
	if _, err := LoadPendingReceivedEnvelope("skip-limit-1001"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("over-limit pending plaintext survived: %v", err)
	}
}

func TestResetPurgesEverySessionEpochAndSkippedKey(t *testing.T) {
	initCorrectnessDB(t)
	if err := SaveSessionState(epochSession("peer", "active-0", "root-0")); err != nil {
		t.Fatal(err)
	}
	if err := saveSkippedKeyForTest("peer", "active-0", 1); err != nil {
		t.Fatal(err)
	}
	if err := SaveNewSession(epochSession("peer", "active-1", "root-1")); err != nil {
		t.Fatal(err)
	}
	if err := saveSkippedKeyForTest("peer", "active-1", 2); err != nil {
		t.Fatal(err)
	}
	if err := ResetSessionForEnvelope("peer", "reset-envelope"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"sessions", "session_epochs", "skipped_keys_epochs", "skipped_keys_v2"} {
		var count int
		if err := DB().QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE peer_id='peer'`).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s retained %d rows (err=%v)", table, count, err)
		}
	}
}

func saveSkippedKeyForTest(peer, epoch string, counter uint32) error {
	return saveSkippedKeyForEpoch(DB(), peer, epoch, []byte("ratchet"), counter, []byte("message-key"))
}

func ptrSession(s StoredSession) *StoredSession { return &s }
