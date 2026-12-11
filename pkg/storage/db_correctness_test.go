package storage

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func initCorrectnessDB(t *testing.T) {
	t.Helper()
	previousKey := DBEncryptionKey
	SetDBEncryptionKey([]byte("storage-correctness-tests"))
	if err := InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = DB().Close()
		SetDB(nil)
		DBEncryptionKey = previousKey
	})
}

func TestFetchOnePreKeyConcurrentConsumption(t *testing.T) {
	initCorrectnessDB(t)
	const keyCount = 24
	for i := 0; i < keyCount; i++ {
		if err := SavePreKey("remote", fmt.Sprintf("key-%d", i), "public", "", "signature"); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan string, keyCount*4)
	errorsFound := make(chan error, keyCount*4)
	for i := 0; i < keyCount*4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keyID, _, _, err := FetchOnePreKey("remote", "local")
			if err == nil {
				results <- keyID
			} else if !errors.Is(err, sql.ErrNoRows) {
				errorsFound <- err
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	seen := make(map[string]bool)
	for keyID := range results {
		if seen[keyID] {
			t.Errorf("prekey %s handed out twice", keyID)
		}
		seen[keyID] = true
	}
	if len(seen) != keyCount || GetPreKeyCount("remote") != 0 {
		t.Fatalf("got %d unique keys, %d remain", len(seen), GetPreKeyCount("remote"))
	}
}

func TestFetchOnePreKeyPreservesPrivateKeys(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("local", "local-key", "public", "private", "signature"); err != nil {
		t.Fatal(err)
	}
	if id, _, _, err := FetchOnePreKey("local", "local"); err != nil || id != "local-key" {
		t.Fatalf("local fetch: key=%s err=%v", id, err)
	}
	if _, _, _, err := FetchOnePreKey("local", "local"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("local public prekey reissued: %v", err)
	}
	if _, _, _, err := FetchOnePreKey("local", "different-node"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("private prekey exposed as a public relay key: %v", err)
	}
	if err := DeletePublicPreKeysByOwner("local"); err != nil {
		t.Fatal(err)
	}
	if key, err := FindPrivateKeyByID("local-key"); err != nil || key != "private" {
		t.Fatalf("private key lost: %v", err)
	}
	if GetPreKeyCount("local") != 0 || !HasPreKeysByOwner("local") {
		t.Fatal("issued private key should identify its owner without counting toward refill availability")
	}
}

func TestPublicPreKeyUploadPreservesPrivateRowsAndConsumption(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("local", "key", "original-public", "private", "original-signature"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := FetchOnePreKey("local", "local"); err != nil {
		t.Fatal(err)
	}
	if err := SavePreKey("local", "key", "relay-public", "", "relay-signature"); err != nil {
		t.Fatal(err)
	}
	if err := SavePublicPreKeyBatch("local", []PublicPreKey{{KeyID: "key", PublicKey: "relay-public", Signature: "relay-signature"}, {KeyID: "new", PublicKey: "new-public", Signature: "new-signature"}}); err != nil {
		t.Fatal(err)
	}
	var pub, signature string
	var consumed int
	if err := DB().QueryRow("SELECT public_key, signature, public_consumed FROM prekeys WHERE key_id = 'key'").Scan(&pub, &signature, &consumed); err != nil {
		t.Fatal(err)
	}
	if pub != "original-public" || signature != "original-signature" || consumed != 1 {
		t.Fatal("public update altered an issued local private key record")
	}
	if private, err := FindPrivateKeyByID("key"); err != nil || private != "private" {
		t.Fatalf("public update lost private key: %v", err)
	}
	if GetPreKeyCount("local") != 1 {
		t.Fatal("public batch did not preserve availability")
	}
}

func TestLocalPreKeyConcurrentPublicIssuance(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("local", "key", "public", "private", "signature"); err != nil {
		t.Fatal(err)
	}
	const workers = 32
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, err := FetchOnePreKey("local", "local")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	issued := 0
	for err := range results {
		if err == nil {
			issued++
		} else if !errors.Is(err, sql.ErrNoRows) {
			t.Error(err)
		}
	}
	if issued != 1 {
		t.Fatalf("local public key issued %d times", issued)
	}
	if private, err := FindPrivateKeyByID("key"); err != nil || private != "private" {
		t.Fatalf("issued key lost private half: %v", err)
	}
	if err := SavePreKey("remote", "remote-private", "public", "private", "signature"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := FetchOnePreKey("remote", "local"); err != nil {
		t.Fatal(err)
	}
	if private, err := FindPrivateKeyByID("remote-private"); err != nil || private != "private" {
		t.Fatalf("private half removed from shared DB fixture: %v", err)
	}
}

func TestLocalPreKeyIssuanceSurvivesRestart(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("local", "key", "public", "private", "signature"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := FetchOnePreKey("local", "local"); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(DataDir, "storage.db")
	if err := DB().Close(); err != nil {
		t.Fatal(err)
	}
	SetDB(nil)
	if err := InitDatabase(dbPath); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := FetchOnePreKey("local", "local"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("restart made an issued public key available again: %v", err)
	}
	if private, err := FindPrivateKeyByID("key"); err != nil || private != "private" {
		t.Fatalf("restart lost retained private key: %v", err)
	}
}

func TestPublicPreKeyBatchReplacementIsAtomic(t *testing.T) {
	initCorrectnessDB(t)
	if err := SavePreKey("remote", "existing", "public", "", "signature"); err != nil {
		t.Fatal(err)
	}
	if _, err := DB().Exec(`CREATE TRIGGER deny_prekey_insert BEFORE INSERT ON prekeys WHEN NEW.key_id = 'bad' BEGIN SELECT RAISE(ABORT,'insert failed'); END`); err != nil {
		t.Fatal(err)
	}
	err := SavePublicPreKeyBatch("remote", []PublicPreKey{{KeyID: "good", PublicKey: "public", Signature: "sig"}, {KeyID: "bad", PublicKey: "public", Signature: "sig"}})
	if err == nil {
		t.Fatal("expected injected batch failure")
	}
	if GetPreKeyCount("remote") != 1 {
		t.Fatal("failed batch altered the relay cache")
	}
	if keyID, _, _, err := FetchOnePreKey("remote", "local"); err != nil || keyID != "existing" {
		t.Fatalf("failed batch did not restore previous key: %v", err)
	}
}

func TestSkippedKeyConcurrentConsumption(t *testing.T) {
	initCorrectnessDB(t)
	ratchet, key := []byte("ratchet"), []byte("message-key")
	if err := SaveSkippedKey("peer", ratchet, 7, key); err != nil {
		t.Fatal(err)
	}
	const workers = 64
	results := make(chan []byte, workers)
	errorsFound := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := GetSkippedKey("peer", ratchet, 7)
			if err == nil {
				results <- got
			} else if !errors.Is(err, sql.ErrNoRows) {
				errorsFound <- err
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	count := 0
	for got := range results {
		count++
		if !bytes.Equal(got, key) {
			t.Error("incorrect key returned")
		}
	}
	if count != 1 {
		t.Fatalf("key consumed %d times", count)
	}
}

func TestSkippedKeyPeekAndCompareConsumption(t *testing.T) {
	initCorrectnessDB(t)
	ratchet, key := []byte("ratchet"), []byte("message-key")
	if err := SaveSkippedKey("peer", ratchet, 4, key); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got, err := PeekSkippedKey("peer", ratchet, 4); err != nil || !bytes.Equal(got, key) {
			t.Fatalf("peek lost a key: %v", err)
		}
	}
	if consumed, err := ConsumeSkippedKey("peer", ratchet, 4, []byte("wrong-key")); err != nil || consumed {
		t.Fatalf("wrong expected key consumed: %v", err)
	}
	const workers = 32
	var wg sync.WaitGroup
	results := make(chan bool, workers)
	errorsFound := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			consumed, err := ConsumeSkippedKey("peer", ratchet, 4, key)
			results <- consumed
			if err != nil {
				errorsFound <- err
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	count := 0
	for consumed := range results {
		if consumed {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("peeked key consumed %d times", count)
	}
}

func TestStoredSecretEncryptionAndGroupHistory(t *testing.T) {
	initCorrectnessDB(t)
	for i := 0; i < 25; i++ {
		key := []byte(fmt.Sprintf("sender-key-%02d", i))
		for repeat := 0; repeat < 2; repeat++ {
			if err := SaveGroupLocalKey("group", key); err != nil {
				t.Fatal(err)
			}
			if err := SaveGroupSenderKey("group", "sender", key); err != nil {
				t.Fatal(err)
			}
		}
	}
	local, err := GetGroupLocalKeyHistory("group")
	if err != nil {
		t.Fatal(err)
	}
	sender, err := GetGroupSenderKeyHistory("group", "sender")
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range [][][]byte{local, sender} {
		if len(keys) != 20 || string(keys[0]) != "sender-key-24" || string(keys[19]) != "sender-key-05" {
			t.Fatalf("history ordering, pruning, or duplicate suppression failed: %d keys", len(keys))
		}
	}
	if err := SaveSkippedKey("peer", []byte("ratchet"), 2, []byte("skipped-secret")); err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct{ table, column string }{
		{"group_local_keys", "sender_key"}, {"group_sender_keys", "sender_key"},
		{"group_local_key_history", "sender_key"}, {"group_sender_key_history", "sender_key"},
		{"skipped_keys_v2", "msg_key"},
	} {
		rows, err := DB().Query("SELECT " + target.column + " FROM " + target.table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(value, "enc:") {
				t.Errorf("%s stores a plaintext secret", target.table)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	if key, err := GetGroupLocalKey("group"); err != nil || string(key) != "sender-key-24" {
		t.Fatalf("current local key: %v", err)
	}
	if key, err := GetGroupSenderKey("group", "sender"); err != nil || string(key) != "sender-key-24" {
		t.Fatalf("current sender key: %v", err)
	}
}

func TestLegacySecretMigrationPreservesData(t *testing.T) {
	initCorrectnessDB(t)
	key := base64.StdEncoding.EncodeToString([]byte("legacy-secret"))
	for _, query := range []string{
		`INSERT INTO group_local_keys (group_id,sender_key) VALUES ('group',?)`,
		`INSERT INTO group_local_key_history (group_id,sender_key) VALUES ('group',?)`,
		`INSERT INTO group_sender_keys (group_id,sender_id,sender_key) VALUES ('group','sender',?)`,
		`INSERT INTO group_sender_key_history (group_id,sender_id,sender_key) VALUES ('group','sender',?)`,
		`INSERT INTO skipped_keys_v2 (peer_id,ratchet_pub,counter,msg_key) VALUES ('peer','cmF0Y2hldA==',3,?)`,
	} {
		if _, err := DB().Exec(query, key); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := GetGroupLocalKey("group"); err != nil || string(got) != "legacy-secret" {
		t.Fatalf("legacy read failed: %v", err)
	}
	// Reopening with the stable node key performs the startup migration.
	dbPath := filepath.Join(DataDir, "storage.db")
	if err := DB().Close(); err != nil {
		t.Fatal(err)
	}
	SetDB(nil)
	if err := InitDatabase(dbPath); err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct{ table, column string }{
		{"group_local_keys", "sender_key"}, {"group_sender_keys", "sender_key"},
		{"group_local_key_history", "sender_key"}, {"group_sender_key_history", "sender_key"},
		{"skipped_keys_v2", "msg_key"},
	} {
		var count int
		if err := DB().QueryRow("SELECT COUNT(*) FROM " + target.table + " WHERE substr(" + target.column + ",1,4) != 'enc:'").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("startup migration left %d plaintext keys in %s", count, target.table)
		}
	}
	var before, after string
	if err := DB().QueryRow(`SELECT sender_key FROM group_local_key_history WHERE rowid = 1`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretColumns(); err != nil {
		t.Fatal(err)
	}
	if err := DB().QueryRow(`SELECT sender_key FROM group_local_key_history WHERE rowid = 1`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after || !strings.HasPrefix(after, "enc:") {
		t.Fatal("migration changed existing ciphertext or row identities")
	}
	for _, load := range []func() ([]byte, error){
		func() ([]byte, error) { return GetGroupLocalKey("group") },
		func() ([]byte, error) { return GetGroupSenderKey("group", "sender") },
		func() ([]byte, error) { return PeekSkippedKey("peer", []byte("ratchet"), 3) },
	} {
		if got, err := load(); err != nil || string(got) != "legacy-secret" {
			t.Fatalf("migration lost a key: %v", err)
		}
	}
	if err := SaveGroupLocalKey("group", []byte("legacy-secret")); err != nil {
		t.Fatal(err)
	}
	if history, err := GetGroupLocalKeyHistory("group"); err != nil || len(history) != 1 {
		t.Fatalf("migrated key duplicated in history: %v", err)
	}
}

func TestDeleteGroupClearsSecretsAtomically(t *testing.T) {
	initCorrectnessDB(t)
	for _, group := range []string{"group", "other"} {
		if err := SaveGroupMetadata(GroupMetadata{GroupID: group, GroupAlias: "@" + group, CreatorID: "creator", GroupType: "SECURE", Signature: "sig"}); err != nil {
			t.Fatal(err)
		}
		if err := AddGroupMemberV2(group, "sender", "MEMBER"); err != nil {
			t.Fatal(err)
		}
		if err := SaveGroupLocalKey(group, []byte("local")); err != nil {
			t.Fatal(err)
		}
		if err := SaveGroupSenderKey(group, "sender", []byte("sender")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := DB().Exec(`CREATE TRIGGER deny_group_key_delete BEFORE DELETE ON group_sender_keys BEGIN SELECT RAISE(ABORT,'delete failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := DeleteGroupMetadata("group"); err == nil {
		t.Fatal("expected injected delete failure")
	}
	if _, err := LoadGroupMetadata("group"); err != nil {
		t.Fatal("failed deletion removed metadata")
	}
	if _, err := GetGroupLocalKey("group"); err != nil {
		t.Fatal("failed deletion removed a secret")
	}
	if _, err := DB().Exec(`DROP TRIGGER deny_group_key_delete`); err != nil {
		t.Fatal(err)
	}
	if err := DeleteGroupMetadata("group"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"group_metadata", "group_members_v2", "group_local_keys", "group_local_key_history", "group_sender_keys", "group_sender_key_history"} {
		var gone, retained int
		if err := DB().QueryRow("SELECT COUNT(*) FROM " + table + " WHERE group_id = 'group'").Scan(&gone); err != nil {
			t.Fatal(err)
		}
		if err := DB().QueryRow("SELECT COUNT(*) FROM " + table + " WHERE group_id = 'other'").Scan(&retained); err != nil {
			t.Fatal(err)
		}
		if gone != 0 || retained != 1 {
			t.Errorf("%s: deleted group=%d other group=%d", table, gone, retained)
		}
	}
}

func TestCorruptSkippedKeyIsNotConsumed(t *testing.T) {
	initCorrectnessDB(t)
	if _, err := DB().Exec(`INSERT INTO skipped_keys_v2 (peer_id,ratchet_pub,counter,msg_key) VALUES ('peer','cmF0Y2hldA==',1,'enc:invalid')`); err != nil {
		t.Fatal(err)
	}
	if _, err := GetSkippedKey("peer", []byte("ratchet"), 1); err == nil {
		t.Fatal("corrupt ciphertext accepted")
	}
	var count int
	if err := DB().QueryRow(`SELECT COUNT(*) FROM skipped_keys_v2`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("corrupt key was lost: count=%d err=%v", count, err)
	}
}

func TestGroupKeySaveRollsBackOnHistoryFailure(t *testing.T) {
	initCorrectnessDB(t)
	if err := SaveGroupLocalKey("group", []byte("original")); err != nil {
		t.Fatal(err)
	}
	if _, err := DB().Exec(`CREATE TRIGGER deny_history_insert BEFORE INSERT ON group_local_key_history BEGIN SELECT RAISE(ABORT,'history failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := SaveGroupLocalKey("group", []byte("replacement")); err == nil {
		t.Fatal("history failure ignored")
	}
	if got, err := GetGroupLocalKey("group"); err != nil || string(got) != "original" {
		t.Fatalf("failed history write changed current key: %v", err)
	}
}

func TestSecretMigrationRollsBackOnFailure(t *testing.T) {
	initCorrectnessDB(t)
	legacy := base64.StdEncoding.EncodeToString([]byte("legacy-secret"))
	if _, err := DB().Exec(`INSERT INTO group_local_keys (group_id,sender_key) VALUES ('group',?)`, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := DB().Exec(`INSERT INTO group_sender_keys (group_id,sender_id,sender_key) VALUES ('group','sender',?)`, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := DB().Exec(`CREATE TRIGGER deny_sender_migration BEFORE UPDATE ON group_sender_keys BEGIN SELECT RAISE(ABORT,'migration failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretColumns(); err == nil {
		t.Fatal("expected migration error")
	}
	var stored string
	if err := DB().QueryRow(`SELECT sender_key FROM group_local_keys WHERE group_id = 'group'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != legacy {
		t.Fatal("failed migration left partially encrypted data")
	}
}

func TestDeleteSessionRollsBackWhenSkippedKeyDeletionFails(t *testing.T) {
	initCorrectnessDB(t)
	if err := SaveSession("peer", "identity", "root", "send", "recv", "remote-ratchet", "local-private", "local-public", 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := SaveSkippedKey("peer", []byte("ratchet"), 1, []byte("message-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := DB().Exec(`CREATE TRIGGER deny_skipped_delete BEFORE DELETE ON skipped_keys_v2 BEGIN SELECT RAISE(ABORT,'delete failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := DeleteSession("peer"); err == nil {
		t.Fatal("skipped-key deletion error ignored")
	}
	if !HasSession("peer") {
		t.Fatal("failed deletion removed the session")
	}
	if _, err := PeekSkippedKey("peer", []byte("ratchet"), 1); err != nil {
		t.Fatal("failed deletion removed skipped key")
	}
}
