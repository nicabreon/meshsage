package protocol

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func migrationTestKey(t *testing.T) crypto.PrivKey {
	t.Helper()
	key, _, err := crypto.GenerateEd25519Key(nil)
	require.NoError(t, err)
	return key
}

func migrationTestTx(t *testing.T, key crypto.PrivKey, alias string, ts int64) Transaction {
	t.Helper()
	pub, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	tx := Transaction{TxType: TxTypeRegisterAlias, Alias: alias, OwnerPeerID: id.String(), PubKeyBytesB64: base64.StdEncoding.EncodeToString(pub), Timestamp: ts, PoWDifficulty: 16}
	tx.PoWNonce = MinePoW(CalculateTxBaseHash(tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp), tx.PoWDifficulty)
	tx.TxID = CalculateTxID(&tx)
	sig, err := key.Sign([]byte(fmt.Sprintf("%s:%s:%s:%s:%d", tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp)))
	require.NoError(t, err)
	tx.Signature = base64.StdEncoding.EncodeToString(sig)
	return tx
}

func migrationTestDB(t *testing.T, key crypto.PrivKey, txs ...[]Transaction) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE blockchain_blocks (height INTEGER PRIMARY KEY, block_hash TEXT UNIQUE NOT NULL, prev_block_hash TEXT NOT NULL, timestamp INTEGER NOT NULL, validator_peer_id TEXT NOT NULL, validator_signature TEXT NOT NULL, transactions_json TEXT NOT NULL);
	CREATE TABLE alias_store (alias_hash TEXT PRIMARY KEY, alias_name TEXT NOT NULL, peer_id TEXT NOT NULL, pubkey_bytes BLOB NOT NULL, updated_at TEXT);
	CREATE TABLE group_metadata (group_id TEXT PRIMARY KEY, group_alias TEXT NOT NULL);`)
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	validatorMutex.Lock()
	oldValidators := append([]string(nil), AuthorizedValidators...)
	validatorMutex.Unlock()
	AddAuthorizedValidator(id.String())
	t.Cleanup(func() { validatorMutex.Lock(); AuthorizedValidators = oldValidators; validatorMutex.Unlock() })
	prev := ""
	for i, body := range txs {
		ts := int64(1000 + i)
		signedData := fmt.Sprintf("%d:%s:%d:%s", i, prev, ts, id.String())
		sig, err := key.Sign([]byte(signedData))
		require.NoError(t, err)
		sig64 := base64.StdEncoding.EncodeToString(sig)
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(signedData+":"+sig64)))
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO blockchain_blocks VALUES (?, ?, ?, ?, ?, ?, ?)`, i, hash, prev, ts, id.String(), sig64, string(encoded))
		require.NoError(t, err)
		prev = hash
	}
	_, err = db.Exec(`INSERT INTO alias_store VALUES ('group-hash', 'group:one', 'group-owner', X'01', 'now')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO group_metadata (group_id, group_alias) VALUES ('group-id', 'group:one')`)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func migrationSnapshot(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT height, block_hash, prev_block_hash, validator_signature, transactions_json FROM blockchain_blocks ORDER BY height`)
	require.NoError(t, err)
	defer rows.Close()
	out := ""
	for rows.Next() {
		var h int64
		var a, b, c, d string
		require.NoError(t, rows.Scan(&h, &a, &b, &c, &d))
		out += fmt.Sprintf("%d|%s|%s|%s|%s\n", h, a, b, c, d)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestLegacyLedgerMigrationAuditsAndReconstructsDeterministically(t *testing.T) {
	key := migrationTestKey(t)
	txs := [][]Transaction{{migrationTestTx(t, key, "@migrate-one", 100)}, {migrationTestTx(t, key, "@migrate-two", 101)}}
	db := migrationTestDB(t, key, txs...)
	id, _ := peer.IDFromPrivateKey(key)
	first, err := AuditLegacyLedger(db, key, id.String())
	require.NoError(t, err)
	columns, err := tableColumns(db, "blockchain_blocks")
	require.NoError(t, err)
	require.False(t, columns["transactions_hash"], "audit must leave the database schema untouched")
	second, err := AuditLegacyLedger(db, key, id.String())
	require.NoError(t, err)
	require.Equal(t, first, second)
	manifestPath, exportPath := t.TempDir()+"/manifest.json", t.TempDir()+"/legacy.json"
	var originalBody string
	require.NoError(t, db.QueryRow(`SELECT transactions_json FROM blockchain_blocks WHERE height=0`).Scan(&originalBody))
	opts := LedgerMigrationOptions{ManifestPath: manifestPath, LegacyExportPath: exportPath}
	got, err := MigrateLegacyLedger(db, key, id.String(), opts)
	require.NoError(t, err)
	require.Equal(t, first, got)
	manifestBytes, err := os.ReadFile(manifestPath)
	require.NoError(t, err)
	var manifest LedgerMigrationManifest
	require.NoError(t, json.Unmarshal(manifestBytes, &manifest))
	signature, err := base64.StdEncoding.DecodeString(manifest.Signature)
	require.NoError(t, err)
	manifest.Signature = ""
	unsignedManifest, err := json.Marshal(manifest)
	require.NoError(t, err)
	ok, err := key.GetPublic().Verify(append([]byte("meshsage:ledger-migration:v1:"), unsignedManifest...), signature)
	require.NoError(t, err)
	require.True(t, ok, "migration manifest signature must verify")
	var legacyExport []struct {
		TransactionsJSON string `json:"transactions_json"`
	}
	exportBytes, err := os.ReadFile(exportPath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(exportBytes, &legacyExport))
	require.Equal(t, originalBody, legacyExport[0].TransactionsJSON, "legacy export retains the raw body text")
	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM blockchain_blocks WHERE transactions_hash <> ''`).Scan(&count))
	require.Equal(t, 2, count)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM alias_store`).Scan(&count))
	require.Equal(t, 3, count)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM alias_store WHERE alias_name='group:one'`).Scan(&count))
	require.Equal(t, 1, count)
	confirmed := map[string]AliasRecord{}
	prev := ""
	for height := int64(0); height < 2; height++ {
		var block Block
		var body string
		require.NoError(t, db.QueryRow(`SELECT block_hash,prev_block_hash,timestamp,validator_peer_id,validator_signature,transactions_hash,transactions_json FROM blockchain_blocks WHERE height=?`, height).Scan(&block.BlockHash, &block.Header.PrevBlockHash, &block.Header.Timestamp, &block.Header.ValidatorPeerID, &block.Header.ValidatorSignature, &block.Header.TransactionsHash, &body))
		block.Header.Height = height
		require.NoError(t, json.Unmarshal([]byte(body), &block.Transactions))
		require.NoError(t, verifyBlockInternal(&block, height, prev, confirmed))
		_, records, err := blockAliasProjection(&block)
		require.NoError(t, err)
		for h, r := range records {
			confirmed[h] = r
		}
		prev = block.BlockHash
	}
}

func TestLegacyLedgerMigrationRejectsCorruptionWithoutWrites(t *testing.T) {
	for _, corruption := range []string{"old signature", "body transaction", "proof of work", "broken link", "null body", "duplicate transaction", "duplicate alias", "unknown field", "duplicate JSON field", "height gap"} {
		t.Run(corruption, func(t *testing.T) {
			key := migrationTestKey(t)
			tx1 := migrationTestTx(t, key, "@bad-one", 200)
			tx2 := migrationTestTx(t, key, "@bad-two", 201)
			if corruption == "duplicate transaction" {
				tx2 = tx1
			}
			if corruption == "duplicate alias" {
				tx2 = migrationTestTx(t, key, "@bad-one", 201)
			}
			db := migrationTestDB(t, key, []Transaction{tx1}, []Transaction{tx2})
			before := migrationSnapshot(t, db)
			id, _ := peer.IDFromPrivateKey(key)
			switch corruption {
			case "old signature":
				_, err := db.Exec(`UPDATE blockchain_blocks SET validator_signature='bad' WHERE height=0`)
				require.NoError(t, err)
			case "body transaction":
				tx1.Signature = "bad"
				b, _ := json.Marshal([]Transaction{tx1})
				_, err := db.Exec(`UPDATE blockchain_blocks SET transactions_json=? WHERE height=0`, string(b))
				require.NoError(t, err)
			case "proof of work":
				tx1.PoWNonce++
				tx1.TxID = CalculateTxID(&tx1)
				sig, _ := key.Sign([]byte(fmt.Sprintf("%s:%s:%s:%s:%d", tx1.TxType, tx1.Alias, tx1.OwnerPeerID, tx1.PubKeyBytesB64, tx1.Timestamp)))
				tx1.Signature = base64.StdEncoding.EncodeToString(sig)
				b, _ := json.Marshal([]Transaction{tx1})
				_, err := db.Exec(`UPDATE blockchain_blocks SET transactions_json=? WHERE height=0`, string(b))
				require.NoError(t, err)
			case "broken link":
				_, err := db.Exec(`UPDATE blockchain_blocks SET prev_block_hash='wrong' WHERE height=1`)
				require.NoError(t, err)
			case "null body":
				_, err := db.Exec(`UPDATE blockchain_blocks SET transactions_json='null' WHERE height=1`)
				require.NoError(t, err)
			case "unknown field":
				_, err := db.Exec(`UPDATE blockchain_blocks SET transactions_json='[{"surprise":1}]' WHERE height=0`)
				require.NoError(t, err)
			case "duplicate JSON field":
				_, err := db.Exec(`UPDATE blockchain_blocks SET transactions_json='[{"tx_id":"a","tx_id":"b"}]' WHERE height=0`)
				require.NoError(t, err)
			case "height gap":
				_, err := db.Exec(`UPDATE blockchain_blocks SET height=3 WHERE height=1`)
				require.NoError(t, err)
			}
			before = migrationSnapshot(t, db)
			opts := LedgerMigrationOptions{ManifestPath: t.TempDir() + "/manifest.json", LegacyExportPath: t.TempDir() + "/legacy.json"}
			_, err := MigrateLegacyLedger(db, key, id.String(), opts)
			require.Error(t, err)
			require.Equal(t, before, migrationSnapshot(t, db))
		})
	}
}

func TestLegacyLedgerMigrationRejectsWrongValidatorKey(t *testing.T) {
	key := migrationTestKey(t)
	wrong := migrationTestKey(t)
	db := migrationTestDB(t, key, []Transaction{migrationTestTx(t, key, "@wrong-key", 300)})
	id, _ := peer.IDFromPrivateKey(wrong)
	before := migrationSnapshot(t, db)
	opts := LedgerMigrationOptions{ManifestPath: t.TempDir() + "/manifest.json", LegacyExportPath: t.TempDir() + "/legacy.json"}
	_, err := MigrateLegacyLedger(db, wrong, id.String(), opts)
	require.Error(t, err)
	require.Equal(t, before, migrationSnapshot(t, db))
}

func TestLegacyLedgerMigrationRequiresExplicitSameOwnerDedupPolicy(t *testing.T) {
	key := migrationTestKey(t)
	tx1 := migrationTestTx(t, key, "@repeat", 501)
	tx2 := migrationTestTx(t, key, "@repeat", 502)
	db := migrationTestDB(t, key, []Transaction{tx1}, []Transaction{tx2})
	id, _ := peer.IDFromPrivateKey(key)
	_, err := AuditLegacyLedger(db, key, id.String())
	require.ErrorContains(t, err, "conflicts with prior alias")
	opts := LedgerMigrationOptions{DeduplicateSameOwner: true}
	report, err := AuditLegacyLedger(db, key, id.String(), opts)
	require.NoError(t, err)
	require.EqualValues(t, 2, report.TransactionCount)
	require.EqualValues(t, 1, report.RetainedTransactionCount)
	require.EqualValues(t, 1, report.SuppressedTransactionCount)
	opts.ManifestPath, opts.LegacyExportPath = t.TempDir()+"/manifest.json", t.TempDir()+"/legacy.json"
	_, err = MigrateLegacyLedger(db, key, id.String(), opts)
	require.NoError(t, err)
	var body string
	require.NoError(t, db.QueryRow(`SELECT transactions_json FROM blockchain_blocks WHERE height=1`).Scan(&body))
	require.Equal(t, "[]", body)
	var block Block
	require.NoError(t, db.QueryRow(`SELECT block_hash,prev_block_hash,timestamp,validator_peer_id,validator_signature,transactions_hash FROM blockchain_blocks WHERE height=1`).Scan(&block.BlockHash, &block.Header.PrevBlockHash, &block.Header.Timestamp, &block.Header.ValidatorPeerID, &block.Header.ValidatorSignature, &block.Header.TransactionsHash))
	block.Header.Height = 1
	var migratedPrev string
	require.NoError(t, db.QueryRow(`SELECT block_hash FROM blockchain_blocks WHERE height=0`).Scan(&migratedPrev))
	require.NoError(t, verifyBlockInternal(&block, 1, migratedPrev, map[string]AliasRecord{}))
}

func TestLegacyLedgerMigrationRollsBackPartialUpdatesAndSchemaChanges(t *testing.T) {
	key := migrationTestKey(t)
	txs := [][]Transaction{{migrationTestTx(t, key, "@rollback-one", 601)}, {migrationTestTx(t, key, "@rollback-two", 602)}}
	db := migrationTestDB(t, key, txs...)
	before := migrationSnapshot(t, db)
	var aliasesBefore int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM alias_store`).Scan(&aliasesBefore))
	_, err := db.Exec(`CREATE TRIGGER reject_second_update BEFORE UPDATE ON blockchain_blocks WHEN OLD.height=1 BEGIN SELECT RAISE(ABORT, 'test rollback'); END`)
	require.NoError(t, err)
	id, _ := peer.IDFromPrivateKey(key)
	manifestPath, exportPath := t.TempDir()+"/manifest.json", t.TempDir()+"/legacy.json"
	opts := LedgerMigrationOptions{ManifestPath: manifestPath, LegacyExportPath: exportPath}
	_, err = MigrateLegacyLedger(db, key, id.String(), opts)
	require.Error(t, err)
	require.Equal(t, before, migrationSnapshot(t, db))
	var aliasesAfter int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM alias_store`).Scan(&aliasesAfter))
	require.Equal(t, aliasesBefore, aliasesAfter)
	columns, err := tableColumns(db, "blockchain_blocks")
	require.NoError(t, err)
	require.False(t, columns["transactions_hash"], "ALTER TABLE must roll back with row updates")
	_, err = os.Stat(manifestPath)
	require.True(t, os.IsNotExist(err), "failed SQL transaction must leave no manifest")
	_, err = os.Stat(exportPath)
	require.True(t, os.IsNotExist(err), "failed SQL transaction must leave no legacy export")
}

func TestMigrationArtifactInstallCleansPartialInstall(t *testing.T) {
	dir := t.TempDir()
	stage1, err := stageMigrationArtifact(filepath.Join(dir, "manifest.json"), []byte("manifest"))
	require.NoError(t, err)
	defer os.Remove(stage1)
	stage2, err := stageMigrationArtifact(filepath.Join(dir, "legacy.json"), []byte("export"))
	require.NoError(t, err)
	defer os.Remove(stage2)
	firstPath, secondPath := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "legacy.json")
	require.NoError(t, os.WriteFile(secondPath, []byte("existing"), 0600))
	_, err = installStagedArtifacts([]string{stage1, stage2}, []string{firstPath, secondPath})
	require.Error(t, err)
	_, err = os.Stat(firstPath)
	require.True(t, os.IsNotExist(err), "failed second artifact install must remove the first")
	contents, err := os.ReadFile(secondPath)
	require.NoError(t, err)
	require.Equal(t, "existing", string(contents))
}

func TestLegacyLedgerMigrationRejectsUnauthorizedKeyAndBadDedupEvidence(t *testing.T) {
	t.Run("matching key without validator authorization", func(t *testing.T) {
		key := migrationTestKey(t)
		db := migrationTestDB(t, key, []Transaction{migrationTestTx(t, key, "@unauthorized", 701)})
		validatorMutex.Lock()
		saved := append([]string(nil), AuthorizedValidators...)
		AuthorizedValidators = nil
		validatorMutex.Unlock()
		t.Cleanup(func() { validatorMutex.Lock(); AuthorizedValidators = saved; validatorMutex.Unlock() })
		id, _ := peer.IDFromPrivateKey(key)
		_, err := AuditLegacyLedger(db, key, id.String())
		require.ErrorContains(t, err, "not in the configured authorized-validator set")
	})
	t.Run("different owner repeat", func(t *testing.T) {
		validator := migrationTestKey(t)
		owner2 := migrationTestKey(t)
		tx1 := migrationTestTx(t, validator, "@conflict", 711)
		tx2 := migrationTestTx(t, owner2, "@conflict", 712)
		db := migrationTestDB(t, validator, []Transaction{tx1}, []Transaction{tx2})
		id, _ := peer.IDFromPrivateKey(validator)
		_, err := AuditLegacyLedger(db, validator, id.String(), LedgerMigrationOptions{DeduplicateSameOwner: true})
		require.ErrorContains(t, err, "conflicts with prior alias")
	})
	t.Run("invalid suppressed repeat evidence", func(t *testing.T) {
		key := migrationTestKey(t)
		tx1 := migrationTestTx(t, key, "@bad-repeat", 721)
		tx2 := migrationTestTx(t, key, "@bad-repeat", 722)
		tx2.Signature = "invalid"
		db := migrationTestDB(t, key, []Transaction{tx1}, []Transaction{tx2})
		id, _ := peer.IDFromPrivateKey(key)
		_, err := AuditLegacyLedger(db, key, id.String(), LedgerMigrationOptions{DeduplicateSameOwner: true})
		require.ErrorContains(t, err, "owner evidence validation")
	})
}
