package storage

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBlockchainCommitmentMigrationPreservesLegacyRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-ledger.db")
	legacy, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = legacy.Exec(`CREATE TABLE blockchain_blocks (
		height INTEGER PRIMARY KEY, block_hash TEXT UNIQUE NOT NULL,
		prev_block_hash TEXT NOT NULL, timestamp INTEGER NOT NULL,
		validator_peer_id TEXT NOT NULL, validator_signature TEXT NOT NULL,
		transactions_json TEXT NOT NULL);
		INSERT INTO blockchain_blocks VALUES (0, 'legacy-hash', '', 1000, 'legacy-validator', 'legacy-signature', '[{"alias":"@legacy"}]');
		CREATE TABLE prekeys (owner_id TEXT NOT NULL, key_id TEXT PRIMARY KEY,
			public_key TEXT NOT NULL, private_key TEXT, signature TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
		INSERT INTO prekeys (owner_id, key_id, public_key, signature) VALUES ('legacy-owner', 'legacy-prekey', 'legacy-public', 'legacy-signature');
		PRAGMA user_version = 3;`)
	require.NoError(t, err)
	require.NoError(t, legacy.Close())
	require.NoError(t, InitDatabase(path))
	t.Cleanup(func() { require.NoError(t, DB().Close()) })

	hash, prev, ts, validator, signature, commitment, body, err := GetCommittedBlock(0)
	require.NoError(t, err)
	require.Equal(t, "legacy-hash", hash)
	require.Empty(t, prev)
	require.Equal(t, int64(1000), ts)
	require.Equal(t, "legacy-validator", validator)
	require.Equal(t, "legacy-signature", signature)
	require.Empty(t, commitment, "migration cannot fabricate validator-authenticated commitments")
	require.Equal(t, `[{"alias":"@legacy"}]`, body)
	var version int
	require.NoError(t, DB().QueryRow(`PRAGMA user_version`).Scan(&version))
	// v4 adds the transactions_hash column for commitments; v5 adds
	// profile_store.publish_ts. Both run unconditionally, so a legacy v3
	// database ends at version 5.
	require.Equal(t, 5, version)
	var publicConsumed int
	require.NoError(t, DB().QueryRow(`SELECT public_consumed FROM prekeys WHERE key_id = 'legacy-prekey'`).Scan(&publicConsumed))
	require.Zero(t, publicConsumed, "old prekeys remain available after the additive consumption migration")

	// Reopening is idempotent and preserves the unauthenticated legacy evidence.
	require.NoError(t, InitDatabase(path))
	_, _, _, _, _, commitment, body, err = GetCommittedBlock(0)
	require.NoError(t, err)
	require.Empty(t, commitment)
	require.Equal(t, `[{"alias":"@legacy"}]`, body)
}

func TestCommittedHeaderPersistenceRetainsUnavailableBody(t *testing.T) {
	require.NoError(t, InitDatabase(":memory:"))
	t.Cleanup(func() { require.NoError(t, DB().Close()) })
	require.NoError(t, SaveCommittedBlock(0, "header-hash", "", 1000, "validator", "signature", "signed-commitment", "null"))
	_, _, _, _, _, commitment, body, err := GetCommittedBlock(0)
	require.NoError(t, err)
	require.Equal(t, "signed-commitment", commitment)
	require.Equal(t, "null", body)
}
