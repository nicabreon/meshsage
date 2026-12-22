package storage

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/nicabreon/meshsage/pkg/logger"
	_ "modernc.org/sqlite"
)

// dbHandle is the global SQLite database connection. It is swapped atomically:
// a restart (InitDatabase) or reset used to set the variable to nil while
// goroutines of the previous node could still be using it, which was a data
// race and could panic with a nil pointer.
var dbHandle atomic.Pointer[sql.DB]

// DB returns the current database handle, or nil before the first
// InitDatabase. After CloseDatabase it keeps returning the closed handle, so a
// late caller gets "sql: database is closed" instead of a nil-pointer panic.
func DB() *sql.DB { return dbHandle.Load() }

// SetDB replaces the handle without closing the previous one. Intended for
// tests that need an uninitialized (nil) or substitute database.
func SetDB(db *sql.DB) { dbHandle.Store(db) }

// CloseDatabase closes the current database so its files (including the
// -wal/-shm side files) can be deleted or replaced safely. It waits for
// queries already running to finish; new queries fail with an error.
func CloseDatabase() error {
	db := DB()
	if db == nil {
		return nil
	}
	// Fold the WAL back into the main file first so nothing is left behind.
	_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	return db.Close()
}

// DataDir is the directory where the database file and related data are stored.
var DataDir string

// InitDatabase initializes the local SQLite database, creates schema tables, and runs migrations.
func InitDatabase(dbPath string) error {
	DataDir = filepath.Dir(dbPath)
	// modernc.org/sqlite uses the "sqlite" driver name
	newDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	// Publish the new handle before closing the old one, so concurrent callers
	// never observe nil. Close waits for in-flight queries on the old handle.
	if oldDB := dbHandle.Swap(newDB); oldDB != nil && oldDB != newDB {
		_ = oldDB.Close()
	}
	DB := newDB

	// Single writer: required for modernc/sqlite to avoid SQLITE_BUSY
	DB.SetMaxOpenConns(1)

	// Critical: set busy_timeout FIRST before any other PRAGMA.
	DB.Exec("PRAGMA busy_timeout=3000;")
	DB.Exec("PRAGMA journal_mode=WAL;")
	DB.Exec("PRAGMA synchronous=NORMAL;")
	DB.Exec("PRAGMA cache_size=-8000;") // 8MB page cache
	// Force checkpoint: clears any stale WAL file from a previous crashed session.
	DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);")

	// Perform SQLite integrity check on startup
	var integrityResult string
	err = DB.QueryRow("PRAGMA integrity_check(1);").Scan(&integrityResult)
	if err != nil || integrityResult != "ok" {
		return fmt.Errorf("database integrity check failed: %s (err: %v)", integrityResult, err)
	}

	query := `
	CREATE TABLE IF NOT EXISTS messages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		sender_id TEXT NOT NULL,
		recipient_id TEXT NOT NULL,
		content TEXT NOT NULL,
		msg_id TEXT,
		msg_hash TEXT,
		msg_type TEXT,
		status TEXT DEFAULT 'unread',
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	-- Speed up isKnownChatPeer's peer lookup, which otherwise full-scans messages.
	CREATE INDEX IF NOT EXISTS idx_messages_sender_id ON messages(sender_id);
	CREATE INDEX IF NOT EXISTS idx_messages_recipient_id ON messages(recipient_id);

	-- Create mailbox table for Store-and-Forward (Offline Messages)
	CREATE TABLE IF NOT EXISTS mailbox (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		msg_hash TEXT UNIQUE NOT NULL,
		recipient_id TEXT NOT NULL,
		sender_pubkey TEXT NOT NULL,
		payload TEXT NOT NULL,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME DEFAULT (datetime('now', '+7 days'))
	);
	CREATE TABLE IF NOT EXISTS mailbox_fetch_cursors (
		recipient_id TEXT NOT NULL,
		relay_id TEXT NOT NULL,
		last_id INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (recipient_id, relay_id)
	);
	
	-- Create block_metadata table for Garbage Collection
	CREATE TABLE IF NOT EXISTS block_metadata (
		cid TEXT PRIMARY KEY,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	
	-- Create prekeys table for X3DH (Double Ratchet)
	CREATE TABLE IF NOT EXISTS prekeys (
		owner_id TEXT NOT NULL,
		key_id TEXT PRIMARY KEY,
		public_key TEXT NOT NULL,
		private_key TEXT,
		signature TEXT NOT NULL,
		public_consumed INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS prekey_owners (
		owner_id TEXT PRIMARY KEY,
		public_key TEXT NOT NULL
	);
	
	-- Create sessions table for Double Ratchet state
	CREATE TABLE IF NOT EXISTS sessions (
		peer_id TEXT PRIMARY KEY,
		remote_identity_key TEXT,
		root_key TEXT,
		send_chain_key TEXT,
		recv_chain_key TEXT,
		remote_ratchet_pubkey TEXT,
		local_ratchet_privkey TEXT,
		local_ratchet_pubkey TEXT,
		n INTEGER DEFAULT 0,
		m INTEGER DEFAULT 0,
		pn INTEGER DEFAULT 0,
		outbound_msgs_since_ratchet INTEGER DEFAULT 0,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		epoch_id TEXT NOT NULL DEFAULT '',
		initiator_id TEXT NOT NULL DEFAULT '',
		handshake_time INTEGER NOT NULL DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS session_epochs (
		peer_id TEXT NOT NULL,
		epoch_id TEXT NOT NULL,
		initiator_id TEXT NOT NULL DEFAULT '',
		handshake_time INTEGER NOT NULL DEFAULT 0,
		remote_identity_key TEXT,
		root_key TEXT,
		send_chain_key TEXT,
		recv_chain_key TEXT,
		remote_ratchet_pubkey TEXT,
		local_ratchet_privkey TEXT,
		local_ratchet_pubkey TEXT,
		n INTEGER DEFAULT 0,
		m INTEGER DEFAULT 0,
		pn INTEGER DEFAULT 0,
		outbound_msgs_since_ratchet INTEGER DEFAULT 0,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		archived_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY(peer_id, epoch_id)
	);

	-- Create skipped_keys_v2 table for out-of-order messages (isolated by ratchet epoch)
	CREATE TABLE IF NOT EXISTS skipped_keys_v2 (
		peer_id TEXT,
		ratchet_pub TEXT,
		counter INTEGER,
		msg_key TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (peer_id, ratchet_pub, counter)
	);
	CREATE TABLE IF NOT EXISTS skipped_keys_epochs (
		peer_id TEXT NOT NULL,
		epoch_id TEXT NOT NULL,
		ratchet_pub TEXT NOT NULL,
		counter INTEGER NOT NULL,
		msg_key TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY(peer_id, epoch_id, ratchet_pub, counter)
	);

	-- 7. Group Sender Keys (Keys received from others)
	CREATE TABLE IF NOT EXISTS group_sender_keys (
		group_id TEXT,
		sender_id TEXT,
		sender_key TEXT,
		counter INTEGER DEFAULT 0,
		PRIMARY KEY (group_id, sender_id)
	);

	-- 7b. Group Sender Keys History (for decrypting out-of-order or offline messages)
	CREATE TABLE IF NOT EXISTS group_sender_key_history (
		group_id TEXT,
		sender_id TEXT,
		sender_key TEXT,
		saved_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (group_id, sender_id, sender_key)
	);

	-- 8. Local Group Keys (Our own keys that we share)
	CREATE TABLE IF NOT EXISTS group_local_keys (
		group_id TEXT PRIMARY KEY,
		sender_key TEXT NOT NULL
	);

	-- 8b. Local Group Keys History
	CREATE TABLE IF NOT EXISTS group_local_key_history (
		group_id TEXT,
		sender_key TEXT,
		saved_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (group_id, sender_key)
	);

	-- Create alias_store table for persistent alias registry
	CREATE TABLE IF NOT EXISTS alias_store (
		alias_hash TEXT PRIMARY KEY,
		alias_name TEXT NOT NULL,
		peer_id TEXT NOT NULL,
		pubkey_bytes BLOB NOT NULL,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	-- Create group_metadata table for cryptographic group chat ownership
	CREATE TABLE IF NOT EXISTS group_metadata (
		group_id TEXT PRIMARY KEY,
		group_alias TEXT UNIQUE NOT NULL,
		creator_id TEXT NOT NULL,
		group_type TEXT CHECK(group_type IN ('SECURE', 'UNSECURE')) NOT NULL,
		created_at INTEGER NOT NULL,
		signature TEXT NOT NULL
	);

	-- Create group_members_v2 table for proper member role management
	CREATE TABLE IF NOT EXISTS group_members_v2 (
		group_id TEXT,
		peer_id TEXT,
		role TEXT CHECK(role IN ('CREATOR', 'MEMBER')) DEFAULT 'MEMBER',
		joined_at INTEGER NOT NULL,
		PRIMARY KEY (group_id, peer_id)
	);

	-- 10. Network stats (cumulative data usage, persisted across sessions)
	CREATE TABLE IF NOT EXISTS network_stats (
		id INTEGER PRIMARY KEY CHECK(id = 1),
		total_sent INTEGER NOT NULL DEFAULT 0,
		total_recv INTEGER NOT NULL DEFAULT 0,
		msg_sent INTEGER NOT NULL DEFAULT 0,
		msg_recv INTEGER NOT NULL DEFAULT 0,
		handshakes INTEGER NOT NULL DEFAULT 0,
		file_sent INTEGER NOT NULL DEFAULT 0,
		file_recv INTEGER NOT NULL DEFAULT 0,
		last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	
	-- 11. Persistent mailbox deduplication cache
	CREATE TABLE IF NOT EXISTS processed_mailbox_messages (
		msg_hash TEXT PRIMARY KEY,
		processed_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	
	-- 12. Persistent envelope deduplication cache
	CREATE TABLE IF NOT EXISTS processed_envelopes (
		env_hash TEXT PRIMARY KEY,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS pending_received_envelopes (
		envelope_hash TEXT PRIMARY KEY,
		peer_id TEXT NOT NULL,
		plaintext TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	-- 13. Persistent profile registry cache
	CREATE TABLE IF NOT EXISTS profile_store (
		peer_id TEXT PRIMARY KEY,
		display_name TEXT NOT NULL,
		avatar_cid TEXT DEFAULT "",
		avatar_key TEXT DEFAULT "",
		local_path TEXT DEFAULT "",
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);

	-- 14. Persistent blockchain blocks
	CREATE TABLE IF NOT EXISTS blockchain_blocks (
		height INTEGER PRIMARY KEY,
		block_hash TEXT UNIQUE NOT NULL,
		prev_block_hash TEXT NOT NULL,
		timestamp INTEGER NOT NULL,
		validator_peer_id TEXT NOT NULL,
		validator_signature TEXT NOT NULL,
		transactions_hash TEXT NOT NULL DEFAULT '',
		transactions_json TEXT NOT NULL
	);

	-- 15. Persistent client outbox for store-and-forward when peer/relays are unreachable
	CREATE TABLE IF NOT EXISTS pending_outbox (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		peer_id TEXT NOT NULL,
		msg_id TEXT NOT NULL DEFAULT '',
		envelope_hash TEXT NOT NULL,
		envelope TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		UNIQUE(peer_id, envelope_hash)
	);
	CREATE INDEX IF NOT EXISTS idx_pending_outbox_peer_expires ON pending_outbox(peer_id, expires_at);

	-- 16. Contacts' Nostr routing keys for the emergency public backup path
	CREATE TABLE IF NOT EXISTS contact_nostr_keys (
		peer_id TEXT PRIMARY KEY,
		nostr_pub TEXT NOT NULL,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);`

	_, err = DB.Exec(query)
	if err != nil {
		return fmt.Errorf("failed to create table: %w", err)
	}

	// Run migrations to add missing columns to messages table if they do not exist
	_, _ = DB.Exec("ALTER TABLE messages ADD COLUMN msg_id TEXT;")
	_, _ = DB.Exec("ALTER TABLE messages ADD COLUMN msg_hash TEXT;")
	_, _ = DB.Exec("ALTER TABLE messages ADD COLUMN msg_type TEXT;")
	_ = EnsureColumn("messages", "status", "TEXT DEFAULT 'unread'")
	_, _ = DB.Exec("ALTER TABLE sessions ADD COLUMN outbound_msgs_since_ratchet INTEGER DEFAULT 0;")
	for _, col := range []struct{ name, definition string }{{"epoch_id", "TEXT NOT NULL DEFAULT ''"}, {"initiator_id", "TEXT NOT NULL DEFAULT ''"}, {"handshake_time", "INTEGER NOT NULL DEFAULT 0"}} {
		if err := EnsureColumn("sessions", col.name, col.definition); err != nil {
			return fmt.Errorf("failed to migrate session metadata: %w", err)
		}
	}
	for _, table := range []string{"sessions", "session_epochs"} {
		if err := EnsureColumn(table, "ratchet_version", "INTEGER NOT NULL DEFAULT 1"); err != nil {
			return fmt.Errorf("failed to migrate session ratchet version: %w", err)
		}
	}
	if _, err := DB.Exec(`CREATE TABLE IF NOT EXISTS peer_capabilities (
		peer_id TEXT PRIMARY KEY,
		ratchet_version INTEGER NOT NULL DEFAULT 1,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return fmt.Errorf("failed to create peer_capabilities: %w", err)
	}
	if _, err := DB.Exec(`CREATE TABLE IF NOT EXISTS contact_direct_addrs (
		peer_id TEXT PRIMARY KEY,
		addrs TEXT NOT NULL DEFAULT '',
		announced_at INTEGER NOT NULL DEFAULT 0,
		last_ok_addr TEXT NOT NULL DEFAULT '',
		last_ok_at INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		return fmt.Errorf("failed to create contact_direct_addrs: %w", err)
	}
	if err := EnsureColumn("prekeys", "used_at", "DATETIME"); err != nil {
		return err
	}
	if err := EnsureColumn("prekeys", "public_consumed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("failed to migrate prekey consumption state: %w", err)
	}
	if err := EnsureColumn("pending_outbox", "msg_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("failed to migrate pending_outbox msg_id: %w", err)
	}

	// Database versioning & migration runner
	var currentVersion int
	err = DB.QueryRow("PRAGMA user_version;").Scan(&currentVersion)
	if err != nil {
		return fmt.Errorf("failed to query database version: %w", err)
	}

	if currentVersion < 1 {
		_, err = DB.Exec("PRAGMA user_version = 1;")
		if err != nil {
			return fmt.Errorf("failed to update user_version to 1: %w", err)
		}
		currentVersion = 1
	}

	// Future migrations go here:
	if currentVersion < 2 {
		logger.Info().Msg("Running database migration to version 2...")

		// Drop deprecated legacy group_members table
		if _, err := DB.Exec("DROP TABLE IF EXISTS group_members;"); err != nil {
			// Abort instead of swallowing: bumping user_version past a failed
			// step would permanently skip this migration.
			return fmt.Errorf("migration v2: failed to drop group_members table: %w", err)
		}

		// Clean up legacy/corrupted signaling and decryption error messages from SQLite DB.
		// This handles data saved by older versions of the app before filtering was added.
		if _, err := DB.Exec(`DELETE FROM messages WHERE
			content LIKE '%"msg_type":"call_signal"%'
			OR content LIKE '[Error: Failed to decrypt%'
			OR content LIKE '[Error:%decrypt%'
			OR content LIKE '{"type":"offer"%'
			OR content LIKE '{"type":"answer"%'
			OR content LIKE '{"type":"candidate"%'
		`); err != nil {
			return fmt.Errorf("migration v2: failed to clean up legacy signaling/error messages: %w", err)
		}

		_, err = DB.Exec("PRAGMA user_version = 2;")
		if err != nil {
			return fmt.Errorf("failed to update user_version to 2: %w", err)
		}
		currentVersion = 2
		logger.Info().Msg("Database migration to version 2 completed successfully")
	}

	if currentVersion < 3 {
		logger.Info().Msg("Running database migration to version 3...")
		if _, err := DB.Exec(`CREATE TABLE IF NOT EXISTS blockchain_blocks (
			height INTEGER PRIMARY KEY,
			block_hash TEXT UNIQUE NOT NULL,
			prev_block_hash TEXT NOT NULL,
			timestamp INTEGER NOT NULL,
			validator_peer_id TEXT NOT NULL,
			validator_signature TEXT NOT NULL,
			transactions_json TEXT NOT NULL
		);`); err != nil {
			return fmt.Errorf("migration v3: failed to create blockchain_blocks table: %w", err)
		}

		_, err = DB.Exec("PRAGMA user_version = 3;")
		if err != nil {
			return fmt.Errorf("failed to update user_version to 3: %w", err)
		}
		currentVersion = 3
		logger.Info().Msg("Database migration to version 3 completed successfully")
	}

	if currentVersion < 4 {
		// Preserve existing blocks as legacy rows. Their validators did not sign a
		// transaction commitment, so computing one locally would not authenticate it.
		if err := EnsureColumn("blockchain_blocks", "transactions_hash", "TEXT NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("failed to migrate blockchain transaction commitments: %w", err)
		}
		if _, err := DB.Exec("PRAGMA user_version = 4;"); err != nil {
			return fmt.Errorf("failed to update user_version to 4: %w", err)
		}
	}

	if currentVersion < 5 {
		// Persist the signed publish timestamp so stale profile publishes
		// (replays, out-of-order mailbox delivery) can be rejected.
		if err := EnsureColumn("profile_store", "publish_ts", "INTEGER NOT NULL DEFAULT 0"); err != nil {
			return fmt.Errorf("failed to migrate profile publish timestamps: %w", err)
		}
		if _, err := DB.Exec("PRAGMA user_version = 5;"); err != nil {
			return fmt.Errorf("failed to update user_version to 5: %w", err)
		}
	}

	// Performance & Concurrency Tuning (applied again after schema creation)
	DB.Exec("PRAGMA journal_mode = WAL;")
	DB.Exec("PRAGMA synchronous = NORMAL;")
	DB.Exec("PRAGMA busy_timeout = 10000;")
	DB.Exec("PRAGMA wal_checkpoint(PASSIVE);")
	DB.SetMaxOpenConns(1)
	if err := createGroupControlSchema(); err != nil {
		return fmt.Errorf("failed to create group command replay schema: %w", err)
	}
	if len(DBEncryptionKey) == 32 {
		if err := MigrateSecretColumns(); err != nil {
			return fmt.Errorf("failed to encrypt legacy secret columns: %w", err)
		}
	}

	return nil
}

// EnsureColumn checks if a column exists in a table, and adds it if it is missing.
func EnsureColumn(tableName, columnName, columnDefinition string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}

	rows, err := DB().Query(fmt.Sprintf("PRAGMA table_info(%s);", tableName))
	if err != nil {
		return err
	}
	defer rows.Close()

	exists := false
	for rows.Next() {
		var cid int
		var name, dType string
		var notNull, pk int
		var dfltVal interface{}
		if err := rows.Scan(&cid, &name, &dType, &notNull, &dfltVal, &pk); err != nil {
			return err
		}
		if strings.ToLower(name) == strings.ToLower(columnName) {
			exists = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Free the single database connection before attempting ALTER TABLE.
	if err := rows.Close(); err != nil {
		return err
	}

	if !exists {
		alterQuery := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", tableName, columnName, columnDefinition)
		_, err = DB().Exec(alterQuery)
		if err != nil {
			return fmt.Errorf("failed to add column %s to %s: %w", columnName, tableName, err)
		}
	}
	return nil
}
