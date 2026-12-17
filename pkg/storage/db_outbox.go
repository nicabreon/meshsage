package storage

import (
	"crypto/sha256"
	"fmt"
	"time"
)

const (
	// DefaultOutboxTTL keeps undelivered client envelopes for up to 7 days
	// across app restarts, matching mailbox retention.
	DefaultOutboxTTL = 7 * 24 * time.Hour
	// MaxOutboxPerPeer bounds queued envelopes per target peer.
	MaxOutboxPerPeer = 50
	// MaxOutboxTotal bounds total queued envelopes across all peers.
	MaxOutboxTotal = 500
)

// PendingOutboxEntry represents an undelivered encrypted wire envelope queued
// locally in SQLite for store-and-forward retry.
type PendingOutboxEntry struct {
	ID       int64
	PeerID   string
	MsgID    string
	Envelope string
	Attempts int
}

// SaveOutboxEntry persists an encrypted envelope for target peerID with bounded
// TTL and per-peer / global caps. Duplicate (peerID, envelope) entries are
// deduplicated safely without losing existing order.
func SaveOutboxEntry(peerID, envelope string, ttl time.Duration) error {
	return SaveOutboxEntryWithMsgID(peerID, "", envelope, ttl)
}

// SaveOutboxEntryWithMsgID persists an encrypted envelope along with its
// logical message ID so UI delivery status can transition from queued to sent
// once outbox drain completes.
func SaveOutboxEntryWithMsgID(peerID, msgID, envelope string, ttl time.Duration) error {
	db := DB()
	if db == nil {
		return fmt.Errorf("database not initialized")
	}
	if peerID == "" || envelope == "" {
		return fmt.Errorf("peer ID and envelope are required")
	}
	if ttl <= 0 {
		ttl = DefaultOutboxTTL
	}

	envHash := fmt.Sprintf("%x", sha256.Sum256([]byte(envelope)))
	storedEnvelope, err := EncryptColumn(envelope)
	if err != nil {
		return fmt.Errorf("failed to encrypt outbox envelope: %w", err)
	}
	expiresAt := time.Now().UTC().Add(ttl).Format("2006-01-02 15:04:05")

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Prune expired rows first.
	if _, err := tx.Exec(`DELETE FROM pending_outbox WHERE expires_at <= CURRENT_TIMESTAMP`); err != nil {
		return err
	}

	if _, err := tx.Exec(`INSERT INTO pending_outbox (peer_id, msg_id, envelope_hash, envelope, expires_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(peer_id, envelope_hash) DO UPDATE SET
			expires_at = excluded.expires_at,
			msg_id = CASE WHEN excluded.msg_id != '' THEN excluded.msg_id ELSE pending_outbox.msg_id END`,
		peerID, msgID, envHash, storedEnvelope, expiresAt); err != nil {
		return err
	}

	// Enforce per-peer cap (drop oldest beyond MaxOutboxPerPeer).
	if _, err := tx.Exec(`DELETE FROM pending_outbox WHERE peer_id = ? AND id NOT IN (
		SELECT id FROM pending_outbox WHERE peer_id = ? ORDER BY id DESC LIMIT ?
	)`, peerID, peerID, MaxOutboxPerPeer); err != nil {
		return err
	}

	// Enforce global cap (drop oldest beyond MaxOutboxTotal).
	if _, err := tx.Exec(`DELETE FROM pending_outbox WHERE id NOT IN (
		SELECT id FROM pending_outbox ORDER BY id DESC LIMIT ?
	)`, MaxOutboxTotal); err != nil {
		return err
	}

	return tx.Commit()
}

// LoadOutboxEntries returns non-expired pending outbox entries for peerID in
// FIFO order. If peerID is empty, entries for all peers are returned.
func LoadOutboxEntries(peerID string) ([]PendingOutboxEntry, error) {
	db := DB()
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	_, _ = db.Exec(`DELETE FROM pending_outbox WHERE expires_at <= CURRENT_TIMESTAMP`)

	var (
		query string
		args  []any
	)
	if peerID != "" {
		query = `SELECT id, peer_id, msg_id, envelope, attempts FROM pending_outbox
			WHERE peer_id = ? AND expires_at > CURRENT_TIMESTAMP ORDER BY id ASC`
		args = []any{peerID}
	} else {
		query = `SELECT id, peer_id, msg_id, envelope, attempts FROM pending_outbox
			WHERE expires_at > CURRENT_TIMESTAMP ORDER BY id ASC`
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []PendingOutboxEntry
	for rows.Next() {
		var entry PendingOutboxEntry
		var encEnv string
		if err := rows.Scan(&entry.ID, &entry.PeerID, &entry.MsgID, &encEnv, &entry.Attempts); err != nil {
			return nil, err
		}
		plainEnv, err := DecryptColumn(encEnv)
		if err != nil {
			// Skip corrupted row rather than stalling the entire peer queue.
			continue
		}
		entry.Envelope = plainEnv
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// DeleteOutboxEntry removes a successfully delivered outbox row by ID.
func DeleteOutboxEntry(id int64) error {
	db := DB()
	if db == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := db.Exec(`DELETE FROM pending_outbox WHERE id = ?`, id)
	return err
}

// IncrementOutboxAttempts records a failed delivery retry for an outbox entry.
func IncrementOutboxAttempts(id int64) error {
	db := DB()
	if db == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := db.Exec(`UPDATE pending_outbox SET attempts = attempts + 1 WHERE id = ?`, id)
	return err
}

// PruneExpiredOutbox deletes all expired outbox entries.
func PruneExpiredOutbox() (int64, error) {
	db := DB()
	if db == nil {
		return 0, fmt.Errorf("database not initialized")
	}
	res, err := db.Exec(`DELETE FROM pending_outbox WHERE expires_at <= CURRENT_TIMESTAMP`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
