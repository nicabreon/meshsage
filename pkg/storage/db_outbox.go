package storage

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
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

// OutboxDroppedHook, if set, receives the message IDs whose last queued copy
// was removed without being delivered (expired, or pushed out by a cap).
// It runs after the change is committed.
var OutboxDroppedHook func(msgIDs []string)

type outboxQuerier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// dropOutboxRows deletes the rows matching where and returns the message IDs
// that no longer have any queued copy.
func dropOutboxRows(q outboxQuerier, where string, args ...any) ([]string, error) {
	rows, err := q.Query(`SELECT DISTINCT msg_id FROM pending_outbox WHERE msg_id != '' AND (`+where+`)`, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := q.Exec(`DELETE FROM pending_outbox WHERE `+where, args...); err != nil {
		return nil, err
	}
	gone := ids[:0]
	for _, id := range ids {
		var one int
		if err := q.QueryRow(`SELECT 1 FROM pending_outbox WHERE msg_id = ? LIMIT 1`, id).Scan(&one); err == sql.ErrNoRows {
			gone = append(gone, id)
		} else if err != nil {
			return nil, err
		}
	}
	return gone, nil
}

const outboxExpiredWhere = `expires_at <= CURRENT_TIMESTAMP`

func reportOutboxDropped(ids []string) {
	if len(ids) > 0 && OutboxDroppedHook != nil {
		OutboxDroppedHook(ids)
	}
}

// MarkQueuedMessagesFailed sets status 'failed' on the given messages that
// are still 'queued' or 'sending' and returns the IDs it changed. Messages
// already sent, delivered or read are left alone.
func MarkQueuedMessagesFailed(msgIDs []string) ([]string, error) {
	db := DB()
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	var changed []string
	for _, id := range msgIDs {
		if strings.TrimSpace(id) == "" {
			continue
		}
		res, err := db.Exec(`UPDATE messages SET status = 'failed' WHERE msg_id = ? AND status IN ('queued', 'sending')`, id)
		if err != nil {
			return changed, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			changed = append(changed, id)
		}
	}
	return changed, nil
}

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
	dropped, err := dropOutboxRows(tx, outboxExpiredWhere)
	if err != nil {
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
	capped, err := dropOutboxRows(tx, `peer_id = ? AND id NOT IN (
		SELECT id FROM pending_outbox WHERE peer_id = ? ORDER BY id DESC LIMIT ?
	)`, peerID, peerID, MaxOutboxPerPeer)
	if err != nil {
		return err
	}
	dropped = append(dropped, capped...)

	// Enforce global cap (drop oldest beyond MaxOutboxTotal).
	capped, err = dropOutboxRows(tx, `id NOT IN (
		SELECT id FROM pending_outbox ORDER BY id DESC LIMIT ?
	)`, MaxOutboxTotal)
	if err != nil {
		return err
	}
	dropped = append(dropped, capped...)

	if err := tx.Commit(); err != nil {
		return err
	}
	reportOutboxDropped(dropped)
	return nil
}

// LoadOutboxEntries returns non-expired pending outbox entries for peerID in
// FIFO order. If peerID is empty, entries for all peers are returned.
func LoadOutboxEntries(peerID string) ([]PendingOutboxEntry, error) {
	db := DB()
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	if _, err := PruneExpiredOutbox(); err != nil {
		return nil, err
	}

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
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var before, after int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pending_outbox`).Scan(&before); err != nil {
		return 0, err
	}
	dropped, err := dropOutboxRows(tx, outboxExpiredWhere)
	if err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pending_outbox`).Scan(&after); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	reportOutboxDropped(dropped)
	return before - after, nil
}
