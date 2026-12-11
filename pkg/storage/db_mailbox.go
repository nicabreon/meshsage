package storage

import (
	"database/sql"
	"errors"
	"fmt"
)

// MailboxMessage represents a pending offline message stored on a relay.
type MailboxMessage struct {
	ID           int64  `json:"id"`
	MsgHash      string `json:"msg_hash"`
	RecipientID  string `json:"recipient_id"`
	SenderPubkey string `json:"sender_pubkey"`
	Payload      string `json:"payload"`
	Timestamp    string `json:"timestamp"`
}

// MaxMailboxMessagesPerCoord bounds how many messages one mailbox coordinate
// may hold at once. STORE only proves the sender's identity, so without this
// cap any sender set can pin unlimited storage on a victim's coordinate. The
// cap is enforced inside SaveMailboxMessage so every write path is bounded.
const MaxMailboxMessagesPerCoord = 500

// MaxMailboxMessagesPerSender bounds how many messages one sender may hold in
// one recipient's mailbox. Without it a single sender could fill the whole
// coordinate quota and, because eviction was oldest-first, push out every
// other sender's real messages.
const MaxMailboxMessagesPerSender = 100

// SaveMailboxMessage stores an encrypted offline message for a recipient.
// The per-coordinate quota is enforced here so EVERY write path (relay STORE,
// client-side fallback stores, cluster replication) is capped — previously
// only the relay STORE path called EnforceMailboxCoordQuota, letting
// replication and client-side stores grow a coordinate without bound.
func SaveMailboxMessage(msgHash, recipientID, senderPubkey, payload string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	query := `INSERT OR IGNORE INTO mailbox (msg_hash, recipient_id, sender_pubkey, payload) VALUES (?, ?, ?, ?)`
	if _, err := DB().Exec(query, msgHash, recipientID, senderPubkey, payload); err != nil {
		return err
	}
	if err := enforceMailboxSenderQuota(recipientID, senderPubkey, MaxMailboxMessagesPerSender); err != nil {
		return err
	}
	return EnforceMailboxCoordQuota(recipientID, MaxMailboxMessagesPerCoord)
}

// DeleteMailboxMessageByHash removes a message from the cluster by its unique hash.
func DeleteMailboxMessageByHash(msgHash string) error {
	if DB() == nil {
		return nil
	}
	_, err := DB().Exec(`DELETE FROM mailbox WHERE msg_hash = ?`, msgHash)
	return err
}

// GetMailboxMessages retrieves all pending messages for a recipient.
func GetMailboxMessages(recipientID string) ([]MailboxMessage, error) {
	return GetMailboxMessageBatch(recipientID, -1)
}

// GetMailboxMessageBatch bounds each fetch without truncating subsequent arrivals.
func GetMailboxMessageBatch(recipientID string, limit int) ([]MailboxMessage, error) {
	return GetMailboxMessageBatchAfter(recipientID, 0, limit)
}

// GetMailboxMessageBatchAfter advances through the queue independently of
// acceptance, so retained failures cannot hide later messages forever.
func GetMailboxMessageBatchAfter(recipientID string, afterID int64, limit int) ([]MailboxMessage, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}

	if afterID < 0 {
		return nil, fmt.Errorf("invalid mailbox cursor")
	}
	rows, err := DB().Query(`SELECT id, msg_hash, sender_pubkey, payload FROM mailbox WHERE recipient_id = ? AND id > ? ORDER BY id ASC LIMIT ?`, recipientID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var messages []MailboxMessage
	for rows.Next() {
		var msg MailboxMessage
		if err := rows.Scan(&msg.ID, &msg.MsgHash, &msg.SenderPubkey, &msg.Payload); err != nil {
			return nil, err
		}
		messages = append(messages, msg)
	}
	return messages, rows.Err()
}

func LoadMailboxFetchCursor(recipientID, relayID string) (int64, error) {
	if DB() == nil {
		return 0, fmt.Errorf("database not initialized")
	}
	var cursor int64
	err := DB().QueryRow("SELECT last_id FROM mailbox_fetch_cursors WHERE recipient_id = ? AND relay_id = ?", recipientID, relayID).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return cursor, err
}

func SaveMailboxFetchCursor(recipientID, relayID string, cursor int64) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if recipientID == "" || relayID == "" || cursor < 0 {
		return fmt.Errorf("invalid mailbox cursor identity or value")
	}
	_, err := DB().Exec(`INSERT INTO mailbox_fetch_cursors (recipient_id, relay_id, last_id) VALUES (?, ?, ?)
		ON CONFLICT(recipient_id, relay_id) DO UPDATE SET last_id = excluded.last_id`, recipientID, relayID, cursor)
	return err
}

// ClearMailboxMessages deletes messages after they've been delivered.
func ClearMailboxMessages(recipientID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`DELETE FROM mailbox WHERE recipient_id = ?`, recipientID)
	return err
}

// GetMailboxUsage returns the total size of payloads in the mailbox table.
func GetMailboxUsage() (int64, error) {
	var totalSize int64
	err := DB().QueryRow("SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM mailbox").Scan(&totalSize)
	return totalSize, err
}

// EvictOldestMessages deletes messages from the mailbox until the total size is below the target.
func EvictOldestMessages(targetUsage int64) error {
	for {
		current, err := GetMailboxUsage()
		if err != nil {
			return err
		}
		if current <= targetUsage {
			break
		}
		_, err = DB().Exec("DELETE FROM mailbox WHERE id = (SELECT id FROM mailbox ORDER BY timestamp ASC LIMIT 1)")
		if err != nil {
			return err
		}
	}
	return nil
}

// enforceMailboxSenderQuota keeps at most keep messages from one sender in one
// recipient's mailbox, dropping that sender's oldest rows first.
func enforceMailboxSenderQuota(recipientID, senderPubkey string, keep int) error {
	if DB() == nil || keep <= 0 {
		return nil
	}
	_, err := DB().Exec(`DELETE FROM mailbox WHERE rowid IN (
		SELECT rowid FROM mailbox
		WHERE recipient_id = ? AND sender_pubkey = ?
		ORDER BY timestamp ASC, rowid ASC
		LIMIT MAX((SELECT COUNT(*) FROM mailbox WHERE recipient_id = ? AND sender_pubkey = ?) - ?, 0)
	)`, recipientID, senderPubkey, recipientID, senderPubkey, keep)
	return err
}

// EnforceMailboxCoordQuota keeps at most keep messages in one mailbox
// coordinate. STORE authorization only proves the sender's identity, not the
// recipient's consent, so the coordinate must be bounded. When it is over the
// cap, the oldest message of the sender holding the MOST messages is evicted
// (fair share), so a flood from one or a few senders displaces their own
// messages instead of other people's.
func EnforceMailboxCoordQuota(recipientID string, keep int) error {
	if DB() == nil || keep <= 0 {
		return nil
	}
	var count int
	if err := DB().QueryRow(`SELECT COUNT(*) FROM mailbox WHERE recipient_id = ?`, recipientID).Scan(&count); err != nil {
		return err
	}
	for ; count > keep; count-- {
		res, err := DB().Exec(`DELETE FROM mailbox WHERE rowid = (
			SELECT rowid FROM mailbox
			WHERE recipient_id = ? AND sender_pubkey = (
				SELECT sender_pubkey FROM mailbox WHERE recipient_id = ?
				GROUP BY sender_pubkey ORDER BY COUNT(*) DESC, MIN(rowid) ASC LIMIT 1
			)
			ORDER BY timestamp ASC, rowid ASC LIMIT 1
		)`, recipientID, recipientID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			break
		}
	}
	return nil
}

// CleanupExpiredMessages removes messages from the mailbox that have passed their expires_at time.
func CleanupExpiredMessages() error {
	if DB() == nil {
		return nil
	}
	_, err := DB().Exec("DELETE FROM mailbox WHERE expires_at < datetime('now')")
	return err
}

// SaveProcessedMailboxMessage stores a message hash that has been successfully processed.
func SaveProcessedMailboxMessage(msgHash string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`INSERT OR IGNORE INTO processed_mailbox_messages (msg_hash) VALUES (?)`, msgHash)
	return err
}

// IsMailboxMessageProcessed checks if a message hash has already been successfully processed.
func IsMailboxMessageProcessed(msgHash string) bool {
	if DB() == nil {
		return false
	}
	var exists int
	err := DB().QueryRow(`SELECT 1 FROM processed_mailbox_messages WHERE msg_hash = ?`, msgHash).Scan(&exists)
	return err == nil
}

// DeleteProcessedMailboxMessage removes a message hash (e.g. if decryption failed).
func DeleteProcessedMailboxMessage(msgHash string) error {
	if DB() == nil {
		return nil
	}
	_, err := DB().Exec(`DELETE FROM processed_mailbox_messages WHERE msg_hash = ?`, msgHash)
	return err
}

// SaveProcessedEnvelope persists an envelope hash that has been successfully decrypted/processed.
func SaveProcessedEnvelope(envHash string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`INSERT OR IGNORE INTO processed_envelopes (env_hash) VALUES (?)`, envHash)
	return err
}

// IsEnvelopeProcessed checks if an envelope hash has already been successfully processed.
func IsEnvelopeProcessed(envHash string) bool {
	if DB() == nil {
		return false
	}
	var exists int
	err := DB().QueryRow(`SELECT 1 FROM processed_envelopes WHERE env_hash = ?`, envHash).Scan(&exists)
	return err == nil && exists == 1
}
