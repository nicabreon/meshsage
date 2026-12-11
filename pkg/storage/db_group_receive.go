package storage

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"
)

// SaveReceivedGroupMessage stores a group message, its persistent deduplication
// record (the message row), and an optional advanced sender key atomically.
// inserted is false when this message was already committed, so callers can
// skip duplicate UI delivery after a restart.
// skippedKeys are chain keys stepped over by look-ahead decryption; they are
// added to the sender's key history (not made active) in the same transaction.
func SaveReceivedGroupMessage(senderID, groupID, content, msgID, msgHash, msgType, status string, timestampUnixNs int64, nextSenderKey []byte, skippedKeys ...[]byte) (inserted bool, err error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	if msgID == "" {
		return false, fmt.Errorf("group message ID is required")
	}
	if status == "" {
		status = "unread"
	}
	if timestampUnixNs == 0 {
		timestampUnixNs = time.Now().UnixNano()
	}
	t := time.Unix(timestampUnixNs/1e9, timestampUnixNs%1e9)
	timestamp := t.UTC().Format("2006-01-02 15:04:05")

	tx, err := DB().Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`INSERT INTO messages
		(sender_id, recipient_id, content, msg_id, msg_hash, msg_type, status, timestamp)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (
			SELECT 1 FROM messages WHERE sender_id = ? AND recipient_id = ? AND msg_id = ?
		)`, senderID, groupID, content, msgID, msgHash, msgType, status, timestamp, senderID, groupID, msgID)
	if err != nil {
		return false, fmt.Errorf("failed to insert group message: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows == 0 {
		return false, nil
	}
	for _, k := range skippedKeys {
		if err := addGroupSenderKeyHistoryTx(tx, groupID, senderID, k); err != nil {
			return false, err
		}
	}
	if len(nextSenderKey) != 0 {
		if err := saveGroupSenderKeyTx(tx, groupID, senderID, nextSenderKey); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func saveGroupSenderKeyTx(tx *sql.Tx, groupID, senderID string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid group sender key length")
	}
	storedKey, err := EncryptColumn(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO group_sender_keys (group_id, sender_id, sender_key) VALUES (?, ?, ?)`, groupID, senderID, storedKey); err != nil {
		return err
	}
	return addGroupSenderKeyHistoryTx(tx, groupID, senderID, key)
}

// addGroupSenderKeyHistoryTx appends key to the sender's bounded key history
// (deduplicated, newest 20 kept) without changing the active key.
func addGroupSenderKeyHistoryTx(tx *sql.Tx, groupID, senderID string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid group sender key length")
	}
	storedKey, err := EncryptColumn(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT sender_key FROM group_sender_key_history WHERE group_id = ? AND sender_id = ?`, groupID, senderID)
	if err != nil {
		return err
	}
	exists := false
	for rows.Next() {
		var existing string
		if err := rows.Scan(&existing); err != nil {
			rows.Close()
			return err
		}
		decoded, err := decodeStoredKey(existing)
		if err != nil {
			rows.Close()
			return err
		}
		if bytes.Equal(decoded, key) {
			exists = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(`INSERT INTO group_sender_key_history (group_id, sender_id, sender_key) VALUES (?, ?, ?)`, groupID, senderID, storedKey); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`DELETE FROM group_sender_key_history WHERE group_id = ? AND sender_id = ? AND rowid NOT IN
		(SELECT rowid FROM group_sender_key_history WHERE group_id = ? AND sender_id = ? ORDER BY rowid DESC LIMIT 20)`, groupID, senderID, groupID, senderID)
	return err
}
