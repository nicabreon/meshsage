package storage

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"
)

func createGroupControlSchema() error {
	_, err := DB().Exec(`CREATE TABLE IF NOT EXISTS group_command_receipts (
		group_id TEXT NOT NULL, command_id TEXT NOT NULL, sender_id TEXT NOT NULL,
		action TEXT NOT NULL, target TEXT NOT NULL, command_timestamp INTEGER NOT NULL,
		PRIMARY KEY (group_id, command_id));`)
	if err != nil {
		return err
	}
	_, err = DB().Exec(`CREATE TABLE IF NOT EXISTS group_command_outbox (
		group_id TEXT NOT NULL, recipient_id TEXT NOT NULL, command_id TEXT NOT NULL,
		delivery_kind TEXT NOT NULL DEFAULT 'control', command_timestamp INTEGER NOT NULL, payload TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (unixepoch()),
		PRIMARY KEY (group_id, recipient_id, command_id, delivery_kind));`)
	return err
}

// QueueGroupCommandDelivery persists the exact signed command for every target
// recipient. The sender retries these rows until SendMessage has either reached
// the peer directly or been accepted by an offline mailbox relay.
func QueueGroupCommandDelivery(groupID, recipientID, commandID string, timestamp int64, payload string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`INSERT OR IGNORE INTO group_command_outbox
		(group_id, recipient_id, command_id, command_timestamp, payload) VALUES (?, ?, ?, ?, ?)`,
		groupID, recipientID, commandID, timestamp, payload)
	return err
}

type PendingGroupCommandDelivery struct {
	GroupID   string
	Recipient string
	CommandID string
	Kind      string
	Timestamp int64
	Payload   string
}

func PendingGroupCommandDeliveries(groupID, recipientID string) ([]PendingGroupCommandDelivery, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	rows, err := DB().Query(`SELECT group_id, recipient_id, command_id, delivery_kind, command_timestamp, payload
		FROM group_command_outbox WHERE group_id = ? AND recipient_id = ?
		ORDER BY command_timestamp ASC, command_id ASC, CASE delivery_kind WHEN 'invite' THEN 0 ELSE 1 END`, groupID, recipientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []PendingGroupCommandDelivery
	for rows.Next() {
		var row PendingGroupCommandDelivery
		if err := rows.Scan(&row.GroupID, &row.Recipient, &row.CommandID, &row.Kind, &row.Timestamp, &row.Payload); err != nil {
			return nil, err
		}
		pending = append(pending, row)
	}
	return pending, rows.Err()
}

func DeleteGroupCommandDelivery(groupID, recipientID, commandID, kind string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`DELETE FROM group_command_outbox WHERE group_id = ? AND recipient_id = ? AND command_id = ? AND delivery_kind = ?`,
		groupID, recipientID, commandID, kind)
	return err
}

func PendingGroupCommandGroups() ([]string, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	rows, err := DB().Query(`SELECT DISTINCT group_id FROM group_command_outbox ORDER BY group_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []string
	for rows.Next() {
		var groupID string
		if err := rows.Scan(&groupID); err != nil {
			return nil, err
		}
		groups = append(groups, groupID)
	}
	return groups, rows.Err()
}

func LatestGroupCommandTimestamp(groupID, senderID string) (int64, error) {
	if DB() == nil {
		return 0, fmt.Errorf("database not initialized")
	}
	var timestamp int64
	err := DB().QueryRow(`SELECT COALESCE(MAX(command_timestamp), 0) FROM group_command_receipts WHERE group_id = ? AND sender_id = ?`, groupID, senderID).Scan(&timestamp)
	return timestamp, err
}

func saveNewLocalGroupKey(tx *sql.Tx, groupID string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid group key length")
	}
	stored, err := EncryptColumn(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO group_local_keys (group_id, sender_key) VALUES (?, ?)`, groupID, stored); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO group_local_key_history (group_id, sender_key) VALUES (?, ?)`, groupID, stored); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM group_local_key_history WHERE group_id = ? AND rowid NOT IN
		(SELECT rowid FROM group_local_key_history WHERE group_id = ? ORDER BY rowid DESC LIMIT 20)`, groupID, groupID)
	return err
}

func deleteGroupState(tx *sql.Tx, groupID string) error {
	for _, table := range []string{"group_metadata", "group_members_v2", "group_local_keys", "group_local_key_history", "group_sender_keys", "group_sender_key_history"} {
		if _, err := tx.Exec("DELETE FROM "+table+" WHERE group_id = ?", groupID); err != nil {
			return err
		}
	}
	// Receipts intentionally survive disband/exit to prevent stale command reuse.
	return nil
}

// SaveJoinedGroup persists metadata, current membership and a newly generated
// local key together; callers subscribe only after this transaction succeeds.
func SaveJoinedGroup(meta GroupMetadata, members []GroupMemberV2, localKey []byte) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR REPLACE INTO group_metadata
		(group_id, group_alias, creator_id, group_type, created_at, signature) VALUES (?, ?, ?, ?, ?, ?)`,
		meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.CreatedAt, meta.Signature); err != nil {
		return err
	}
	for _, member := range members {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO group_members_v2 (group_id, peer_id, role, joined_at) VALUES (?, ?, ?, ?)`,
			meta.GroupID, member.PeerID, member.Role, time.Now().Unix()); err != nil {
			return err
		}
	}
	if localKey != nil {
		if err := saveNewLocalGroupKey(tx, meta.GroupID, localKey); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ApplyGroupCommand checks current authorization, applies membership/key changes,
// and consumes the signed command ID in one transaction. A failed transaction is
// retryable. An exact successful duplicate is acknowledged without side effects.
func ApplyGroupCommand(groupID, commandID, senderID, action, target, localID string, timestamp int64, rotatedKey []byte, localDeliveryPayload ...string) (applied bool, err error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var priorSender, priorAction, priorTarget string
	var priorTimestamp int64
	err = tx.QueryRow(`SELECT sender_id, action, target, command_timestamp FROM group_command_receipts WHERE group_id = ? AND command_id = ?`, groupID, commandID).Scan(&priorSender, &priorAction, &priorTarget, &priorTimestamp)
	if err == nil {
		if priorSender != senderID || priorAction != action || priorTarget != target || priorTimestamp != timestamp {
			return false, fmt.Errorf("group command ID reused with different signed fields")
		}
		return false, nil
	}
	if err != sql.ErrNoRows {
		return false, err
	}
	var creator, groupType string
	if err := tx.QueryRow(`SELECT creator_id, group_type FROM group_metadata WHERE group_id = ?`, groupID).Scan(&creator, &groupType); err != nil {
		return false, err
	}
	var member, localMember bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM group_members_v2 WHERE group_id = ? AND peer_id = ?)`, groupID, senderID).Scan(&member); err != nil {
		return false, err
	}
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM group_members_v2 WHERE group_id = ? AND peer_id = ?)`, groupID, localID).Scan(&localMember); err != nil {
		return false, err
	}
	switch action {
	case "JOIN":
		if groupType != "UNSECURE" || target != senderID {
			return false, fmt.Errorf("unauthorized group join")
		}
	case "GREQ":
		if !member || !localMember || target != senderID {
			return false, fmt.Errorf("unauthorized group key request")
		}
	case "EXIT":
		if !member || target != senderID || target == creator {
			return false, fmt.Errorf("unauthorized group exit")
		}
	case "ADD", "REMOVE", "DISBAND":
		if !member || senderID != creator || (action == "REMOVE" && target == creator) {
			return false, fmt.Errorf("unauthorized group administration")
		}
		if action == "DISBAND" && target != "" && target != creator && target != groupID {
			return false, fmt.Errorf("invalid disband target")
		}
	default:
		return false, fmt.Errorf("unknown group command")
	}
	if action != "GREQ" {
		var latestForTarget, latestOverall, latestDisband int64
		if err := tx.QueryRow(`SELECT COALESCE(MAX(command_timestamp), 0) FROM group_command_receipts
			WHERE group_id = ? AND sender_id = ? AND target = ? AND action != 'GREQ'`, groupID, senderID, target).Scan(&latestForTarget); err != nil {
			return false, err
		}
		if err := tx.QueryRow(`SELECT COALESCE(MAX(command_timestamp), 0) FROM group_command_receipts
			WHERE group_id = ? AND sender_id = ? AND action != 'GREQ'`, groupID, senderID).Scan(&latestOverall); err != nil {
			return false, err
		}
		if err := tx.QueryRow(`SELECT COALESCE(MAX(command_timestamp), 0) FROM group_command_receipts
			WHERE group_id = ? AND sender_id = ? AND action = 'DISBAND'`, groupID, senderID).Scan(&latestDisband); err != nil {
			return false, err
		}
		// A disband is a group-wide tombstone. Other commands are ordered per
		// target so an older ADD for C can still arrive after a newer ADD for D.
		stale := timestamp <= latestDisband
		if action == "DISBAND" {
			stale = timestamp <= latestOverall
		} else if timestamp <= latestForTarget {
			stale = true
		}
		if stale {
			return false, fmt.Errorf("stale group command timestamp")
		}
	}
	if len(localDeliveryPayload) > 0 && localDeliveryPayload[0] != "" {
		// Snapshot the old roster in the same transaction as the membership
		// mutation so REMOVE and EXIT still reach the removed recipient.
		rows, err := tx.Query(`SELECT peer_id FROM group_members_v2 WHERE group_id = ?`, groupID)
		if err != nil {
			return false, err
		}
		recipients := make(map[string]struct{})
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return false, err
			}
			recipients[id] = struct{}{}
		}
		if err := rows.Close(); err != nil {
			return false, err
		}
		if action == "ADD" || action == "JOIN" {
			recipients[target] = struct{}{}
		}
		for recipient := range recipients {
			if recipient == localID {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO group_command_outbox
				(group_id, recipient_id, command_id, delivery_kind, command_timestamp, payload)
				VALUES (?, ?, ?, 'control', ?, ?)`, groupID, recipient, commandID, timestamp, localDeliveryPayload[0]); err != nil {
				return false, err
			}
		}
		if action == "ADD" && target != localID {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO group_command_outbox
				(group_id, recipient_id, command_id, delivery_kind, command_timestamp, payload)
				VALUES (?, ?, ?, 'invite', ?, '')`, groupID, target, commandID, timestamp); err != nil {
				return false, err
			}
		}
	}
	switch action {
	case "JOIN", "ADD":
		role := "MEMBER"
		if target == creator {
			role = "CREATOR"
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO group_members_v2 (group_id, peer_id, role, joined_at) VALUES (?, ?, ?, ?)`, groupID, target, role, time.Now().Unix()); err != nil {
			return false, err
		}
	case "REMOVE", "EXIT":
		if target == localID {
			if err := deleteGroupState(tx, groupID); err != nil {
				return false, err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM group_members_v2 WHERE group_id = ? AND peer_id = ?`, groupID, target); err != nil {
				return false, err
			}
			if groupType == "SECURE" {
				if err := saveNewLocalGroupKey(tx, groupID, rotatedKey); err != nil {
					return false, err
				}
			}
		}
	case "DISBAND":
		if err := deleteGroupState(tx, groupID); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO group_command_receipts (group_id, command_id, sender_id, action, target, command_timestamp) VALUES (?, ?, ?, ?, ?, ?)`,
		groupID, commandID, senderID, action, target, timestamp); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
