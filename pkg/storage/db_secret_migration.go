package storage

import (
	"fmt"
	"strings"
)

// MigrateSecretColumns encrypts legacy group keys, skipped-message keys, active
// session ratchet material, and private prekeys without changing row identities,
// history ordering, or already encrypted values. It is safe to repeat after
// setting the node's stable database encryption key.
func MigrateSecretColumns() error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if len(DBEncryptionKey) != 32 {
		return fmt.Errorf("database encryption key not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, target := range []struct{ table, column string }{
		{"group_local_keys", "sender_key"},
		{"group_local_key_history", "sender_key"},
		{"group_sender_keys", "sender_key"},
		{"group_sender_key_history", "sender_key"},
		{"skipped_keys_v2", "msg_key"},
		{"skipped_keys_epochs", "msg_key"},
		{"sessions", "root_key"},
		{"sessions", "send_chain_key"},
		{"sessions", "recv_chain_key"},
		{"sessions", "local_ratchet_privkey"},
		{"session_epochs", "root_key"},
		{"session_epochs", "send_chain_key"},
		{"session_epochs", "recv_chain_key"},
		{"session_epochs", "local_ratchet_privkey"},
		{"prekeys", "private_key"},
	} {
		rows, err := tx.Query("SELECT rowid, " + target.column + " FROM " + target.table + " WHERE " + target.column + " IS NOT NULL")
		if err != nil {
			return err
		}
		type update struct {
			rowID int64
			value string
		}
		var updates []update
		for rows.Next() {
			var entry update
			if err := rows.Scan(&entry.rowID, &entry.value); err != nil {
				rows.Close()
				return err
			}
			if entry.value == "" || strings.HasPrefix(entry.value, "enc:") {
				continue
			}
			entry.value, err = EncryptColumn(entry.value)
			if err != nil {
				rows.Close()
				return err
			}
			updates = append(updates, entry)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, entry := range updates {
			if _, err := tx.Exec("UPDATE "+target.table+" SET "+target.column+" = ? WHERE rowid = ?", entry.value, entry.rowID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
