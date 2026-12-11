package storage

import (
	"fmt"
)

// CleanupProcessedTables deletes deduplication rows older than maxAgeDays so
// processed_envelopes and processed_mailbox_messages cannot grow without limit
// on long-running nodes. A table without the expected timestamp column is
// skipped. maxAgeDays <= 0 is a no-op.
//
// pending_received_envelopes is deliberately NOT pruned: its rows are the only
// way to complete a redelivered envelope once the ratchet has advanced past
// that message's key (the key is consumed on the first delivery attempt, and
// the ciphertext is then unrecoverable via the ratchet, skipped-key, and X3DH
// paths). Pruning it after maxAgeDays silently dropped such messages.
func CleanupProcessedTables(maxAgeDays int) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if maxAgeDays <= 0 {
		return nil
	}
	tables := []struct{ name, column string }{
		{"processed_envelopes", "created_at"},
		{"processed_mailbox_messages", "processed_at"},
	}
	cutoff := fmt.Sprintf("-%d days", maxAgeDays)
	for _, t := range tables {
		hasColumn, err := tableHasColumn(t.name, t.column)
		if err != nil {
			return fmt.Errorf("cleanup %s: %w", t.name, err)
		}
		if !hasColumn {
			continue
		}
		if _, err := DB().Exec(
			"DELETE FROM "+t.name+" WHERE "+t.column+" < datetime('now', ?)", cutoff,
		); err != nil {
			return fmt.Errorf("cleanup %s: %w", t.name, err)
		}
	}
	return nil
}

// tableHasColumn reports whether the given table currently has the given
// column (internal table names, so identifier interpolation is safe).
func tableHasColumn(table, column string) (bool, error) {
	rows, err := DB().Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dfltValue any
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}
