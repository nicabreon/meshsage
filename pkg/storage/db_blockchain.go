package storage

import (
	"database/sql"
	"fmt"
)

// LedgerAlias is the confirmed alias projection persisted with a full block.
type LedgerAlias struct {
	Hash, Name, PeerID string
	PubKeyBytes        []byte
}

func saveLedgerAliases(tx *sql.Tx, aliases []LedgerAlias) error {
	for _, alias := range aliases {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO alias_store
			(alias_hash, alias_name, peer_id, pubkey_bytes, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`,
			alias.Hash, alias.Name, alias.PeerID, alias.PubKeyBytes); err != nil {
			return err
		}
	}
	return nil
}

// SaveCommittedBlockAndAliases commits a full block and its projection atomically.
func SaveCommittedBlockAndAliases(height int64, hash, prevHash string, ts int64, validator, signature, transactionsHash, txsJSON string, aliases []LedgerAlias) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO blockchain_blocks
		(height, block_hash, prev_block_hash, timestamp, validator_peer_id, validator_signature, transactions_hash, transactions_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		height, hash, prevHash, ts, validator, signature, transactionsHash, txsJSON); err != nil {
		return err
	}
	if err := saveLedgerAliases(tx, aliases); err != nil {
		return err
	}
	return tx.Commit()
}

// ReplaceLedgerAliases updates a fully verified replay projection in one transaction.
func ReplaceLedgerAliases(aliases []LedgerAlias) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM alias_store WHERE alias_name NOT IN (SELECT group_alias FROM group_metadata)`); err != nil {
		return err
	}
	if err := saveLedgerAliases(tx, aliases); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveBlock persists a block to the blockchain_blocks table.
func SaveBlock(height int64, hash, prevHash string, ts int64, validator, signature, txsJSON string) error {
	return SaveCommittedBlock(height, hash, prevHash, ts, validator, signature, "", txsJSON)
}

// SaveCommittedBlock persists the signed transaction commitment, including for
// header-only clients whose transactions_json is "null".
func SaveCommittedBlock(height int64, hash, prevHash string, ts int64, validator, signature, transactionsHash, txsJSON string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`INSERT OR REPLACE INTO blockchain_blocks 
		(height, block_hash, prev_block_hash, timestamp, validator_peer_id, validator_signature, transactions_hash, transactions_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		height, hash, prevHash, ts, validator, signature, transactionsHash, txsJSON)
	return err
}

// GetBlock retrieves a single block by its height.
func GetBlock(height int64) (hash, prevHash string, ts int64, validator, signature, txsJSON string, err error) {
	hash, prevHash, ts, validator, signature, _, txsJSON, err = GetCommittedBlock(height)
	return
}

// GetCommittedBlock retrieves the commitment stored with the original header.
// Empty commitments identify legacy rows; they must never be inferred from the body.
func GetCommittedBlock(height int64) (hash, prevHash string, ts int64, validator, signature, transactionsHash, txsJSON string, err error) {
	if DB() == nil {
		err = fmt.Errorf("database not initialized")
		return
	}
	row := DB().QueryRow(`SELECT block_hash, prev_block_hash, timestamp, validator_peer_id, validator_signature, transactions_hash, transactions_json
		FROM blockchain_blocks WHERE height = ?`, height)
	err = row.Scan(&hash, &prevHash, &ts, &validator, &signature, &transactionsHash, &txsJSON)
	return
}

// GetLatestBlockHeight returns the highest block height in the blockchain ledger.
// Returns -1 if no blocks exist yet.
func GetLatestBlockHeight() (int64, error) {
	if DB() == nil {
		return -1, fmt.Errorf("database not initialized")
	}
	var height int64
	err := DB().QueryRow(`SELECT COALESCE(MAX(height), -1) FROM blockchain_blocks`).Scan(&height)
	if err != nil {
		if err == sql.ErrNoRows {
			return -1, nil
		}
		return -1, err
	}
	return height, nil
}

// GetLatestBlockHash returns the hash of the latest block, or empty string if no blocks exist.
func GetLatestBlockHash() (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var hash string
	err := DB().QueryRow(`SELECT block_hash FROM blockchain_blocks ORDER BY height DESC LIMIT 1`).Scan(&hash)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", nil
		}
		return "", err
	}
	return hash, nil
}

// DeleteBlocksFromHeight deletes all blocks starting from the specified height (used during reorgs).
func DeleteBlocksFromHeight(height int64) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`DELETE FROM blockchain_blocks WHERE height >= ?`, height)
	return err
}

// GetAliasRegistrationHeight searches the ledger blocks transactions JSON to find the height where the alias was registered.
// Returns -1 and an error if not found.
func GetAliasRegistrationHeight(alias string) (int64, error) {
	if DB() == nil {
		return -1, fmt.Errorf("database not initialized")
	}
	var height int64
	queryParam := "%\"alias\":\"" + alias + "\"%"
	err := DB().QueryRow(`SELECT height FROM blockchain_blocks WHERE transactions_json LIKE ? LIMIT 1`, queryParam).Scan(&height)
	if err != nil {
		return -1, err
	}
	return height, nil
}
