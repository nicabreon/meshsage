package protocol

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/storage"
)

// LedgerMigrationReport contains only aggregate information safe to print in an
// operator-facing migration report.
type LedgerMigrationReport struct {
	BlockCount                 int64
	TransactionCount           int64
	RetainedTransactionCount   int64
	SuppressedTransactionCount int64
	OldTip                     string
	NewTip                     string
	OldLedgerDigest            string
	NewLedgerDigest            string
	ManifestJSON               string `json:"-"`
	LegacyExportJSON           string `json:"-"`
}

// LedgerMigrationOptions makes the legacy same-owner duplicate policy explicit.
type LedgerMigrationOptions struct {
	DeduplicateSameOwner bool
	ManifestPath         string
	LegacyExportPath     string
}

type LedgerMigrationEntry struct {
	Height         int64  `json:"height"`
	Index          int    `json:"index"`
	TxID           string `json:"tx_id"`
	Disposition    string `json:"disposition"`
	RetainedHeight int64  `json:"retained_height,omitempty"`
	RetainedIndex  int    `json:"retained_index,omitempty"`
}

// LedgerMigrationManifest records the signed migration decision and mapping.
type LedgerMigrationManifest struct {
	Version                  int                    `json:"version"`
	Policy                   string                 `json:"policy"`
	ValidatorPeerID          string                 `json:"validator_peer_id"`
	BlockCount               int64                  `json:"block_count"`
	OriginalTransactionCount int64                  `json:"original_transaction_count"`
	RetainedTransactionCount int64                  `json:"retained_transaction_count"`
	OldTip                   string                 `json:"old_tip"`
	NewTip                   string                 `json:"new_tip"`
	OldLedgerDigest          string                 `json:"old_ledger_digest"`
	NewLedgerDigest          string                 `json:"new_ledger_digest"`
	Entries                  []LedgerMigrationEntry `json:"entries"`
	Signature                string                 `json:"signature"`
}

type migrationRow struct {
	height                                                   int64
	hash, prev                                               string
	timestamp                                                int64
	validator, signature, transactionsHash, transactionsJSON string
}

// AuditLegacyLedger validates a complete legacy ledger and deterministically
// derives its v2 representation without writing to the database.
func AuditLegacyLedger(db *sql.DB, validatorKey crypto.PrivKey, authorizedValidator string, options ...LedgerMigrationOptions) (LedgerMigrationReport, error) {
	rows, err := readMigrationRows(db)
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	_, _, report, err := reconstructLegacy(rows, validatorKey, authorizedValidator, migrationOptions(options))
	return report, err
}

// MigrateLegacyLedger re-reads and verifies the full source ledger under one
// SQL transaction, then atomically replaces its ledger rows and relay alias
// projection. It does not initialize or otherwise migrate the database schema.
func MigrateLegacyLedger(db *sql.DB, validatorKey crypto.PrivKey, authorizedValidator string, options ...LedgerMigrationOptions) (LedgerMigrationReport, error) {
	if db == nil {
		return LedgerMigrationReport{}, fmt.Errorf("database is required")
	}
	tx, err := db.Begin()
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	defer tx.Rollback()
	rows, err := readMigrationRowsFrom(tx)
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	opts := migrationOptions(options)
	if opts.ManifestPath == "" || opts.LegacyExportPath == "" {
		return LedgerMigrationReport{}, fmt.Errorf("apply requires manifest and legacy export paths")
	}
	if err := ensureArtifactTargetsSafe(tx, opts); err != nil {
		return LedgerMigrationReport{}, err
	}
	blocks, projection, report, err := reconstructLegacy(rows, validatorKey, authorizedValidator, opts)
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	var stagedArtifacts, installedArtifacts []string
	committed := false
	defer func() {
		for _, path := range stagedArtifacts {
			_ = os.Remove(path)
		}
		if !committed {
			for _, path := range installedArtifacts {
				_ = os.Remove(path)
			}
		}
	}()
	columns, err := tableColumns(tx, "blockchain_blocks")
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	if _, ok := columns["transactions_hash"]; !ok {
		if _, err := tx.Exec(`ALTER TABLE blockchain_blocks ADD COLUMN transactions_hash TEXT NOT NULL DEFAULT ''`); err != nil {
			return LedgerMigrationReport{}, err
		}
	}
	for _, b := range blocks {
		body, _ := json.Marshal(b.Transactions)
		if _, err := tx.Exec(`UPDATE blockchain_blocks SET block_hash=?, prev_block_hash=?, timestamp=?, validator_peer_id=?, validator_signature=?, transactions_hash=?, transactions_json=? WHERE height=?`,
			b.BlockHash, b.Header.PrevBlockHash, b.Header.Timestamp, b.Header.ValidatorPeerID, b.Header.ValidatorSignature, b.Header.TransactionsHash, string(body), b.Header.Height); err != nil {
			return LedgerMigrationReport{}, err
		}
	}
	// Ensure the source still consists of exactly the rows reconstructed above.
	var count int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM blockchain_blocks`).Scan(&count); err != nil {
		return LedgerMigrationReport{}, err
	}
	if count != int64(len(blocks)) {
		return LedgerMigrationReport{}, fmt.Errorf("ledger changed while migration was being prepared")
	}
	if _, err := tx.Exec(`DELETE FROM alias_store WHERE alias_name NOT IN (SELECT group_alias FROM group_metadata)`); err != nil {
		return LedgerMigrationReport{}, err
	}
	for _, a := range projection {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO alias_store (alias_hash, alias_name, peer_id, pubkey_bytes, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`, a.Hash, a.Name, a.PeerID, a.PubKeyBytes); err != nil {
			return LedgerMigrationReport{}, err
		}
	}
	manifestTemp, err := stageMigrationArtifact(opts.ManifestPath, []byte(report.ManifestJSON))
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	stagedArtifacts = append(stagedArtifacts, manifestTemp)
	exportTemp, err := stageMigrationArtifact(opts.LegacyExportPath, []byte(report.LegacyExportJSON))
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	stagedArtifacts = append(stagedArtifacts, exportTemp)
	installedArtifacts, err = installStagedArtifacts(stagedArtifacts, []string{opts.ManifestPath, opts.LegacyExportPath})
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	if err := tx.Commit(); err != nil {
		return LedgerMigrationReport{}, err
	}
	committed = true
	return report, nil
}

type migrationQuerier interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

func readMigrationRows(db *sql.DB) ([]migrationRow, error) {
	if db == nil {
		return nil, fmt.Errorf("database is required")
	}
	return readMigrationRowsFrom(db)
}

func readMigrationRowsFrom(q migrationQuerier) ([]migrationRow, error) {
	cols, err := tableColumns(q, "blockchain_blocks")
	if err != nil {
		return nil, err
	}
	for _, required := range []string{"height", "block_hash", "prev_block_hash", "timestamp", "validator_peer_id", "validator_signature", "transactions_json"} {
		if _, ok := cols[required]; !ok {
			return nil, fmt.Errorf("blockchain_blocks is missing required column %s", required)
		}
	}
	transactionHashColumn := "''"
	if cols["transactions_hash"] {
		transactionHashColumn = "transactions_hash"
	}
	rows, err := q.Query(`SELECT height, block_hash, prev_block_hash, timestamp, validator_peer_id, validator_signature, ` + transactionHashColumn + `, transactions_json FROM blockchain_blocks ORDER BY height`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []migrationRow
	for rows.Next() {
		var r migrationRow
		if err := rows.Scan(&r.height, &r.hash, &r.prev, &r.timestamp, &r.validator, &r.signature, &r.transactionsHash, &r.transactionsJSON); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func tableColumns(q migrationQuerier, table string) (map[string]bool, error) {
	rows, err := q.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// migrationOptions folds variadic options left to right: a later option
// overrides fields it sets (non-empty strings, true booleans) so every
// element contributes instead of only the first being honored.
func migrationOptions(options []LedgerMigrationOptions) LedgerMigrationOptions {
	var merged LedgerMigrationOptions
	for _, opts := range options {
		if opts.DeduplicateSameOwner {
			merged.DeduplicateSameOwner = true
		}
		if opts.ManifestPath != "" {
			merged.ManifestPath = opts.ManifestPath
		}
		if opts.LegacyExportPath != "" {
			merged.LegacyExportPath = opts.LegacyExportPath
		}
	}
	return merged
}

func reconstructLegacy(rows []migrationRow, key crypto.PrivKey, authorized string, opts LedgerMigrationOptions) ([]Block, []storage.LedgerAlias, LedgerMigrationReport, error) {
	var empty LedgerMigrationReport
	if key == nil {
		return nil, nil, empty, fmt.Errorf("validator key is required")
	}
	pub := key.GetPublic()
	peerID, err := peer.IDFromPublicKey(pub)
	if err != nil {
		return nil, nil, empty, err
	}
	if authorized == "" || authorized != peerID.String() {
		return nil, nil, empty, fmt.Errorf("validator identity does not match authorized validator")
	}
	if !IsAuthorizedValidator(authorized) {
		return nil, nil, empty, fmt.Errorf("validator identity is not in the configured authorized-validator set")
	}
	if len(rows) == 0 {
		return nil, nil, empty, fmt.Errorf("legacy ledger is empty")
	}
	type validatedBlock struct {
		row          migrationRow
		transactions []Transaction
	}
	validated := make([]validatedBlock, 0, len(rows))
	seenTx := make(map[string]bool)
	legacyAliases := make(map[string]Transaction)
	oldPrevHash := ""
	oldDig := sha256.New()
	for i, row := range rows {
		if row.height != int64(i) {
			return nil, nil, empty, fmt.Errorf("ledger heights are not contiguous at row %d", i)
		}
		if row.validator != authorized {
			return nil, nil, empty, fmt.Errorf("legacy block %d was signed by a different validator", row.height)
		}
		if row.transactionsHash != "" {
			return nil, nil, empty, fmt.Errorf("block %d already has a v2 transaction commitment", row.height)
		}
		if row.prev != oldPrevHash {
			return nil, nil, empty, fmt.Errorf("legacy block %d has invalid previous hash", row.height)
		}
		legacyHeader := fmt.Sprintf("%d:%s:%d:%s", row.height, row.prev, row.timestamp, row.validator)
		sig, err := base64.StdEncoding.DecodeString(row.signature)
		if err != nil {
			return nil, nil, empty, fmt.Errorf("legacy block %d has invalid signature encoding", row.height)
		}
		ok, err := pub.Verify([]byte(legacyHeader), sig)
		if err != nil || !ok {
			return nil, nil, empty, fmt.Errorf("legacy block %d has invalid validator signature", row.height)
		}
		wantOld := fmt.Sprintf("%x", sha256.Sum256([]byte(legacyHeader+":"+row.signature)))
		if row.hash != wantOld {
			return nil, nil, empty, fmt.Errorf("legacy block %d has invalid hash", row.height)
		}
		if strings.TrimSpace(row.transactionsJSON) == "" || strings.TrimSpace(row.transactionsJSON) == "null" {
			return nil, nil, empty, fmt.Errorf("legacy block %d has missing full block body", row.height)
		}
		if err := rejectDuplicateJSONKeys([]byte(row.transactionsJSON)); err != nil {
			return nil, nil, empty, fmt.Errorf("legacy block %d body: %w", row.height, err)
		}
		var txs []Transaction
		dec := json.NewDecoder(strings.NewReader(row.transactionsJSON))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&txs); err != nil {
			return nil, nil, empty, fmt.Errorf("legacy block %d has invalid transaction body: %w", row.height, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, nil, empty, fmt.Errorf("legacy block %d body has trailing JSON", row.height)
		}
		if txs == nil {
			return nil, nil, empty, fmt.Errorf("legacy block %d has missing full block body", row.height)
		}
		blockAliasSeen := make(map[string]bool)
		for txIndex, item := range txs {
			if item.PoWDifficulty < 16 {
				return nil, nil, empty, fmt.Errorf("legacy block %d transaction %d is below production PoW difficulty", row.height, txIndex)
			}
			if seenTx[item.TxID] {
				return nil, nil, empty, fmt.Errorf("legacy block %d transaction %d repeats transaction ID", row.height, txIndex)
			}
			seenTx[item.TxID] = true
			if err := verifyTransactionEvidence(&item); err != nil {
				return nil, nil, empty, fmt.Errorf("legacy block %d transaction %d failed owner evidence validation: %w", row.height, txIndex, err)
			}
			coordinate := GetAliasCoordinate(item.Alias)
			if blockAliasSeen[coordinate] {
				return nil, nil, empty, fmt.Errorf("legacy block %d has duplicate alias transaction at index %d", row.height, txIndex)
			}
			blockAliasSeen[coordinate] = true
			if prior, exists := legacyAliases[coordinate]; exists {
				pubBytes, _ := base64.StdEncoding.DecodeString(item.PubKeyBytesB64)
				priorBytes, _ := base64.StdEncoding.DecodeString(prior.PubKeyBytesB64)
				if !opts.DeduplicateSameOwner || prior.OwnerPeerID != item.OwnerPeerID || string(priorBytes) != string(pubBytes) {
					return nil, nil, empty, fmt.Errorf("legacy block %d transaction %d conflicts with prior alias registration", row.height, txIndex)
				}
			} else {
				legacyAliases[coordinate] = item
			}
		}
		validated = append(validated, validatedBlock{row: row, transactions: txs})
		oldDig.Write([]byte(fmt.Sprintf("%d:%s:%s:%s:%d:%s:%s:%s\n", row.height, row.hash, row.prev, row.validator, row.timestamp, row.signature, row.transactionsHash, row.transactionsJSON)))
		oldPrevHash = row.hash
	}
	// Only after every original header and transaction has passed validation do
	// we produce any replacement signatures.
	confirmed := make(map[string]AliasRecord)
	retainedLocations := make(map[string]LedgerMigrationEntry)
	blocks := make([]Block, 0, len(rows))
	projection := make([]storage.LedgerAlias, 0)
	manifestEntries := make([]LedgerMigrationEntry, 0)
	var txCount int64
	newPrevHash := ""
	newDig := sha256.New()
	for _, source := range validated {
		row, txs := source.row, source.transactions
		filtered := make([]Transaction, 0, len(txs))
		for txIndex, item := range txs {
			coordinate := GetAliasCoordinate(item.Alias)
			entry := LedgerMigrationEntry{Height: row.height, Index: txIndex, TxID: item.TxID}
			if prior, exists := retainedLocations[coordinate]; exists {
				entry.Disposition, entry.RetainedHeight, entry.RetainedIndex = "suppressed_same_owner_repeat", prior.Height, prior.Index
				manifestEntries = append(manifestEntries, entry)
				continue
			}
			entry.Disposition = "retained"
			entry.RetainedHeight, entry.RetainedIndex = row.height, len(filtered)
			retainedLocations[coordinate] = entry
			manifestEntries = append(manifestEntries, entry)
			filtered = append(filtered, item)
		}
		block := Block{Header: BlockHeader{Height: row.height, PrevBlockHash: newPrevHash, Timestamp: row.timestamp, ValidatorPeerID: row.validator}, Transactions: filtered}
		block.Header.TransactionsHash = CalculateTransactionsHash(block.Transactions)
		newSig, err := key.Sign(blockHeaderSigningData(&block.Header))
		if err != nil {
			return nil, nil, empty, err
		}
		block.Header.ValidatorSignature = base64.StdEncoding.EncodeToString(newSig)
		block.BlockHash = CalculateBlockHash(&block.Header)
		if err := verifyBlockInternal(&block, row.height, newPrevHash, confirmed); err != nil {
			return nil, nil, empty, fmt.Errorf("reconstructed block %d failed verification: %w", row.height, err)
		}
		aliases, records, err := blockAliasProjection(&block)
		if err != nil {
			return nil, nil, empty, err
		}
		projection = append(projection, aliases...)
		for h, rec := range records {
			confirmed[h] = rec
		}
		newDig.Write([]byte(fmt.Sprintf("%d:%s:%s:%s:%d:%s:%s\n", block.Header.Height, block.BlockHash, block.Header.PrevBlockHash, block.Header.ValidatorPeerID, block.Header.Timestamp, block.Header.ValidatorSignature, block.Header.TransactionsHash)))
		blocks = append(blocks, block)
		txCount += int64(len(txs))
		newPrevHash = block.BlockHash
	}
	// Ensure v2 chain validates under independent reconstructed state.
	confirmedV2 := make(map[string]AliasRecord)
	for _, block := range blocks {
		if err := verifyBlockInternal(&block, block.Header.Height, func() string {
			if block.Header.Height == 0 {
				return ""
			}
			return blocks[block.Header.Height-1].BlockHash
		}(), confirmedV2); err != nil {
			return nil, nil, empty, err
		}
		_, records, _ := blockAliasProjection(&block)
		for h, rec := range records {
			confirmedV2[h] = rec
		}
	}
	retainedCount := int64(len(retainedLocations))
	policy := "strict"
	if opts.DeduplicateSameOwner {
		policy = "deduplicate_same_owner_repeats"
	}
	report := LedgerMigrationReport{BlockCount: int64(len(blocks)), TransactionCount: txCount, RetainedTransactionCount: retainedCount, SuppressedTransactionCount: txCount - retainedCount, OldTip: rows[len(rows)-1].hash, NewTip: blocks[len(blocks)-1].BlockHash, OldLedgerDigest: fmt.Sprintf("%x", oldDig.Sum(nil)), NewLedgerDigest: fmt.Sprintf("%x", newDig.Sum(nil))}
	manifest := LedgerMigrationManifest{Version: 1, Policy: policy, ValidatorPeerID: authorized, BlockCount: report.BlockCount, OriginalTransactionCount: report.TransactionCount, RetainedTransactionCount: report.RetainedTransactionCount, OldTip: report.OldTip, NewTip: report.NewTip, OldLedgerDigest: report.OldLedgerDigest, NewLedgerDigest: report.NewLedgerDigest, Entries: manifestEntries}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, nil, empty, err
	}
	manifestSig, err := key.Sign(append([]byte("meshsage:ledger-migration:v1:"), manifestBytes...))
	if err != nil {
		return nil, nil, empty, err
	}
	manifest.Signature = base64.StdEncoding.EncodeToString(manifestSig)
	manifestBytes, err = json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, nil, empty, err
	}
	report.ManifestJSON = string(manifestBytes)
	legacyRows := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		legacyRows = append(legacyRows, map[string]any{"height": row.height, "block_hash": row.hash, "prev_block_hash": row.prev, "timestamp": row.timestamp, "validator_peer_id": row.validator, "validator_signature": row.signature, "transactions_hash": row.transactionsHash, "transactions_json": row.transactionsJSON})
	}
	exportBytes, err := json.MarshalIndent(legacyRows, "", "  ")
	if err != nil {
		return nil, nil, empty, err
	}
	report.LegacyExportJSON = string(exportBytes)
	return blocks, projection, report, nil
}

func stageMigrationArtifact(path string, data []byte) (string, error) {
	if path == "" {
		return "", fmt.Errorf("migration artifact path is required")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".ledger-migration-*tmp")
	if err != nil {
		return "", err
	}
	tmp := file.Name()
	if err := file.Chmod(0600); err != nil {
		file.Close()
		os.Remove(tmp)
		return "", err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := file.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func installStagedArtifacts(temps, paths []string) ([]string, error) {
	if len(temps) != len(paths) {
		return nil, fmt.Errorf("artifact stage/path count mismatch")
	}
	installed := make([]string, 0, len(paths))
	for i, path := range paths {
		if err := os.Link(temps[i], path); err != nil {
			for _, installedPath := range installed {
				_ = os.Remove(installedPath)
			}
			return nil, err
		}
		installed = append(installed, path)
	}
	return installed, nil
}

func ensureArtifactTargetsSafe(q migrationQuerier, opts LedgerMigrationOptions) error {
	rows, err := q.Query(`PRAGMA database_list`)
	if err != nil {
		return err
	}
	var databasePath string
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			rows.Close()
			return err
		}
		if name == "main" {
			databasePath = file
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if databasePath == "" {
		databasePath = ":memory:"
	}
	canonical := func(path string) (string, error) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			return resolved, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			return "", err
		}
		return filepath.Join(parent, filepath.Base(abs)), nil
	}
	dbPath := databasePath
	if databasePath != ":memory:" {
		dbPath, err = canonical(databasePath)
		if err != nil {
			return err
		}
	}
	manifest, err := canonical(opts.ManifestPath)
	if err != nil {
		return err
	}
	export, err := canonical(opts.LegacyExportPath)
	if err != nil {
		return err
	}
	if manifest == export || (dbPath != ":memory:" && (manifest == dbPath || export == dbPath || manifest == dbPath+"-wal" || manifest == dbPath+"-shm" || export == dbPath+"-wal" || export == dbPath+"-shm")) {
		return fmt.Errorf("database, manifest, and legacy export paths must be distinct")
	}
	for _, path := range []string{manifest, export} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing migration artifact")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// rejectDuplicateJSONKeys recursively rejects duplicate object keys before
// unmarshalling, since encoding/json otherwise accepts the last occurrence.
func rejectDuplicateJSONKeys(data []byte) error {
	d := json.NewDecoder(strings.NewReader(string(data)))
	var value func() error
	value = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok {
					return fmt.Errorf("invalid object key")
				}
				if seen[key] {
					return fmt.Errorf("duplicate JSON field %q", key)
				}
				seen[key] = true
				if err := value(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case '[':
			for d.More() {
				if err := value(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}
