// migrate-ledger audits or upgrades an authenticated legacy blockchain copy.
// It deliberately does not call storage.InitDatabase, which performs unrelated
// startup migrations and writes to the database.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/protocol"
	_ "modernc.org/sqlite"
)

func main() {
	dbPath := flag.String("db", "", "Path to an existing staged/copied SQLite database")
	identityPath := flag.String("identity", "", "Path to the authorized validator's libp2p private key")
	validator := flag.String("validator", "", "Expected authorized validator peer ID")
	apply := flag.Bool("apply", false, "Apply migration to the specified staged database; default is read-only audit")
	dedup := flag.Bool("deduplicate-same-owner", false, "Explicitly suppress later legacy registrations for the same alias and identical owner public key")
	manifestPath := flag.String("manifest", "", "Output path for the validator-signed migration manifest (required with -apply)")
	legacyExportPath := flag.String("legacy-export", "", "Output path for the original ledger export (required with -apply)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: migrate-ledger -db COPIED_DB -identity VALIDATOR_KEY -validator PEER_ID [-deduplicate-same-owner] [-apply -manifest PATH -legacy-export PATH]\n\n")
		fmt.Fprintln(flag.CommandLine.Output(), "Default mode opens the database read-only and reports whether a complete, authenticated legacy ledger can be reconstructed.")
		fmt.Fprintln(flag.CommandLine.Output(), "-apply atomically rewrites every ledger row and relay alias projection in the specified database. Run it only on a staged copy; retain the original and a separate rollback copy.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *dbPath == "" || *identityPath == "" || *validator == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*dbPath, *identityPath, *validator, *apply, *dedup, *manifestPath, *legacyExportPath); err != nil {
		fmt.Fprintln(os.Stderr, "migrate-ledger:", err)
		os.Exit(1)
	}
}

func run(dbPath, identityPath, authorized string, apply, deduplicate bool, manifestPath, legacyExportPath string) error {
	if _, err := peer.Decode(authorized); err != nil {
		return fmt.Errorf("invalid validator peer ID")
	}
	keyBytes, err := os.ReadFile(identityPath)
	if err != nil {
		return fmt.Errorf("could not read validator identity file: %w", err)
	}
	key, err := crypto.UnmarshalPrivateKey(keyBytes)
	for i := range keyBytes {
		keyBytes[i] = 0
	}
	if err != nil {
		return fmt.Errorf("could not decode validator identity file")
	}
	derivedID, err := peer.IDFromPrivateKey(key)
	if err != nil || derivedID.String() != authorized {
		return fmt.Errorf("validator identity does not match requested peer ID")
	}
	if !protocol.IsAuthorizedValidator(authorized) {
		return fmt.Errorf("validator peer ID is not in the configured authorized-validator set")
	}
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		return fmt.Errorf("database path must name an existing file: %w", err)
	}
	dbCanonical, err := canonicalPath(abs)
	if err != nil {
		return err
	}
	identityCanonical, err := canonicalPath(identityPath)
	if err != nil {
		return err
	}
	if dbCanonical == identityCanonical {
		return fmt.Errorf("database path and validator identity path must be distinct")
	}
	if apply {
		if manifestPath == "" || legacyExportPath == "" {
			return fmt.Errorf("-apply requires -manifest and -legacy-export paths")
		}
		manifestAbs, err := canonicalPath(manifestPath)
		if err != nil {
			return err
		}
		exportAbs, err := canonicalPath(legacyExportPath)
		if err != nil {
			return err
		}
		if manifestAbs == dbCanonical || exportAbs == dbCanonical || manifestAbs == identityCanonical || exportAbs == identityCanonical || manifestAbs == exportAbs || manifestAbs == dbCanonical+"-wal" || manifestAbs == dbCanonical+"-shm" || exportAbs == dbCanonical+"-wal" || exportAbs == dbCanonical+"-shm" {
			return fmt.Errorf("database, manifest, and legacy export paths must be distinct")
		}
		for _, output := range []string{manifestAbs, exportAbs} {
			if _, err := os.Lstat(output); err == nil {
				return fmt.Errorf("refusing to overwrite existing migration artifact %s", output)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	dsn := abs
	if !apply {
		dsn = (&url.URL{Scheme: "file", Path: abs}).String() + "?mode=ro"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		return err
	}
	var report protocol.LedgerMigrationReport
	opts := protocol.LedgerMigrationOptions{DeduplicateSameOwner: deduplicate, ManifestPath: manifestPath, LegacyExportPath: legacyExportPath}
	if apply {
		report, err = protocol.MigrateLegacyLedger(db, key, authorized, opts)
	} else {
		report, err = protocol.AuditLegacyLedger(db, key, authorized, opts)
	}
	if err != nil {
		return err
	}
	result := struct {
		Mode                       string `json:"mode"`
		BlockCount                 int64  `json:"block_count"`
		TransactionCount           int64  `json:"transaction_count"`
		RetainedTransactionCount   int64  `json:"retained_transaction_count"`
		SuppressedTransactionCount int64  `json:"suppressed_transaction_count"`
		OldTip                     string `json:"old_tip"`
		NewTip                     string `json:"new_tip"`
		OldLedgerDigest            string `json:"old_ledger_digest"`
		NewLedgerDigest            string `json:"new_ledger_digest"`
	}{Mode: "audit", BlockCount: report.BlockCount, TransactionCount: report.TransactionCount, RetainedTransactionCount: report.RetainedTransactionCount, SuppressedTransactionCount: report.SuppressedTransactionCount, OldTip: report.OldTip, NewTip: report.NewTip, OldLedgerDigest: report.OldLedgerDigest, NewLedgerDigest: report.NewLedgerDigest}
	if apply {
		result.Mode = "applied"
	}
	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func canonicalPath(path string) (string, error) {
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
