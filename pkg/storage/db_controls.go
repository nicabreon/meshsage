package storage

import "fmt"

// ResetSessionForEnvelope applies an authenticated reset and records its
// receipt atomically, so a failed receipt cannot reset a later session on retry.
func ResetSessionForEnvelope(peerID, envelopeHash string) error {
	if DB() == nil || peerID == "" || envelopeHash == "" {
		return fmt.Errorf("database, peer ID and envelope hash are required")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var processed bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM processed_envelopes WHERE env_hash = ?)`, envelopeHash).Scan(&processed); err != nil {
		return err
	}
	if processed {
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO processed_envelopes (env_hash) VALUES (?)`, envelopeHash); err != nil {
		return err
	}
	if err := deleteAllSessionState(tx, peerID); err != nil {
		return err
	}
	return tx.Commit()
}
