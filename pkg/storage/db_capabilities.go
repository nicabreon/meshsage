package storage

import (
	"database/sql"
	"errors"
	"fmt"
)

// SavePeerRatchetVersion records the highest Double Ratchet version a peer
// has announced over an authenticated (end-to-end encrypted) channel.
func SavePeerRatchetVersion(peerID string, version int) error {
	db := DB()
	if db == nil {
		return fmt.Errorf("database not initialized")
	}
	if peerID == "" || version < 1 || version > 255 {
		return fmt.Errorf("invalid peer capability")
	}
	_, err := db.Exec(`INSERT INTO peer_capabilities (peer_id, ratchet_version, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(peer_id) DO UPDATE SET ratchet_version = excluded.ratchet_version, updated_at = CURRENT_TIMESTAMP`,
		peerID, version)
	return err
}

// GetPeerRatchetVersion returns the announced version, or 1 when unknown.
func GetPeerRatchetVersion(peerID string) int {
	db := DB()
	if db == nil || peerID == "" {
		return 1
	}
	var v int
	err := db.QueryRow(`SELECT ratchet_version FROM peer_capabilities WHERE peer_id = ?`, peerID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) || err != nil || v < 1 {
		return 1
	}
	return v
}
