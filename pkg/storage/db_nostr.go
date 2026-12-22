package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var nostrPubPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidNostrPub reports whether s is a lower-case hex x-only secp256k1 key.
func ValidNostrPub(s string) bool { return nostrPubPattern.MatchString(s) }

// SaveContactNostrPub stores the Nostr routing key a contact announced over an
// authenticated channel (E2EE profile update or signed contact card).
func SaveContactNostrPub(peerID, nostrPub string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	nostrPub = strings.ToLower(strings.TrimSpace(nostrPub))
	if peerID == "" || !ValidNostrPub(nostrPub) {
		return fmt.Errorf("invalid peer ID or Nostr key")
	}
	_, err := DB().Exec(`INSERT INTO contact_nostr_keys (peer_id, nostr_pub, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(peer_id) DO UPDATE SET nostr_pub = excluded.nostr_pub, updated_at = CURRENT_TIMESTAMP`,
		peerID, nostrPub)
	return err
}

// GetContactNostrPub returns the stored Nostr routing key of a contact, or ""
// when none is known.
func GetContactNostrPub(peerID string) (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var pub string
	err := DB().QueryRow(`SELECT nostr_pub FROM contact_nostr_keys WHERE peer_id = ?`, peerID).Scan(&pub)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return pub, err
}
