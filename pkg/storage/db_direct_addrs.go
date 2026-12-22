package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ContactDirectAddrs is what we know about reaching a contact directly.
// Addresses are encrypted at rest: they reveal the contact's networks.
type ContactDirectAddrs struct {
	PeerID      string
	Addrs       []string
	AnnouncedAt int64 // sender timestamp (ns) of the announcement
	LastOKAddr  string
	LastOKAt    int64 // unix seconds
}

// SaveContactDirectAddrs stores addresses a contact announced over E2EE.
// An announcement older than the stored one is ignored (delayed mailbox
// delivery must not replace fresher addresses). Returns whether it applied.
func SaveContactDirectAddrs(peerID string, addrs []string, announcedAt int64) (bool, error) {
	db := DB()
	if db == nil {
		return false, fmt.Errorf("database not initialized")
	}
	raw, err := json.Marshal(addrs)
	if err != nil {
		return false, err
	}
	enc, err := EncryptColumn(string(raw))
	if err != nil {
		return false, err
	}
	res, err := db.Exec(`INSERT INTO contact_direct_addrs (peer_id, addrs, announced_at) VALUES (?, ?, ?)
		ON CONFLICT(peer_id) DO UPDATE SET addrs = excluded.addrs, announced_at = excluded.announced_at
		WHERE excluded.announced_at >= contact_direct_addrs.announced_at`, peerID, enc, announcedAt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MarkContactDirectOK records the address a direct connection succeeded on.
func MarkContactDirectOK(peerID, addr string) error {
	db := DB()
	if db == nil {
		return fmt.Errorf("database not initialized")
	}
	enc, err := EncryptColumn(addr)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO contact_direct_addrs (peer_id, last_ok_addr, last_ok_at) VALUES (?, ?, ?)
		ON CONFLICT(peer_id) DO UPDATE SET last_ok_addr = excluded.last_ok_addr, last_ok_at = excluded.last_ok_at`,
		peerID, enc, time.Now().Unix())
	return err
}

// GetContactDirectAddrs returns the stored entry, or ok=false when unknown.
func GetContactDirectAddrs(peerID string) (ContactDirectAddrs, bool, error) {
	db := DB()
	if db == nil {
		return ContactDirectAddrs{}, false, fmt.Errorf("database not initialized")
	}
	row := db.QueryRow(`SELECT peer_id, addrs, announced_at, last_ok_addr, last_ok_at FROM contact_direct_addrs WHERE peer_id = ?`, peerID)
	c, err := scanContactDirectAddrs(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ContactDirectAddrs{}, false, nil
	}
	return c, err == nil, err
}

// ListContactDirectAddrs returns contacts with known addresses, most
// recently reachable first.
func ListContactDirectAddrs(limit int) ([]ContactDirectAddrs, error) {
	db := DB()
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	rows, err := db.Query(`SELECT peer_id, addrs, announced_at, last_ok_addr, last_ok_at FROM contact_direct_addrs
		ORDER BY last_ok_at DESC, announced_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ContactDirectAddrs
	for rows.Next() {
		c, err := scanContactDirectAddrs(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanContactDirectAddrs(scan func(...any) error) (ContactDirectAddrs, error) {
	var c ContactDirectAddrs
	var addrsEnc, okEnc string
	if err := scan(&c.PeerID, &addrsEnc, &c.AnnouncedAt, &okEnc, &c.LastOKAt); err != nil {
		return c, err
	}
	if addrsEnc != "" {
		raw, err := DecryptColumn(addrsEnc)
		if err != nil {
			return c, err
		}
		if err := json.Unmarshal([]byte(raw), &c.Addrs); err != nil {
			return c, err
		}
	}
	if okEnc != "" {
		ok, err := DecryptColumn(okEnc)
		if err != nil {
			return c, err
		}
		c.LastOKAddr = ok
	}
	return c, nil
}
