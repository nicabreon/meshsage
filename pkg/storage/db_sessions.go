package storage

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const maxArchivedSessions = 3

// SaveSession is the compatibility API. Preserve active epoch metadata when
// older callers update ratchet state through this function.
func SaveSession(peerID, remoteIdentityKey, rootKey, sendChainKey, recvChainKey, remoteRatchetPub, localRatchetPriv, localRatchetPub string, n, m, pn, outboundMsgsSinceRatchet uint32) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	s := StoredSession{PeerID: peerID, RemoteIdentityKey: remoteIdentityKey, RootKey: rootKey, SendChainKey: sendChainKey, RecvChainKey: recvChainKey, RemoteRatchetPub: remoteRatchetPub, LocalRatchetPriv: localRatchetPriv, LocalRatchetPub: localRatchetPub, N: n, M: m, PN: pn, OutboundMsgsSinceRatchet: outboundMsgsSinceRatchet}
	old, err := loadSessionState(DB(), peerID)
	if err == nil {
		s.EpochID, s.InitiatorID, s.HandshakeTime, s.Version = old.EpochID, old.InitiatorID, old.HandshakeTime, old.Version
	} else if err != sql.ErrNoRows {
		return err
	}
	return saveSession(DB(), s)
}

type sqlExecutor interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
}

func encryptSession(s StoredSession) (root, send, recv, local string, err error) {
	if root, err = EncryptColumn(s.RootKey); err != nil {
		return
	}
	if send, err = EncryptColumn(s.SendChainKey); err != nil {
		return
	}
	if recv, err = EncryptColumn(s.RecvChainKey); err != nil {
		return
	}
	local, err = EncryptColumn(s.LocalRatchetPriv)
	return
}

func saveSession(executor sqlExecutor, s StoredSession) error {
	return writeSession(executor, "sessions", s)
}

func writeSession(executor sqlExecutor, table string, s StoredSession) error {
	root, send, recv, local, err := encryptSession(s)
	if err != nil {
		return err
	}
	query := `INSERT OR REPLACE INTO ` + table + `
		(peer_id, epoch_id, initiator_id, handshake_time, remote_identity_key, root_key, send_chain_key, recv_chain_key, remote_ratchet_pubkey, local_ratchet_privkey, local_ratchet_pubkey, n, m, pn, outbound_msgs_since_ratchet, ratchet_version, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`
	version := s.Version
	if version < 1 {
		version = 1
	}
	_, err = executor.Exec(query, s.PeerID, s.EpochID, s.InitiatorID, s.HandshakeTime, s.RemoteIdentityKey, root, send, recv, s.RemoteRatchetPub, local, s.LocalRatchetPub, s.N, s.M, s.PN, s.OutboundMsgsSinceRatchet, version)
	return err
}

func SaveSessionState(s StoredSession) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if s.PeerID == "" {
		return fmt.Errorf("peer ID required")
	}
	return saveSession(DB(), s)
}

func SaveNewSession(s StoredSession) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if s.PeerID == "" {
		return fmt.Errorf("peer ID required")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveNewSession(tx, s); err != nil {
		return err
	}
	return tx.Commit()
}

func saveNewSession(executor sqlExecutor, s StoredSession) error {
	if _, err := loadSessionStateFrom(executor, s.PeerID); err == nil {
		if err := ensureIncomingEpochUnused(executor, s.PeerID, s.EpochID); err != nil {
			return err
		}
		if err := archiveActiveSession(executor, s.PeerID); err != nil {
			return err
		}
	} else if err != sql.ErrNoRows {
		return err
	}
	if err := ensureIncomingEpochUnused(executor, s.PeerID, s.EpochID); err != nil {
		return err
	}
	return saveSession(executor, s)
}

func saveSessionByEpoch(executor sqlExecutor, s StoredSession) error {
	active, err := loadSessionStateFrom(executor, s.PeerID)
	if err == nil && active.EpochID == s.EpochID {
		return saveSession(executor, s)
	}
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if s.EpochID == "" {
		return fmt.Errorf("legacy session update has no matching active session")
	}
	var exists int
	if err := queryRowFrom(executor, `SELECT 1 FROM session_epochs WHERE peer_id=? AND epoch_id=?`, s.PeerID, s.EpochID).Scan(&exists); err != nil {
		return err
	}
	return writeSession(executor, "session_epochs", s)
}

// LoadSessionState loads the active session with its epoch metadata.
func LoadSessionState(peerID string) (StoredSession, error) {
	if DB() == nil {
		return StoredSession{}, fmt.Errorf("database not initialized")
	}
	return loadSessionState(DB(), peerID)
}

func loadSessionState(db *sql.DB, peerID string) (StoredSession, error) {
	return scanSession(db.QueryRow(sessionSelect("sessions")+` WHERE peer_id=?`, peerID))
}

func loadSessionStateFrom(q sqlExecutor, peerID string) (StoredSession, error) {
	return scanSession(queryRowFrom(q, sessionSelect("sessions")+` WHERE peer_id=?`, peerID))
}

func sessionSelect(table string) string {
	return `SELECT peer_id, remote_identity_key, root_key, send_chain_key, recv_chain_key, remote_ratchet_pubkey, local_ratchet_privkey, local_ratchet_pubkey, n, m, pn, outbound_msgs_since_ratchet, epoch_id, initiator_id, handshake_time, ratchet_version FROM ` + table
}

func scanSession(row *sql.Row) (s StoredSession, err error) {
	var root, send, recv, local string
	err = row.Scan(&s.PeerID, &s.RemoteIdentityKey, &root, &send, &recv, &s.RemoteRatchetPub, &local, &s.LocalRatchetPub, &s.N, &s.M, &s.PN, &s.OutboundMsgsSinceRatchet, &s.EpochID, &s.InitiatorID, &s.HandshakeTime, &s.Version)
	if err != nil {
		return
	}
	if s.RootKey, err = DecryptColumn(root); err != nil {
		return
	}
	if s.SendChainKey, err = DecryptColumn(send); err != nil {
		return
	}
	if s.RecvChainKey, err = DecryptColumn(recv); err != nil {
		return
	}
	s.LocalRatchetPriv, err = DecryptColumn(local)
	return
}

// LoadSessionCandidates returns active state first followed by up to three
// archived epochs, newest first. A corrupt row is an error, never a miss.
func LoadSessionCandidates(peerID string) ([]StoredSession, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	var out []StoredSession
	active, err := loadSessionState(DB(), peerID)
	if err == nil {
		out = append(out, active)
	} else if err != sql.ErrNoRows {
		return nil, err
	}
	rows, err := DB().Query(sessionSelect("session_epochs")+` WHERE peer_id=? ORDER BY archived_at DESC LIMIT ?`, peerID, maxArchivedSessions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s StoredSession
		var root, send, recv, local string
		if err := rows.Scan(&s.PeerID, &s.RemoteIdentityKey, &root, &send, &recv, &s.RemoteRatchetPub, &local, &s.LocalRatchetPub, &s.N, &s.M, &s.PN, &s.OutboundMsgsSinceRatchet, &s.EpochID, &s.InitiatorID, &s.HandshakeTime, &s.Version); err != nil {
			return nil, err
		}
		if s.RootKey, err = DecryptColumn(root); err != nil {
			return nil, err
		}
		if s.SendChainKey, err = DecryptColumn(send); err != nil {
			return nil, err
		}
		if s.RecvChainKey, err = DecryptColumn(recv); err != nil {
			return nil, err
		}
		if s.LocalRatchetPriv, err = DecryptColumn(local); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func archiveActiveSession(executor sqlExecutor, peerID string) error {
	s, err := loadSessionStateFrom(executor, peerID)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if s.EpochID == "" {
		s.EpochID = legacyEpochID(s)
	}
	if err := ensureArchiveCapacity(executor, peerID); err != nil {
		return err
	}
	if err := ensureArchivedEpochAbsent(executor, peerID, s.EpochID); err != nil {
		return err
	}
	if err := writeSession(executor, "session_epochs", s); err != nil {
		return err
	}
	// Old skipped_keys_v2 entries belong to the legacy active epoch. Move them
	// transactionally so a key cannot authenticate under both epoch contexts.
	rows, err := queryRowsFrom(executor, `SELECT ratchet_pub,counter,msg_key FROM skipped_keys_v2 WHERE peer_id=?`, peerID)
	if err != nil {
		return err
	}
	type oldKey struct {
		pub string
		n   uint32
		key string
	}
	var keys []oldKey
	for rows.Next() {
		var k oldKey
		if err := rows.Scan(&k.pub, &k.n, &k.key); err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, k := range keys {
		if _, err := executor.Exec(`INSERT OR REPLACE INTO skipped_keys_epochs(peer_id,epoch_id,ratchet_pub,counter,msg_key) VALUES(?,?,?,?,?)`, peerID, s.EpochID, k.pub, k.n, k.key); err != nil {
			return err
		}
	}
	if _, err := executor.Exec(`DELETE FROM skipped_keys_v2 WHERE peer_id=?`, peerID); err != nil {
		return err
	}
	return nil
}

func archiveSession(executor sqlExecutor, s StoredSession) error {
	if s.EpochID == "" {
		return fmt.Errorf("archived session epoch ID is required")
	}
	if err := ensureArchiveCapacity(executor, s.PeerID); err != nil {
		return err
	}
	if err := ensureIncomingEpochUnused(executor, s.PeerID, s.EpochID); err != nil {
		return err
	}
	if err := writeSession(executor, "session_epochs", s); err != nil {
		return err
	}
	return nil
}

func legacyEpochID(s StoredSession) string {
	h := sha256.Sum256([]byte(s.PeerID + "\x00" + s.RemoteRatchetPub + "\x00" + s.LocalRatchetPub))
	return "legacy:" + hex.EncodeToString(h[:])
}

func ensureArchiveCapacity(executor sqlExecutor, peerID string) error {
	var count int
	if err := queryRowFrom(executor, `SELECT COUNT(*) FROM session_epochs WHERE peer_id=?`, peerID).Scan(&count); err != nil {
		return err
	}
	if count < maxArchivedSessions {
		return nil
	}
	// Evict the oldest archived epochs to make room instead of rejecting the
	// handshake. The previous behavior returned ErrSessionCapacity, which
	// wedged the peer permanently: every future X3DH handshake failed while
	// the initiator kept a live session, so message exchange could never
	// recover until a manual session reset. Dropping the oldest archive only
	// limits decryption of very old out-of-order messages, which is the
	// bounded loss this cap was always meant to trade away.
	excess := count - maxArchivedSessions + 1
	if _, err := executor.Exec(`DELETE FROM session_epochs WHERE rowid IN (
		SELECT rowid FROM session_epochs WHERE peer_id=?
		ORDER BY archived_at ASC, rowid ASC LIMIT ?)`, peerID, excess); err != nil {
		return err
	}
	return nil
}

func ensureArchivedEpochAbsent(executor sqlExecutor, peerID, epochID string) error {
	if epochID == "" {
		return fmt.Errorf("session epoch ID is required")
	}
	var count int
	if err := queryRowFrom(executor, `SELECT COUNT(*) FROM session_epochs WHERE peer_id=? AND epoch_id=?`, peerID, epochID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("session epoch already exists")
	}
	return nil
}

func ensureIncomingEpochUnused(executor sqlExecutor, peerID, epochID string) error {
	if err := ensureArchivedEpochAbsent(executor, peerID, epochID); err != nil {
		return err
	}
	var count int
	if err := queryRowFrom(executor, `SELECT COUNT(*) FROM sessions WHERE peer_id=? AND epoch_id=?`, peerID, epochID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("session epoch is already active")
	}
	return nil
}

// LoadSession retains its original signature for existing protocol callers.
func LoadSession(peerID string) (remoteIdentityKey, rootKey, sendChainKey, recvChainKey, remoteRatchetPub, localRatchetPriv, localRatchetPub string, n, m, pn, outboundMsgsSinceRatchet uint32, err error) {
	if DB() == nil {
		err = fmt.Errorf("database not initialized")
		return
	}
	s, err := loadSessionState(DB(), peerID)
	if err != nil {
		return
	}
	return s.RemoteIdentityKey, s.RootKey, s.SendChainKey, s.RecvChainKey, s.RemoteRatchetPub, s.LocalRatchetPriv, s.LocalRatchetPub, s.N, s.M, s.PN, s.OutboundMsgsSinceRatchet, nil
}

func queryRowFrom(q sqlExecutor, query string, args ...any) *sql.Row {
	return q.QueryRow(query, args...)
}
func queryRowsFrom(q sqlExecutor, query string, args ...any) (*sql.Rows, error) {
	return q.Query(query, args...)
}

func SaveSkippedKey(peerID string, ratchetPub []byte, counter uint32, key []byte) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	return saveSkippedKey(DB(), peerID, ratchetPub, counter, key)
}
func saveSkippedKey(executor sqlExecutor, peerID string, ratchetPub []byte, counter uint32, key []byte) error {
	return saveSkippedKeyForEpoch(executor, peerID, "", ratchetPub, counter, key)
}
func saveSkippedKeyForEpoch(executor sqlExecutor, peerID, epochID string, ratchetPub []byte, counter uint32, key []byte) error {
	pub := base64.StdEncoding.EncodeToString(ratchetPub)
	enc, err := EncryptColumn(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		return err
	}
	if epochID == "" {
		_, err = executor.Exec(`INSERT OR REPLACE INTO skipped_keys_v2(peer_id,ratchet_pub,counter,msg_key) VALUES(?,?,?,?)`, peerID, pub, counter, enc)
	} else {
		_, err = executor.Exec(`INSERT OR REPLACE INTO skipped_keys_epochs(peer_id,epoch_id,ratchet_pub,counter,msg_key) VALUES(?,?,?,?,?)`, peerID, epochID, pub, counter, enc)
	}
	return err
}

func PeekSkippedKey(peerID string, ratchetPub []byte, counter uint32) ([]byte, error) {
	return PeekSkippedKeyForEpoch(peerID, "", ratchetPub, counter)
}
func PeekSkippedKeyForEpoch(peerID, epochID string, ratchetPub []byte, counter uint32) ([]byte, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	var stored string
	var err error
	if epochID == "" {
		err = DB().QueryRow(`SELECT msg_key FROM skipped_keys_v2 WHERE peer_id=? AND ratchet_pub=? AND counter=?`, peerID, base64.StdEncoding.EncodeToString(ratchetPub), counter).Scan(&stored)
	} else {
		err = DB().QueryRow(`SELECT msg_key FROM skipped_keys_epochs WHERE peer_id=? AND epoch_id=? AND ratchet_pub=? AND counter=?`, peerID, epochID, base64.StdEncoding.EncodeToString(ratchetPub), counter).Scan(&stored)
	}
	if err != nil {
		return nil, err
	}
	return decodeStoredKey(stored)
}
func ConsumeSkippedKey(peerID string, ratchetPub []byte, counter uint32, expectedKey []byte) (bool, error) {
	_, ok, err := consumeSkippedKey(peerID, ratchetPub, counter, expectedKey, true)
	return ok, err
}
func GetSkippedKey(peerID string, ratchetPub []byte, counter uint32) ([]byte, error) {
	key, _, err := consumeSkippedKey(peerID, ratchetPub, counter, nil, false)
	return key, err
}
func consumeSkippedKey(peerID string, ratchetPub []byte, counter uint32, expected []byte, compare bool) ([]byte, bool, error) {
	if DB() == nil {
		return nil, false, fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	key, ok, err := consumeSkippedKeyEpochTx(tx, peerID, "", ratchetPub, counter, expected, compare)
	if err != nil || !ok {
		return key, ok, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	return key, true, nil
}
func consumeSkippedKeyTx(tx *sql.Tx, peerID string, ratchetPub []byte, counter uint32, expected []byte, compare bool) ([]byte, bool, error) {
	return consumeSkippedKeyEpochTx(tx, peerID, "", ratchetPub, counter, expected, compare)
}
func consumeSkippedKeyEpochTx(tx *sql.Tx, peerID, epochID string, ratchetPub []byte, counter uint32, expected []byte, compare bool) ([]byte, bool, error) {
	pub := base64.StdEncoding.EncodeToString(ratchetPub)
	var stored string
	var err error
	if epochID == "" {
		err = tx.QueryRow(`SELECT msg_key FROM skipped_keys_v2 WHERE peer_id=? AND ratchet_pub=? AND counter=?`, peerID, pub, counter).Scan(&stored)
	} else {
		err = tx.QueryRow(`SELECT msg_key FROM skipped_keys_epochs WHERE peer_id=? AND epoch_id=? AND ratchet_pub=? AND counter=?`, peerID, epochID, pub, counter).Scan(&stored)
	}
	if compare && err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	key, err := decodeStoredKey(stored)
	if err != nil {
		return nil, false, err
	}
	if compare && !bytes.Equal(key, expected) {
		return nil, false, nil
	}
	if epochID == "" {
		_, err = tx.Exec(`DELETE FROM skipped_keys_v2 WHERE peer_id=? AND ratchet_pub=? AND counter=?`, peerID, pub, counter)
	} else {
		_, err = tx.Exec(`DELETE FROM skipped_keys_epochs WHERE peer_id=? AND epoch_id=? AND ratchet_pub=? AND counter=?`, peerID, epochID, pub, counter)
	}
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}
func decodeStoredKey(stored string) ([]byte, error) {
	plain, err := DecryptColumn(stored)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(plain)
}

func clearSkippedKeysForEpoch(executor sqlExecutor, peerID, epochID string) error {
	if epochID == "" {
		_, err := executor.Exec(`DELETE FROM skipped_keys_v2 WHERE peer_id=?`, peerID)
		return err
	}
	_, err := executor.Exec(`DELETE FROM skipped_keys_epochs WHERE peer_id=? AND epoch_id=?`, peerID, epochID)
	return err
}
func ClearSkippedKeys(peerID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM skipped_keys_v2 WHERE peer_id=?`, peerID); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM skipped_keys_epochs WHERE peer_id=?`, peerID); err != nil {
		return err
	}
	return tx.Commit()
}

func DeleteSession(peerID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = deleteAllSessionState(tx, peerID); err != nil {
		return err
	}
	return tx.Commit()
}
func deleteAllSessionState(tx *sql.Tx, peerID string) error {
	for _, q := range []string{`DELETE FROM sessions WHERE peer_id=?`, `DELETE FROM session_epochs WHERE peer_id=?`, `DELETE FROM skipped_keys_v2 WHERE peer_id=?`, `DELETE FROM skipped_keys_epochs WHERE peer_id=?`} {
		if _, err := tx.Exec(q, peerID); err != nil {
			return err
		}
	}
	return nil
}
func HasSession(peerID string) bool {
	if DB() == nil {
		return false
	}
	var count int
	err := DB().QueryRow(`SELECT COUNT(1) FROM sessions WHERE peer_id=? AND root_key!=''`, peerID).Scan(&count)
	return err == nil && count > 0
}
func GetSessionUpdateTime(peerID string) (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var v string
	err := DB().QueryRow(`SELECT updated_at FROM sessions WHERE peer_id=?`, peerID).Scan(&v)
	return v, err
}
