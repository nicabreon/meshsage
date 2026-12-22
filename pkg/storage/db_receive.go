package storage

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
)

var (
	ErrEnvelopeAlreadyProcessed = errors.New("envelope already processed")
	ErrSkippedKeyNotAvailable   = errors.New("skipped key no longer available")
	ErrSessionCapacity          = errors.New("session epoch archive is full")
)

const MaxStoredSkippedKeysPerEpoch = 1000

// StoredSession is the persisted Double Ratchet state after authentication.
type StoredSession struct {
	PeerID                   string
	RemoteIdentityKey        string
	RootKey                  string
	SendChainKey             string
	RecvChainKey             string
	RemoteRatchetPub         string
	LocalRatchetPriv         string
	LocalRatchetPub          string
	N                        uint32
	M                        uint32
	PN                       uint32
	OutboundMsgsSinceRatchet uint32
	EpochID                  string
	InitiatorID              string
	HandshakeTime            int64
	// Version is the Double Ratchet protocol version (1 legacy, 2 current).
	Version int
}

type ReceivedSkippedKey struct {
	RatchetPub []byte
	Counter    uint32
	Key        []byte
}

// ReceiveCommit commits cryptographic progress together with the authenticated
// plaintext. The pending plaintext permits retrying delivery after a handler or
// process failure without decrypting again with already consumed keys.
type ReceiveCommit struct {
	EnvelopeHash     string
	PeerID           string
	Plaintext        string
	Session          *StoredSession
	SkippedKeys      []ReceivedSkippedKey
	ClearSkippedKeys bool
	ConsumePreKeyID  string
	ConsumeSkipped   *ReceivedSkippedKey
	NewSession       bool
	ActivateSession  bool
	SessionEpochID   string
}

func CommitReceivedEnvelope(commit ReceiveCommit) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if commit.EnvelopeHash == "" || commit.PeerID == "" {
		return fmt.Errorf("received envelope hash and peer ID are required")
	}
	if commit.Session != nil && commit.Session.PeerID != commit.PeerID {
		return fmt.Errorf("received session belongs to a different peer")
	}
	if commit.SessionEpochID == "" && commit.Session != nil {
		commit.SessionEpochID = commit.Session.EpochID
	}
	if commit.Session != nil && commit.Session.EpochID != commit.SessionEpochID {
		return fmt.Errorf("received session epoch metadata does not match commit scope")
	}
	storedPlaintext, err := EncryptColumn(commit.Plaintext)
	if err != nil {
		return err
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var processed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM processed_envelopes WHERE env_hash = ?)", commit.EnvelopeHash).Scan(&processed); err != nil {
		return err
	}
	if processed {
		return ErrEnvelopeAlreadyProcessed
	}
	var existingPeer, existingPlaintext string
	err = tx.QueryRow("SELECT peer_id, plaintext FROM pending_received_envelopes WHERE envelope_hash = ?", commit.EnvelopeHash).Scan(&existingPeer, &existingPlaintext)
	if err == nil {
		decoded, err := DecryptColumn(existingPlaintext)
		if err != nil {
			return err
		}
		if existingPeer != commit.PeerID || decoded != commit.Plaintext {
			return fmt.Errorf("pending received envelope does not match authenticated data")
		}
		// Cryptographic state was already advanced by the original commit.
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec("INSERT INTO pending_received_envelopes (envelope_hash, peer_id, plaintext) VALUES (?, ?, ?)", commit.EnvelopeHash, commit.PeerID, storedPlaintext); err != nil {
		return err
	}
	if commit.ConsumeSkipped != nil {
		key := commit.ConsumeSkipped
		_, consumed, err := consumeSkippedKeyEpochTx(tx, commit.PeerID, commit.SessionEpochID, key.RatchetPub, key.Counter, key.Key, true)
		if err != nil {
			return err
		}
		if !consumed {
			return ErrSkippedKeyNotAvailable
		}
	}
	if commit.ClearSkippedKeys {
		if err := clearSkippedKeysForEpoch(tx, commit.PeerID, commit.SessionEpochID); err != nil {
			return err
		}
	}
	for _, key := range commit.SkippedKeys {
		if commit.ConsumeSkipped != nil && key.Counter == commit.ConsumeSkipped.Counter && bytes.Equal(key.RatchetPub, commit.ConsumeSkipped.RatchetPub) {
			return fmt.Errorf("received commit would restore a consumed skipped key")
		}
		if err := saveSkippedKeyForEpoch(tx, commit.PeerID, commit.SessionEpochID, key.RatchetPub, key.Counter, key.Key); err != nil {
			return err
		}
	}
	if len(commit.SkippedKeys) > 0 {
		var count int
		if commit.SessionEpochID == "" {
			err = tx.QueryRow(`SELECT COUNT(*) FROM skipped_keys_v2 WHERE peer_id=?`, commit.PeerID).Scan(&count)
		} else {
			err = tx.QueryRow(`SELECT COUNT(*) FROM skipped_keys_epochs WHERE peer_id=? AND epoch_id=?`, commit.PeerID, commit.SessionEpochID).Scan(&count)
		}
		if err != nil {
			return err
		}
		if count > MaxStoredSkippedKeysPerEpoch {
			return fmt.Errorf("skipped-key limit exceeded for session epoch")
		}
	}
	if commit.Session != nil {
		session := *commit.Session
		switch {
		case commit.NewSession && commit.ActivateSession:
			if err := saveNewSession(tx, session); err != nil {
				return err
			}
		case commit.NewSession:
			if err := archiveSession(tx, session); err != nil {
				return err
			}
		default:
			if err := saveSessionByEpoch(tx, session); err != nil {
				return err
			}
		}
	}
	if commit.ConsumePreKeyID != "" {
		result, err := tx.Exec("DELETE FROM prekeys WHERE key_id = ? AND private_key IS NOT NULL AND private_key != ''", commit.ConsumePreKeyID)
		if err != nil {
			return err
		}
		removed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if removed != 1 {
			return fmt.Errorf("authenticated prekey is no longer available")
		}
	}
	return tx.Commit()
}

// PendingReceivedEnvelope is a staged plaintext awaiting delivery.
type PendingReceivedEnvelope struct {
	RowID        int64
	EnvelopeHash string
	PeerID       string
	Plaintext    string
}

// ListPendingReceivedEnvelopes returns staged plaintexts in rowid order after
// afterRowID so a recovery worker can paginate through the WHOLE table — a
// fixed first page would let a prefix of permanently failing rows starve valid
// messages behind it (reproduced: 64 failing rows blocked row 65 forever).
func ListPendingReceivedEnvelopes(afterRowID int64, limit int) ([]PendingReceivedEnvelope, error) {
	if DB() == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	rows, err := DB().Query(`SELECT rowid, envelope_hash, peer_id, plaintext FROM pending_received_envelopes WHERE rowid > ? ORDER BY rowid ASC LIMIT ?`, afterRowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingReceivedEnvelope
	for rows.Next() {
		var rec PendingReceivedEnvelope
		var stored string
		if err := rows.Scan(&rec.RowID, &rec.EnvelopeHash, &rec.PeerID, &stored); err != nil {
			return out, err
		}
		plaintext, err := DecryptColumn(stored)
		if err != nil {
			return out, err
		}
		rec.Plaintext = plaintext
		out = append(out, rec)
	}
	return out, rows.Err()
}

// PendingReceivedEnvelopeExists reports whether a staged plaintext is waiting
// for this envelope. Callers use it to avoid acknowledging messages whose
// delivery failure is transient: ACKing would purge the relay copy while the
// staged plaintext still needs a retry.
func PendingReceivedEnvelopeExists(envelopeHash string) (bool, error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	var exists bool
	err := DB().QueryRow("SELECT EXISTS(SELECT 1 FROM pending_received_envelopes WHERE envelope_hash = ?)", envelopeHash).Scan(&exists)
	return exists, err
}

func LoadPendingReceivedEnvelope(envelopeHash string) (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var storedPlaintext string
	err := DB().QueryRow("SELECT plaintext FROM pending_received_envelopes WHERE envelope_hash = ?", envelopeHash).Scan(&storedPlaintext)
	if err != nil {
		return "", err
	}
	return DecryptColumn(storedPlaintext)
}

// CompleteReceivedEnvelope records completed delivery and removes its pending
// plaintext atomically. It is safe to repeat after successful completion.
func CompleteReceivedEnvelope(envelopeHash string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if envelopeHash == "" {
		return fmt.Errorf("received envelope hash is required")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var pending, processed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pending_received_envelopes WHERE envelope_hash = ?), EXISTS(SELECT 1 FROM processed_envelopes WHERE env_hash = ?)", envelopeHash, envelopeHash).Scan(&pending, &processed); err != nil {
		return err
	}
	if !pending && !processed {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO processed_envelopes (env_hash) VALUES (?)", envelopeHash); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM pending_received_envelopes WHERE envelope_hash = ?", envelopeHash); err != nil {
		return err
	}
	return tx.Commit()
}
