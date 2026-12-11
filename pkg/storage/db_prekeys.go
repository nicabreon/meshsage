package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const savePreKeyQuery = `INSERT INTO prekeys (owner_id, key_id, public_key, private_key, signature)
	VALUES (?, ?, ?, ?, ?) ON CONFLICT(key_id) DO UPDATE SET
	owner_id = excluded.owner_id, public_key = excluded.public_key,
	private_key = excluded.private_key, signature = excluded.signature
	WHERE prekeys.owner_id = excluded.owner_id
	AND (prekeys.private_key IS NULL OR prekeys.private_key = '' OR excluded.private_key != '')`

var ErrPreKeyOwnerConflict = errors.New("prekey ID belongs to another owner")

// PublicPreKey is the public portion of a signed prekey upload.
type PublicPreKey struct {
	KeyID     string
	PublicKey string
	Signature string
}

// SavePublicPreKeyBatch replaces an owner's relay cache atomically while
// preserving local private prekeys, including their public-consumption state.
func SavePublicPreKeyBatch(ownerID string, keys []PublicPreKey) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM prekeys WHERE owner_id = ? AND (private_key IS NULL OR private_key = '')", ownerID); err != nil {
		return err
	}
	for _, key := range keys {
		if err := savePreKeyTx(tx, ownerID, key.KeyID, key.PublicKey, "", key.Signature); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SavePreKey stores a signed one-time public key in the relay or local DB.
func SavePreKey(ownerID, keyID, pubKey, privKey, sig string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	var valToSave string
	var err error
	if privKey != "" {
		valToSave, err = EncryptColumn(privKey)
		if err != nil {
			return err
		}
	}
	tx, err := DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := savePreKeyTx(tx, ownerID, keyID, pubKey, valToSave, sig); err != nil {
		return err
	}
	return tx.Commit()
}

func savePreKeyTx(tx *sql.Tx, ownerID, keyID, pubKey, storedPrivateKey, sig string) error {
	var existingOwner string
	err := tx.QueryRow("SELECT owner_id FROM prekeys WHERE key_id = ?", keyID).Scan(&existingOwner)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && existingOwner != ownerID {
		return ErrPreKeyOwnerConflict
	}
	_, err = tx.Exec(savePreKeyQuery, ownerID, keyID, pubKey, storedPrivateKey, sig)
	return err
}

// DeletePreKeysByOwner deletes all pre-keys associated with an owner ID.
func DeletePreKeysByOwner(ownerID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec("DELETE FROM prekeys WHERE owner_id = ?", ownerID)
	return err
}

// DeletePublicPreKeysByOwner deletes only pre-keys that have NO private key stored
// (i.e. keys that belong to other users cached on this relay node).
// This preserves the local node's own private keys during PREKEY_CLEAR cluster events.
func DeletePublicPreKeysByOwner(ownerID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec("DELETE FROM prekeys WHERE owner_id = ? AND (private_key IS NULL OR private_key = '')", ownerID)
	return err
}

// DeletePreKeyByID deletes a specific pre-key by its unique key ID.
func DeletePreKeyByID(keyID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec("DELETE FROM prekeys WHERE key_id = ?", keyID)
	return err
}

// DeletePublicPreKeyByID deletes a pre-key by ID only if its private_key column is NULL or empty.
func DeletePublicPreKeyByID(keyID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec("DELETE FROM prekeys WHERE key_id = ? AND (private_key IS NULL OR private_key = '')", keyID)
	return err
}

// FindPrivateKeyByID retrieves the private key associated with a KeyID (for receivers).
func FindPrivateKeyByID(keyID string) (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var encryptedPriv string
	err := DB().QueryRow("SELECT private_key FROM prekeys WHERE key_id = ?", keyID).Scan(&encryptedPriv)
	if err != nil {
		return "", err
	}
	return DecryptColumn(encryptedPriv)
}

// FetchOnePreKey atomically issues a public prekey at most once. Private keys
// remain available for decryption until the receiver explicitly deletes them.
func FetchOnePreKey(targetOwnerID string, selfID string) (keyID string, pubKey string, sig string, err error) {
	if DB() == nil {
		return "", "", "", fmt.Errorf("database not initialized")
	}
	tx, err := DB().Begin()
	if err != nil {
		return "", "", "", err
	}
	defer tx.Rollback()
	var privateKey sql.NullString
	// UPDATE ... RETURNING claims the public half in one statement. The
	// transaction also removes public-only remote keys before reporting success.
	err = tx.QueryRow(`UPDATE prekeys SET public_consumed = 1 WHERE key_id = (
		SELECT key_id FROM prekeys WHERE owner_id = ? AND public_consumed = 0
		ORDER BY created_at ASC, rowid ASC LIMIT 1
	) RETURNING key_id, public_key, signature, private_key`, targetOwnerID).Scan(&keyID, &pubKey, &sig, &privateKey)
	if err != nil {
		return "", "", "", err
	}
	if targetOwnerID != selfID && privateKey.String == "" {
		if _, err = tx.Exec("DELETE FROM prekeys WHERE key_id = ?", keyID); err != nil {
			return "", "", "", err
		}
	}
	err = tx.Commit()
	if err != nil {
		return "", "", "", err
	}
	return
}

// GetPreKeyCount returns how many keys are left for a user.
func GetPreKeyCount(ownerID string) int {
	if DB() == nil {
		return 0
	}
	var count int
	DB().QueryRow("SELECT COUNT(*) FROM prekeys WHERE owner_id = ? AND public_consumed = 0", ownerID).Scan(&count)
	return count
}

// HasPreKeysByOwner includes issued prekeys whose private half is retained.
// This supports checking known owners independently of refill availability.
func HasPreKeysByOwner(ownerID string) bool {
	if DB() == nil {
		return false
	}
	var exists bool
	err := DB().QueryRow("SELECT EXISTS(SELECT 1 FROM prekeys WHERE owner_id = ?)", ownerID).Scan(&exists)
	return err == nil && exists
}

// SavePreKeyOwnerPublicKey retains the uploader's authenticated identity key so
// fetched prekeys remain verifiable when the owner uses a hashed peer ID.
func SavePreKeyOwnerPublicKey(ownerID, publicKeyB64 string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	if ownerID == "" || publicKeyB64 == "" {
		return fmt.Errorf("prekey owner identity and public key are required")
	}
	_, err := DB().Exec(`INSERT INTO prekey_owners (owner_id, public_key) VALUES (?, ?)
		ON CONFLICT(owner_id) DO UPDATE SET public_key = excluded.public_key`, ownerID, publicKeyB64)
	return err
}

func LoadPreKeyOwnerPublicKey(ownerID string) (string, error) {
	if DB() == nil {
		return "", fmt.Errorf("database not initialized")
	}
	var publicKey string
	err := DB().QueryRow("SELECT public_key FROM prekey_owners WHERE owner_id = ?", ownerID).Scan(&publicKey)
	return publicKey, err
}

// MarkPreKeyUsed records the first time one of our pre-keys completed an X3DH
// handshake. The private half is kept for a while after that, because the
// same X3DH message can arrive again from other relays' mailboxes.
func MarkPreKeyUsed(keyID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`UPDATE prekeys SET used_at = COALESCE(used_at, CURRENT_TIMESTAMP) WHERE key_id = ?`, keyID)
	return err
}

// PruneOwnPreKeys deletes our own pre-keys (private halves) that were used
// more than usedRetention ago, or were never used and are older than
// unusedRetention. Before this, every private pre-key ever generated stayed
// in the database forever. It returns how many keys were deleted.
func PruneOwnPreKeys(ownerID string, usedRetention, unusedRetention time.Duration) (int64, error) {
	if DB() == nil {
		return 0, fmt.Errorf("database not initialized")
	}
	usedCutoff := time.Now().Add(-usedRetention).UTC().Format("2006-01-02 15:04:05")
	unusedCutoff := time.Now().Add(-unusedRetention).UTC().Format("2006-01-02 15:04:05")
	res, err := DB().Exec(`DELETE FROM prekeys WHERE owner_id = ?
		AND private_key IS NOT NULL AND private_key != ''
		AND ((used_at IS NOT NULL AND used_at < ?) OR (used_at IS NULL AND created_at < ?))`,
		ownerID, usedCutoff, unusedCutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
