package storage

import (
	"fmt"
	"os"
	"path/filepath"
)

// SavePeerProfile stores or updates a cached peer profile record.
func SavePeerProfile(peerID, displayName, avatarCID, avatarKey, localPath string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}

	// Load existing first to merge fields
	existingName, existingCID, existingKey, existingPath, err := GetPeerProfile(peerID)
	if err == nil {
		if displayName == "" {
			displayName = existingName
		}
		if avatarCID == "" {
			avatarCID = existingCID
		}
		if avatarKey == "" {
			avatarKey = existingKey
		}
		// Keep a cached file only while both the CID and its decryption key
		// still identify the same avatar version.
		if existingCID == avatarCID && existingKey == avatarKey {
			if localPath == "" {
				localPath = existingPath
			}
		}
	}

	_, err = DB().Exec(`
		INSERT OR REPLACE INTO profile_store (peer_id, display_name, avatar_cid, avatar_key, local_path, updated_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		peerID, displayName, avatarCID, avatarKey, localPath)
	return err
}

// EnsurePeerProfileRow inserts an empty placeholder profile row only when the
// peer has no profile yet. Unlike SavePeerProfile it never overwrites an
// existing row: SavePeerProfile uses INSERT OR REPLACE, which resets
// publish_ts to 0 and silently disables profile replay protection.
func EnsurePeerProfileRow(peerID string) error {
	if DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	_, err := DB().Exec(`
		INSERT OR IGNORE INTO profile_store (peer_id, display_name, avatar_cid, avatar_key, local_path, updated_at)
		VALUES (?, '', '', '', '', CURRENT_TIMESTAMP)`,
		peerID)
	return err
}

// SavePeerProfilePublish atomically stores a signature-verified profile
// publish (DHT PUBLISH and signed FETCH responses — neither carries the
// avatar key) and rejects replays. A publish is applied when its timestamp is
// strictly newer, OR when it is exactly as new and only *enriches or matches*
// the stored version: an equal-timestamp publish carrying a different name or
// CID is a replay of older data and must not overwrite the newest profile
// (reproduced: replaying profile A after B within the same signed second
// reverted the stored profile). An empty incoming avatar_key never clears the
// stored key. The cached local_path only survives while the avatar CID is
// unchanged — it belongs to that exact avatar version.
func SavePeerProfilePublish(peerID, displayName, avatarCID string, publishTS int64) (bool, error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	res, err := DB().Exec(`
		INSERT INTO profile_store (peer_id, display_name, avatar_cid, avatar_key, local_path, publish_ts, updated_at)
		VALUES (?, ?, ?, '', '', ?, CURRENT_TIMESTAMP)
		ON CONFLICT(peer_id) DO UPDATE SET
			display_name = excluded.display_name,
			avatar_cid = excluded.avatar_cid,
			avatar_key = CASE WHEN excluded.avatar_key = ''
				THEN profile_store.avatar_key ELSE excluded.avatar_key END,
			local_path = CASE WHEN excluded.avatar_cid = profile_store.avatar_cid
				THEN profile_store.local_path ELSE '' END,
			publish_ts = excluded.publish_ts,
			updated_at = CURRENT_TIMESTAMP
		WHERE excluded.publish_ts > profile_store.publish_ts
			OR (excluded.publish_ts = profile_store.publish_ts
				AND (excluded.display_name = '' OR excluded.display_name = profile_store.display_name)
				AND (excluded.avatar_cid = '' OR excluded.avatar_cid = profile_store.avatar_cid)
				AND (excluded.avatar_key = '' OR excluded.avatar_key = profile_store.avatar_key))`,
		peerID, displayName, avatarCID, publishTS)
	if err != nil {
		return false, err
	}
	applied, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return applied > 0, nil
}

// SavePeerProfileUpdate applies a profile update coming from any
// authenticated channel (E2EE share/update envelopes, DHT publishes).
// Same-second updates are accepted only as an *enrichment or match* of the
// stored version — every non-empty incoming field must equal the stored value
// or fill an empty one (that is how the E2EE avatar key share arrives in the
// same second as the public metadata). The key may also be replaced in the
// same second when the update names the same, already-stored avatar CID (an
// E2EE key share for the avatar version the public metadata announced). An
// equal-timestamp update carrying a different name or CID, or a different key
// without naming the stored CID, is treated as a replay and rejected;
// replacing metadata requires a strictly newer timestamp.
// An empty incoming field never wipes the stored one (name, avatar CID, or
// key) — a key-only share or a name-less update must not clear data.
// The cached local_path only survives while both the avatar CID and the key
// still identify the same avatar version; a new avatar version gets ” so a
// failed replacement download can never keep displaying the old photo.
func SavePeerProfileUpdate(peerID, displayName, avatarCID, avatarKey, localPath string, publishTS int64) (bool, error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	res, err := DB().Exec(`
		INSERT INTO profile_store (peer_id, display_name, avatar_cid, avatar_key, local_path, publish_ts, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(peer_id) DO UPDATE SET
			display_name = CASE WHEN excluded.display_name = ''
				THEN profile_store.display_name ELSE excluded.display_name END,
			avatar_cid = CASE WHEN excluded.avatar_cid = ''
				THEN profile_store.avatar_cid ELSE excluded.avatar_cid END,
			avatar_key = CASE WHEN excluded.avatar_key = ''
				THEN profile_store.avatar_key ELSE excluded.avatar_key END,
			local_path = CASE WHEN excluded.avatar_cid != ''
				AND excluded.avatar_cid = profile_store.avatar_cid
				AND excluded.avatar_key != ''
				AND excluded.avatar_key = profile_store.avatar_key
				THEN excluded.local_path ELSE '' END,
			publish_ts = excluded.publish_ts,
			updated_at = CURRENT_TIMESTAMP
		WHERE excluded.publish_ts > profile_store.publish_ts
			OR (excluded.publish_ts = profile_store.publish_ts
				AND (excluded.display_name = '' OR excluded.display_name = profile_store.display_name)
				AND (excluded.avatar_cid = '' OR excluded.avatar_cid = profile_store.avatar_cid)
				AND (excluded.avatar_key = ''
					OR excluded.avatar_key = profile_store.avatar_key
					OR profile_store.avatar_key = ''
					OR (excluded.avatar_cid != '' AND excluded.avatar_cid = profile_store.avatar_cid)))`,
		peerID, displayName, avatarCID, avatarKey, localPath, publishTS)
	if err != nil {
		return false, err
	}
	applied, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return applied > 0, nil
}

// GetPeerProfile loads a cached peer profile record.
func GetPeerProfile(peerID string) (displayName, avatarCID, avatarKey, localPath string, err error) {
	if DB() == nil {
		return "", "", "", "", fmt.Errorf("database not initialized")
	}
	row := DB().QueryRow("SELECT display_name, avatar_cid, avatar_key, local_path FROM profile_store WHERE peer_id = ?", peerID)
	err = row.Scan(&displayName, &avatarCID, &avatarKey, &localPath)
	if err != nil {
		return
	}
	if localPath != "" {
		if _, statErr := os.Stat(localPath); os.IsNotExist(statErr) {
			// Older versions stored avatars at <peerID>.jpg. Only reconstruct
			// that legacy path when the DB row itself names the legacy filename;
			// otherwise a missing versioned file could silently fall back to an
			// unrelated old image.
			if filepath.Base(localPath) == peerID+".jpg" {
				reconstructedPath := filepath.Join(DataDir, "profiles", peerID+".jpg")
				if _, statRecon := os.Stat(reconstructedPath); statRecon == nil {
					localPath = reconstructedPath
				} else {
					localPath = ""
				}
			} else {
				localPath = ""
			}
		}
	}
	return
}

// UpdatePeerProfileAvatarPath updates the cached file path only when the
// profile still has the CID and decryption key used by the completed download.
// This prevents an older asynchronous download from attaching its file to a
// newer profile revision.
func UpdatePeerProfileAvatarPath(peerID, avatarCID, avatarKey, localPath string) (bool, error) {
	if DB() == nil {
		return false, fmt.Errorf("database not initialized")
	}
	result, err := DB().Exec(`
		UPDATE profile_store
		SET local_path = ?, updated_at = CURRENT_TIMESTAMP
		WHERE peer_id = ? AND avatar_cid = ? AND avatar_key = ?`,
		localPath, peerID, avatarCID, avatarKey)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}
