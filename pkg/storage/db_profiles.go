package storage

import (
	"fmt"
	"os"
	"path/filepath"
)

// SavePeerProfile stores or updates a cached peer profile record.
func SavePeerProfile(peerID, displayName, avatarCID, avatarKey, localPath string) error {
	if DB == nil {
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

	_, err = DB.Exec(`
		INSERT OR REPLACE INTO profile_store (peer_id, display_name, avatar_cid, avatar_key, local_path, updated_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		peerID, displayName, avatarCID, avatarKey, localPath)
	return err
}

// GetPeerProfile loads a cached peer profile record.
func GetPeerProfile(peerID string) (displayName, avatarCID, avatarKey, localPath string, err error) {
	if DB == nil {
		return "", "", "", "", fmt.Errorf("database not initialized")
	}
	row := DB.QueryRow("SELECT display_name, avatar_cid, avatar_key, local_path FROM profile_store WHERE peer_id = ?", peerID)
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
	if DB == nil {
		return false, fmt.Errorf("database not initialized")
	}
	result, err := DB.Exec(`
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
