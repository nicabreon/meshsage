package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGetPeerProfileDoesNotFallbackFromMissingVersionedAvatar(t *testing.T) {
	root := t.TempDir()
	if err := InitDatabase(filepath.Join(root, "storage.db")); err != nil {
		t.Fatal(err)
	}
	peerID := "peer-profile-path"
	profilesDir := filepath.Join(root, "profiles")
	if err := os.MkdirAll(profilesDir, 0755); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(profilesDir, peerID+".jpg")
	if err := os.WriteFile(legacyPath, []byte("old avatar"), 0644); err != nil {
		t.Fatal(err)
	}
	missingVersionPath := filepath.Join(profilesDir, "avatar-versioned.jpg")
	if err := SavePeerProfile(peerID, "Contact", "cid-current", "key-current", missingVersionPath); err != nil {
		t.Fatal(err)
	}
	_, _, _, gotPath, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "" {
		t.Fatalf("missing versioned avatar fell back to old image: path=%q", gotPath)
	}
}

func TestSavePeerProfileClearsPathWhenOnlyAvatarKeyChanges(t *testing.T) {
	if err := InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	peerID := "peer-profile-key"
	if err := SavePeerProfile(peerID, "Contact", "same-cid", "old-key", "/old/avatar.jpg"); err != nil {
		t.Fatal(err)
	}
	if err := SavePeerProfile(peerID, "Contact", "same-cid", "new-key", ""); err != nil {
		t.Fatal(err)
	}
	_, cid, key, path, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if cid != "same-cid" || key != "new-key" || path != "" {
		t.Fatalf("key-only avatar update retained stale path: cid=%q key=%q path=%q", cid, key, path)
	}
}
