package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

// Same-second delivery is the normal case: the public metadata publish and the
// E2EE avatar key share are generated within the same second, so the >= gate
// must accept the key share instead of rejecting it forever (reproduced as an
// avatar that never decrypts for new contacts and avatar changes).
func TestSavePeerProfileUpdateAcceptsSameSecondKeyShare(t *testing.T) {
	if err := InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	peerID := "peer-profile-same-second"
	now := time.Now().Unix()
	if applied, err := SavePeerProfilePublish(peerID, "Contact", "cid-1", now); err != nil || !applied {
		t.Fatalf("public publish should apply: applied=%v err=%v", applied, err)
	}
	// E2EE key share arriving in the SAME second as the public publish.
	if applied, err := SavePeerProfileUpdate(peerID, "", "cid-1", "key-1", "", now); err != nil || !applied {
		t.Fatalf("same-second E2EE key share should apply: applied=%v err=%v", applied, err)
	}
	name, cid, key, _, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Contact" || cid != "cid-1" || key != "key-1" {
		t.Fatalf("same-second merge wrong: name=%q cid=%q key=%q", name, cid, key)
	}
	// The reverse order must converge to the same state too.
	if applied, err := SavePeerProfileUpdate(peerID, "", "cid-1", "key-2", "", now); err != nil || !applied {
		t.Fatalf("same-second key re-share should apply: applied=%v err=%v", applied, err)
	}
	if _, _, key2, _, err := GetPeerProfile(peerID); err != nil || key2 != "key-2" {
		t.Fatalf("same-second key re-share lost: key=%q err=%v", key2, err)
	}
}

// An empty incoming field (name, avatar CID, key) must never wipe stored data,
// and a new avatar version must not keep displaying a cached old photo when its
// replacement download fails.
func TestSavePeerProfileUpdateEmptyFieldsPreserveAndStalePathClears(t *testing.T) {
	if err := InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	peerID := "peer-profile-merge"
	if err := SavePeerProfile(peerID, "Contact", "cid-1", "key-1", "/cache/avatar-1.jpg"); err != nil {
		t.Fatal(err)
	}
	// Key-only share with empty name/CID must not wipe the CID or the name.
	if applied, err := SavePeerProfileUpdate(peerID, "", "", "key-2", "", 100); err != nil || !applied {
		t.Fatalf("key-only share should apply: applied=%v err=%v", applied, err)
	}
	name, cid, key, path, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Contact" || cid != "cid-1" || key != "key-2" || path != "" {
		t.Fatalf("empty-field merge wrong: name=%q cid=%q key=%q path=%q", name, cid, key, path)
	}
	// A brand new avatar version (new CID, no key yet): old path must clear so
	// a failed replacement download cannot keep the old photo on screen.
	if applied, err := SavePeerProfileUpdate(peerID, "Contact v2", "cid-2", "key-2", "/cache/avatar-1.jpg", 101); err != nil || !applied {
		t.Fatalf("avatar change should apply: applied=%v err=%v", applied, err)
	}
	_, cid2, _, path2, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if cid2 != "cid-2" || path2 != "" {
		t.Fatalf("new avatar version kept stale path: cid=%q path=%q", cid2, path2)
	}
}

// EnsurePeerProfileRow must never overwrite an existing profile: the FFI
// whitelist path used to reset publish_ts to 0 via INSERT OR REPLACE,
// disabling replay protection.
func TestEnsurePeerProfileRowPreservesExistingProfile(t *testing.T) {
	if err := InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	peerID := "peer-profile-ensure"
	if _, err := SavePeerProfilePublish(peerID, "Contact", "cid-1", 12345); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePeerProfileRow(peerID); err != nil {
		t.Fatal(err)
	}
	name, cid, key, _, err := GetPeerProfile(peerID)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Contact" || cid != "cid-1" || key != "" {
		t.Fatalf("EnsurePeerProfileRow overwrote existing profile: name=%q cid=%q key=%q", name, cid, key)
	}
	var publishTS int64
	if err := DB().QueryRow("SELECT publish_ts FROM profile_store WHERE peer_id = ?", peerID).Scan(&publishTS); err != nil {
		t.Fatal(err)
	}
	if publishTS != 12345 {
		t.Fatalf("publish_ts was reset by EnsurePeerProfileRow: %d", publishTS)
	}
}
