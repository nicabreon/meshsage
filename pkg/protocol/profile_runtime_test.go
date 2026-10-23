package protocol

import (
	"path/filepath"
	"testing"

	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

func TestRestoreLocalProfileInfoLoadsCurrentIdentityAndClearsMissingProfile(t *testing.T) {
	if err := corestore.InitDatabase(filepath.Join(t.TempDir(), "profile-runtime.db")); err != nil {
		t.Fatal(err)
	}
	if err := corestore.SavePeerProfile("identity-a", "Alice", "cid-a", "key-a", "/cache/a.jpg"); err != nil {
		t.Fatal(err)
	}
	if err := corestore.SavePeerProfile("identity-b", "Bob", "cid-b", "key-b", "/cache/b.jpg"); err != nil {
		t.Fatal(err)
	}

	SetLocalProfileInfo("stale", "stale-cid", "stale-key")
	if err := RestoreLocalProfileInfo("identity-b"); err != nil {
		t.Fatal(err)
	}
	localProfileMu.RLock()
	gotName, gotCID, gotKey := localProfile.displayName, localProfile.avatarCID, localProfile.avatarKey
	localProfileMu.RUnlock()
	if gotName != "Bob" || gotCID != "cid-b" || gotKey != "key-b" {
		t.Fatalf("restored wrong identity profile: name=%q cid=%q key=%q", gotName, gotCID, gotKey)
	}

	if err := RestoreLocalProfileInfo("identity-without-profile"); err == nil {
		t.Fatal("expected missing profile row to return an error")
	}
	localProfileMu.RLock()
	gotName, gotCID, gotKey = localProfile.displayName, localProfile.avatarCID, localProfile.avatarKey
	localProfileMu.RUnlock()
	if gotName != "" || gotCID != "" || gotKey != "" {
		t.Fatalf("missing profile retained previous identity data: name=%q cid=%q key=%q", gotName, gotCID, gotKey)
	}
}
