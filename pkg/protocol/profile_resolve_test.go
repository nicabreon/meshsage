package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

func signedProfileResponse(t *testing.T, key crypto.PrivKey, responsePeerID, name, cid string) string {
	t.Helper()
	ts := fmt.Sprintf("%d", time.Now().Unix())
	sig, err := key.Sign([]byte(responsePeerID + name + cid + ts))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("FOUND %s %s %s %s %s", responsePeerID, name, cid, ts, base64.StdEncoding.EncodeToString(sig))
}

func newProfileTestIdentity(t *testing.T) (crypto.PrivKey, peer.ID) {
	t.Helper()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, id
}

func TestCacheVerifiedProfileResponseIgnoresUnverifiedRelayMetadata(t *testing.T) {
	key, id := newProfileTestIdentity(t)
	if err := corestore.InitDatabase(filepath.Join(t.TempDir(), "profile-resolve.db")); err != nil {
		t.Fatal(err)
	}
	cachedPath := filepath.Join(t.TempDir(), "signed.jpg")
	if err := os.WriteFile(cachedPath, []byte("cached-avatar"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := corestore.SavePeerProfile(id.String(), "Signed Alice", "cid-signed", "e2ee-key", cachedPath); err != nil {
		t.Fatal(err)
	}

	// A relay's unsigned cache response must not overwrite already authenticated
	// display name, CID, key, or cached path.
	response := "FOUND_UNVERIFIED " + id.String() + " Relay Alice cid-forged"
	if _, _, ok := cacheVerifiedProfileResponse(id.String(), response); ok {
		t.Fatal("unverified relay metadata was accepted")
	}
	name, cid, avatarKey, localPath, err := corestore.GetPeerProfile(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if name != "Signed Alice" || cid != "cid-signed" || avatarKey != "e2ee-key" || localPath != cachedPath {
		t.Fatalf("unsigned relay changed cached profile: name=%q cid=%q key=%q path=%q", name, cid, avatarKey, localPath)
	}

	// A valid owner signature may update public metadata, while the E2EE key is
	// merged locally and never sourced from this public response.
	valid := signedProfileResponse(t, key, id.String(), "Alice  v2", "cid-v2")
	if gotName, gotCID, ok := cacheVerifiedProfileResponse(id.String(), valid); !ok || gotName != "Alice  v2" || gotCID != "cid-v2" {
		t.Fatalf("valid signed metadata was not cached: name=%q cid=%q ok=%t", gotName, gotCID, ok)
	}
	name, cid, avatarKey, localPath, err = corestore.GetPeerProfile(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if name != "Alice  v2" || cid != "cid-v2" || avatarKey != "e2ee-key" || localPath != "" {
		t.Fatalf("signed update merged incorrectly: name=%q cid=%q key=%q path=%q", name, cid, avatarKey, localPath)
	}
}

func TestVerifySignedProfileResponseRequiresQueriedPeerIdentity(t *testing.T) {
	ownerKey, ownerID := newProfileTestIdentity(t)
	otherKey, otherID := newProfileTestIdentity(t)

	valid := signedProfileResponse(t, ownerKey, ownerID.String(), "Owner", "cid-owner")
	if name, cid, _, ok := verifySignedProfileResponse(ownerID.String(), valid); !ok || name != "Owner" || cid != "cid-owner" {
		t.Fatalf("valid owner response rejected: name=%q cid=%q ok=%t", name, cid, ok)
	}

	other := signedProfileResponse(t, otherKey, otherID.String(), "Other", "cid-other")
	if name, cid, _, ok := verifySignedProfileResponse(ownerID.String(), other); ok {
		t.Fatalf("response for a different peer was accepted: name=%q cid=%q", name, cid)
	}

	// Even if the response names the requested peer, a signature made with a
	// different private key must not authenticate the record.
	wrongSigner := signedProfileResponse(t, otherKey, ownerID.String(), "Owner", "cid-attacker")
	if name, cid, _, ok := verifySignedProfileResponse(ownerID.String(), wrongSigner); ok {
		t.Fatalf("response signed by another identity was accepted: name=%q cid=%q", name, cid)
	}
}
