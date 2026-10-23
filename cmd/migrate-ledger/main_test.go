package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/protocol"
)

func TestApplyRejectsArtifactPathCollisionsAndOverwrite(t *testing.T) {
	key, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	previous := append([]string(nil), protocol.AuthorizedValidators...)
	protocol.AddAuthorizedValidator(id.String())
	t.Cleanup(func() { protocol.AuthorizedValidators = previous })
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "staged.db")
	identityPath := filepath.Join(dir, "validator.key")
	keyBytes, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityPath, keyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	exportPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(manifestPath, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(dbPath, identityPath, id.String(), true, false, manifestPath, exportPath); err == nil {
		t.Fatal("expected existing artifact refusal")
	}
	if err := run(dbPath, identityPath, id.String(), true, false, dbPath, exportPath); err == nil {
		t.Fatal("expected database path collision refusal")
	}
	if err := run(dbPath, identityPath, id.String(), true, false, identityPath, exportPath); err == nil {
		t.Fatal("expected identity path collision refusal")
	}
	contents, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "preserve" {
		t.Fatal("existing evidence file was modified")
	}
}
