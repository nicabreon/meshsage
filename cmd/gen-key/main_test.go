package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/storage"
)

func TestRunWritesPrivateIdentityInNodeCompatibleFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.key")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-out", path}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v (stderr: %s)", err, stderr.String())
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat identity: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("identity file mode = %04o, want 0600", got)
	}

	loaded, err := storage.LoadPrivateKey(path)
	if err != nil {
		t.Fatalf("node-compatible identity load failed: %v", err)
	}
	loadedID, err := peer.IDFromPrivateKey(loaded)
	if err != nil {
		t.Fatalf("derive loaded peer ID: %v", err)
	}
	wantOutput := "peer_id: " + loadedID.String() + "\nidentity_file: " + path + "\n"
	if got := stdout.String(); got != wantOutput {
		t.Fatalf("command output = %q, want only public identity and path %q", got, wantOutput)
	}
}

func TestRunRefusesToOverwriteExistingIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.key")
	original := []byte("preserve this existing identity")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatalf("create existing file: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"-out", path}, &stdout, &stderr); err == nil {
		t.Fatal("run unexpectedly replaced an existing identity")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read existing file: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("existing file changed: got %q, want original bytes", got)
	}
	if stdout.Len() != 0 {
		t.Fatalf("failed command unexpectedly printed output: %q", stdout.String())
	}
}
