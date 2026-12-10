package protocol

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadClusterSecretFile(t *testing.T) {
	key := make([]byte, clusterSecretSize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	for _, suffix := range []string{"", "\n"} {
		t.Run("newline_"+strings.ReplaceAll(suffix, "\n", "yes"), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cluster.key")
			contents := []byte(hex.EncodeToString(key) + suffix)
			if err := os.WriteFile(path, contents, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadClusterSecretFile(path)
			if err != nil {
				t.Fatalf("LoadClusterSecretFile: %v", err)
			}
			if !bytes.Equal(got, key) {
				t.Fatal("loaded key does not match file")
			}
		})
	}
}

func TestLoadClusterSecretFileAcceptsOwnerReadOnlyMode(t *testing.T) {
	key := make([]byte, clusterSecretSize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	path := filepath.Join(t.TempDir(), "cluster.key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)), 0400); err != nil {
		t.Fatal(err)
	}
	got, err := LoadClusterSecretFile(path)
	if err != nil {
		t.Fatalf("LoadClusterSecretFile: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("loaded key does not match file")
	}
}

func TestLoadClusterSecretFileRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{name: "empty"},
		{name: "short", content: strings.Repeat("a", 62)},
		{name: "non_hex", content: strings.Repeat("g", 64)},
		{name: "extra_newline", content: strings.Repeat("1", 64) + "\n\n"},
		{name: "repeated_key", content: strings.Repeat("a", 64)},
		{name: "world_readable", content: strings.Repeat("12", 32), mode: 0644},
	}
	for _, period := range []int{2, 3, 4, 8, 16} {
		key := make([]byte, clusterSecretSize)
		for i := range key {
			key[i] = byte(i%period + 1)
		}
		tests = append(tests, struct {
			name    string
			content string
			mode    os.FileMode
		}{name: fmt.Sprintf("repeated_pattern_%d", period), content: hex.EncodeToString(key)})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cluster.key")
			mode := test.mode
			if mode == 0 {
				mode = 0600
			}
			if err := os.WriteFile(path, []byte(test.content), mode); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadClusterSecretFile(path); err == nil {
				t.Fatal("accepted invalid cluster secret file")
			} else if strings.Contains(err.Error(), test.content) && test.content != "" {
				t.Fatal("error message exposed file content")
			}
		})
	}
}

func TestLoadClusterSecretFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "cluster.key")
	if err := os.WriteFile(target, []byte(strings.Repeat("12", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClusterSecretFile(link); err == nil {
		t.Fatal("accepted symlink cluster secret")
	}
}

func TestLoadClusterSecretFileRejectsForeignOwnerWhenRoot(t *testing.T) {
	uid, ok := effectiveUserID()
	if !ok || uid != "0" {
		t.Skip("requires root to assign a foreign owner")
	}
	path := filepath.Join(t.TempDir(), "cluster.key")
	if err := os.WriteFile(path, []byte(strings.Repeat("12", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := chownClusterSecret(path, 1); err != nil {
		t.Skipf("cannot change test file owner: %v", err)
	}
	if _, err := LoadClusterSecretFile(path); err == nil {
		t.Fatal("accepted cluster secret owned by another user")
	}
}

func TestLoadClusterSecretFileRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cluster.key")
	if err := makeClusterSecretFIFO(path); err != nil {
		t.Skipf("cannot create test FIFO: %v", err)
	}
	start := time.Now()
	if _, err := LoadClusterSecretFile(path); err == nil {
		t.Fatal("accepted FIFO as a cluster secret")
	}
	if time.Since(start) > time.Second {
		t.Fatal("FIFO validation blocked")
	}
}
