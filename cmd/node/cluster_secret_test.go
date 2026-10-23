package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadClusterKeyRequiresPrivateFileOnlyForDedicatedRole(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	path := filepath.Join(t.TempDir(), "cluster.key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CLUSTER_SECRET_FILE": path,
		"CLUSTER_SECRET":      "legacy-env-value-is-ignored-for-client",
	}
	lookup := func(name string) (string, bool) {
		value, ok := env[name]
		return value, ok
	}

	loaded, err := loadClusterKey(false, false, lookup)
	if err != nil || loaded != nil {
		t.Fatalf("ordinary node loaded a cluster key: key=%v err=%v", loaded, err)
	}
	loaded, err = loadClusterKey(true, false, func(name string) (string, bool) {
		if name == "CLUSTER_SECRET" {
			return "", false
		}
		return lookup(name)
	})
	if err != nil {
		t.Fatalf("dedicated node rejected private-file configuration: %v", err)
	}
	if len(loaded) != len(key) {
		t.Fatalf("loaded key length = %d, want %d", len(loaded), len(key))
	}
	for i := range key {
		if loaded[i] != key[i] {
			t.Fatal("loaded key does not match configured file")
		}
	}
}

func TestLoadClusterKeyRejectsMissingOrLegacyConfiguration(t *testing.T) {
	for _, test := range []struct {
		name string
		env  map[string]string
	}{
		{name: "missing"},
		{name: "legacy alongside file", env: map[string]string{"CLUSTER_SECRET": "legacy", "CLUSTER_SECRET_FILE": "/ignored"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lookup := func(name string) (string, bool) {
				value, ok := test.env[name]
				return value, ok
			}
			if _, err := loadClusterKey(true, false, lookup); err == nil {
				t.Fatal("accepted missing or legacy cluster configuration")
			}
		})
	}
	if _, err := loadClusterKey(true, true, func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("accepted dedicated client-only role")
	}
}
