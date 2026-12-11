package storage

import (
	"testing"
	"time"
)

func TestPruneOwnPreKeys(t *testing.T) {
	if err := InitDatabase(":memory:"); err != nil {
		t.Fatal(err)
	}
	defer DB().Close()
	for _, id := range []string{"fresh", "used-recent", "used-old", "unused-old"} {
		if err := SavePreKey("me", id, "pub", "priv-"+id, "sig"); err != nil {
			t.Fatal(err)
		}
	}
	// A relay's public-only copy of someone else's key must never be touched.
	if err := SavePreKey("me", "public-only", "pub", "", "sig"); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-400 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := MarkPreKeyUsed("used-recent"); err != nil {
		t.Fatal(err)
	}
	mustExec(`UPDATE prekeys SET used_at = ? WHERE key_id = 'used-old'`, old)
	mustExec(`UPDATE prekeys SET created_at = ? WHERE key_id IN ('unused-old', 'public-only')`, old)

	n, err := PruneOwnPreKeys("me", 8*24*time.Hour, 180*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d keys, want 2", n)
	}
	for id, want := range map[string]bool{"fresh": true, "used-recent": true, "used-old": false, "unused-old": false, "public-only": true} {
		var exists bool
		if err := DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM prekeys WHERE key_id = ?)`, id).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Errorf("%s: exists=%v, want %v", id, exists, want)
		}
	}
	// MarkPreKeyUsed keeps the FIRST use time.
	mustExec(`UPDATE prekeys SET used_at = ? WHERE key_id = 'used-recent'`, old)
	if err := MarkPreKeyUsed("used-recent"); err != nil {
		t.Fatal(err)
	}
	var usedAt string
	if err := DB().QueryRow(`SELECT used_at FROM prekeys WHERE key_id = 'used-recent'`).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt[:10] != old[:10] {
		t.Fatalf("used_at overwritten: %s", usedAt)
	}
}
