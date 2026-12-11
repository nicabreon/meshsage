package storage

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression: InitDatabase set the global handle to nil while goroutines of
// the previous node could still use it (data race, nil-pointer panic), and the
// old handle was closed in a background goroutine.
func TestDatabaseSwapAndCloseUnderConcurrentUse(t *testing.T) {
	dir := t.TempDir()
	if err := InitDatabase(filepath.Join(dir, "a.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = CloseDatabase() })

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var queries atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Errors ("database is closed") are fine; panics are not.
				_ = GetPreKeyCount("someone")
				_, _ = GetMailboxMessages("coord")
				queries.Add(1)
			}
		}()
	}
	for i := 0; i < 20; i++ {
		if err := InitDatabase(filepath.Join(dir, "b.db")); err != nil {
			t.Fatal(err)
		}
		if i%5 == 4 {
			if err := CloseDatabase(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	close(stop)
	wg.Wait()
	if queries.Load() == 0 {
		t.Fatal("no concurrent queries ran")
	}
}

// After CloseDatabase the database files can be deleted without leaving
// -wal/-shm side files, and late callers get errors instead of panics.
func TestCloseDatabaseReleasesFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.db")
	if err := InitDatabase(path); err != nil {
		t.Fatal(err)
	}
	if err := SaveMailboxMessage("h1", "coord", "sender", "payload"); err != nil {
		t.Fatal(err)
	}
	if err := CloseDatabase(); err != nil {
		t.Fatal(err)
	}
	if err := SaveMailboxMessage("h2", "coord", "sender", "payload"); err == nil {
		t.Fatal("write after close must fail")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if st, err := os.Stat(path + suffix); err == nil && st.Size() > 0 {
			t.Fatalf("%s still has %d bytes after close", suffix, st.Size())
		}
	}
	// Reopening the same file sees the committed row.
	if err := InitDatabase(path); err != nil {
		t.Fatal(err)
	}
	defer CloseDatabase()
	msgs, err := GetMailboxMessages("coord")
	if err != nil || len(msgs) != 1 {
		t.Fatalf("reopened db: %d messages, err %v", len(msgs), err)
	}
}
