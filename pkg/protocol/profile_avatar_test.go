package protocol

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

func setupAvatarDownloadTest(t *testing.T, peerID, cid, key string) {
	t.Helper()
	if err := corestore.InitDatabase(filepath.Join(t.TempDir(), "storage.db")); err != nil {
		t.Fatal(err)
	}
	if err := corestore.SavePeerProfile(peerID, "Contact", cid, key, ""); err != nil {
		t.Fatal(err)
	}
	for _, state := range []*sync.Map{&ongoingDownloads, &completedDownloads, &failedDownloads} {
		state.Range(func(k, _ any) bool { state.Delete(k); return true })
	}
}

func waitAvatarDownload(t *testing.T, peerID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := ongoingDownloads.Load(peerID); !ok {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatalf("avatar download for %s did not finish", peerID)
}

func TestAvatarDownloadFailureCanRetryAfterCooldown(t *testing.T) {
	const peerID, cid, key = "peer-retry", "cid-retry", "key-retry"
	setupAvatarDownloadTest(t, peerID, cid, key)
	var calls atomic.Int32
	get := func(context.Context, string, string) ([]byte, string, error) {
		if calls.Add(1) == 1 {
			return nil, "", os.ErrNotExist
		}
		return []byte("avatar"), "", nil
	}

	triggerAvatarDownload(peerID, cid, key, get)
	waitAvatarDownload(t, peerID)
	if HasAttemptedAvatarDownload(peerID, cid) {
		t.Fatal("failed download was reported as completed")
	}
	triggerAvatarDownload(peerID, cid, key, get)
	time.Sleep(25 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("failure cooldown did not suppress immediate retry: calls=%d", got)
	}
	failedDownloads.Store(peerID+":"+cid, time.Now().Add(-avatarDownloadRetryCooldown-time.Second))
	triggerAvatarDownload(peerID, cid, key, get)
	waitAvatarDownload(t, peerID)
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected retry after cooldown, got %d download calls", got)
	}
	_, _, _, localPath, err := corestore.GetPeerProfile(peerID)
	if err != nil || localPath == "" {
		t.Fatalf("successful retry did not save profile path: path=%q err=%v", localPath, err)
	}
}

func TestAvatarManualClearPreservesInFlightGuard(t *testing.T) {
	const peerID, cid, key = "peer-concurrent", "cid-concurrent", "key-concurrent"
	setupAvatarDownloadTest(t, peerID, cid, key)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	get := func(context.Context, string, string) ([]byte, string, error) {
		calls.Add(1)
		close(started)
		<-release
		return []byte("avatar"), "", nil
	}
	triggerAvatarDownload(peerID, cid, key, get)
	<-started
	ClearAvatarDownloadAttempt(peerID)
	triggerAvatarDownload(peerID, cid, key, get)
	if got := calls.Load(); got != 1 {
		t.Fatalf("manual clear broke in-flight guard: calls=%d", got)
	}
	close(release)
	waitAvatarDownload(t, peerID)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected one download, got %d", got)
	}
}

func TestAvatarStaleDownloadCannotUpdateNewProfile(t *testing.T) {
	const peerID = "peer-stale"
	setupAvatarDownloadTest(t, peerID, "cid-old", "key-old")
	started := make(chan struct{})
	release := make(chan struct{})
	get := func(context.Context, string, string) ([]byte, string, error) {
		close(started)
		<-release
		return []byte("old avatar"), "", nil
	}
	triggerAvatarDownload(peerID, "cid-old", "key-old", get)
	<-started
	if err := corestore.SavePeerProfile(peerID, "New name", "cid-new", "key-new", ""); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitAvatarDownload(t, peerID)
	name, cid, key, path, err := corestore.GetPeerProfile(peerID)
	if err != nil || name != "New name" || cid != "cid-new" || key != "key-new" || path != "" {
		t.Fatalf("stale download changed current profile: name=%q cid=%q key=%q path=%q err=%v", name, cid, key, path, err)
	}
	files, err := filepath.Glob(filepath.Join(corestore.DataDir, "profiles", "avatar-*.jpg"))
	if err != nil || len(files) != 0 {
		t.Fatalf("stale downloaded file was not removed: files=%v err=%v", files, err)
	}
}

func TestAvatarStaleDownloadCannotUpdateKeyChangedProfile(t *testing.T) {
	const peerID = "peer-stale-key"
	setupAvatarDownloadTest(t, peerID, "cid-same", "key-old")
	started := make(chan struct{})
	release := make(chan struct{})
	get := func(context.Context, string, string) ([]byte, string, error) {
		close(started)
		<-release
		return []byte("old avatar"), "", nil
	}
	triggerAvatarDownload(peerID, "cid-same", "key-old", get)
	<-started
	if err := corestore.SavePeerProfile(peerID, "Contact", "cid-same", "key-new", ""); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitAvatarDownload(t, peerID)
	_, cid, key, path, err := corestore.GetPeerProfile(peerID)
	if err != nil || cid != "cid-same" || key != "key-new" || path != "" {
		t.Fatalf("stale key download changed current profile: cid=%q key=%q path=%q err=%v", cid, key, path, err)
	}
	files, err := filepath.Glob(filepath.Join(corestore.DataDir, "profiles", "avatar-*.jpg"))
	if err != nil || len(files) != 0 {
		t.Fatalf("stale downloaded file was not removed: files=%v err=%v", files, err)
	}
}

func TestAvatarDownloadRechecksDeletedCachedFile(t *testing.T) {
	const peerID, cid, key = "peer-missing", "cid-missing", "key-missing"
	setupAvatarDownloadTest(t, peerID, cid, key)
	var calls atomic.Int32
	get := func(context.Context, string, string) ([]byte, string, error) {
		calls.Add(1)
		return []byte("avatar"), "", nil
	}
	triggerAvatarDownload(peerID, cid, key, get)
	waitAvatarDownload(t, peerID)
	_, _, _, localPath, err := corestore.GetPeerProfile(peerID)
	if err != nil || localPath == "" {
		t.Fatalf("download did not save path: path=%q err=%v", localPath, err)
	}
	if err := os.Remove(localPath); err != nil {
		t.Fatal(err)
	}
	if HasAttemptedAvatarDownload(peerID, cid) {
		t.Fatal("dedupe check reported success after the cached file was deleted")
	}
	triggerAvatarDownload(peerID, cid, key, get)
	waitAvatarDownload(t, peerID)
	if got := calls.Load(); got != 2 {
		t.Fatalf("deleted cached file was not downloaded again: calls=%d", got)
	}
}

func TestAvatarFilePathIsScopedByPeer(t *testing.T) {
	setupAvatarDownloadTest(t, "peer-one", "same-cid", "same-key")
	first := avatarFilePath("peer-one", "same-cid", "same-key")
	second := avatarFilePath("peer-two", "same-cid", "same-key")
	if first == second {
		t.Fatalf("different peers share avatar path %q", first)
	}
}
