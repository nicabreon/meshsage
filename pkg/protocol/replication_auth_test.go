package protocol

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	corenet "github.com/nicabreon/meshsage/pkg/network"
)

func TestClusterHMACRejectsShortKeysWrongKeysAndTampering(t *testing.T) {
	event := ClusterEvent{Type: "MAILBOX_ADD", Hash: "hash", OwnerID: "owner", Payload: "payload"}
	if got := GenerateClusterHMAC(event, nil); got != "" {
		t.Fatal("generated HMAC with a nil key")
	}
	if VerifyClusterHMAC(event, nil) {
		t.Fatal("verified HMAC with a nil key")
	}
	if got := GenerateClusterHMAC(event, bytes.Repeat([]byte{0x7a}, clusterSecretSize-1)); got != "" {
		t.Fatal("generated HMAC with a short key")
	}
	if VerifyClusterHMAC(event, bytes.Repeat([]byte{0x7a}, clusterSecretSize-1)) {
		t.Fatal("verified HMAC with a short key")
	}
	key := make([]byte, clusterSecretSize)
	wrong := make([]byte, clusterSecretSize)
	for i := range key {
		key[i] = byte(i + 1)
		wrong[i] = byte(i + 33)
	}
	event.Signature = GenerateClusterHMAC(event, key)
	if !VerifyClusterHMAC(event, key) {
		t.Fatal("valid event failed verification")
	}
	if VerifyClusterHMAC(event, wrong) {
		t.Fatal("accepted event signed with another key")
	}
	event.Payload = "changed"
	if VerifyClusterHMAC(event, key) {
		t.Fatal("accepted tampered event")
	}
}

func TestClusterSyncRequiresExplicitConfigurationAndResetsOnRestart(t *testing.T) {
	previousDedicated, previousClientOnly := corenet.IsDedicated, corenet.IsClientOnly()
	corenet.IsDedicated = true
	corenet.SetIsClientOnly(false)
	defer func() {
		corenet.IsDedicated = previousDedicated
		corenet.SetIsClientOnly(previousClientOnly)
	}()

	clusterSyncRuntimeMutex.Lock()
	if clusterSyncRuntimeState != nil {
		clusterSyncRuntimeMutex.Unlock()
		t.Fatal("cluster sync runtime leaked from another test")
	}
	clusterSyncRuntimeMutex.Unlock()

	ctxPubSub, cancelPubSub := context.WithCancel(context.Background())
	defer cancelPubSub()
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := corenet.SetupPubSub(ctxPubSub, h); err != nil {
		t.Fatal(err)
	}

	if _, err := GetClusterSyncTopic(); err == nil {
		t.Fatal("exposed cluster topic without explicit key configuration")
	}
	BroadcastClusterEvent(context.Background(), ClusterEvent{Type: "MAILBOX_ADD"})

	first := testClusterKey(1)
	corenet.IsDedicated = false
	if err := SetupClusterSync(context.Background(), h, first); err == nil {
		t.Fatal("allowed ordinary node to join cluster sync")
	}
	corenet.IsDedicated = true
	if err := SetupClusterSync(context.Background(), h, bytes.Repeat([]byte{9}, clusterSecretSize)); err == nil {
		t.Fatal("accepted weak repeated cluster key")
	}
	ctxFirst, cancelFirst := context.WithCancel(context.Background())
	if err := SetupClusterSync(ctxFirst, h, first); err != nil {
		cancelFirst()
		t.Fatalf("setup first cluster key: %v", err)
	}
	cancelFirst()
	waitForClusterRuntime(t, nil)

	second := testClusterKey(61)
	ctxSecond, cancelSecond := context.WithCancel(context.Background())
	if err := SetupClusterSync(ctxSecond, h, second); err != nil {
		cancelSecond()
		t.Fatalf("setup second cluster key: %v", err)
	}
	clusterSyncRuntimeMutex.Lock()
	configured := append([]byte(nil), clusterSyncRuntimeState.key...)
	clusterSyncRuntimeMutex.Unlock()
	if !bytes.Equal(configured, second) {
		cancelSecond()
		t.Fatal("restart retained the previous cluster key")
	}
	zeroBytes(configured)
	cancelSecond()
	waitForClusterRuntime(t, nil)
}

func TestShortPreKeyIDsAreSafeForEventLogging(t *testing.T) {
	for _, id := range []string{"", "x", "12345678", "123456789"} {
		got := shortKeyID(id)
		want := id
		if len(id) > 8 {
			want = id[:8]
		}
		if got != want {
			t.Fatalf("shortKeyID(%q) = %q, want %q", id, got, want)
		}
	}
}

func testClusterKey(start byte) []byte {
	key := make([]byte, clusterSecretSize)
	for i := range key {
		key[i] = start + byte(i)
	}
	return key
}

func waitForClusterRuntime(t *testing.T, want *clusterSyncRuntime) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		clusterSyncRuntimeMutex.Lock()
		got := clusterSyncRuntimeState
		clusterSyncRuntimeMutex.Unlock()
		if got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("cluster sync runtime did not reset after cancellation")
}
