package protocol

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestProfileRefreshEnvelopeCarriesExactCurrentMetadata(t *testing.T) {
	previous := snapshotLocalProfile()
	defer SetLocalProfileInfo(previous.displayName, previous.avatarCID, previous.avatarKey)
	SetLocalProfileInfo("Alice  Example", "bafk-current-avatar", "secret-avatar-key")
	snapshot := snapshotLocalProfile()
	env, err := newProfileUpdateEnvelope("refresh-id", 123, snapshot.displayName, snapshot.avatarCID, snapshot.avatarKey)
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != MsgTypeProfileUpdate || env.ID != "refresh-id" || env.Timestamp != 123 {
		t.Fatalf("unexpected profile refresh envelope metadata: type=%q id=%q timestamp=%d", env.Type, env.ID, env.Timestamp)
	}
	var payload profileUpdatePayload
	if err := json.Unmarshal([]byte(env.Content), &payload); err != nil {
		t.Fatalf("profile refresh content is not valid JSON: %v", err)
	}
	if payload.DisplayName != "Alice  Example" || payload.AvatarCID != "bafk-current-avatar" || payload.AvatarKey != "secret-avatar-key" {
		t.Fatal("profile refresh envelope did not preserve exact profile fields")
	}
}

func profileUpdateTestTargets(t *testing.T, count int) []profileUpdateTarget {
	t.Helper()
	updates := make([]profileUpdateTarget, 0, count)
	for i := 0; i < count; i++ {
		key, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id, err := peer.IDFromPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		updates = append(updates, profileUpdateTarget{
			peerID:   id,
			envelope: MessageEnvelope{Type: MsgTypeProfileUpdate},
		})
	}
	return updates
}

func TestBroadcastProfileUpdatesWaitsForSecureSendBeforeReturn(t *testing.T) {
	updates := profileUpdateTestTargets(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var prematureCancellation atomic.Bool

	go func() {
		broadcastProfileUpdates(ctx, updates, func(sendCtx context.Context, _ peer.ID, _ MessageEnvelope) error {
			close(started)
			select {
			case <-release:
				prematureCancellation.Store(sendCtx.Err() != nil)
				return nil
			case <-sendCtx.Done():
				prematureCancellation.Store(true)
				return sendCtx.Err()
			}
		})
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("profile update send did not start")
	}
	select {
	case <-done:
		t.Fatal("broadcast returned before the secure send completed")
	case <-time.After(20 * time.Millisecond):
	}

	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("broadcast did not return after the secure send completed")
	}
	if prematureCancellation.Load() {
		t.Fatal("send context was canceled before delivery completed")
	}
}

func TestBroadcastProfileUpdatesBoundsConcurrencyAndHonorsDeadline(t *testing.T) {
	updates := profileUpdateTestTargets(t, profileUpdateMaxConcurrentSends*3)
	var active, maximum, completed atomic.Int32
	broadcastProfileUpdates(context.Background(), updates, func(_ context.Context, _ peer.ID, _ MessageEnvelope) error {
		current := active.Add(1)
		for observed := maximum.Load(); current > observed && !maximum.CompareAndSwap(observed, current); observed = maximum.Load() {
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		completed.Add(1)
		return nil
	})
	if got := maximum.Load(); got > profileUpdateMaxConcurrentSends {
		t.Fatalf("broadcast exceeded concurrency limit: got %d, limit %d", got, profileUpdateMaxConcurrentSends)
	}
	if got := completed.Load(); got != int32(len(updates)) {
		t.Fatalf("broadcast returned before all sends completed: got %d of %d", got, len(updates))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	broadcastProfileUpdates(ctx, updates[:1], func(sendCtx context.Context, _ peer.ID, _ MessageEnvelope) error {
		<-sendCtx.Done()
		return sendCtx.Err()
	})
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("broadcast did not stop promptly after its context deadline: elapsed %s", elapsed)
	}
}
