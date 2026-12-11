package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/p2p/net/mock"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

// Regression: a second message to a NEW contact sent while the first X3DH
// handshake was still fetching the pre-key failed at once with
// "X3DH handshake cooldown active". It must wait and then use the session.
func TestSecondMessageDuringFirstX3DHWaitsForSession(t *testing.T) {
	require.NoError(t, store.InitDatabase(filepath.Join(t.TempDir(), "storage.db")))
	t.Cleanup(func() { _ = store.DB().Close() })
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	alice, err := mn.GenPeer()
	require.NoError(t, err)
	bob, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	x3dhInitiateCooldown.Delete(bob.ID().String())
	t.Cleanup(func() { x3dhInitiateCooldown.Delete(bob.ID().String()) })

	private, public, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	sig, err := bob.Peerstore().PrivKey(bob.ID()).Sign(public)
	require.NoError(t, err)
	require.NoError(t, store.SavePreKey(bob.ID().String(), "second-msg-prekey",
		base64.StdEncoding.EncodeToString(public), base64.StdEncoding.EncodeToString(private),
		base64.StdEncoding.EncodeToString(sig)))
	arrived := make(chan struct{}, 4)
	release := make(chan struct{})
	bob.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) {
		arrived <- struct{}{}
		<-release
		handlePreKeyStreamWithHost(bob, s)
	})
	require.NoError(t, alice.Peerstore().AddProtocols(bob.ID(), PreKeyProtocolID))
	require.NoError(t, mn.ConnectAllButSelf())

	payload := func(id string) []byte {
		env := MessageEnvelope{ID: id, Type: MsgTypeText, Content: id, Timestamp: 1}
		s, err := alice.Peerstore().PrivKey(alice.ID()).Sign([]byte(id + id))
		require.NoError(t, err)
		env.Signature = base64.StdEncoding.EncodeToString(s)
		env.MinePoW(16)
		b, err := json.Marshal(env)
		require.NoError(t, err)
		return b
	}
	type res struct {
		wire string
		err  error
	}
	send := func(id string) chan res {
		ch := make(chan res, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			w, err := PrepareSecureEnvelope(ctx, alice, alice.Peerstore().PrivKey(alice.ID()), bob.ID(), payload(id))
			ch <- res{w, err}
		}()
		return ch
	}

	first := send("first")
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("first handshake did not reach the pre-key fetch")
	}
	second := send("second")
	select {
	case r := <-second:
		t.Fatalf("second message returned before the handshake finished: %q %v", r.wire, r.err)
	case <-time.After(500 * time.Millisecond):
	}
	close(release)

	r1 := <-first
	require.NoError(t, r1.err)
	require.Regexp(t, `^X3DH:`, r1.wire)
	r2 := <-second
	require.NoError(t, r2.err, "second message must wait for the in-flight handshake")
	require.Regexp(t, `^DR:`, r2.wire)
}
