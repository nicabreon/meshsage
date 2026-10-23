package turn

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestRESTCredentialAndPeerBinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := &Server{secret: []byte(strings.Repeat("s", 32)), urls: []string{"turn:103.127.138.103:3478"}, now: func() time.Time { return now }, cache: map[peer.ID]cacheEntry{}, lastByPeer: map[peer.ID]time.Time{}}
	p1, p2 := peer.ID("12D3KooWExampleA"), peer.ID("12D3KooWExampleB")
	c1, err := s.credentials(p1)
	if err != nil {
		t.Fatal(err)
	}
	c1Again, err := s.credentials(p1)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Username != c1Again.Username || c1.Credential != c1Again.Credential {
		t.Fatal("credentials changed before refresh window")
	}
	c2, err := s.credentials(p2)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Username == c2.Username || c1.Credential == c2.Credential {
		t.Fatal("credentials were not bound to authenticated peer")
	}
	m := hmac.New(sha1.New, s.secret)
	_, _ = m.Write([]byte(c1.Username))
	if got := base64.StdEncoding.EncodeToString(m.Sum(nil)); got != c1.Credential {
		t.Fatalf("credential does not match coturn REST HMAC-SHA1")
	}
	if c1.ExpiresAt != now.Add(time.Hour).Unix() {
		t.Fatalf("expiry=%d", c1.ExpiresAt)
	}
}

func TestValidateCredentialsPinsHostAndExpiry(t *testing.T) {
	now := time.Now()
	c := Credentials{URLs: []string{"turn:103.127.138.103:3478"}, Username: fmt.Sprintf("%d:%s", now.Add(time.Hour).Unix(), strings.Repeat("a", 22)), Credential: base64.StdEncoding.EncodeToString(make([]byte, sha1.Size)), ExpiresAt: now.Add(time.Hour).Unix()}
	if err := ValidateCredentials(c, now); err != nil {
		t.Fatal(err)
	}
	c.URLs = []string{"turn:attacker.example:3478"}
	if err := ValidateCredentials(c, now); err == nil {
		t.Fatal("accepted unpinned TURN host")
	}
}

func TestDedicatedServerConfigurationRequiresPrivateSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(nil, false, path, "turn:103.127.138.103:3478"); err == nil {
		t.Fatal("enabled on non-dedicated node")
	}
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := LoadServer(h, true, path, "turn:103.127.138.103:3478"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(h, true, path, "turn:103.127.138.103:3478"); err != nil {
		t.Fatalf("service-group-readable secret rejected: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(h, true, path, "turn:103.127.138.103:3478"); err == nil {
		t.Fatal("accepted broadly readable secret")
	}
}

func TestStreamUsesAuthenticatedRemoteIdentityAndRejectsPeerIDField(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := NewServer(relay, []byte(strings.Repeat("k", 32)), []string{"turn:103.127.138.103:3478"})
	if err := client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}); err != nil {
		t.Fatal(err)
	}
	creds, err := Client(ctx, client, relay.ID())
	if err != nil {
		t.Fatal(err)
	}
	want, err := server.credentials(client.ID())
	if err != nil {
		t.Fatal(err)
	}
	if creds.Username != want.Username || creds.Credential != want.Credential {
		t.Fatal("server did not derive TURN identity from authenticated stream peer")
	}

	stream, err := client.NewStream(ctx, relay.ID(), ProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stream.Write([]byte(fmt.Sprintf(`{"op":"credentials","peer_id":%q}`+"\n", relay.ID().String())))
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(time.Second))
	var response wireResponse
	if err := json.NewDecoder(stream).Decode(&response); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	if response.OK {
		t.Fatal("accepted caller-selected peer identity field")
	}
}

func TestCredentialCacheConcurrentRefreshIsSerialized(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	NewServer(relay, []byte(strings.Repeat("q", 32)), []string{"turn:103.127.138.103:3478"})
	if err := client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}); err != nil {
		t.Fatal(err)
	}
	cache := NewCredentialCache()
	var wg sync.WaitGroup
	results := make(chan Credentials, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := cache.Get(ctx, client, relay.ID())
			if e != nil {
				errs <- e
				return
			}
			results <- c
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var username string
	for c := range results {
		if username == "" {
			username = c.Username
		}
		if username != c.Username {
			t.Fatal("concurrent cache requests returned different credentials")
		}
	}
}
