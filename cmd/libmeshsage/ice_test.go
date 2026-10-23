package main

import (
	"context"
	"strings"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/turn"
)

func TestTurnCredentialsOnlyRequestedFromSeedIDs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	other, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	turn.NewServer(relay, []byte(strings.Repeat("z", 32)), []string{"turn:103.127.138.103:3478"})
	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, h := range []peer.AddrInfo{{ID: relay.ID(), Addrs: relay.Addrs()}, {ID: other.ID(), Addrs: other.Addrs()}} {
		if err := client.Connect(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := peer.AddrInfoToP2pAddrs(&peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()})
	if err != nil {
		t.Fatal(err)
	}
	seeds := []string{addrs[0].String()}
	cache := turn.NewCredentialCache()
	got := turnCredentialsFromSeeds(ctx, client, seeds, cache)
	if len(got) != 1 {
		t.Fatalf("returned %d credential sets; want one pinned seed", len(got))
	}
	if got[0].URLs[0] != "turn:103.127.138.103:3478" {
		t.Fatalf("unexpected credentials: %+v", got[0])
	}
}
