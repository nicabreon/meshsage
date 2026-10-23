package protocol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
)

func TestMeshsageProtocolStreamUsesReservedLimitedRelayConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	relayHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.ForceReachabilityPublic(),
		libp2p.EnableRelayService(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relayHost.Close() })

	bob, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.EnableRelay())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	alice, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.EnableRelay())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = alice.Close() })

	bob.SetStreamHandler(MessagingProtocolID, func(stream libnetwork.Stream) {
		_ = stream.Close()
	})
	reservation, err := client.Reserve(ctx, bob, peer.AddrInfo{ID: relayHost.ID(), Addrs: relayHost.Addrs()})
	if err != nil {
		t.Fatalf("reserve circuit relay slot: %v", err)
	}
	circuitAddrs := reservation.Addrs
	if len(circuitAddrs) == 0 {
		// Loopback addresses are not vouched into the relay's response. The
		// reservation itself succeeded, so construct the normal circuit path.
		for _, relayAddr := range relayHost.Addrs() {
			addr, err := ma.NewMultiaddr(fmt.Sprintf("%s/p2p/%s/p2p-circuit/p2p/%s", relayAddr, relayHost.ID(), bob.ID()))
			if err != nil {
				t.Fatalf("construct reserved circuit address: %v", err)
			}
			circuitAddrs = append(circuitAddrs, addr)
		}
	}
	if len(circuitAddrs) == 0 {
		t.Fatal("could not construct a reserved circuit address")
	}
	for _, addr := range circuitAddrs {
		if !strings.Contains(addr.String(), "/p2p-circuit") {
			t.Fatalf("reservation address is not circuit-routed: %s", addr)
		}
	}
	alice.Peerstore().AddAddrs(bob.ID(), circuitAddrs, time.Minute)
	if err := alice.Connect(ctx, peer.AddrInfo{ID: bob.ID(), Addrs: circuitAddrs}); err != nil {
		t.Fatalf("connect to Bob through reserved circuit: %v", err)
	}
	conns := alice.Network().ConnsToPeer(bob.ID())
	if len(conns) == 0 || !conns[0].Stat().Limited {
		t.Fatal("test did not establish a limited circuit connection to Bob")
	}

	// The unmodified BasicHost.NewStream rejects an established limited circuit
	// connection. Prove the precondition before checking our application helper.
	streamCtx, streamCancel := context.WithTimeout(ctx, time.Second)
	defer streamCancel()
	_, err = alice.NewStream(streamCtx, bob.ID(), MessagingProtocolID)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("default NewStream error = %v, want timeout on limited connection", err)
	}

	stream, err := openMeshsageStream(ctx, alice, bob.ID(), MessagingProtocolID)
	if err != nil {
		t.Fatalf("open Meshsage stream on reserved circuit: %v", err)
	}
	defer stream.Close()
	if got := stream.Protocol(); got != MessagingProtocolID {
		t.Fatalf("negotiated protocol = %q, want %q", got, MessagingProtocolID)
	}
	if !stream.Conn().Stat().Limited {
		t.Fatal("Meshsage stream unexpectedly used a non-limited connection")
	}
}
