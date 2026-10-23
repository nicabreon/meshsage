package network

import (
	"context"
	"testing"
	"time"

	"github.com/ipfs/boxo/bitswap"
	"github.com/ipfs/boxo/bitswap/network/bsnet"
	"github.com/ipfs/boxo/blockservice"
	"github.com/ipfs/boxo/blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-datastore"
	"github.com/libp2p/go-libp2p"
	corehost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestBitswapBackfillsPeersConnectedBeforeSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	newHost := func() corehost.Host {
		t.Helper()
		h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		if err != nil {
			t.Fatalf("create libp2p host: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	sender, receiver := newHost(), newHost()
	connectCtx, connectCancel := context.WithTimeout(ctx, 5*time.Second)
	defer connectCancel()
	if err := receiver.Connect(connectCtx, peer.AddrInfo{ID: sender.ID(), Addrs: sender.Addrs()}); err != nil {
		t.Fatalf("connect hosts before Bitswap setup: %v", err)
	}

	// Both Bitswap services start only after the full connection is established,
	// reproducing the Android startup race while keeping this test local-only.
	senderStore := blockstore.NewBlockstore(datastore.NewMapDatastore())
	receiverStore := blockstore.NewBlockstore(datastore.NewMapDatastore())
	senderExchange := newBitswapWithPeerBackfill(ctx, sender, nil, senderStore)
	receiverExchange := newBitswapWithPeerBackfill(ctx, receiver, nil, receiverStore)
	t.Cleanup(func() {
		_ = senderExchange.Close()
		_ = receiverExchange.Close()
	})
	senderBlocks := blockservice.New(senderStore, senderExchange)
	receiverBlocks := blockservice.New(receiverStore, receiverExchange)

	want := []byte("block served over a connection established before Bitswap startup")
	block := blocks.NewBlock(want)
	if err := senderBlocks.AddBlock(ctx, block); err != nil {
		t.Fatalf("seed sender blockstore: %v", err)
	}

	getCtx, getCancel := context.WithTimeout(ctx, 8*time.Second)
	defer getCancel()
	got, err := receiverBlocks.GetBlock(getCtx, block.Cid())
	if err != nil {
		t.Fatalf("fetch block from preconnected peer: %v", err)
	}
	if string(got.RawData()) != string(want) {
		t.Fatalf("fetched block mismatch: got %q want %q", got.RawData(), want)
	}
}

func TestBitswapWithoutBackfillCannotUseExistingConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	newHost := func() corehost.Host {
		t.Helper()
		h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		if err != nil {
			t.Fatalf("create libp2p host: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	sender, receiver := newHost(), newHost()
	connectCtx, connectCancel := context.WithTimeout(ctx, 5*time.Second)
	defer connectCancel()
	if err := receiver.Connect(connectCtx, peer.AddrInfo{ID: sender.ID(), Addrs: sender.Addrs()}); err != nil {
		t.Fatalf("connect hosts before Bitswap setup: %v", err)
	}

	// This is the previous construction path: Bitswap registers for future
	// events, but the already-open connection never enters its peer manager.
	senderStore := blockstore.NewBlockstore(datastore.NewMapDatastore())
	receiverStore := blockstore.NewBlockstore(datastore.NewMapDatastore())
	senderExchange := bitswap.New(ctx, bsnet.NewFromIpfsHost(sender), nil, senderStore)
	receiverExchange := bitswap.New(ctx, bsnet.NewFromIpfsHost(receiver), nil, receiverStore)
	t.Cleanup(func() {
		_ = senderExchange.Close()
		_ = receiverExchange.Close()
	})
	senderBlocks := blockservice.New(senderStore, senderExchange)
	receiverBlocks := blockservice.New(receiverStore, receiverExchange)
	block := blocks.NewBlock([]byte("preconnected peer is not backfilled"))
	if err := senderBlocks.AddBlock(ctx, block); err != nil {
		t.Fatalf("seed sender blockstore: %v", err)
	}

	getCtx, getCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer getCancel()
	if got, err := receiverBlocks.GetBlock(getCtx, block.Cid()); err == nil {
		t.Fatalf("old setup unexpectedly fetched block %s: %q", block.Cid(), got.RawData())
	}
}
