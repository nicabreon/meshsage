package protocol

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestPersistedAliasCacheDoesNotAuthenticateResolveOrReverseResolve(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@legacy-cache-untrusted", 1000)
	pubKeyBytes, err := base64.StdEncoding.DecodeString(tx.PubKeyBytesB64)
	require.NoError(t, err)
	require.NoError(t, corestore.SaveAlias(GetAliasCoordinate(tx.Alias), tx.Alias, tx.OwnerPeerID, pubKeyBytes))
	loadPersistedAliases()
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	owner, err := ResolveAlias(ctx, h, tx.Alias)
	require.Error(t, err)
	require.Empty(t, owner)
	alias, err := ReverseResolveAlias(ctx, h, tx.OwnerPeerID)
	require.Error(t, err)
	require.Empty(t, alias)
}

func TestResolveAliasKeepsLocalOptimisticOwnAliasFastPath(t *testing.T) {
	_ = blockchainSecurityFixture(t)
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	alias := "@own-optimistic-alias"
	record := AliasRecord{PeerID: h.ID().String(), PubKey: h.Peerstore().PubKey(h.ID())}
	aliasHash := GetAliasCoordinate(alias)
	aliasMutex.Lock()
	aliasStore[aliasHash] = record
	optimisticOwnAliasStore[aliasHash] = verifiedAliasRecord{AliasName: alias, Record: record, Height: -1}
	aliasMutex.Unlock()
	owner, err := ResolveAlias(context.Background(), h, alias)
	require.NoError(t, err)
	require.Equal(t, h.ID().String(), owner)
}

func TestReverseAliasFastPathUsesAuthenticatedRecordPeer(t *testing.T) {
	key := blockchainSecurityFixture(t)
	alias := "@confirmed-peer-mismatch"
	requestedPeer := "peer-id-from-stale-index"
	pubKeyBytes, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	require.NoError(t, corestore.SaveAlias(GetAliasCoordinate(alias), alias, requestedPeer, pubKeyBytes))
	aliasMutex.Lock()
	confirmedAliasStore[GetAliasCoordinate(alias)] = AliasRecord{PeerID: "different-authenticated-peer", PubKey: key.GetPublic()}
	aliasMutex.Unlock()

	if got, ok := trustedLocalAliasForPeer(requestedPeer, nil); ok {
		t.Fatalf("stale peer index trusted alias %q for %q", got, requestedPeer)
	}
}

func TestResolveAliasWaitsForDelayedValidProofAndCancelsWorkers(t *testing.T) {
	t.Run("delayed proof", func(t *testing.T) {
		key := blockchainSecurityFixture(t)
		tx := signedAliasTransaction(t, key, "@delayed-proof", 1000)
		const proofHeight = int64(128)
		headers := make([]BlockHeader, proofHeight+1)
		previous := ""
		for height := int64(0); height < proofHeight; height++ {
			block := signedAliasBlock(t, key, height, previous)
			headers[height] = block.Header
			previous = block.BlockHash
		}
		proofBlock := signedAliasBlock(t, key, proofHeight, previous, tx)
		headers[proofHeight] = proofBlock.Header

		client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, client.Close()) })
		relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, relay.Close()) })
		relay.SetStreamHandler(AliasProtocolID, func(stream network.Stream) {
			defer stream.Close()
			if _, err := bufio.NewReader(stream).ReadString('\n'); err == nil {
				_, _ = fmt.Fprintf(stream, "FOUND %s %s %d\n", tx.OwnerPeerID, tx.PubKeyBytesB64, proofHeight)
			}
		})
		relay.SetStreamHandler(BlockHeaderSyncQueryProtocolID, func(stream network.Stream) {
			defer stream.Close()
			line, err := bufio.NewReader(stream).ReadString('\n')
			if err != nil {
				return
			}
			var start, end int64
			if _, err := fmt.Sscanf(line, "HEADER_REQUEST %d %d", &start, &end); err != nil {
				return
			}
			time.Sleep(2700 * time.Millisecond)
			for height := start; height <= end && height <= proofHeight; height++ {
				body, _ := json.Marshal(headers[height])
				if _, err := stream.Write(append(body, '\n')); err != nil {
					return
				}
			}
			_, _ = stream.Write([]byte("HEADER_END\n"))
		})
		relay.SetStreamHandler(BlockSyncQueryProtocolID, func(stream network.Stream) {
			defer stream.Close()
			line, err := bufio.NewReader(stream).ReadString('\n')
			if err == nil && strings.TrimSpace(line) == "SYNC_REQUEST 128 128" {
				body, _ := json.Marshal(proofBlock)
				_, _ = stream.Write(append(body, '\n'))
			}
			_, _ = stream.Write([]byte("SYNC_END\n"))
		})
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
		owner, err := ResolveAlias(ctx, client, tx.Alias)
		require.NoError(t, err)
		require.Equal(t, tx.OwnerPeerID, owner)
		require.Equal(t, proofHeight, latestBlockHeight)
	})

	t.Run("caller cancellation resets outstanding proof header stream", func(t *testing.T) {
		key := blockchainSecurityFixture(t)
		tx := signedAliasTransaction(t, key, "@canceled-proof", 1000)
		client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, client.Close()) })
		relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, relay.Close()) })
		remoteClosed := make(chan error, 1)
		relay.SetStreamHandler(AliasProtocolID, func(stream network.Stream) {
			defer stream.Close()
			if _, err := bufio.NewReader(stream).ReadString('\n'); err == nil {
				_, _ = fmt.Fprintf(stream, "FOUND %s %s 0\n", tx.OwnerPeerID, tx.PubKeyBytesB64)
			}
		})
		relay.SetStreamHandler(BlockHeaderSyncQueryProtocolID, func(stream network.Stream) {
			defer stream.Close()
			if _, err := bufio.NewReader(stream).ReadString('\n'); err != nil {
				remoteClosed <- err
				return
			}
			_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err := stream.Read(make([]byte, 1))
			remoteClosed <- err
		})
		connectCtx, cancelConnect := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelConnect()
		require.NoError(t, client.Connect(connectCtx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		started := time.Now()
		_, err = ResolveAlias(ctx, client, tx.Alias)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(started), time.Second)
		select {
		case <-remoteClosed:
		case <-time.After(time.Second):
			t.Fatal("proof header stream remained open after caller cancellation")
		}
	})
}
