package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestParseSyncRangeBoundsAndOverflow(t *testing.T) {
	for _, tc := range []struct {
		start, end string
		valid      bool
	}{
		{"-1", "-1", true},
		{"0", "127", true},
		{"0", "128", false},
		{"4", "3", false},
		{"-2", "0", false},
		{"0", "9223372036854775808", false},
		{"x", "4", false},
	} {
		_, _, ok := parseSyncRange(tc.start, tc.end, maxHeaderSyncBatch)
		require.Equal(t, tc.valid, ok, "range %q..%q", tc.start, tc.end)
	}
}

func TestParseHeaderRequestRangePreservesBoundedLegacyRanges(t *testing.T) {
	start, end, ok := parseSyncRange("0", "529", maxHeaderSyncRequest)
	require.True(t, ok)
	require.Equal(t, int64(0), start)
	require.Equal(t, int64(529), end)

	_, _, ok = parseSyncRange("0", "1000", maxHeaderSyncRequest)
	require.False(t, ok, "legacy requests beyond the bounded 1000-header limit must be rejected")
	_, _, ok = parseSyncRange("-1", "-1", maxHeaderSyncRequest)
	require.True(t, ok, "the tip query remains supported")
	_, _, ok = parseSyncRange("-2", "10", maxHeaderSyncRequest)
	require.False(t, ok)
}

func TestLegacyHeaderQueryReturnsCompleteBoundedRange(t *testing.T) {
	key := blockchainSecurityFixture(t)
	const tip = int64(529)
	previous := ""
	for height := int64(0); height <= tip; height++ {
		block := signedAliasBlock(t, key, height, previous)
		require.NoError(t, corestore.SaveCommittedBlock(height, block.BlockHash, block.Header.PrevBlockHash,
			block.Header.Timestamp, block.Header.ValidatorPeerID, block.Header.ValidatorSignature,
			block.Header.TransactionsHash, "[]"))
		previous = block.BlockHash
	}

	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	setupBlockHeaderQueryProtocol(relay)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
	stream, err := openMeshsageStream(ctx, client, relay.ID(), BlockHeaderSyncQueryProtocolID)
	require.NoError(t, err)
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = fmt.Fprint(stream, "HEADER_REQUEST 0 529\n")
	require.NoError(t, err)

	reader := bufio.NewReader(stream)
	for expectedHeight := int64(0); ; expectedHeight++ {
		lineBytes, err := readLimitedLine(reader, maxHeaderLineBytes)
		require.NoError(t, err)
		line := strings.TrimSpace(string(lineBytes))
		if line == "HEADER_END" {
			require.Equal(t, tip+1, expectedHeight, "legacy caller should receive its entire bounded range")
			break
		}
		var header BlockHeader
		require.NoError(t, json.Unmarshal([]byte(line), &header))
		require.Equal(t, expectedHeight, header.Height)
	}
}

func TestHeaderCatchupUsesBoundedLinkedBatches(t *testing.T) {
	key := blockchainSecurityFixture(t)
	const tip = int64(128)
	headers := make([]BlockHeader, tip+1)
	previous := ""
	for height := int64(0); height <= tip; height++ {
		block := signedAliasBlock(t, key, height, previous)
		headers[height] = block.Header
		previous = block.BlockHash
	}

	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	var requests atomic.Int32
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
		requests.Add(1)
		for height := start; height <= end && height <= tip; height++ {
			body, _ := json.Marshal(headers[height])
			if _, err := stream.Write(append(body, '\n')); err != nil {
				return
			}
		}
		_, _ = stream.Write([]byte("HEADER_END\n"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))

	wanted := tip
	caughtUp, err := syncHeadersFromPeer(ctx, client, relay.ID(), &wanted, 512)
	require.NoError(t, err)
	require.True(t, caughtUp)
	require.Equal(t, tip, latestBlockHeight)
	require.Equal(t, int32(2), requests.Load(), "129 headers should be split across bounded requests")
	previous = ""
	for height := int64(0); height <= tip; height++ {
		require.NoError(t, verifyHeaderInternal(&headers[height], height, previous))
		previous = CalculateBlockHash(&headers[height])
	}
}

func TestAliasResolutionSyncsMissingProofHeaderOnDemand(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@on-demand-proof", 1000)
	block := signedAliasBlock(t, key, 0, "", tx)
	ownerPubKey := tx.PubKeyBytesB64

	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	relay.SetStreamHandler(AliasProtocolID, func(stream network.Stream) {
		defer stream.Close()
		_, err := bufio.NewReader(stream).ReadString('\n')
		if err == nil {
			_, _ = fmt.Fprintf(stream, "FOUND %s %s 0\n", tx.OwnerPeerID, ownerPubKey)
		}
	})
	relay.SetStreamHandler(BlockHeaderSyncQueryProtocolID, func(stream network.Stream) {
		defer stream.Close()
		_, err := bufio.NewReader(stream).ReadString('\n')
		if err == nil {
			body, _ := json.Marshal(block.Header)
			_, _ = stream.Write(append(body, '\n'))
			_, _ = stream.Write([]byte("HEADER_END\n"))
		}
	})
	relay.SetStreamHandler(BlockSyncQueryProtocolID, func(stream network.Stream) {
		defer stream.Close()
		line, err := bufio.NewReader(stream).ReadString('\n')
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "SYNC_REQUEST 0 0" {
			body, _ := json.Marshal(block)
			_, _ = stream.Write(append(body, '\n'))
		}
		_, _ = stream.Write([]byte("SYNC_END\n"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))

	owner, err := ResolveAlias(ctx, client, tx.Alias)
	require.NoError(t, err)
	require.Equal(t, tx.OwnerPeerID, owner)
	require.Equal(t, int64(0), latestBlockHeight)
	_, cachedPeerID, _, err := corestore.LoadAlias(GetAliasCoordinate(tx.Alias))
	require.NoError(t, err)
	require.Equal(t, tx.OwnerPeerID, cachedPeerID)
}

func TestReadLimitedLineRejectsOversizedPeerData(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader("123456789\n"), 4)
	_, err := readLimitedLine(reader, 8)
	require.Error(t, err)
}
