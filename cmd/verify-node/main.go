// Command verify-node checks that one or more relays expose the v2 block query
// protocols and serve a valid committed ledger tip. It never initializes a
// ledger database or sends a state-changing protocol request.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/multiformats/go-multiaddr"
	"github.com/nicabreon/meshsage/pkg/protocol"
)

const (
	primaryValidator = "12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"
	readTimeout      = 30 * time.Second
	connectTimeout   = 10 * time.Second
	maxRecordBytes   = 16 << 20
)

var defaultAddresses = []string{
	"/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
	"/ip4/103.127.138.103/udp/4005/quic-v1/p2p/12D3KooWKEfQUTesCatvbw8QHeZ8bQ6zGgoFpQQSaFLCLkFdNQ26",
	"/ip4/103.127.138.103/udp/4006/quic-v1/p2p/12D3KooWPW7o84MKBFCkVApr3Kq3u91cbiP1nN1VMLVc6W6wNqSU",
}

type repeatedFlag []string

func (f *repeatedFlag) String() string { return strings.Join(*f, ",") }
func (f *repeatedFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

type summary struct {
	PeerID         string `json:"peer_id"`
	Height         int64  `json:"height"`
	TipHash        string `json:"tip_hash"`
	CheckedHeaders int    `json:"checked_headers"`
	PingMS         int64  `json:"ping_ms"`
}

func main() {
	var repeated repeatedFlag
	var addresses string
	var expectedHeight int64
	flag.Var(&repeated, "addr", "relay multiaddress; repeat for multiple targets")
	flag.StringVar(&addresses, "addresses", "", "comma-separated relay multiaddresses")
	flag.Int64Var(&expectedHeight, "expected-height", -1, "expected latest block height (-1 verifies the relay's latest tip without a height assertion)")
	flag.Parse()

	targets, err := resolveTargets(repeated, addresses)
	if err != nil {
		fail(err)
	}
	if expectedHeight < -1 {
		fail(errors.New("expected-height must be -1 or non-negative"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/0.0.0.0/udp/0/quic-v1"),
		libp2p.Transport(libp2pquic.NewTransport),
	)
	if err != nil {
		fail(fmt.Errorf("create probe host: %w", err))
	}
	defer h.Close()

	results := make([]summary, 0, len(targets))
	for _, target := range targets {
		result, err := verifyTarget(ctx, h, target, expectedHeight)
		if err != nil {
			fail(fmt.Errorf("peer %s: %w", target.ID, err))
		}
		results = append(results, result)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(results); err != nil {
		fail(fmt.Errorf("encode summary: %w", err))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "verify-node:", err)
	os.Exit(1)
}

func resolveTargets(repeated repeatedFlag, commaSeparated string) ([]peer.AddrInfo, error) {
	values := []string{}
	if commaSeparated != "" {
		for _, value := range strings.Split(commaSeparated, ",") {
			value = strings.TrimSpace(value)
			if value == "" {
				return nil, errors.New("addresses contains an empty item")
			}
			values = append(values, value)
		}
	}
	values = append(values, repeated...)
	if len(values) == 0 {
		values = append(values, defaultAddresses...)
	}
	targets := make([]peer.AddrInfo, 0, len(values))
	seen := make(map[peer.ID]bool)
	for _, value := range values {
		addr, err := multiaddr.NewMultiaddr(value)
		if err != nil {
			return nil, fmt.Errorf("invalid target multiaddress: %w", err)
		}
		info, err := peer.AddrInfoFromP2pAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("target must include /p2p/<peer-id>: %w", err)
		}
		if seen[info.ID] {
			return nil, fmt.Errorf("duplicate target peer %s", info.ID)
		}
		seen[info.ID] = true
		targets = append(targets, *info)
	}
	return targets, nil
}

func verifyTarget(parent context.Context, h host.Host, target peer.AddrInfo, expectedHeight int64) (summary, error) {
	ctx, cancel := context.WithTimeout(parent, connectTimeout)
	defer cancel()
	if err := h.Connect(ctx, target); err != nil {
		return summary{}, fmt.Errorf("connect failed")
	}
	for _, conn := range h.Network().ConnsToPeer(target.ID) {
		if conn.RemotePeer() != target.ID {
			return summary{}, errors.New("connected peer identity mismatch")
		}
	}

	if expectedHeight < 0 {
		// Skip the fixed height assertion: discover the relay's latest tip and
		// verify the whole chain up to it instead.
		latest, err := requestBlock(parent, h, target.ID, -1)
		if err != nil {
			return summary{}, err
		}
		expectedHeight = latest.Header.Height
	}

	headers, err := requestHeaders(parent, h, target.ID, expectedHeight)
	if err != nil {
		return summary{}, err
	}
	tip, err := verifyHeaderChain(headers, expectedHeight)
	if err != nil {
		return summary{}, err
	}
	block, err := requestBlock(parent, h, target.ID, expectedHeight)
	if err != nil {
		return summary{}, err
	}
	if block.Header != *tip {
		return summary{}, errors.New("latest block header differs from header query")
	}
	if block.Header.TransactionsHash != protocol.CalculateTransactionsHash(block.Transactions) {
		return summary{}, errors.New("latest block body commitment mismatch")
	}
	if block.BlockHash != protocol.CalculateBlockHash(&block.Header) {
		return summary{}, errors.New("latest block hash mismatch")
	}

	pingCtx, pingCancel := context.WithTimeout(parent, 12*time.Second)
	defer pingCancel()
	select {
	case result, ok := <-ping.Ping(pingCtx, h, target.ID):
		if !ok || result.Error != nil {
			return summary{}, errors.New("libp2p ping failed")
		}
		return summary{PeerID: target.ID.String(), Height: tip.Height, TipHash: block.BlockHash,
			CheckedHeaders: len(headers), PingMS: result.RTT.Milliseconds()}, nil
	case <-pingCtx.Done():
		return summary{}, errors.New("libp2p ping timed out")
	}
}

func requestHeaders(parent context.Context, h host.Host, id peer.ID, expectedHeight int64) ([]protocol.BlockHeader, error) {
	ctx, cancel := context.WithTimeout(parent, readTimeout)
	defer cancel()
	stream, err := h.NewStream(ctx, id, protocol.BlockHeaderSyncQueryProtocolID)
	if err != nil {
		return nil, errors.New("v2 header-query protocol unavailable")
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(readTimeout))
	if _, err := fmt.Fprintf(stream, "HEADER_REQUEST 0 %d\n", expectedHeight); err != nil {
		return nil, errors.New("header query write failed")
	}
	reader := bufio.NewReaderSize(stream, 64*1024)
	headers := make([]protocol.BlockHeader, 0, expectedHeight+1)
	for {
		line, err := readBoundedLine(reader, maxRecordBytes)
		if err != nil {
			return nil, errors.New("header response ended before completion")
		}
		line = strings.TrimSpace(line)
		if line == "HEADER_END" {
			break
		}
		if len(headers) >= int(expectedHeight+1) {
			return nil, errors.New("header response contains more records than requested")
		}
		var header protocol.BlockHeader
		if err := json.Unmarshal([]byte(line), &header); err != nil {
			return nil, errors.New("invalid header response record")
		}
		headers = append(headers, header)
	}
	if len(headers) != int(expectedHeight+1) {
		return nil, fmt.Errorf("header response incomplete: received %d of %d", len(headers), expectedHeight+1)
	}
	return headers, nil
}

func requestBlock(parent context.Context, h host.Host, id peer.ID, height int64) (*protocol.Block, error) {
	ctx, cancel := context.WithTimeout(parent, readTimeout)
	defer cancel()
	stream, err := h.NewStream(ctx, id, protocol.BlockSyncQueryProtocolID)
	if err != nil {
		return nil, errors.New("v2 block-query protocol unavailable")
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(readTimeout))
	if _, err := fmt.Fprintf(stream, "SYNC_REQUEST %d %d\n", height, height); err != nil {
		return nil, errors.New("block query write failed")
	}
	reader := bufio.NewReaderSize(stream, 64*1024)
	line, err := readBoundedLine(reader, maxRecordBytes)
	if err != nil || strings.TrimSpace(line) == "SYNC_END" {
		return nil, errors.New("latest block not available")
	}
	var block protocol.Block
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &block); err != nil {
		return nil, errors.New("invalid latest block response")
	}
	// A negative height asks the relay for its latest committed block, so the
	// equality check only applies to explicit heights.
	if height >= 0 && block.Header.Height != height {
		return nil, fmt.Errorf("latest block height mismatch: got %d, expected %d", block.Header.Height, height)
	}
	return &block, nil
}

func readBoundedLine(reader *bufio.Reader, limit int) (string, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return "", errors.New("response record too large")
		}
		line = append(line, part...)
		if err == nil {
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

func verifyHeaderChain(headers []protocol.BlockHeader, expectedHeight int64) (*protocol.BlockHeader, error) {
	if len(headers) != int(expectedHeight+1) {
		return nil, errors.New("header count does not match expected height")
	}
	prevHash := ""
	for i := range headers {
		header := &headers[i]
		if header.Height != int64(i) || header.PrevBlockHash != prevHash {
			return nil, fmt.Errorf("header chain mismatch at height %d", i)
		}
		if err := verifyHeader(header); err != nil {
			return nil, fmt.Errorf("header verification failed at height %d: %w", i, err)
		}
		prevHash = protocol.CalculateBlockHash(header)
	}
	return &headers[len(headers)-1], nil
}

func verifyHeader(header *protocol.BlockHeader) error {
	if header.TransactionsHash == "" {
		return errors.New("missing transaction commitment")
	}
	commitment, err := hex.DecodeString(header.TransactionsHash)
	if err != nil || len(commitment) != sha256.Size || strings.ToLower(header.TransactionsHash) != header.TransactionsHash {
		return errors.New("invalid transaction commitment")
	}
	if header.ValidatorPeerID != primaryValidator {
		return errors.New("validator is not authorized")
	}
	validatorID, err := peer.Decode(header.ValidatorPeerID)
	if err != nil {
		return errors.New("invalid validator peer ID")
	}
	publicKey, err := validatorID.ExtractPublicKey()
	if err != nil || publicKey == nil {
		return errors.New("validator public key is not embedded in peer ID")
	}
	derivedID, err := peer.IDFromPublicKey(publicKey)
	if err != nil || derivedID != validatorID {
		return errors.New("validator public key does not match peer ID")
	}
	signature, err := base64.StdEncoding.DecodeString(header.ValidatorSignature)
	if err != nil {
		return errors.New("invalid validator signature encoding")
	}
	payload := []byte(fmt.Sprintf("meshsage:block:v2:%d:%s:%d:%s:%s", header.Height,
		header.PrevBlockHash, header.Timestamp, header.ValidatorPeerID, header.TransactionsHash))
	valid, err := publicKey.Verify(payload, signature)
	if err != nil || !valid {
		return errors.New("invalid validator signature")
	}
	return nil
}
