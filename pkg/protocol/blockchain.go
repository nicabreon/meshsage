package protocol

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// Protocol IDs
const (
	BlockSyncQueryProtocolID       = "/meshsage/block-sync-query/2.0.0"
	BlockHeaderSyncQueryProtocolID = "/meshsage/block-header-query/2.0.0"
	BlockSyncTopic                 = "/meshsage/block-sync/2.0.0"
	maxHeaderSyncBatch             = int64(128)
	maxHeaderSyncRequest           = int64(1000) // bounded legacy request size
	maxHeaderSyncWork              = int64(4096)
	maxBlockSyncBatch              = int64(1000)
	maxHeaderLineBytes             = 16 * 1024
	maxBlockLineBytes              = 1024 * 1024
)

// Transaction types
const (
	TxTypeRegisterAlias = "REGISTER_ALIAS"
)

// Transaction represents an alias registration payload signed by the owner
type Transaction struct {
	TxID           string `json:"tx_id"`
	TxType         string `json:"tx_type"`
	Alias          string `json:"alias"`
	OwnerPeerID    string `json:"owner_peer_id"`
	PubKeyBytesB64 string `json:"pubkey_bytes_b64"`
	Timestamp      int64  `json:"timestamp"`
	PoWNonce       uint64 `json:"pow_nonce"`
	PoWDifficulty  int    `json:"pow_difficulty"`
	Signature      string `json:"signature"`
}

// BlockHeader contains metadata linking this block to the previous one
type BlockHeader struct {
	Height             int64  `json:"height"`
	PrevBlockHash      string `json:"prev_block_hash"`
	Timestamp          int64  `json:"timestamp"`
	ValidatorPeerID    string `json:"validator_peer_id"`
	TransactionsHash   string `json:"transactions_hash"`
	ValidatorSignature string `json:"validator_signature"`
}

// Block represents a sequentially ordered batch of alias transactions
type Block struct {
	Header       BlockHeader   `json:"header"`
	Transactions []Transaction `json:"transactions"`
	BlockHash    string        `json:"block_hash"`
}

var (
	// Authorized validators (defaults to the seed node)
	AuthorizedValidators = []string{"12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"}
	validatorMutex       sync.RWMutex

	// Blockchain State
	blockchainMutex    sync.RWMutex
	latestBlockHeight  int64  = -1
	latestBlockHash    string = ""
	blockSyncTopic     *pubsub.Topic
	blockSyncTopicMtx  sync.Mutex
	syncCtx            context.Context
	syncCancel         context.CancelFunc
	blockProducerClose chan struct{}
	headerSyncGate     = make(chan struct{}, 1)

	// Confirmed ledger ownership is separate from optimistic/network alias caches.
	confirmedAliasStore = make(map[string]AliasRecord) // guarded by aliasMutex

	// Mempool
	mempoolMutex sync.Mutex
	mempool      []Transaction

	// Global Host reference for Peerstore access
	globalHost            host.Host
	blockchainInitialized bool
)

// -----------------------------------------------------------------------------
// Validator Authorization Helpers
// -----------------------------------------------------------------------------

func IsAuthorizedValidator(peerID string) bool {
	validatorMutex.RLock()
	defer validatorMutex.RUnlock()
	for _, val := range AuthorizedValidators {
		if val == peerID {
			return true
		}
	}
	return false
}

func AddAuthorizedValidator(peerID string) {
	validatorMutex.Lock()
	defer validatorMutex.Unlock()
	for _, val := range AuthorizedValidators {
		if val == peerID {
			return
		}
	}
	AuthorizedValidators = append(AuthorizedValidators, peerID)
	logger.Info().Str("peerID", peerID).Msg("Added authorized validator")
}

// -----------------------------------------------------------------------------
// Transaction & Block Hashing/Mining/Verification
// -----------------------------------------------------------------------------

// CalculateTxBaseHash returns the payload hash used for client signature and PoW
func CalculateTxBaseHash(txType, alias, ownerPeerID, pubKeyBytesB64 string, timestamp int64) [32]byte {
	h := sha256.New()
	h.Write([]byte(txType))
	h.Write([]byte(alias))
	h.Write([]byte(ownerPeerID))
	h.Write([]byte(pubKeyBytesB64))
	tsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBytes, uint64(timestamp))
	h.Write(tsBytes)
	var base [32]byte
	copy(base[:], h.Sum(nil))
	return base
}

// CalculateTxID computes the transaction hash containing base hash + nonce + difficulty
func CalculateTxID(tx *Transaction) string {
	base := CalculateTxBaseHash(tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp)
	h := sha256.New()
	h.Write(base[:])
	nonceBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(nonceBytes, tx.PoWNonce)
	h.Write(nonceBytes)
	diffBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(diffBytes, uint32(tx.PoWDifficulty))
	h.Write(diffBytes)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// VerifyTransaction validates client signature, peer ID derivation, and PoW puzzle
func VerifyTransaction(tx *Transaction) error {
	if err := verifyTransactionEvidence(tx); err != nil {
		return err
	}
	aliasMutex.RLock()
	defer aliasMutex.RUnlock()
	return verifyConfirmedAlias(tx, confirmedAliasStore)
}

// verifyTransactionEvidence checks the owner-signed payload without consulting
// pending registrations or network caches, which are not consensus state.
func verifyTransactionEvidence(tx *Transaction) error {
	if tx == nil {
		return fmt.Errorf("missing transaction")
	}
	if tx.TxType != TxTypeRegisterAlias {
		return fmt.Errorf("unsupported transaction type: %s", tx.TxType)
	}
	if !strings.HasPrefix(tx.Alias, "@") {
		return fmt.Errorf("invalid alias format: must start with @")
	}

	// 1. Verify Public Key and Peer ID
	pubKeyBytes, err := base64.StdEncoding.DecodeString(tx.PubKeyBytesB64)
	if err != nil {
		return fmt.Errorf("invalid pubkey encoding: %w", err)
	}
	pubKey, err := crypto.UnmarshalPublicKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("failed to unmarshal pubkey: %w", err)
	}
	derivedID, err := peer.IDFromPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("failed to derive Peer ID: %w", err)
	}
	if derivedID.String() != tx.OwnerPeerID {
		return fmt.Errorf("owner peer ID mismatch: expected %s, got %s", tx.OwnerPeerID, derivedID.String())
	}

	// 2. Verify Digital Signature
	dataToSign := []byte(fmt.Sprintf("%s:%s:%s:%s:%d", tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp))
	sigBytes, err := base64.StdEncoding.DecodeString(tx.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}
	ok, err := pubKey.Verify(dataToSign, sigBytes)
	if err != nil || !ok {
		return fmt.Errorf("invalid digital signature")
	}

	// 3. Verify Proof-of-Work (Hashcash)
	isTestMode := flag.Lookup("test.v") != nil
	minDiff := 16
	if isTestMode {
		minDiff = 1
	}
	if tx.PoWDifficulty < minDiff {
		return fmt.Errorf("insufficient PoW difficulty: expected >= %d, got %d", minDiff, tx.PoWDifficulty)
	}
	baseHash := CalculateTxBaseHash(tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp)
	if !VerifyPoW(baseHash, tx.PoWDifficulty, tx.PoWNonce) {
		return fmt.Errorf("invalid PoW solution")
	}

	// 4. Verify Tx ID matches calculated
	if tx.TxID != CalculateTxID(tx) {
		return fmt.Errorf("invalid transaction ID")
	}

	return nil
}

func verifyConfirmedAlias(tx *Transaction, confirmed map[string]AliasRecord) error {
	if existing, exists := confirmed[GetAliasCoordinate(tx.Alias)]; exists {
		if existing.PeerID != tx.OwnerPeerID {
			return fmt.Errorf("alias %s is already owned by another key", tx.Alias)
		}
		return fmt.Errorf("alias %s is already registered to this peer, redundant transaction", tx.Alias)
	}
	return nil
}

// CalculateTransactionsHash commits to the complete ordered transaction bodies,
// including their signatures. Nil and empty bodies have the same empty commitment.
func CalculateTransactionsHash(txs []Transaction) string {
	if txs == nil {
		txs = []Transaction{}
	}
	body, _ := json.Marshal(txs) // Transaction contains only JSON-safe scalar fields.
	return fmt.Sprintf("%x", sha256.Sum256(body))
}

// blockHeaderSigningData is the versioned payload signed by every validator.
func blockHeaderSigningData(header *BlockHeader) []byte {
	return []byte(fmt.Sprintf("meshsage:block:v2:%d:%s:%d:%s:%s",
		header.Height, header.PrevBlockHash, header.Timestamp,
		header.ValidatorPeerID, header.TransactionsHash))
}

// CalculateBlockHash includes the validator-signed transaction commitment.
func CalculateBlockHash(header *BlockHeader) string {
	h := sha256.New()
	h.Write(blockHeaderSigningData(header))
	h.Write([]byte(":" + header.ValidatorSignature))
	return fmt.Sprintf("%x", h.Sum(nil))
}

func verifyTransactionsCommitment(block *Block) error {
	if block == nil {
		return fmt.Errorf("missing block")
	}
	if block.Header.TransactionsHash == "" {
		return fmt.Errorf("missing transaction commitment: legacy blockchain requires an authenticated v2 migration")
	}
	if block.Header.TransactionsHash != CalculateTransactionsHash(block.Transactions) {
		return fmt.Errorf("transaction commitment mismatch")
	}
	if block.BlockHash != CalculateBlockHash(&block.Header) {
		return fmt.Errorf("invalid block hash")
	}
	return nil
}

// VerifyBlock validates the next block against confirmed ownership only.
func VerifyBlock(block *Block) error {
	blockchainMutex.RLock()
	defer blockchainMutex.RUnlock()
	aliasMutex.RLock()
	defer aliasMutex.RUnlock()
	return verifyBlockInternal(block, latestBlockHeight+1, latestBlockHash, confirmedAliasStore)
}

func verifyBlockInternal(block *Block, expectedHeight int64, expectedPrevHash string, confirmed map[string]AliasRecord) error {
	if err := verifyTransactionsCommitment(block); err != nil {
		return err
	}
	if err := verifyHeaderInternal(&block.Header, expectedHeight, expectedPrevHash); err != nil {
		return err
	}
	seenAliases := make(map[string]bool, len(block.Transactions))
	seenTxIDs := make(map[string]bool, len(block.Transactions))
	for i := range block.Transactions {
		tx := &block.Transactions[i]
		if err := verifyTransactionEvidence(tx); err != nil {
			return fmt.Errorf("invalid transaction %s inside block: %w", tx.TxID, err)
		}
		aliasHash := GetAliasCoordinate(tx.Alias)
		if seenAliases[aliasHash] || seenTxIDs[tx.TxID] {
			return fmt.Errorf("duplicate or conflicting transaction for alias %s inside block", tx.Alias)
		}
		if err := verifyConfirmedAlias(tx, confirmed); err != nil {
			return err
		}
		seenAliases[aliasHash], seenTxIDs[tx.TxID] = true, true
	}
	return nil
}

// -----------------------------------------------------------------------------
// State Applicator (Transitions)
// -----------------------------------------------------------------------------

// blockAliasProjection decodes already validated transactions for persistence.
func blockAliasProjection(block *Block) ([]corestore.LedgerAlias, map[string]AliasRecord, error) {
	aliases := make([]corestore.LedgerAlias, 0, len(block.Transactions))
	records := make(map[string]AliasRecord, len(block.Transactions))
	for _, tx := range block.Transactions {
		pubKeyBytes, err := base64.StdEncoding.DecodeString(tx.PubKeyBytesB64)
		if err != nil {
			return nil, nil, err
		}
		pubKey, err := crypto.UnmarshalPublicKey(pubKeyBytes)
		if err != nil {
			return nil, nil, err
		}
		aliasHash := GetAliasCoordinate(tx.Alias)
		aliases = append(aliases, corestore.LedgerAlias{Hash: aliasHash, Name: tx.Alias, PeerID: tx.OwnerPeerID, PubKeyBytes: pubKeyBytes})
		records[aliasHash] = AliasRecord{PeerID: tx.OwnerPeerID, PubKey: pubKey}
	}
	return aliases, records, nil
}

// ReplayAllBlocks verifies the stored chain before changing any projection.
// Non-validators restore verified headers and confirmed ownership but retain
// their query cache rather than rebuilding the alias projection.
func ReplayAllBlocks() error {
	resetAliasTrustCache()
	blockchainMutex.Lock()
	defer blockchainMutex.Unlock()
	latestHeight, err := corestore.GetLatestBlockHeight()
	if err != nil {
		return err
	}
	confirmed := make(map[string]AliasRecord)
	var projection []corestore.LedgerAlias
	prevHash := ""
	for height := int64(0); height <= latestHeight; height++ {
		hash, prev, ts, validator, signature, txHash, txsJSON, err := corestore.GetCommittedBlock(height)
		if err != nil {
			return fmt.Errorf("failed to fetch block %d during replay: %w", height, err)
		}
		block := &Block{Header: BlockHeader{Height: height, PrevBlockHash: prev, Timestamp: ts,
			ValidatorPeerID: validator, ValidatorSignature: signature, TransactionsHash: txHash}, BlockHash: hash}
		if err := verifyHeaderInternal(&block.Header, height, prevHash); err != nil {
			return fmt.Errorf("invalid stored header %d during replay: %w", height, err)
		}
		if hash != CalculateBlockHash(&block.Header) {
			return fmt.Errorf("invalid stored block hash at height %d", height)
		}
		if txsJSON == "null" {
			if corenet.IsDedicated || !corenet.IsClientOnly() {
				return fmt.Errorf("missing full block body at height %d", height)
			}
		} else {
			if err := json.Unmarshal([]byte(txsJSON), &block.Transactions); err != nil {
				return fmt.Errorf("failed to parse block %d transactions during replay: %w", height, err)
			}
			if err := verifyBlockInternal(block, height, prevHash, confirmed); err != nil {
				return fmt.Errorf("invalid stored block %d during replay: %w", height, err)
			}
			aliases, records, err := blockAliasProjection(block)
			if err != nil {
				return err
			}
			projection = append(projection, aliases...)
			for aliasHash, record := range records {
				confirmed[aliasHash] = record
			}
		}
		prevHash = hash
	}
	if corenet.IsDedicated && latestHeight >= 0 {
		if err := corestore.ReplaceLedgerAliases(projection); err != nil {
			return fmt.Errorf("failed to persist replayed aliases: %w", err)
		}
	}
	aliasMutex.Lock()
	confirmedAliasStore = confirmed
	if corenet.IsDedicated {
		aliasStore = make(map[string]AliasRecord, len(confirmed))
		ownerStore = make(map[string]string, len(confirmed))
		for aliasHash, record := range confirmed {
			aliasStore[aliasHash] = record
		}
		for _, alias := range projection {
			ownerStore[base64.StdEncoding.EncodeToString(alias.PubKeyBytes)] = alias.Name
		}
	}
	aliasMutex.Unlock()
	latestBlockHeight, latestBlockHash = latestHeight, prevHash
	logger.Info().Int64("height", latestHeight).Msg("Blockchain state replayed successfully")
	return nil
}

// -----------------------------------------------------------------------------
// Mempool Handling
// -----------------------------------------------------------------------------

func AddToMempool(tx Transaction) error {
	blockchainMutex.RLock()
	defer blockchainMutex.RUnlock()
	if err := VerifyTransaction(&tx); err != nil {
		return err
	}

	mempoolMutex.Lock()
	defer mempoolMutex.Unlock()

	// Dedup mempool
	for _, existing := range mempool {
		if existing.TxID == tx.TxID {
			return nil // Already in mempool
		}
		if existing.Alias == tx.Alias {
			return fmt.Errorf("alias %s already has a pending transaction in mempool", tx.Alias)
		}
	}

	mempool = append(mempool, tx)
	logger.Info().Str("txID", tx.TxID[:8]).Str("alias", tx.Alias).Msg("Transaction added to mempool")
	return nil
}

// -----------------------------------------------------------------------------
// Sync-Query Direct Protocol (/meshsage/block-sync-query/2.0.0)
// -----------------------------------------------------------------------------

func setupBlockSyncQueryProtocol(h host.Host) {
	h.SetStreamHandler(BlockSyncQueryProtocolID, func(s network.Stream) {
		defer s.Close()
		buf := bufio.NewReader(s)
		reqLineBytes, err := readLimitedLine(buf, 256)
		if err != nil {
			return
		}
		reqLine := strings.TrimSpace(string(reqLineBytes))
		parts := strings.Split(reqLine, " ")
		if len(parts) == 3 && parts[0] == "SYNC_REQUEST" {
			start, end, ok := parseSyncRange(parts[1], parts[2], maxBlockSyncBatch)
			if !ok {
				return
			}
			if start == -1 && end == -1 {
				latestH, err := corestore.GetLatestBlockHeight()
				if err != nil || latestH < 0 {
					_, _ = s.Write([]byte("SYNC_END\n"))
					return
				}
				start, end = latestH, latestH
			}

			logger.Debug().Int64("start", start).Int64("end", end).Msg("BLOCK SYNC QUERY: Received block request range")

			for hVal := start; hVal <= end; hVal++ {
				hash, prevHash, ts, val, sig, txHash, txsJSON, err := corestore.GetCommittedBlock(hVal)
				if err != nil {
					break
				}
				block := Block{
					Header: BlockHeader{
						Height:             hVal,
						PrevBlockHash:      prevHash,
						Timestamp:          ts,
						ValidatorPeerID:    val,
						ValidatorSignature: sig,
						TransactionsHash:   txHash,
					},
					BlockHash: hash,
				}
				if txsJSON == "null" || json.Unmarshal([]byte(txsJSON), &block.Transactions) != nil || verifyTransactionsCommitment(&block) != nil {
					break
				}

				blockBytes, _ := json.Marshal(block)
				_, err = s.Write(append(blockBytes, '\n'))
				if err != nil {
					return
				}
				if hVal == end {
					break
				}
			}
			_, _ = s.Write([]byte("SYNC_END\n"))
		}
	})
}

func setupBlockHeaderQueryProtocol(h host.Host) {
	h.SetStreamHandler(BlockHeaderSyncQueryProtocolID, func(s network.Stream) {
		defer s.Close()
		buf := bufio.NewReader(s)
		reqLineBytes, err := readLimitedLine(buf, 256)
		if err != nil {
			return
		}
		reqLine := strings.TrimSpace(string(reqLineBytes))
		parts := strings.Split(reqLine, " ")
		if len(parts) == 3 && parts[0] == "HEADER_REQUEST" {
			// Legacy header clients request the full gap in one stream; bound that
			// compatibility range while new clients continue using 128-header batches.
			start, end, ok := parseSyncRange(parts[1], parts[2], maxHeaderSyncRequest)
			if !ok {
				return
			}
			if start == -1 && end == -1 {
				latestH, err := corestore.GetLatestBlockHeight()
				if err != nil || latestH < 0 {
					_, _ = s.Write([]byte("HEADER_END\n"))
					return
				}
				start, end = latestH, latestH
			}

			logger.Debug().Int64("start", start).Int64("end", end).Msg("BLOCK HEADER QUERY: Received header request range")

			for hVal := start; hVal <= end; hVal++ {
				_, prevHash, ts, val, sig, txHash, _, err := corestore.GetCommittedBlock(hVal)
				if err != nil {
					break
				}
				header := BlockHeader{
					Height:             hVal,
					PrevBlockHash:      prevHash,
					Timestamp:          ts,
					ValidatorPeerID:    val,
					ValidatorSignature: sig,
					TransactionsHash:   txHash,
				}
				headerBytes, _ := json.Marshal(header)
				_, err = s.Write(append(headerBytes, '\n'))
				if err != nil {
					return
				}
				if hVal == end {
					break
				}
			}
			_, _ = s.Write([]byte("HEADER_END\n"))
		}
	})
}

func parseSyncRange(startText, endText string, maxCount int64) (int64, int64, bool) {
	start, err := strconv.ParseInt(startText, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	end, err := strconv.ParseInt(endText, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if start == -1 && end == -1 {
		return start, end, true
	}
	if start < 0 || end < start || maxCount <= 0 || end-start >= maxCount {
		return 0, 0, false
	}
	return start, end, true
}

// readLimitedLine bounds allocation for newline-delimited peer responses.
func readLimitedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	line := make([]byte, 0, min(maxBytes, 4096))
	for {
		fragment, err := r.ReadSlice('\n')
		if len(line)+len(fragment) > maxBytes {
			return nil, fmt.Errorf("peer response line exceeds %d bytes", maxBytes)
		}
		line = append(line, fragment...)
		if err == nil {
			return line, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
}

func RequestHeadersFromPeer(ctx context.Context, h host.Host, p peer.ID, startHeight, endHeight int64) ([]BlockHeader, error) {
	if !(startHeight == -1 && endHeight == -1) {
		if _, _, ok := parseSyncRange(strconv.FormatInt(startHeight, 10), strconv.FormatInt(endHeight, 10), maxHeaderSyncBatch); !ok {
			return nil, fmt.Errorf("header request range %d..%d is invalid or exceeds %d headers", startHeight, endHeight, maxHeaderSyncBatch)
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	corenet.AllowPeerExplicitly(p)
	defer corenet.RemoveExplicitPeer(p)

	s, err := openMeshsageStream(dialCtx, h, p, BlockHeaderSyncQueryProtocolID)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stopCancel()

	cmd := fmt.Sprintf("HEADER_REQUEST %d %d\n", startHeight, endHeight)
	_ = s.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Write([]byte(cmd)); err != nil {
		return nil, err
	}

	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(s)

	var headers []BlockHeader
	ended := false
	for {
		lineBytes, err := readLimitedLine(reader, maxHeaderLineBytes)
		if err != nil {
			if err == io.EOF {
				return nil, fmt.Errorf("peer closed header response before HEADER_END")
			}
			return nil, err
		}
		line := strings.TrimSpace(string(lineBytes))
		if line == "HEADER_END" {
			ended = true
			break
		}
		if line == "" {
			return nil, fmt.Errorf("peer returned an empty header line")
		}

		var header BlockHeader
		if err := json.Unmarshal([]byte(line), &header); err != nil {
			return nil, err
		}
		headers = append(headers, header)
		if len(headers) > int(maxHeaderSyncBatch) {
			return nil, fmt.Errorf("peer returned too many headers")
		}
	}
	if !ended {
		return nil, fmt.Errorf("peer did not terminate header response")
	}
	if startHeight == -1 && endHeight == -1 {
		if len(headers) > 1 {
			return nil, fmt.Errorf("peer returned more than one tip header")
		}
	} else if int64(len(headers)) > endHeight-startHeight+1 {
		return nil, fmt.Errorf("peer returned more headers than requested")
	}
	return headers, nil
}

func RequestSingleBlockFromPeer(ctx context.Context, h host.Host, p peer.ID, height int64) (*Block, error) {
	if height < 0 {
		return nil, fmt.Errorf("invalid block height")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	corenet.AllowPeerExplicitly(p)
	defer corenet.RemoveExplicitPeer(p)

	s, err := openMeshsageStream(dialCtx, h, p, BlockSyncQueryProtocolID)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stopCancel()

	cmd := fmt.Sprintf("SYNC_REQUEST %d %d\n", height, height)
	_ = s.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Write([]byte(cmd)); err != nil {
		return nil, err
	}

	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(s)
	lineBytes, err := readLimitedLine(reader, maxBlockLineBytes)
	if err != nil {
		return nil, err
	}
	line := strings.TrimSpace(string(lineBytes))
	if line == "SYNC_END" || line == "" {
		return nil, fmt.Errorf("block not found on relay")
	}

	var block Block
	if err := json.Unmarshal([]byte(line), &block); err != nil {
		return nil, err
	}
	return &block, nil
}

func VerifyHeader(header *BlockHeader) error {
	blockchainMutex.RLock()
	expectedHeight := latestBlockHeight + 1
	expectedPrevHash := latestBlockHash
	blockchainMutex.RUnlock()

	return verifyHeaderInternal(header, expectedHeight, expectedPrevHash)
}

func verifyHeaderInternal(header *BlockHeader, expectedHeight int64, expectedPrevHash string) error {
	if header == nil {
		return fmt.Errorf("missing block header")
	}
	if header.Height != expectedHeight {
		return fmt.Errorf("header height mismatch: expected %d, got %d", expectedHeight, header.Height)
	}
	if header.PrevBlockHash != expectedPrevHash {
		return fmt.Errorf("header prev hash mismatch: expected %s, got %s", expectedPrevHash, header.PrevBlockHash)
	}
	// Reject headers stamped too far in the future (untrusted validator clocks,
	// replay flooding). Block timestamps are unix milliseconds. A lower bound is
	// deliberately not enforced here: legacy/synthetic chains legitimately carry
	// small timestamps.
	if header.Timestamp > GetVirtualTime().Add(10*time.Minute).UnixMilli() {
		return fmt.Errorf("header timestamp too far in the future: %d", header.Timestamp)
	}
	if header.TransactionsHash == "" {
		return fmt.Errorf("missing transaction commitment: legacy blockchain requires an authenticated v2 migration")
	}
	commitment, err := hex.DecodeString(header.TransactionsHash)
	if err != nil || len(commitment) != sha256.Size || strings.ToLower(header.TransactionsHash) != header.TransactionsHash {
		return fmt.Errorf("invalid transaction commitment")
	}
	if !IsAuthorizedValidator(header.ValidatorPeerID) {
		return fmt.Errorf("header validator is not authorized: %s", header.ValidatorPeerID)
	}
	valPeerID, err := peer.Decode(header.ValidatorPeerID)
	if err != nil {
		return fmt.Errorf("invalid validator peer ID: %w", err)
	}
	var pubKey crypto.PubKey
	if globalHost != nil {
		pubKey = globalHost.Peerstore().PubKey(valPeerID)
	}
	if pubKey == nil {
		pubKey, err = valPeerID.ExtractPublicKey()
		if err != nil || pubKey == nil {
			return fmt.Errorf("could not retrieve validator public key for %s", header.ValidatorPeerID)
		}
	}
	derivedID, err := peer.IDFromPublicKey(pubKey)
	if err != nil || derivedID != valPeerID {
		return fmt.Errorf("validator public key does not match peer ID")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(header.ValidatorSignature)
	if err != nil {
		return fmt.Errorf("failed to decode validator signature: %w", err)
	}
	ok, err := pubKey.Verify(blockHeaderSigningData(header), sigBytes)
	if err != nil || !ok {
		return fmt.Errorf("invalid validator signature on header")
	}
	return nil
}

func VerifyAndAddHeader(header *BlockHeader) error {
	if header == nil {
		return fmt.Errorf("missing block header")
	}
	blockchainMutex.Lock()
	defer blockchainMutex.Unlock()

	if err := verifyHeaderInternal(header, header.Height, header.PrevBlockHash); err != nil {
		return err
	}
	if header.Height <= latestBlockHeight {
		// Double-signing check
		hash, _, _, _, _, _, err := corestore.GetBlock(header.Height)
		if err != nil {
			return fmt.Errorf("existing header unavailable at height %d: %w", header.Height, err)
		}
		if hash != "" {
			newHash := CalculateBlockHash(header)
			if hash != newHash {
				logger.Error().
					Int64("height", header.Height).
					Str("existing_hash", hash).
					Str("new_hash", newHash).
					Str("validator", header.ValidatorPeerID).
					Msg("⚠️ CRITICAL SECURITY ALERT: Double-signing fraud detected at block height!")
				return fmt.Errorf("double-signing fraud detected at height %d", header.Height)
			}
		}
		return nil
	}

	if header.Height > latestBlockHeight+1 {
		return fmt.Errorf("header is in the future: current %d, got %d", latestBlockHeight, header.Height)
	}

	err := verifyHeaderInternal(header, latestBlockHeight+1, latestBlockHash)
	if err != nil {
		return err
	}

	hash := CalculateBlockHash(header)
	err = corestore.SaveCommittedBlock(
		header.Height,
		hash,
		header.PrevBlockHash,
		header.Timestamp,
		header.ValidatorPeerID,
		header.ValidatorSignature,
		header.TransactionsHash,
		"null",
	)
	if err != nil {
		return err
	}

	latestBlockHeight = header.Height
	latestBlockHash = hash
	logger.Info().Int64("height", header.Height).Str("hash", hash[:8]).Msg("BLOCKCHAIN CLIENT: Successfully verified and added block header")
	return nil
}

// syncHeadersFromPeer advances only through individually authenticated headers
// linked to the local tip. A remote height is never needed or trusted.
func syncHeadersFromPeer(ctx context.Context, h host.Host, p peer.ID, targetHeight *int64, workLimit int64) (caughtUp bool, err error) {
	select {
	case headerSyncGate <- struct{}{}:
		defer func() { <-headerSyncGate }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	if workLimit <= 0 {
		return false, fmt.Errorf("header sync work limit must be positive")
	}
	blockchainMutex.RLock()
	current := latestBlockHeight
	blockchainMutex.RUnlock()
	if targetHeight != nil && *targetHeight <= current {
		return true, nil
	}
	const maxHeight int64 = 1<<63 - 1
	targetDistance := func(from int64) int64 {
		if targetHeight == nil || *targetHeight <= from {
			return 0
		}
		if from < 0 {
			if *targetHeight == maxHeight {
				return maxHeight
			}
			return *targetHeight + 1
		}
		return *targetHeight - from
	}

	workDone := int64(0)
	for workDone < workLimit {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		blockchainMutex.RLock()
		current = latestBlockHeight
		blockchainMutex.RUnlock()
		if targetHeight != nil && current >= *targetHeight {
			return true, nil
		}
		if current == maxHeight {
			return targetHeight == nil || *targetHeight <= current, nil
		}
		remaining := workLimit - workDone
		count := min(maxHeaderSyncBatch, remaining)
		if targetHeight != nil && targetDistance(current) < count {
			count = targetDistance(current)
		}
		if count <= 0 {
			return targetHeight == nil, nil
		}
		start := current + 1
		if current >= 0 && count > maxHeight-current {
			count = maxHeight - current
		}
		end := start + count - 1
		headers, requestErr := RequestHeadersFromPeer(ctx, h, p, start, end)
		if requestErr != nil {
			return false, requestErr
		}
		if len(headers) == 0 {
			if targetHeight != nil && current < *targetHeight {
				return false, fmt.Errorf("peer has no header at required height %d", start)
			}
			return true, nil
		}
		for i := range headers {
			header := headers[i]
			if header.Height != start+int64(i) {
				return false, fmt.Errorf("peer returned non-contiguous header at position %d", i)
			}
			if err := VerifyAndAddHeader(&header); err != nil {
				return false, fmt.Errorf("verify header %d: %w", header.Height, err)
			}
			workDone++
		}
		if targetHeight != nil {
			blockchainMutex.RLock()
			current = latestBlockHeight
			blockchainMutex.RUnlock()
			if current >= *targetHeight {
				return true, nil
			}
		}
		if int64(len(headers)) < count {
			if targetHeight != nil {
				blockchainMutex.RLock()
				current = latestBlockHeight
				blockchainMutex.RUnlock()
				if current < *targetHeight {
					return false, fmt.Errorf("peer stopped before required header height %d", *targetHeight)
				}
			}
			return true, nil
		}
	}
	if targetHeight != nil {
		blockchainMutex.RLock()
		current = latestBlockHeight
		blockchainMutex.RUnlock()
		if current >= *targetHeight {
			return true, nil
		}
		return false, fmt.Errorf("header sync work limit reached at height %d", current)
	}
	return false, nil
}

// ensureHeaderForAliasProof imports a bounded, sequentially verified header gap
// from the peer that supplied the alias result before its block is considered.
func ensureHeaderForAliasProof(ctx context.Context, h host.Host, p peer.ID, height int64) error {
	if height < 0 {
		return fmt.Errorf("invalid alias proof height")
	}
	proofCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := syncHeadersFromPeer(proofCtx, h, p, &height, maxHeaderSyncWork)
	return err
}

const (
	headerSyncInitialFailureDelay = 1500 * time.Millisecond
	headerSyncMaxRetryDelay       = 300 * time.Second
	headerSyncInitialIdleDelay    = 60 * time.Second
)

type headerSyncRound struct {
	foundRelay     bool
	relaySucceeded bool
	progressed     bool
	caughtUp       bool
}

type headerSyncRetryState struct {
	consecutiveFailures int
	idleDelay           time.Duration
}

func (s *headerSyncRetryState) nextDelay(round headerSyncRound) time.Duration {
	if round.progressed || (round.foundRelay && round.relaySucceeded && !round.caughtUp) {
		s.consecutiveFailures = 0
		s.idleDelay = headerSyncInitialIdleDelay
		return time.Duration(1+rand.IntN(2)) * time.Second
	}

	if round.foundRelay && !round.relaySucceeded {
		s.consecutiveFailures++
		s.idleDelay = headerSyncInitialIdleDelay
		return jitteredRetryDelay(s.consecutiveFailures)
	}

	s.consecutiveFailures = 0
	if s.idleDelay == 0 {
		s.idleDelay = headerSyncInitialIdleDelay
	}
	spread := s.idleDelay / 5
	delay := s.idleDelay - spread + time.Duration(rand.Int64N(int64(2*spread)+1))
	s.idleDelay = min(s.idleDelay*2, headerSyncMaxRetryDelay)
	return delay
}

func jitteredRetryDelay(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	delay := headerSyncInitialFailureDelay
	for i := 1; i < failures && delay < headerSyncMaxRetryDelay; i++ {
		delay = min(delay*2, headerSyncMaxRetryDelay)
	}
	spread := delay / 5
	jittered := delay - spread + time.Duration(rand.Int64N(int64(2*spread)+1))
	return min(jittered, headerSyncMaxRetryDelay)
}

func startHeaderSyncLoop(ctx context.Context, h host.Host) {
	go func() {
		delay := time.Duration(500+rand.IntN(1500)) * time.Millisecond
		retry := headerSyncRetryState{}
		for {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			caughtUp := true
			foundRelay := false
			relaySucceeded := false
			blockchainMutex.RLock()
			beforeHeight := latestBlockHeight
			blockchainMutex.RUnlock()
			for _, relayID := range h.Network().Peers() {
				protos, err := h.Peerstore().GetProtocols(relayID)
				if err != nil || !containsProtocol(protos, "/p2p-core/infra/dedicated/1.1.0") {
					continue
				}
				foundRelay = true
				peerCaughtUp, syncErr := syncHeadersFromPeer(ctx, h, relayID, nil, maxHeaderSyncWork)
				if syncErr == nil {
					caughtUp = peerCaughtUp
					relaySucceeded = true
					break
				}
				caughtUp = false
				logger.Debug().Err(syncErr).Str("relay", relayID.String()).Msg("BLOCKCHAIN CLIENT: Header catchup attempt failed")
			}
			blockchainMutex.RLock()
			afterHeight := latestBlockHeight
			blockchainMutex.RUnlock()
			// Earlier relay errors do not matter if a later relay completed a
			// successful round. Only an all-relay-failed round backs off.
			// Validated progress and successful bounded batches stay on the fast path.
			delay = retry.nextDelay(headerSyncRound{
				foundRelay:     foundRelay,
				relaySucceeded: relaySucceeded,
				progressed:     afterHeight > beforeHeight,
				caughtUp:       caughtUp,
			})
		}
	}()
}

func containsProtocol(protocols []libprotocol.ID, target string) bool {
	for _, p := range protocols {
		if string(p) == target {
			return true
		}
	}
	return false
}

// RequestBlocksFromPeer fetches missing blocks from a peer to sync up
func RequestBlocksFromPeer(ctx context.Context, h host.Host, p peer.ID, startHeight, endHeight int64) error {
	if _, _, ok := parseSyncRange(strconv.FormatInt(startHeight, 10), strconv.FormatInt(endHeight, 10), maxBlockSyncBatch); !ok {
		return fmt.Errorf("block request range is invalid or exceeds %d blocks", maxBlockSyncBatch)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	corenet.AllowPeerExplicitly(p)
	defer corenet.RemoveExplicitPeer(p)

	s, err := openMeshsageStream(dialCtx, h, p, BlockSyncQueryProtocolID)
	if err != nil {
		return err
	}
	defer s.Close()

	cmd := fmt.Sprintf("SYNC_REQUEST %d %d\n", startHeight, endHeight)
	_ = s.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Write([]byte(cmd)); err != nil {
		return err
	}

	_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(s)

	for {
		lineBytes, err := readLimitedLine(reader, maxBlockLineBytes)
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		line := strings.TrimSpace(string(lineBytes))
		if line == "SYNC_END" || line == "" {
			break
		}

		var block Block
		if err := json.Unmarshal([]byte(line), &block); err != nil {
			return err
		}

		// Verify and apply block
		if err := VerifyAndAddBlock(&block); err != nil {
			logger.Error().Err(err).Int64("height", block.Header.Height).Msg("Failed to verify synced block")
			return err
		}
	}
	return nil
}

// FetchBlocksThrough pulls blocks up to endHeight from p in server-bounded
// chunks. Relays reject a single range of maxBlockSyncBatch or more blocks, so
// a gap of 1000+ blocks used to be unrecoverable: every request was rejected
// and the ledger stalled behind the network forever. Each chunk restarts from
// the ledger's actual height so a partial chunk retries only the missing
// suffix.
func FetchBlocksThrough(ctx context.Context, h host.Host, p peer.ID, endHeight int64) error {
	for attempt := 0; attempt < 32; attempt++ {
		blockchainMutex.RLock()
		start := latestBlockHeight + 1
		blockchainMutex.RUnlock()
		if start > endHeight {
			return nil
		}
		end := start + maxBlockSyncBatch - 1
		if end > endHeight {
			end = endHeight
		}
		if err := RequestBlocksFromPeer(ctx, h, p, start, end); err != nil {
			return err
		}
	}
	return fmt.Errorf("catch-up did not converge after 32 chunks")
}

// FirstDedicatedRelay returns the first connected peer advertising the
// dedicated-relay protocol, or "" when none is connected.
func FirstDedicatedRelay(h host.Host) peer.ID {
	for _, p := range h.Network().Peers() {
		protos, err := h.Peerstore().GetProtocols(p)
		if err != nil {
			continue
		}
		for _, proto := range protos {
			if string(proto) == DedicatedProtocolID {
				return p
			}
		}
	}
	return ""
}

// VerifyAndAddBlock validates block, saves to DB, updates state, and advances latest height
func VerifyAndAddBlock(block *Block) error {
	if block == nil {
		return fmt.Errorf("missing block")
	}
	blockchainMutex.Lock()
	defer blockchainMutex.Unlock()
	// Even repeat messages must authenticate the complete body.
	if err := verifyTransactionsCommitment(block); err != nil {
		return err
	}
	if block.Header.Height <= latestBlockHeight {
		if err := verifyHeaderInternal(&block.Header, block.Header.Height, block.Header.PrevBlockHash); err != nil {
			return err
		}
		hash, _, _, _, _, _, err := corestore.GetBlock(block.Header.Height)
		if err != nil {
			return err
		}
		if hash != block.BlockHash {
			return fmt.Errorf("conflicting block at height %d", block.Header.Height)
		}
		return nil
	}
	aliasMutex.RLock()
	err := verifyBlockInternal(block, latestBlockHeight+1, latestBlockHash, confirmedAliasStore)
	aliasMutex.RUnlock()
	if err != nil {
		return err
	}
	aliases, records, err := blockAliasProjection(block)
	if err != nil {
		return err
	}
	txs := block.Transactions
	if txs == nil {
		txs = []Transaction{}
	}
	txsJSONBytes, err := json.Marshal(txs)
	if err != nil {
		return err
	}
	err = corestore.SaveCommittedBlockAndAliases(block.Header.Height, block.BlockHash,
		block.Header.PrevBlockHash, block.Header.Timestamp, block.Header.ValidatorPeerID,
		block.Header.ValidatorSignature, block.Header.TransactionsHash, string(txsJSONBytes), aliases)
	if err != nil {
		return err
	}
	aliasMutex.Lock()
	for aliasHash, record := range records {
		confirmedAliasStore[aliasHash] = record
		aliasStore[aliasHash] = record
	}
	for _, alias := range aliases {
		ownerStore[base64.StdEncoding.EncodeToString(alias.PubKeyBytes)] = alias.Name
	}
	aliasMutex.Unlock()

	// Clean applied transactions from mempool
	mempoolMutex.Lock()
	var newMempool []Transaction
	for _, memTx := range mempool {
		applied := false
		for _, blockTx := range block.Transactions {
			if memTx.Alias == blockTx.Alias {
				applied = true
				break
			}
		}
		if !applied {
			newMempool = append(newMempool, memTx)
		}
	}
	mempool = newMempool
	mempoolMutex.Unlock()

	latestBlockHeight = block.Header.Height
	latestBlockHash = block.BlockHash

	logger.Info().Int64("height", block.Header.Height).Str("hash", block.BlockHash[:8]).Msg("BLOCKCHAIN: Successfully added block to ledger")
	return nil
}

// -----------------------------------------------------------------------------
// GossipSub Synchronization (/meshsage/block-sync/2.0.0)
// -----------------------------------------------------------------------------

func getBlockSyncTopic() (*pubsub.Topic, error) {
	blockSyncTopicMtx.Lock()
	defer blockSyncTopicMtx.Unlock()

	if blockSyncTopic != nil {
		return blockSyncTopic, nil
	}
	if corenet.GlobalPubSub == nil {
		return nil, fmt.Errorf("GossipSub not initialized")
	}
	topic, err := corenet.GlobalPubSub.Join(BlockSyncTopic)
	if err != nil {
		return nil, err
	}
	blockSyncTopic = topic
	return topic, nil
}

func SetupBlockSyncGossip(ctx context.Context, h host.Host) {
	if corenet.IsClientOnly() {
		return
	}

	topic, err := getBlockSyncTopic()
	if err != nil {
		logger.Error().Err(err).Msg("Failed to join blockchain block-sync GossipSub topic")
		return
	}
	sub, err := topic.Subscribe()
	if err != nil {
		logger.Error().Err(err).Msg("Failed to subscribe to block-sync GossipSub")
		return
	}

	go func() {
		for {
			msg, err := sub.Next(ctx)
			if err != nil {
				return
			}
			if msg.ReceivedFrom == h.ID() {
				continue
			}

			var block Block
			if err := json.Unmarshal(msg.Data, &block); err != nil {
				continue
			}

			blockchainMutex.RLock()
			currentHeight := latestBlockHeight
			blockchainMutex.RUnlock()

			if block.Header.Height == currentHeight+1 {
				if err := VerifyAndAddBlock(&block); err != nil {
					logger.Error().Err(err).Int64("height", block.Header.Height).Msg("Failed to apply gossip block")
				}
			} else if block.Header.Height > currentHeight+1 {
				// We missed some blocks, fetch the whole gap from the sender in
				// server-bounded chunks. A gap wider than one request batch
				// used to be unrecoverable because the oversized request was
				// silently rejected every time.
				logger.Info().Int64("current", currentHeight).Int64("received", block.Header.Height).Msg("BLOCKCHAIN: Detected sync gap, fetching missing blocks")
				go func(peerID peer.ID, end int64) {
					if err := FetchBlocksThrough(ctx, h, peerID, end); err != nil {
						logger.Warn().Err(err).Int64("target", end).Msg("BLOCKCHAIN: gap catch-up did not complete; will retry on the next gossip block")
					}
				}(msg.ReceivedFrom, block.Header.Height)
			}
		}
	}()
}

func BroadcastBlock(ctx context.Context, block *Block) {
	topic, err := getBlockSyncTopic()
	if err != nil {
		return
	}
	data, _ := json.Marshal(block)
	_ = topic.Publish(ctx, data)
}

// -----------------------------------------------------------------------------
// Validator Consensus Loop (Dedicated Relays only)
// -----------------------------------------------------------------------------

func startBlockProductionLoop(ctx context.Context, h host.Host) {
	producerClose := make(chan struct{})
	blockProducerClose = producerClose
	ticker := time.NewTicker(10 * time.Second)

	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-producerClose:
				return
			case <-ticker.C:
				mempoolMutex.Lock()
				if len(mempool) == 0 {
					mempoolMutex.Unlock()
					continue
				}
				txsToProcess := make([]Transaction, len(mempool))
				copy(txsToProcess, mempool)
				mempoolMutex.Unlock()

				// Build block
				blockchainMutex.Lock()
				nextHeight := latestBlockHeight + 1
				prevHash := latestBlockHash
				blockchainMutex.Unlock()

				// Retrieve virtual time
				vTime := GetVirtualTime()
				var ts int64
				if vTime.IsZero() {
					ts = time.Now().UnixMilli()
				} else {
					ts = vTime.UnixMilli()
				}

				header := BlockHeader{
					Height:           nextHeight,
					PrevBlockHash:    prevHash,
					Timestamp:        ts,
					ValidatorPeerID:  h.ID().String(),
					TransactionsHash: CalculateTransactionsHash(txsToProcess),
				}

				// Sign block header with validator private key
				privKey := h.Peerstore().PrivKey(h.ID())
				if privKey == nil {
					logger.Error().Msg("Consensus loop: failed to retrieve local validator private key")
					continue
				}

				headerData := blockHeaderSigningData(&header)
				sigBytes, err := privKey.Sign(headerData)
				if err != nil {
					logger.Error().Err(err).Msg("Consensus loop: failed to sign block header")
					continue
				}
				header.ValidatorSignature = base64.StdEncoding.EncodeToString(sigBytes)

				block := Block{
					Header:       header,
					Transactions: txsToProcess,
				}
				block.BlockHash = CalculateBlockHash(&block.Header)

				// Apply block locally
				if err := VerifyAndAddBlock(&block); err != nil {
					logger.Error().Err(err).Msg("Consensus loop: failed to apply newly produced block locally")
					continue
				}

				// Broadcast
				BroadcastBlock(ctx, &block)
				logger.Info().Int64("height", block.Header.Height).Int("txs", len(block.Transactions)).Msg("CONSENSUS: Produced and broadcasted new block")
			}
		}
	}()
}

// -----------------------------------------------------------------------------
// Initialization
// -----------------------------------------------------------------------------

func InitializeBlockchain(ctx context.Context, h host.Host) {
	blockchainMutex.Lock()
	if blockchainInitialized {
		blockchainMutex.Unlock()
		return
	}
	blockchainInitialized = true
	globalHost = h
	blockchainMutex.Unlock()

	syncCtx, syncCancel = context.WithCancel(ctx)

	// Replay all blocks from SQLite to populate in-memory aliasState
	err := ReplayAllBlocks()
	if err != nil {
		logger.Error().Err(err).Msg("Failed to replay blockchain blocks on startup; blockchain engine disabled until authenticated migration or storage repair")
		syncCancel()
		blockchainMutex.Lock()
		blockchainInitialized = false
		blockchainMutex.Unlock()
		return
	}

	// Setup Stream handler for Direct range sync
	setupBlockSyncQueryProtocol(h)
	setupBlockHeaderQueryProtocol(h)

	// Join GossipSub block sync channel (unless client-only)
	if !corenet.IsClientOnly() {
		SetupBlockSyncGossip(syncCtx, h)
	}

	// Start consensus loop if dedicated relay (validator)
	if corenet.IsDedicated {
		startBlockProductionLoop(syncCtx, h)
		logger.Info().Msg("Blockchain Validator Node Engine Initialized")
	} else {
		logger.Info().Msg("Blockchain Light Client Engine Initialized")
		if corenet.IsClientOnly() {
			startHeaderSyncLoop(syncCtx, h)
			logger.Info().Msg("Blockchain Header Sync Loop started on client-only node")
		}
	}

	// Query seeds for latest block on start up to catch up
	go func() {
		// Client-only nodes keep startup light by syncing signed headers. Alias
		// resolution fetches an exact full block only when it needs an inclusion proof.
		if corenet.IsClientOnly() {
			return
		}
		// Retry until a dedicated relay is reachable: the old one-shot fired a
		// single request 3s after boot and gave up silently when no relay had
		// connected yet (slow network, relay restart...), leaving the node
		// permanently behind the chain.
		for attempt := 0; attempt < 6; attempt++ {
			select {
			case <-syncCtx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			relay := FirstDedicatedRelay(h)
			if relay == "" {
				continue
			}
			logger.Info().Str("relay", relay.String()).Msg("Requesting blockchain ledger sync catchup from Dedicated Relay")
			// Keep pulling while the relay still has newer blocks: one request
			// covers at most maxBlockSyncBatch-1 blocks, so a chain further
			// ahead needs consecutive rounds.
			for {
				blockchainMutex.RLock()
				currentH := latestBlockHeight
				blockchainMutex.RUnlock()
				if err := FetchBlocksThrough(syncCtx, h, relay, currentH+maxBlockSyncBatch); err != nil {
					logger.Warn().Err(err).Msg("Blockchain startup catch-up stopped early")
					return
				}
				blockchainMutex.RLock()
				advanced := latestBlockHeight
				blockchainMutex.RUnlock()
				if advanced == currentH {
					return // relay has nothing newer: fully caught up
				}
			}
		}
		logger.Info().Msg("Blockchain startup catch-up found no dedicated relay in time")
	}()
}

func ShutdownBlockchain() {
	if syncCancel != nil {
		syncCancel()
	}
	if blockProducerClose != nil {
		close(blockProducerClose)
		blockProducerClose = nil
	}
	// Close and clear the block-sync topic under its own lock: every other
	// accessor (getBlockSyncTopic, BroadcastBlock) guards blockSyncTopic with
	// blockSyncTopicMtx, so nil-ing it under blockchainMutex raced with them.
	// Closing the topic also stops the GossipSub handle leaking at shutdown.
	blockSyncTopicMtx.Lock()
	if blockSyncTopic != nil {
		_ = blockSyncTopic.Close()
		blockSyncTopic = nil
	}
	blockSyncTopicMtx.Unlock()
	blockchainMutex.Lock()
	blockchainInitialized = false
	latestBlockHeight = -1
	latestBlockHash = ""
	globalHost = nil
	aliasMutex.Lock()
	confirmedAliasStore = make(map[string]AliasRecord)
	aliasMutex.Unlock()
	blockchainMutex.Unlock()
	resetAliasTrustCache()
}
