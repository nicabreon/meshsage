package protocol

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func blockchainSecurityFixture(t *testing.T) crypto.PrivKey {
	t.Helper()
	ShutdownBlockchain()
	oldDedicated, oldClientOnly := corenet.IsDedicated, corenet.IsClientOnly()
	corenet.IsDedicated = true
	corenet.SetIsClientOnly(false)
	validatorMutex.Lock()
	oldValidators := append([]string(nil), AuthorizedValidators...)
	validatorMutex.Unlock()
	require.NoError(t, corestore.InitDatabase(":memory:"))
	aliasMutex.Lock()
	aliasStore, ownerStore = make(map[string]AliasRecord), make(map[string]string)
	verifiedAliasStore = make(map[string]verifiedAliasRecord)
	optimisticOwnAliasStore = make(map[string]verifiedAliasRecord)
	aliasMutex.Unlock()
	mempoolMutex.Lock()
	mempool = nil
	mempoolMutex.Unlock()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	AddAuthorizedValidator(id.String())
	t.Cleanup(func() {
		ShutdownBlockchain()
		require.NoError(t, corestore.DB().Close())
		corenet.IsDedicated = oldDedicated
		corenet.SetIsClientOnly(oldClientOnly)
		validatorMutex.Lock()
		AuthorizedValidators = oldValidators
		validatorMutex.Unlock()
	})
	return key
}

func signedAliasTransaction(t *testing.T, key crypto.PrivKey, alias string, timestamp int64) Transaction {
	t.Helper()
	pubBytes, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	tx := Transaction{TxType: TxTypeRegisterAlias, Alias: alias, OwnerPeerID: id.String(),
		PubKeyBytesB64: base64.StdEncoding.EncodeToString(pubBytes), Timestamp: timestamp, PoWDifficulty: 1}
	tx.PoWNonce = MinePoW(CalculateTxBaseHash(tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp), tx.PoWDifficulty)
	tx.TxID = CalculateTxID(&tx)
	sig, err := key.Sign([]byte(fmt.Sprintf("%s:%s:%s:%s:%d", tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp)))
	require.NoError(t, err)
	tx.Signature = base64.StdEncoding.EncodeToString(sig)
	return tx
}

func signedAliasBlock(t *testing.T, key crypto.PrivKey, height int64, prev string, txs ...Transaction) Block {
	t.Helper()
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	block := Block{Header: BlockHeader{Height: height, PrevBlockHash: prev, Timestamp: 1000 + height,
		ValidatorPeerID: id.String(), TransactionsHash: CalculateTransactionsHash(txs)}, Transactions: txs}
	sig, err := key.Sign(blockHeaderSigningData(&block.Header))
	require.NoError(t, err)
	block.Header.ValidatorSignature = base64.StdEncoding.EncodeToString(sig)
	block.BlockHash = CalculateBlockHash(&block.Header)
	return block
}

func TestBlockCommitmentRejectsBodyTampering(t *testing.T) {
	key := blockchainSecurityFixture(t)
	alice := signedAliasTransaction(t, key, "@commit-alice", 1000)
	bob := signedAliasTransaction(t, key, "@commit-bob", 1000)
	original := signedAliasBlock(t, key, 0, "", alice, bob)
	require.NoError(t, VerifyBlock(&original))

	cases := map[string][]Transaction{
		"removed":   {alice},
		"empty":     nil,
		"added":     {alice, bob, signedAliasTransaction(t, key, "@commit-charlie", 1000)},
		"reordered": {bob, alice},
		"replaced":  {alice, signedAliasTransaction(t, key, "@commit-mallory", 1000)},
	}
	mutatedSignature := bob
	mutatedSignature.Signature = base64.StdEncoding.EncodeToString([]byte("modified"))
	cases["signature changed"] = []Transaction{alice, mutatedSignature}
	for name, transactions := range cases {
		t.Run(name, func(t *testing.T) {
			changed := original
			changed.Transactions = transactions
			require.ErrorContains(t, VerifyBlock(&changed), "transaction commitment mismatch")
		})
	}

	changed := original
	changed.Transactions = []Transaction{alice}
	changed.Header.TransactionsHash = CalculateTransactionsHash(changed.Transactions)
	changed.BlockHash = CalculateBlockHash(&changed.Header)
	require.NotEqual(t, original.BlockHash, changed.BlockHash)
	require.ErrorContains(t, VerifyBlock(&changed), "invalid validator signature")

	legacy := original
	legacy.Header.TransactionsHash = ""
	legacy.BlockHash = CalculateBlockHash(&legacy.Header)
	require.ErrorContains(t, VerifyBlock(&legacy), "missing transaction commitment")
	require.ErrorContains(t, VerifyHeader(&legacy.Header), "missing transaction commitment")
}

func TestPendingAndCachedAliasesDoNotRejectConfirmation(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@pending-confirmation", 1000)
	require.NoError(t, AddToMempool(tx))
	aliasMutex.Lock()
	// Registration optimistically caches the same owner before confirmation.
	aliasStore[GetAliasCoordinate(tx.Alias)] = AliasRecord{PeerID: tx.OwnerPeerID, PubKey: key.GetPublic()}
	aliasMutex.Unlock()
	require.NoError(t, VerifyTransaction(&tx))
	block := signedAliasBlock(t, key, 0, "", tx)
	require.NoError(t, VerifyAndAddBlock(&block))
	require.Empty(t, mempool)
	require.ErrorContains(t, VerifyTransaction(&tx), "redundant transaction")

	duplicate := signedAliasBlock(t, key, 1, block.BlockHash, signedAliasTransaction(t, key, tx.Alias, 1001))
	require.ErrorContains(t, VerifyAndAddBlock(&duplicate), "redundant transaction")
	otherKey, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	conflict := signedAliasBlock(t, key, 1, block.BlockHash, signedAliasTransaction(t, otherKey, tx.Alias, 1002))
	require.ErrorContains(t, VerifyAndAddBlock(&conflict), "already owned by another key")

	// An untrusted cache entry for a different key cannot veto the ledger either.
	cachedTx := signedAliasTransaction(t, key, "@cached-confirmation", 1000)
	aliasMutex.Lock()
	aliasStore[GetAliasCoordinate(cachedTx.Alias)] = AliasRecord{PeerID: "untrusted-cache", PubKey: otherKey.GetPublic()}
	aliasMutex.Unlock()
	cachedBlock := signedAliasBlock(t, key, 1, block.BlockHash, cachedTx)
	require.NoError(t, VerifyAndAddBlock(&cachedBlock))
	require.NoError(t, ReplayAllBlocks())
	require.ErrorContains(t, VerifyTransaction(&cachedTx), "redundant transaction")
}

func TestBlockRejectsIntraBlockDuplicateAliases(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@duplicate-in-block", 1000)
	otherKey, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	cases := map[string]Transaction{
		"same transaction": tx,
		"same owner":       signedAliasTransaction(t, key, tx.Alias, 1001),
		"different owner":  signedAliasTransaction(t, otherKey, tx.Alias, 1002),
	}
	for name, other := range cases {
		t.Run(name, func(t *testing.T) {
			block := signedAliasBlock(t, key, 0, "", tx, other)
			require.ErrorContains(t, VerifyAndAddBlock(&block), "duplicate or conflicting transaction")
		})
	}
	height, err := corestore.GetLatestBlockHeight()
	require.NoError(t, err)
	require.Equal(t, int64(-1), height)
}

func TestAliasProofRequiresCommittedInclusionAndLocalHeader(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@proof-included", 1000)
	block := signedAliasBlock(t, key, 0, "", tx)
	require.ErrorContains(t, verifyAliasProof(&block, 0, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64), "local header unavailable")
	require.NoError(t, VerifyAndAddHeader(&block.Header))
	require.NoError(t, verifyAliasProof(&block, 0, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64))
	require.ErrorContains(t, verifyAliasProof(&block, 1, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64), "invalid alias proof height")
	require.ErrorContains(t, verifyAliasProof(&block, 0, "@proof-absent", tx.OwnerPeerID, tx.PubKeyBytesB64), "not included")
	require.ErrorContains(t, verifyAliasProof(&block, 0, tx.Alias, tx.OwnerPeerID, "wrong-key"), "not included")

	forged := block
	forged.Transactions = []Transaction{signedAliasTransaction(t, key, "@proof-injected", 1001)}
	require.ErrorContains(t, verifyAliasProof(&forged, 0, forged.Transactions[0].Alias, tx.OwnerPeerID, tx.PubKeyBytesB64), "transaction commitment mismatch")
	forged.Header.TransactionsHash = CalculateTransactionsHash(forged.Transactions)
	forged.BlockHash = CalculateBlockHash(&forged.Header)
	require.ErrorContains(t, verifyAliasProof(&forged, 0, forged.Transactions[0].Alias, tx.OwnerPeerID, tx.PubKeyBytesB64), "conflicts with verified local ledger")

	corenet.IsDedicated = false
	corenet.SetIsClientOnly(true)
	ShutdownBlockchain()
	require.NoError(t, ReplayAllBlocks())
	require.Equal(t, int64(0), latestBlockHeight)
	require.Equal(t, block.BlockHash, latestBlockHash)
	require.NoError(t, verifyAliasProof(&block, 0, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64))
}

func TestReplayRejectsUnauthenticatedLedgerWithoutChangingData(t *testing.T) {
	for _, corruption := range []string{"body", "legacy commitment", "signature"} {
		t.Run(corruption, func(t *testing.T) {
			key := blockchainSecurityFixture(t)
			tx := signedAliasTransaction(t, key, "@replay-original", 1000)
			block := signedAliasBlock(t, key, 0, "", tx)
			require.NoError(t, VerifyAndAddBlock(&block))
			cachedName := "@preserve-cache"
			pubBytes, err := crypto.MarshalPublicKey(key.GetPublic())
			require.NoError(t, err)
			require.NoError(t, corestore.SaveAlias(GetAliasCoordinate(cachedName), cachedName, tx.OwnerPeerID, pubBytes))
			aliasMutex.Lock()
			aliasStore[GetAliasCoordinate(cachedName)] = AliasRecord{PeerID: tx.OwnerPeerID, PubKey: key.GetPublic()}
			aliasMutex.Unlock()
			switch corruption {
			case "body":
				body, err := json.Marshal([]Transaction{signedAliasTransaction(t, key, "@replay-injected", 1001)})
				require.NoError(t, err)
				_, err = corestore.DB().Exec(`UPDATE blockchain_blocks SET transactions_json = ? WHERE height = 0`, string(body))
				require.NoError(t, err)
			case "legacy commitment":
				_, err = corestore.DB().Exec(`UPDATE blockchain_blocks SET transactions_hash = '' WHERE height = 0`)
				require.NoError(t, err)
			case "signature":
				_, err = corestore.DB().Exec(`UPDATE blockchain_blocks SET validator_signature = 'invalid' WHERE height = 0`)
				require.NoError(t, err)
			}
			require.Error(t, ReplayAllBlocks())
			require.Equal(t, int64(0), latestBlockHeight)
			require.Equal(t, block.BlockHash, latestBlockHash)
			_, owner, _, err := corestore.LoadAlias(GetAliasCoordinate(cachedName))
			require.NoError(t, err)
			require.Equal(t, tx.OwnerPeerID, owner)
			aliasMutex.RLock()
			_, cached := aliasStore[GetAliasCoordinate(cachedName)]
			_, confirmed := confirmedAliasStore[GetAliasCoordinate(tx.Alias)]
			_, forged := confirmedAliasStore[GetAliasCoordinate("@replay-injected")]
			aliasMutex.RUnlock()
			require.True(t, cached)
			require.True(t, confirmed)
			require.False(t, forged)
		})
	}
}

func TestBlockAndAliasPersistenceIsAtomic(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@atomic-confirmation", 1000)
	block := signedAliasBlock(t, key, 0, "", tx)
	_, err := corestore.DB().Exec(`CREATE TRIGGER reject_alias BEFORE INSERT ON alias_store BEGIN SELECT RAISE(ABORT, 'fixture alias failure'); END`)
	require.NoError(t, err)
	require.ErrorContains(t, VerifyAndAddBlock(&block), "fixture alias failure")
	height, err := corestore.GetLatestBlockHeight()
	require.NoError(t, err)
	require.Equal(t, int64(-1), height)
	require.Equal(t, int64(-1), latestBlockHeight)
	require.Empty(t, confirmedAliasStore)
}

func TestConcurrentBlocksCannotOverwriteConfirmedHeight(t *testing.T) {
	key := blockchainSecurityFixture(t)
	blocks := []Block{
		signedAliasBlock(t, key, 0, "", signedAliasTransaction(t, key, "@race-a", 1000)),
		signedAliasBlock(t, key, 0, "", signedAliasTransaction(t, key, "@race-b", 1000)),
	}
	results := make(chan error, len(blocks))
	var wg sync.WaitGroup
	for i := range blocks {
		wg.Add(1)
		go func(block *Block) { defer wg.Done(); results <- VerifyAndAddBlock(block) }(&blocks[i])
	}
	wg.Wait()
	close(results)
	succeeded, conflicts := 0, 0
	for err := range results {
		if err == nil {
			succeeded++
		} else if strings.Contains(err.Error(), "conflicting block") {
			conflicts++
		} else {
			t.Fatalf("unexpected verification error: %v", err)
		}
	}
	require.Equal(t, 1, succeeded)
	require.Equal(t, 1, conflicts)
	hash, _, _, _, _, _, err := corestore.GetBlock(0)
	require.NoError(t, err)
	require.Equal(t, latestBlockHash, hash)
}

func TestHeaderRejectsUnavailableValidatorPublicKey(t *testing.T) {
	_ = blockchainSecurityFixture(t)
	key, _, err := crypto.GenerateKeyPair(crypto.RSA, 2048)
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	AddAuthorizedValidator(id.String())
	block := signedAliasBlock(t, key, 0, "")
	require.ErrorContains(t, VerifyHeader(&block.Header), "could not retrieve validator public key")
}

func TestNetworkAliasResolutionAuditsRespondingRelay(t *testing.T) {
	for _, scenario := range []string{"valid proof", "missing local header", "missing proof height", "forged body"} {
		t.Run(scenario, func(t *testing.T) {
			key := blockchainSecurityFixture(t)
			tx := signedAliasTransaction(t, key, "@network-proof", 1000)
			block := signedAliasBlock(t, key, 0, "", tx)
			if scenario != "missing local header" {
				require.NoError(t, VerifyAndAddHeader(&block.Header))
			}
			if scenario == "forged body" {
				block.Transactions = nil
			}
			client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, client.Close()) })
			relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, relay.Close()) })
			// The alias owner is deliberately not the responding relay and is offline.
			require.NotEqual(t, tx.OwnerPeerID, relay.ID().String())
			relay.SetStreamHandler(AliasProtocolID, func(stream network.Stream) {
				defer stream.Close()
				if _, err := bufio.NewReader(stream).ReadString('\n'); err != nil {
					return
				}
				response := fmt.Sprintf("FOUND %s %s", tx.OwnerPeerID, tx.PubKeyBytesB64)
				if scenario != "missing proof height" {
					response += " 0"
				}
				_, _ = stream.Write([]byte(response + "\n"))
			})
			var proofRequests atomic.Int32
			relay.SetStreamHandler(BlockSyncQueryProtocolID, func(stream network.Stream) {
				defer stream.Close()
				if _, err := bufio.NewReader(stream).ReadString('\n'); err != nil {
					return
				}
				proofRequests.Add(1)
				body, _ := json.Marshal(block)
				_, _ = stream.Write(append(body, '\n'))
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
			owner, err := ResolveAlias(ctx, client, tx.Alias)
			if scenario == "valid proof" {
				require.NoError(t, err)
				require.Equal(t, tx.OwnerPeerID, owner)
			} else {
				require.Error(t, err)
				_, _, _, cachedErr := corestore.LoadAlias(GetAliasCoordinate(tx.Alias))
				require.Error(t, cachedErr)
			}
			if scenario == "missing proof height" || scenario == "missing local header" {
				// Missing authentication data must stop before the body is requested.
				require.Zero(t, proofRequests.Load())
			} else {
				require.Equal(t, int32(1), proofRequests.Load())
			}
		})
	}
}

func TestBlockQueriesPreserveSignedCommitment(t *testing.T) {
	key := blockchainSecurityFixture(t)
	tx := signedAliasTransaction(t, key, "@query-commitment", 1000)
	block := signedAliasBlock(t, key, 0, "", tx)
	require.NoError(t, VerifyAndAddBlock(&block))
	client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	setupBlockSyncQueryProtocol(relay)
	setupBlockHeaderQueryProtocol(relay)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
	fetched, err := RequestSingleBlockFromPeer(ctx, client, relay.ID(), 0)
	require.NoError(t, err)
	require.Equal(t, block, *fetched)
	require.NoError(t, verifyTransactionsCommitment(fetched))
	headers, err := RequestHeadersFromPeer(ctx, client, relay.ID(), 0, 0)
	require.NoError(t, err)
	require.Equal(t, []BlockHeader{block.Header}, headers)
}

func TestReverseAliasResolutionRequiresForwardProof(t *testing.T) {
	for _, scenario := range []string{"valid", "unproved", "different owner"} {
		t.Run(scenario, func(t *testing.T) {
			key := blockchainSecurityFixture(t)
			tx := signedAliasTransaction(t, key, "@reverse-proof", 1000)
			block := signedAliasBlock(t, key, 0, "", tx)
			require.NoError(t, VerifyAndAddHeader(&block.Header))
			requestedOwner := tx.OwnerPeerID
			if scenario == "different owner" {
				other, _, err := crypto.GenerateEd25519Key(rand.Reader)
				require.NoError(t, err)
				otherID, err := peer.IDFromPrivateKey(other)
				require.NoError(t, err)
				requestedOwner = otherID.String()
			}
			client, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, client.Close()) })
			relay, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, relay.Close()) })
			relay.SetStreamHandler(AliasProtocolID, func(stream network.Stream) {
				defer stream.Close()
				command, err := bufio.NewReader(stream).ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(command, "REVERSE_RESOLVE ") {
					_, _ = fmt.Fprintf(stream, "FOUND_REVERSE %s\n", tx.Alias)
				} else {
					response := fmt.Sprintf("FOUND %s %s", tx.OwnerPeerID, tx.PubKeyBytesB64)
					if scenario != "unproved" {
						response += " 0"
					}
					_, _ = fmt.Fprintln(stream, response)
				}
			})
			relay.SetStreamHandler(BlockSyncQueryProtocolID, func(stream network.Stream) {
				defer stream.Close()
				if _, err := bufio.NewReader(stream).ReadString('\n'); err != nil {
					return
				}
				body, _ := json.Marshal(block)
				_, _ = stream.Write(append(body, '\n'))
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}))
			alias, err := ReverseResolveAlias(ctx, client, requestedOwner)
			if scenario == "valid" {
				require.NoError(t, err)
				require.Equal(t, tx.Alias, alias)
			} else {
				require.Error(t, err)
				_, err = corestore.FindAliasByPeerID(requestedOwner)
				require.Error(t, err)
			}
		})
	}
}
