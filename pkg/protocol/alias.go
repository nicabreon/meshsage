package protocol

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const AliasProtocolID = "/p2p-core/alias/1.0.0"

const aliasResolutionTimeout = 35 * time.Second

type AliasRecord struct {
	PeerID string
	PubKey crypto.PubKey
}

type verifiedAliasRecord struct {
	AliasName string
	Record    AliasRecord
	Height    int64
	BlockHash string
}

var (
	aliasStore = make(map[string]AliasRecord) // hash(alias) -> record
	ownerStore = make(map[string]string)      // pubkey_string -> alias_name
	// These maps distinguish authenticated aliases from legacy/persisted cache rows.
	verifiedAliasStore      = make(map[string]verifiedAliasRecord)
	optimisticOwnAliasStore = make(map[string]verifiedAliasRecord)
	aliasMutex              sync.RWMutex
)

// resetAliasTrustCache drops process-local trust decisions when the alias or
// blockchain service is restarted or the ledger is replayed. Persisted alias
// rows remain available as lookup hints, but must be proved again.
func resetAliasTrustCache() {
	aliasMutex.Lock()
	verifiedAliasStore = make(map[string]verifiedAliasRecord)
	optimisticOwnAliasStore = make(map[string]verifiedAliasRecord)
	aliasMutex.Unlock()
}

// SetupAliasService configures the host to handle alias registration and resolution
func SetupAliasService(h host.Host) {
	resetAliasTrustCache()
	h.SetStreamHandler(AliasProtocolID, func(s network.Stream) {
		handleAliasStream(h, s)
	})
	// Load persisted aliases from DB into memory on startup
	go loadPersistedAliases()
}

// loadPersistedAliases restores alias records from SQLite into the in-memory store
func loadPersistedAliases() {
	rows, err := corestore.DB().Query(`SELECT alias_hash, alias_name, peer_id, pubkey_bytes FROM alias_store`)
	if err != nil {
		return
	}
	defer rows.Close()

	aliasMutex.Lock()
	defer aliasMutex.Unlock()

	count := 0
	for rows.Next() {
		var aliasHash, aliasName, peerID string
		var pubkeyBytes []byte
		if err := rows.Scan(&aliasHash, &aliasName, &peerID, &pubkeyBytes); err != nil {
			continue
		}
		pubKey, err := crypto.UnmarshalPublicKey(pubkeyBytes)
		if err != nil {
			continue
		}
		aliasStore[aliasHash] = AliasRecord{PeerID: peerID, PubKey: pubKey}
		pubKeyStr := base64.StdEncoding.EncodeToString(pubkeyBytes)
		ownerStore[pubKeyStr] = aliasName
		count++
	}
	if count > 0 {
		logger.Info().Int("count", count).Msg("Loaded persisted aliases from database")
	}
}

// authenticatedAliasFor returns ledger-confirmed aliases, aliases proven from
// an exact committed block, or an optimistic alias registered by this host.
// Rows loaded from alias_store alone never satisfy this fast path.
func authenticatedAliasFor(aliasHash string, h host.Host) (AliasRecord, bool) {
	aliasMutex.RLock()
	if record, ok := confirmedAliasStore[aliasHash]; ok {
		aliasMutex.RUnlock()
		return record, true
	}
	if own, ok := optimisticOwnAliasStore[aliasHash]; ok && h != nil && own.Record.PeerID == h.ID().String() {
		aliasMutex.RUnlock()
		return own.Record, true
	}
	proof, hasProof := verifiedAliasStore[aliasHash]
	aliasMutex.RUnlock()
	if !hasProof || proof.Height < 0 || proof.BlockHash == "" {
		return AliasRecord{}, false
	}

	blockchainMutex.RLock()
	tip := latestBlockHeight
	blockchainMutex.RUnlock()
	if proof.Height > tip {
		return AliasRecord{}, false
	}
	hash, prevHash, ts, validator, signature, txHash, _, err := corestore.GetCommittedBlock(proof.Height)
	if err != nil || hash != proof.BlockHash {
		return AliasRecord{}, false
	}
	header := BlockHeader{Height: proof.Height, PrevBlockHash: prevHash, Timestamp: ts,
		ValidatorPeerID: validator, ValidatorSignature: signature, TransactionsHash: txHash}
	if verifyHeaderInternal(&header, proof.Height, prevHash) != nil || hash != CalculateBlockHash(&header) {
		return AliasRecord{}, false
	}
	return proof.Record, true
}

func trustedLocalAliasForPeer(peerID string, h host.Host) (string, bool) {
	aliasName, err := corestore.FindAliasByPeerID(peerID)
	if err != nil || aliasName == "" {
		return "", false
	}
	if !strings.HasPrefix(aliasName, "@") {
		aliasName = "@" + aliasName
	}
	record, ok := authenticatedAliasFor(GetAliasCoordinate(aliasName), h)
	if ok && record.PeerID == peerID {
		return aliasName, true
	}
	return "", false
}

func handleAliasStream(h host.Host, s network.Stream) {
	remoteID := s.Conn().RemotePeer().String()
	defer s.Close()
	buf := bufio.NewReader(s)
	cmdLine, err := buf.ReadString('\n')
	if err != nil {
		return
	}
	cmdLine = strings.TrimSpace(cmdLine)
	parts := strings.SplitN(cmdLine, " ", 5)

	if len(parts) > 0 {
		logger.Debug().Str("command", parts[0]).Str("peerID", remoteID).Msg("ALIAS SERVICE: Incoming stream")
		switch parts[0] {
		case "SUBMIT_TX":
			txJSON := strings.TrimPrefix(cmdLine, "SUBMIT_TX ")
			var tx Transaction
			if err := json.Unmarshal([]byte(txJSON), &tx); err != nil {
				logger.Error().Err(err).Msg("ALIAS SERVICE: Failed to parse SUBMIT_TX JSON")
				s.Write([]byte("ERROR_INVALID_JSON\n"))
				return
			}
			if !corenet.IsDedicated {
				logger.Warn().Msg("ALIAS SERVICE: Received SUBMIT_TX but this node is not a Dedicated Relay (validator)")
				s.Write([]byte("ERROR_NOT_VALIDATOR\n"))
				return
			}
			if err := AddToMempool(tx); err != nil {
				logger.Error().Err(err).Str("alias", tx.Alias).Msg("ALIAS SERVICE: Rejected SUBMIT_TX")
				s.Write([]byte("ERROR_" + strings.ReplaceAll(err.Error(), " ", "_") + "\n"))
				return
			}
			logger.Info().Str("alias", tx.Alias).Msg("ALIAS SERVICE: Accepted SUBMIT_TX and added to mempool")
			s.Write([]byte("OK\n"))
			return
		case "REGISTER":
			// REGISTER <alias_name> <peer_id> <pubkey_b64> <sig_b64>
			if len(parts) == 5 {
				aliasName := parts[1]
				if !strings.HasPrefix(aliasName, "@") {
					aliasName = "@" + aliasName
				}
				targetPeerID := parts[2]
				pubKeyB64 := parts[3]
				sigB64 := parts[4]

				// 1. Decode Kriptografi
				pubKeyBytes, _ := base64.StdEncoding.DecodeString(pubKeyB64)
				sigBytes, _ := base64.StdEncoding.DecodeString(sigB64)
				pubKey, err := crypto.UnmarshalPublicKey(pubKeyBytes)
				if err != nil {
					s.Write([]byte("ERROR_INVALID_PUBKEY\n"))
					return
				}

				// 2. Verifikasi: Apakah PeerID sesuai dengan PubKey?
				derivedID, _ := peer.IDFromPublicKey(pubKey)
				if derivedID.String() != targetPeerID {
					logger.Error().Str("expected", targetPeerID).Str("derived", derivedID.String()).Msg("ALIAS SERVICE: ID Mismatch")
					s.Write([]byte("ERROR_ID_MISMATCH\n"))
					return
				}

				// 3. Verifikasi Signature: Apakah pemilik PubKey benar-benar mau mendaftar alias ini?
				dataToVerify := []byte(aliasName + targetPeerID + pubKeyB64)
				valid, err := pubKey.Verify(dataToVerify, sigBytes)
				if !valid || err != nil {
					logger.Error().Err(err).Str("alias", aliasName).Msg("ALIAS SERVICE: Signature Verification Failed")
					s.Write([]byte("ERROR_INVALID_SIGNATURE\n"))
					return
				}

				// 4. Kebijakan & Cek Lokal
				aliasHash := GetAliasCoordinate(aliasName)
				aliasMutex.Lock()
				existing, exists := aliasStore[aliasHash]
				if exists {
					if !existing.PubKey.Equals(pubKey) {
						aliasMutex.Unlock()
						logger.Warn().Str("alias", aliasName).Msg("REJECTED: Someone tried to steal alias")
						s.Write([]byte("ERROR_ALREADY_OWNED\n"))
						return
					}
					aliasMutex.Unlock()
				} else {
					aliasMutex.Unlock()

					// Network query (Reconciliation): Check other nodes in DHT to prevent split-brain collisions
					reconCtx, cancelRecon := context.WithTimeout(context.Background(), 3*time.Second)
					resolvedPeer, errResolve := ResolveAlias(reconCtx, h, aliasName)
					cancelRecon()
					if errResolve == nil && resolvedPeer != "" && resolvedPeer != targetPeerID {
						logger.Warn().Str("alias", aliasName).Str("existingOwner", resolvedPeer).Msg("REJECTED: Alias already owned on the network (reconciliation)")
						s.Write([]byte("ERROR_ALREADY_OWNED\n"))
						return
					}
				}

				pubKeyStr := base64.StdEncoding.EncodeToString(pubKeyBytes)
				aliasMutex.Lock()
				// 5. Re-check under the lock: a concurrent registration on this
				// node (or a reconciliation winner) may have claimed the alias
				// while this handler was doing its 3-second network query above.
				// Saving without re-checking let the second claimant silently
				// overwrite the first.
				if existing, exists := aliasStore[aliasHash]; exists {
					if !existing.PubKey.Equals(pubKey) {
						aliasMutex.Unlock()
						logger.Warn().Str("alias", aliasName).Msg("REJECTED: alias claimed concurrently with a different key")
						s.Write([]byte("ERROR_ALREADY_OWNED\n"))
						return
					}
					// Same key re-registering: idempotent, fall through to re-save.
				}
				// Simpan ke Database & Memory
				logger.Info().Str("alias", aliasName).Str("hash", aliasHash).Msg("ALIAS SERVICE: Storing new alias registration")

				err = corestore.SaveAlias(aliasHash, aliasName, targetPeerID, pubKeyBytes)
				if err != nil {
					aliasMutex.Unlock()
					logger.Error().Err(err).Msg("ALIAS SERVICE: Failed to save alias to database")
					s.Write([]byte("ERROR_DB\n"))
					return
				}

				aliasStore[aliasHash] = AliasRecord{PeerID: targetPeerID, PubKey: pubKey}
				ownerStore[pubKeyStr] = aliasName
				aliasMutex.Unlock()

				logger.Displayf("[Alias DHT] Verified & Registered %s to %s (hash: %s)\n", aliasName, FormatPeerID(targetPeerID), aliasHash)
				s.Write([]byte("OK\n"))
			}
		case "RESOLVE":
			if len(parts) == 2 {
				aliasName := parts[1]
				if !strings.HasPrefix(aliasName, "@") {
					aliasName = "@" + aliasName
				}
				aliasHash := fmt.Sprintf("%x", sha256.Sum256([]byte(aliasName)))
				logger.Debug().Str("alias", aliasName).Str("hash", aliasHash).Msg("ALIAS SERVICE: Resolving alias")

				aliasMutex.RLock()
				record, exists := aliasStore[aliasHash]
				aliasMutex.RUnlock()

				if exists {
					logger.Info().Str("alias", aliasName).Str("peerID", record.PeerID).Msg("ALIAS SERVICE: Alias resolved from memory")
					pubKeyBytes, _ := crypto.MarshalPublicKey(record.PubKey)
					pubKeyB64 := base64.StdEncoding.EncodeToString(pubKeyBytes)

					height, errHeight := corestore.GetAliasRegistrationHeight(aliasName)
					if errHeight != nil {
						height = -1
					}

					response := fmt.Sprintf("FOUND %s %s %d\n", record.PeerID, pubKeyB64, height)
					s.Write([]byte(response))
				} else {
					logger.Debug().Str("alias", aliasName).Msg("ALIAS SERVICE: Alias not found in local memory")
					s.Write([]byte("NOT_FOUND\n"))
				}
			}
		case "RESOLVE_GROUP":
			if len(parts) == 2 {
				aliasName := parts[1]
				if !strings.HasPrefix(aliasName, "@") {
					aliasName = "@" + aliasName
				}

				meta, err := corestore.LoadGroupMetadata(aliasName)
				if err == nil {
					metaBytes, _ := json.Marshal(meta)
					response := fmt.Sprintf("FOUND_GROUP %s\n", base64.StdEncoding.EncodeToString(metaBytes))
					s.Write([]byte(response))
				} else {
					s.Write([]byte("NOT_FOUND\n"))
				}
				return
			}
		case "REVERSE_RESOLVE":
			if len(parts) == 2 {
				peerID := parts[1]
				logger.Debug().Str("peerID", peerID).Msg("ALIAS SERVICE: Reverse resolving Peer ID")

				alias, err := corestore.FindAliasByPeerID(peerID)
				if err == nil && alias != "" {
					logger.Info().Str("peerID", peerID).Str("alias", alias).Msg("ALIAS SERVICE: Reverse resolve success")
					s.Write([]byte(fmt.Sprintf("FOUND_REVERSE %s\n", alias)))
				} else {
					logger.Debug().Str("peerID", peerID).Msg("ALIAS SERVICE: Alias not found for Peer ID")
					s.Write([]byte("NOT_FOUND\n"))
				}
				return
			}
		}
	}
}

// ReverseResolveAlias queries closest nodes / relays to find the registered alias of a Peer ID
func ReverseResolveAlias(ctx context.Context, h host.Host, peerID string) (string, error) {
	if alias, ok := trustedLocalAliasForPeer(peerID, h); ok {
		return alias, nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, aliasResolutionTimeout)
	defer cancel()

	// Target peers / relays
	closestPeers := closestAliasPeers(resolveCtx, h, peerID)

	// Prioritize Dedicated Relays
	var targets []peer.ID
	for _, p := range h.Network().Peers() {
		protos, err := h.Peerstore().GetProtocols(p)
		if err == nil {
			for _, proto := range protos {
				if string(proto) == "/p2p-core/infra/dedicated/1.1.0" {
					targets = append(targets, p)
					break
				}
			}
		}
	}
	for _, p := range closestPeers {
		exists := false
		for _, t := range targets {
			if t == p {
				exists = true
				break
			}
		}
		if !exists {
			targets = append(targets, p)
		}
	}

	resChan := make(chan string, len(targets)+1)
	var wg sync.WaitGroup

	for _, p := range targets {
		if p == h.ID() {
			continue
		}
		wg.Add(1)
		go func(peerIDVal peer.ID) {
			defer wg.Done()

			corenet.AllowPeerExplicitly(peerIDVal)
			defer corenet.RemoveExplicitPeer(peerIDVal)

			dialCtx, cancelDial := context.WithTimeout(resolveCtx, 2*time.Second)
			defer cancelDial()

			s, err := openMeshsageStream(dialCtx, h, peerIDVal, AliasProtocolID)
			if err != nil {
				return
			}
			defer s.Close()
			stopCancel := context.AfterFunc(resolveCtx, func() { _ = s.Reset() })
			defer stopCancel()

			cmd := fmt.Sprintf("REVERSE_RESOLVE %s\n", peerID)
			_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err = s.Write([]byte(cmd))
			if err != nil {
				return
			}

			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			respBuf := bufio.NewReader(s)
			resp, err := respBuf.ReadString('\n')
			if err != nil {
				return
			}

			resp = strings.TrimSpace(resp)
			if strings.HasPrefix(resp, "FOUND_REVERSE ") {
				parts := strings.SplitN(resp, " ", 2)
				if len(parts) == 2 && parts[1] != "" {
					aliasName := parts[1]
					if !strings.HasPrefix(aliasName, "@") {
						aliasName = "@" + aliasName
					}
					// A reverse response is only a hint. Confirm its forward mapping
					// through the committed alias proof before returning or caching it.
					owner, err := ResolveAlias(resolveCtx, h, aliasName)
					if err != nil || owner != peerID {
						return
					}
					// Group aliases are registered under their creator's peer ID, so
					// a relay can answer a reverse lookup with a group's alias. That
					// is not the person's name: never return or cache it as such.
					if isGroupAlias(resolveCtx, h, aliasName) {
						logger.Debug().Str("peerID", peerID).Str("alias", aliasName).Msg("ReverseResolveAlias: ignoring group alias returned for a peer")
						return
					}
					select {
					case resChan <- aliasName:
					default:
					}
				}
			}
		}(p)
	}

	go func() {
		wg.Wait()
		close(resChan)
	}()

	select {
	case res, ok := <-resChan:
		if ok && res != "" {
			// Save to local DB cache
			aliasHash := GetAliasCoordinate(res)
			targetPeer, errDec := peer.Decode(peerID)
			if errDec == nil {
				pubKey, errExtract := targetPeer.ExtractPublicKey()
				if errExtract == nil && pubKey != nil {
					pubKeyBytes, errMarshal := crypto.MarshalPublicKey(pubKey)
					if errMarshal == nil {
						_ = corestore.SaveAlias(aliasHash, res, peerID, pubKeyBytes)

						aliasMutex.Lock()
						aliasStore[aliasHash] = AliasRecord{PeerID: peerID, PubKey: pubKey}
						pubKeyStr := base64.StdEncoding.EncodeToString(pubKeyBytes)
						ownerStore[pubKeyStr] = res
						aliasMutex.Unlock()
					}
				}
			}
			return res, nil
		}
	case <-resolveCtx.Done():
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("reverse resolve timed out")
	}

	return "", fmt.Errorf("alias not found for peer %s", peerID)
}

// RegisterAlias sends a signed registration request to the closest DHT nodes
func RegisterAlias(ctx context.Context, h host.Host, alias string, myPeerID string) error {
	if len(h.Network().Peers()) == 0 {
		return fmt.Errorf("cannot register alias: not connected to any peers")
	}

	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}

	coord := GetAliasCoordinate(alias)

	// Short-circuit: check if alias is already registered to our peer ID via persistent storage
	// _, existingPeerID, _, err := corestore.LoadAlias(coord)
	// if err == nil && existingPeerID == myPeerID {
	// 	logger.Info().Str("alias", alias).Msg("Alias already registered to us locally, skipping PoW and registration")
	// 	return nil
	// }

	// Fallback to querying the network (DHT/Relays) if our local DB is out of sync or wiped
	networkPeerID, err := ResolveAlias(ctx, h, alias)
	if err == nil && networkPeerID == myPeerID {
		logger.Info().Str("alias", alias).Msg("Alias already registered to us on network, skipping PoW and registration")
		return nil
	}

	// 1. Prepare Keypair and serialization parameters
	privKey := h.Peerstore().PrivKey(h.ID())
	pubKey := h.Peerstore().PubKey(h.ID())
	pubKeyBytes, _ := crypto.MarshalPublicKey(pubKey)
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKeyBytes)

	// 1b. Determine PoW difficulty (use lower difficulty 1 for fast unit tests)
	isTestMode := flag.Lookup("test.v") != nil
	difficulty := 16
	if isTestMode {
		difficulty = 1
	}

	vTime := GetVirtualTime()
	var ts int64
	if vTime.IsZero() {
		ts = time.Now().UnixMilli()
	} else {
		ts = vTime.UnixMilli()
	}

	// 2. Build Transaction payload
	tx := Transaction{
		TxType:         TxTypeRegisterAlias,
		Alias:          alias,
		OwnerPeerID:    myPeerID,
		PubKeyBytesB64: pubKeyB64,
		Timestamp:      ts,
		PoWDifficulty:  difficulty,
	}

	// 3. Solve cryptographic PoW puzzle
	baseHash := CalculateTxBaseHash(tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp)
	logger.Info().Str("alias", alias).Int("difficulty", difficulty).Msg("Mining PoW for alias registration transaction...")
	tx.PoWNonce = MinePoW(baseHash, tx.PoWDifficulty)
	tx.TxID = CalculateTxID(&tx)

	// 4. Digitally Sign the transaction payload
	dataToSign := []byte(fmt.Sprintf("%s:%s:%s:%s:%d", tx.TxType, tx.Alias, tx.OwnerPeerID, tx.PubKeyBytesB64, tx.Timestamp))
	signature, err := privKey.Sign(dataToSign)
	if err != nil {
		return fmt.Errorf("failed to sign transaction: %w", err)
	}
	tx.Signature = base64.StdEncoding.EncodeToString(signature)

	// Serialize transaction to JSON
	txJSONBytes, err := json.Marshal(tx)
	if err != nil {
		return fmt.Errorf("failed to marshal transaction: %w", err)
	}
	cmd := fmt.Sprintf("SUBMIT_TX %s\n", string(txJSONBytes))

	// Check dedicated relays and public IP requirements in production
	if len(h.Network().Peers()) > 0 && !isTestMode {
		var hasDedicated bool
		var hasPublicDedicated bool
		var hasLocalDedicated bool

		for _, p := range h.Network().Peers() {
			protos, err := h.Peerstore().GetProtocols(p)
			if err != nil {
				continue
			}
			isDedicated := false
			for _, proto := range protos {
				if string(proto) == "/p2p-core/infra/dedicated/1.1.0" {
					isDedicated = true
					break
				}
			}
			if isDedicated {
				hasDedicated = true
				for _, addr := range h.Peerstore().Addrs(p) {
					if isPublicAddr(addr.String()) {
						hasPublicDedicated = true
					} else {
						hasLocalDedicated = true
					}
				}
			}
		}

		if !hasDedicated {
			return fmt.Errorf("alias registration rejected: no dedicated relays connected (required in production for persistence)")
		}

		if !hasPublicDedicated && !hasLocalDedicated {
			return fmt.Errorf("alias registration rejected: no active dedicated relay with valid IP found")
		}
	}

	// 5. Query closest nodes / relays
	closestPeers := closestAliasPeers(ctx, h, coord)

	// Prioritize Dedicated Relays by putting them at the beginning of the list
	var targets []peer.ID
	for _, p := range h.Network().Peers() {
		protos, err := h.Peerstore().GetProtocols(p)
		if err == nil {
			for _, proto := range protos {
				if string(proto) == "/p2p-core/infra/dedicated/1.1.0" {
					targets = append(targets, p)
					break
				}
			}
		}
	}
	for _, p := range closestPeers {
		exists := false
		for _, t := range targets {
			if t == p {
				exists = true
				break
			}
		}
		if !exists {
			targets = append(targets, p)
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	successCount := 0

	logger.Debug().Int("peer_count", len(targets)).Str("alias", alias).Msg("CLIENT: Iterating peers for blockchain alias registration")
	for _, p := range targets {
		if p == h.ID() {
			continue
		}
		wg.Add(1)
		go func(peerID peer.ID) {
			defer wg.Done()

			corenet.AllowPeerExplicitly(peerID)
			defer corenet.RemoveExplicitPeer(peerID)

			dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()

			s, err := openMeshsageStream(dialCtx, h, peerID, AliasProtocolID)
			if err != nil {
				return
			}
			defer s.Close()

			_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err = s.Write([]byte(cmd))
			if err != nil {
				return
			}

			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			respBuf := bufio.NewReader(s)
			resp, err := respBuf.ReadString('\n')
			if err != nil {
				return
			}

			resp = strings.TrimSpace(resp)
			if resp == "OK" {
				logger.Info().Str("peerID", peerID.String()).Msg("CLIENT: Blockchain transaction accepted by peer")
				mu.Lock()
				successCount++
				mu.Unlock()
			} else {
				logger.Warn().Str("peerID", peerID.String()).Str("response", resp).Msg("CLIENT: Transaction rejected by peer")
			}
		}(p)
	}
	wg.Wait()

	if successCount == 0 {
		return fmt.Errorf("failed to submit alias transaction (mempool rejected or no authorized validators reached)")
	}

	// Save to local database and memory optimistically
	aliasHash := GetAliasCoordinate(alias)
	pubKeyStr := base64.StdEncoding.EncodeToString(pubKeyBytes)

	aliasMutex.Lock()
	err = corestore.SaveAlias(aliasHash, alias, myPeerID, pubKeyBytes)
	if err != nil {
		aliasMutex.Unlock()
		return fmt.Errorf("failed to save registered alias to local database: %w", err)
	}
	aliasStore[aliasHash] = AliasRecord{PeerID: myPeerID, PubKey: pubKey}
	ownerStore[pubKeyStr] = alias
	if myPeerID == h.ID().String() {
		optimisticOwnAliasStore[aliasHash] = verifiedAliasRecord{AliasName: alias,
			Record: AliasRecord{PeerID: myPeerID, PubKey: pubKey}, Height: -1}
	}
	aliasMutex.Unlock()

	logger.Displayf("[Blockchain Alias] Transaction successfully submitted to %d validators! Alias registered optimistically.\n", successCount)
	return nil
}

// ResolveAlias queries local memory first, then the closest DHT nodes to find the PeerID for a given alias
func ResolveAlias(ctx context.Context, h host.Host, alias string) (string, error) {
	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}
	aliasHash := GetAliasCoordinate(alias)

	// 1. Only authenticated or own optimistic entries satisfy the local fast path.
	if record, exists := authenticatedAliasFor(aliasHash, h); exists {
		logger.Debug().Str("alias", alias).Str("peerID", record.PeerID).Msg("RESOLVE: Found in local memory")
		return record.PeerID, nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, aliasResolutionTimeout)
	defer cancel()

	// 2. Query the network
	coord := aliasHash
	closestPeers := closestAliasPeers(resolveCtx, h, coord)

	// Buffer size = number of peers so goroutines never block on send
	resChan := make(chan string, len(closestPeers)+1)
	var wg sync.WaitGroup

	for _, p := range closestPeers {
		if p == h.ID() {
			continue
		}
		wg.Add(1)
		go func(relayID peer.ID) {
			defer wg.Done()

			corenet.AllowPeerExplicitly(relayID)
			defer corenet.RemoveExplicitPeer(relayID)

			dialCtx, cancelDial := context.WithTimeout(resolveCtx, 2*time.Second)
			defer cancelDial()

			s, err := openMeshsageStream(dialCtx, h, relayID, AliasProtocolID)
			if err != nil {
				return
			}
			defer s.Close()
			stopCancel := context.AfterFunc(resolveCtx, func() { _ = s.Reset() })
			defer stopCancel()

			cmd := fmt.Sprintf("RESOLVE %s\n", alias)
			_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err = s.Write([]byte(cmd))
			if err != nil {
				return
			}

			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			respBuf := bufio.NewReader(s)
			resp, err := respBuf.ReadString('\n')
			if err != nil {
				return
			}

			resp = strings.TrimSpace(resp)
			if strings.HasPrefix(resp, "FOUND ") {
				parts := strings.SplitN(resp, " ", 4)
				if len(parts) >= 3 && parts[1] != "" && parts[2] != "" {
					peerID := parts[1]
					pubKeyB64 := parts[2]
					var height int64 = -1
					if len(parts) == 4 {
						parsedHeight, parseErr := strconv.ParseInt(parts[3], 10, 64)
						if parseErr != nil || parsedHeight < 0 {
							return
						}
						height = parsedHeight
					}

					pubKeyBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
					if err == nil {
						pubKey, err := crypto.UnmarshalPublicKey(pubKeyBytes)
						if err == nil {
							derivedID, err := peer.IDFromPublicKey(pubKey)
							if err == nil && derivedID.String() == peerID {
								verified := false
								proofBlockHash := ""
								if height >= 0 {
									// Request the proof from the relay that answered, not the owner.
									if errHeader := ensureHeaderForAliasProof(resolveCtx, h, relayID, height); errHeader != nil {
										logger.Warn().Err(errHeader).Str("alias", alias).Int64("height", height).Msg("Light Client Resolve Audit: Failed to authenticate proof header chain")
									} else if block, errBlock := RequestSingleBlockFromPeer(resolveCtx, h, relayID, height); errBlock != nil {
										logger.Warn().Err(errBlock).Str("alias", alias).Msg("Light Client Resolve Audit: Failed to fetch proof block from relay")
									} else if errProof := verifyAliasProof(block, height, alias, peerID, pubKeyB64); errProof != nil {
										logger.Warn().Err(errProof).Str("alias", alias).Int64("height", height).Msg("Light Client Resolve Audit: Rejected alias inclusion proof")
									} else {
										verified = true
										proofBlockHash = CalculateBlockHash(&block.Header)
									}
								}

								if verified {
									aliasHash := GetAliasCoordinate(alias)
									proofRecord := verifiedAliasRecord{AliasName: alias,
										Record: AliasRecord{PeerID: peerID, PubKey: pubKey}, Height: height,
										BlockHash: proofBlockHash}
									aliasMutex.Lock()
									pubKeyStr := base64.StdEncoding.EncodeToString(pubKeyBytes)

									_ = corestore.SaveAlias(aliasHash, alias, peerID, pubKeyBytes)
									aliasStore[aliasHash] = AliasRecord{PeerID: peerID, PubKey: pubKey}
									verifiedAliasStore[aliasHash] = proofRecord
									ownerStore[pubKeyStr] = alias
									aliasMutex.Unlock()

									logger.Debug().Str("alias", alias).Str("peerID", peerID).Msg("RESOLVE: Cached resolved alias locally")

									select {
									case resChan <- peerID:
									default:
									}
								}
							}
						}
					}
				}
			}
		}(p)
	}

	// Wait for all goroutines then close channel in background
	go func() {
		wg.Wait()
		close(resChan)
	}()

	// Wait for valid proof work to complete, bounded by the caller and a fixed
	// maximum. A canceled lookup resets outstanding streams and workers.
	votes := make(map[string]int)

	for {
		select {
		case res, ok := <-resChan:
			if !ok {
				goto processVotes
			}
			if res != "" {
				votes[res]++
			}
		case <-resolveCtx.Done():
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			goto processVotes
		}
	}

processVotes:
	if len(votes) == 0 {
		return "", fmt.Errorf("alias '%s' not found in network", alias)
	}

	// Quorum Resolution: Find the Peer ID with the maximum votes
	var winner string
	maxVotes := 0
	for pid, count := range votes {
		if count > maxVotes {
			maxVotes = count
			winner = pid
		} else if count == maxVotes {
			// Deterministic tie-breaker: lexicographically smaller Peer ID wins
			if pid < winner {
				winner = pid
			}
		}
	}

	return winner, nil
}

// ResolveGroupMetadata queries network nodes to find the metadata of a group by its alias or ID
func ResolveGroupMetadata(ctx context.Context, h host.Host, alias string) (corestore.GroupMetadata, error) {
	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}

	// 1. Check local DB first
	meta, err := corestore.LoadGroupMetadata(alias)
	if err == nil {
		return meta, nil
	}

	// 2. Query the creator node directly if we can resolve the alias
	creatorIDStr, err := ResolveAlias(ctx, h, alias)
	if err == nil {
		creatorID, errDec := peer.Decode(creatorIDStr)
		if errDec == nil && creatorID != h.ID() {
			dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			s, errStream := openMeshsageStream(dialCtx, h, creatorID, AliasProtocolID)
			cancel()
			if errStream == nil {
				defer s.Close()
				cmd := fmt.Sprintf("RESOLVE_GROUP %s\n", alias)
				_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, errWrite := s.Write([]byte(cmd))
				if errWrite == nil {
					_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
					respBuf := bufio.NewReader(s)
					resp, errRead := respBuf.ReadString('\n')
					if errRead == nil {
						resp = strings.TrimSpace(resp)
						if strings.HasPrefix(resp, "FOUND_GROUP ") {
							parts := strings.SplitN(resp, " ", 2)
							if len(parts) == 2 {
								metaBytes, errDecB64 := base64.StdEncoding.DecodeString(parts[1])
								if errDecB64 == nil {
									var m corestore.GroupMetadata
									if errU := json.Unmarshal(metaBytes, &m); errU == nil && m.GroupAlias == alias && VerifyGroupMetadata(h, m) == nil {
										return m, nil
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// 3. Fallback: Query the closest peers
	aliasHash := GetAliasCoordinate(alias)
	closestPeers := closestAliasPeers(ctx, h, aliasHash)

	for _, p := range closestPeers {
		if p == h.ID() {
			continue
		}

		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		s, err := openMeshsageStream(dialCtx, h, p, AliasProtocolID)
		cancel()
		if err != nil {
			continue
		}

		// Close the stream at the end of each attempt: a defer here would keep
		// every probed stream open until the whole function returns.
		found, meta := func() (bool, corestore.GroupMetadata) {
			defer s.Close()

			cmd := fmt.Sprintf("RESOLVE_GROUP %s\n", alias)
			_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err = s.Write([]byte(cmd))
			if err != nil {
				return false, corestore.GroupMetadata{}
			}

			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			respBuf := bufio.NewReader(s)
			resp, err := respBuf.ReadString('\n')
			if err != nil {
				return false, corestore.GroupMetadata{}
			}

			resp = strings.TrimSpace(resp)
			if strings.HasPrefix(resp, "FOUND_GROUP ") {
				parts := strings.SplitN(resp, " ", 2)
				if len(parts) == 2 {
					metaBytes, errDec := base64.StdEncoding.DecodeString(parts[1])
					if errDec == nil {
						var m corestore.GroupMetadata
						if errU := json.Unmarshal(metaBytes, &m); errU == nil && m.GroupAlias == alias && VerifyGroupMetadata(h, m) == nil {
							return true, m
						}
					}
				}
			}
			return false, corestore.GroupMetadata{}
		}()
		if found {
			return meta, nil
		}
	}
	return corestore.GroupMetadata{}, fmt.Errorf("group metadata not found in network")
}

// isPublicAddr returns true if the multiaddr contains a public IP address.
// Loopback, RFC1918 private, link-local, IPv6 ULA (fc00::/7) and the CGNAT
// range 100.64.0.0/10 (carrier/VPN overlay space) are treated as non-public.
// Addresses without an IP component are not considered public.
func isPublicAddr(addrStr string) bool {
	var ipStr string
	if i := strings.Index(addrStr, "/ip4/"); i >= 0 {
		rest := addrStr[i+len("/ip4/"):]
		if j := strings.Index(rest, "/"); j >= 0 {
			rest = rest[:j]
		}
		ipStr = rest
	} else if i := strings.Index(addrStr, "/ip6/"); i >= 0 {
		rest := addrStr[i+len("/ip6/"):]
		if j := strings.Index(rest, "/"); j >= 0 {
			rest = rest[:j]
		}
		ipStr = rest
	} else {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// CGNAT 100.64.0.0/10 (RFC 6598): shared address space behind NAT/VPN
		// overlays, not routable as a public endpoint.
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

// verifyAliasProof requires an authenticated local header and the exact committed
// transaction body. A matching header hash alone cannot prove alias inclusion.
func verifyAliasProof(block *Block, height int64, alias, ownerPeerID, pubKeyB64 string) error {
	if height < 0 || block == nil || block.Header.Height != height {
		return fmt.Errorf("invalid alias proof height")
	}
	hash, prevHash, ts, validator, signature, txHash, _, err := corestore.GetCommittedBlock(height)
	if err != nil {
		return fmt.Errorf("verified local header unavailable at height %d: %w", height, err)
	}
	localHeader := BlockHeader{Height: height, PrevBlockHash: prevHash, Timestamp: ts,
		ValidatorPeerID: validator, ValidatorSignature: signature, TransactionsHash: txHash}
	if err := verifyHeaderInternal(&localHeader, height, prevHash); err != nil {
		return fmt.Errorf("invalid local proof header: %w", err)
	}
	if hash != CalculateBlockHash(&localHeader) || hash != CalculateBlockHash(&block.Header) {
		return fmt.Errorf("alias proof header conflicts with verified local ledger")
	}
	if err := verifyTransactionsCommitment(block); err != nil {
		return err
	}
	for i := range block.Transactions {
		tx := &block.Transactions[i]
		if tx.TxType == TxTypeRegisterAlias && tx.Alias == alias && tx.OwnerPeerID == ownerPeerID && tx.PubKeyBytesB64 == pubKeyB64 {
			if err := verifyTransactionEvidence(tx); err != nil {
				return fmt.Errorf("invalid alias proof transaction: %w", err)
			}
			return nil
		}
	}
	return fmt.Errorf("alias transaction not included in committed proof block")
}

// closestAliasPeers also supports startup and local-only hosts before DHT setup.
func closestAliasPeers(ctx context.Context, h host.Host, coordinate string) []peer.ID {
	if corenet.GlobalDHT != nil {
		dhtCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		peers, err := corenet.GlobalDHT.GetClosestPeers(dhtCtx, coordinate)
		if err == nil && len(peers) > 0 {
			return peers
		}
	}
	return h.Network().Peers()
}

// groupAliasLookupTimeout bounds the network check for group metadata.
const groupAliasLookupTimeout = 3 * time.Second

// isGroupAlias reports whether alias names a group (known locally, or found
// as group metadata on the network) rather than a person.
func isGroupAlias(ctx context.Context, h host.Host, alias string) bool {
	if !strings.HasPrefix(alias, "@") {
		alias = "@" + alias
	}
	if _, err := corestore.LoadGroupMetadata(alias); err == nil {
		return true
	}
	if h == nil {
		return false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, groupAliasLookupTimeout)
	defer cancel()
	_, err := ResolveGroupMetadata(lookupCtx, h, alias)
	return err == nil
}
