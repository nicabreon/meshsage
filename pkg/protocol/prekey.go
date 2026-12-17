package protocol

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const (
	PreKeyProtocolID        = "/p2p-core/prekey/1.0.0"
	DefaultMinLocalPreKeys  = 10
	MaxPreKeyBatchKeys      = 100
	MaxPreKeyCompressedSize = 128 * 1024
	MaxPreKeyBatchSize      = 256 * 1024
	MaxPreKeyResponseSize   = 4096
)

var (
	fetchHistory      = make(map[string]int)
	fetchHistoryMutex sync.Mutex
)

type PreKeyBatch struct {
	OwnerID   string       `json:"owner_id"`
	Keys      []OneTimeKey `json:"keys"`
	Signature string       `json:"signature"`
}

type OneTimeKey struct {
	KeyID          string `json:"key_id"`
	PublicKey      string `json:"public_key"`
	Signature      string `json:"signature"`
	OwnerPublicKey string `json:"owner_public_key,omitempty"`
}

func SetupPreKeyService(h host.Host) {
	h.SetStreamHandler(PreKeyProtocolID, func(s network.Stream) { handlePreKeyStreamWithHost(h, s) })

	go func() {
		for {
			time.Sleep(10 * time.Minute)
			fetchHistoryMutex.Lock()
			fetchHistory = make(map[string]int)
			fetchHistoryMutex.Unlock()
			logger.Debug().Msg("Pre-key rate limit history cleared")
		}
	}()
}

func handlePreKeyStream(s network.Stream) {
	handlePreKeyStreamWithHost(nil, s)
}

func handlePreKeyStreamWithHost(h host.Host, s network.Stream) {
	peerID := s.Conn().RemotePeer().String()
	logger.Debug().Str("peerID", peerID).Msg("Incoming pre-key stream")

	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	buf := bufio.NewReader(s)
	line, err := readBoundedLine(buf, MaxPreKeyBatchSize+32)
	if err != nil {
		return
	}

	parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
	if len(parts) < 2 {
		return
	}

	isRelay := corenet.ShouldActAsRelay()

	switch parts[0] {
	case "UPLOAD_GZIP":
		if !isRelay {
			logger.Debug().Str("peerID", s.Conn().RemotePeer().String()).Msg("Rejecting compressed pre-key UPLOAD: Node is not a relay")
			s.Write([]byte("ERROR: Not a relay\n"))
			return
		}
		size, err := strconv.Atoi(parts[1])
		if err != nil || size <= 0 || size > MaxPreKeyCompressedSize || strconv.Itoa(size) != parts[1] {
			s.Write([]byte("ERROR: Invalid compressed size\n"))
			return
		}
		logger.Debug().Str("peerID", s.Conn().RemotePeer().String()).Msg("Received compressed pre-key UPLOAD")

		compressedData := make([]byte, size)
		_, err = io.ReadFull(buf, compressedData)
		if err != nil {
			logger.Error().Err(err).Msg("Error reading compressed data")
			return
		}

		batch, err := decodeCompressedPreKeyBatch(compressedData)
		if err != nil {
			s.Write([]byte("ERROR: Decompression failed\n"))
			return
		}

		if batch.OwnerID != peerID || verifyBatchSignatureWithPublicKey(batch, s.Conn().RemotePublicKey()) != nil {
			s.Write([]byte("ERROR: Unauthorized upload\n"))
			return
		}

		if err := storePublicPreKeyBatch(batch, s.Conn().RemotePublicKey()); err != nil {
			s.Write([]byte("ERROR: Storage failed\n"))
			return
		}
		logger.Info().Int("count", len(batch.Keys)).Str("peerID", batch.OwnerID).Msg("Stored compressed pre-keys")
		s.Write([]byte("OK\n"))

	case "UPLOAD":
		if !isRelay {
			logger.Debug().Str("peerID", s.Conn().RemotePeer().String()).Msg("Rejecting uncompressed pre-key UPLOAD: Node is not a relay")
			s.Write([]byte("ERROR: Not a relay\n"))
			return
		}
		logger.Debug().Str("peerID", s.Conn().RemotePeer().String()).Msg("Received uncompressed pre-key UPLOAD")
		var batch PreKeyBatch
		if err := decodeSingleJSON([]byte(parts[1]), &batch); err != nil {
			logger.Error().Msg("Invalid JSON upload")
			s.Write([]byte("ERROR: Invalid JSON\n"))
			return
		}

		if batch.OwnerID != peerID || verifyBatchSignatureWithPublicKey(batch, s.Conn().RemotePublicKey()) != nil {
			s.Write([]byte("ERROR: Unauthorized upload\n"))
			return
		}

		if err := storePublicPreKeyBatch(batch, s.Conn().RemotePublicKey()); err != nil {
			s.Write([]byte("ERROR: Storage failed\n"))
			return
		}
		logger.Info().Int("count", len(batch.Keys)).Str("peerID", batch.OwnerID).Msg("Stored uncompressed pre-keys")
		s.Write([]byte(fmt.Sprintf("OK: Stored %d keys\n", len(batch.Keys))))

	case "FETCH":
		targetID := strings.TrimSpace(parts[1])
		requesterID := s.Conn().RemotePeer().String()
		logger.Debug().Str("requester", requesterID).Str("target", targetID).Msg("PREKEY SERVICE: Incoming FETCH request")

		// If we are not a relay, we ONLY allow FETCH if targetID is our own peer ID (direct P2P exchange)
		if !isRelay && targetID != s.Conn().LocalPeer().String() {
			logger.Warn().Str("target", targetID).Msg("Rejecting FETCH: target is not local node and we are not a relay")
			s.Write([]byte("ERROR: Not a relay\n"))
			return
		}

		limitKey := requesterID + ":" + targetID
		fetchHistoryMutex.Lock()
		count := fetchHistory[limitKey]
		if count >= 10 {
			fetchHistoryMutex.Unlock()
			logger.Warn().Str("requester", requesterID).Str("target", targetID).Msg("PREKEY SERVICE: Rate limit exceeded")
			s.Write([]byte("ERROR: Rate limit exceeded\n"))
			return
		}
		fetchHistory[limitKey]++
		fetchHistoryMutex.Unlock()

		keyID, pubKey, sig, err := corestore.FetchOnePreKey(targetID, s.Conn().LocalPeer().String())
		if err != nil && targetID == s.Conn().LocalPeer().String() && h != nil {
			if priv := h.Peerstore().PrivKey(h.ID()); priv != nil {
				if generated, genErr := EnsureLocalPreKeyStock(h.ID(), priv, DefaultMinLocalPreKeys); genErr == nil && generated > 0 {
					keyID, pubKey, sig, err = corestore.FetchOnePreKey(targetID, s.Conn().LocalPeer().String())
				}
			}
		}
		if err != nil {
			logger.Debug().Str("peerID", targetID).Msg("PREKEY SERVICE: No keys found in database")
			s.Write([]byte("ERROR: No keys available\n"))
			return
		}

		if isRelay {
			// Broadcast deletion of consumed pre-key to cluster sync
			BroadcastClusterEvent(context.Background(), ClusterEvent{
				Type:    "PREKEY_DELETE",
				Hash:    keyID,
				OwnerID: targetID,
			})
		}

		resp, _ := json.Marshal(map[string]string{
			"key_id":           keyID,
			"public_key":       pubKey,
			"signature":        sig,
			"owner_public_key": preKeyOwnerPublicKey(h, s, targetID),
		})
		s.Write([]byte(string(resp) + "\n"))
		logger.Info().Str("keyID", keyID).Str("peerID", targetID).Msg("PREKEY SERVICE: Delivered pre-key to requester")

	case "COUNT":
		if !isRelay {
			logger.Debug().Str("peerID", s.Conn().RemotePeer().String()).Msg("Rejecting pre-key COUNT: Node is not a relay")
			s.Write([]byte("ERROR: Not a relay\n"))
			return
		}
		ownerID := parts[1]
		count := corestore.GetPreKeyCount(ownerID)
		logger.Debug().Str("peerID", ownerID).Int("count", count).Msg("PREKEY SERVICE: Providing pre-key count")
		s.Write([]byte(fmt.Sprintf("%d\n", count)))
	}
}

func verifyBatchSignature(batch PreKeyBatch) error {
	return verifyBatchSignatureWithPublicKey(batch, nil)
}

func verifyBatchSignatureWithPublicKey(batch PreKeyBatch, pubKey crypto.PubKey) error {
	if len(batch.Keys) == 0 || len(batch.Keys) > MaxPreKeyBatchKeys {
		return fmt.Errorf("invalid prekey batch size")
	}
	if batch.Signature == "" || len(batch.Signature) > 2048 || len(batch.OwnerID) > 256 {
		return fmt.Errorf("missing signature")
	}
	ownerID, err := peer.Decode(batch.OwnerID)
	if err != nil {
		return err
	}
	if pubKey == nil {
		pubKey, err = ownerID.ExtractPublicKey()
		if err != nil {
			return err
		}
	}
	derivedOwner, err := peer.IDFromPublicKey(pubKey)
	if err != nil || derivedOwner != ownerID {
		return fmt.Errorf("prekey batch public key does not match owner identity")
	}

	var buf bytes.Buffer
	buf.WriteString(batch.OwnerID)
	seen := make(map[string]bool, len(batch.Keys))
	for _, k := range batch.Keys {
		if seen[k.KeyID] {
			return fmt.Errorf("duplicate prekey ID")
		}
		seen[k.KeyID] = true
		if err := verifyPreKey(pubKey, k); err != nil {
			return err
		}
		buf.WriteString(k.KeyID)
		buf.WriteString(k.PublicKey)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(batch.Signature)
	if err != nil {
		return err
	}

	valid, err := pubKey.Verify(buf.Bytes(), sigBytes)
	if !valid || err != nil {
		return fmt.Errorf("invalid signature")
	}
	return nil
}

func verifyPreKey(ownerPub crypto.PubKey, key OneTimeKey) error {
	if ownerPub == nil || key.KeyID == "" || len(key.KeyID) > 128 {
		return fmt.Errorf("invalid prekey owner or ID")
	}
	for _, c := range key.KeyID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("invalid prekey ID")
		}
	}
	if len(key.PublicKey) != base64.StdEncoding.EncodedLen(32) {
		return fmt.Errorf("invalid prekey public key length")
	}
	pubBytes, err := base64.StdEncoding.Strict().DecodeString(key.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid prekey encoding: %w", err)
	}
	if err := corecrypto.ValidateX25519PublicKey(pubBytes); err != nil {
		return err
	}
	if key.Signature == "" || len(key.Signature) > 2048 {
		return fmt.Errorf("missing or oversized prekey signature")
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(key.Signature)
	if err != nil {
		return fmt.Errorf("invalid prekey signature encoding: %w", err)
	}
	valid, err := ownerPub.Verify(pubBytes, sigBytes)
	if err != nil || !valid {
		return fmt.Errorf("prekey signature does not match recipient identity")
	}
	return nil
}

func decodeCompressedPreKeyBatch(compressed []byte) (PreKeyBatch, error) {
	var batch PreKeyBatch
	if len(compressed) == 0 || len(compressed) > MaxPreKeyCompressedSize {
		return batch, fmt.Errorf("invalid compressed batch size")
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return batch, err
	}
	defer zr.Close()
	data, err := io.ReadAll(io.LimitReader(zr, MaxPreKeyBatchSize+1))
	if err != nil {
		return batch, err
	}
	if len(data) > MaxPreKeyBatchSize {
		return batch, fmt.Errorf("decompressed prekey batch exceeds maximum size")
	}
	if err := decodeSingleJSON(data, &batch); err != nil {
		return batch, err
	}
	return batch, nil
}

func preKeyOwnerPublicKey(h host.Host, s network.Stream, ownerID string) string {
	var pub crypto.PubKey
	if h != nil && ownerID == h.ID().String() {
		pub = h.Peerstore().PubKey(h.ID())
	} else if ownerID == s.Conn().RemotePeer().String() {
		pub = s.Conn().RemotePublicKey()
	}
	if pub != nil {
		if data, err := crypto.MarshalPublicKey(pub); err == nil {
			return base64.StdEncoding.EncodeToString(data)
		}
	}
	publicKey, _ := corestore.LoadPreKeyOwnerPublicKey(ownerID)
	return publicKey
}

func storePublicPreKeyBatch(batch PreKeyBatch, ownerKeys ...crypto.PubKey) error {
	if len(ownerKeys) > 0 && ownerKeys[0] != nil {
		ownerID, err := peer.Decode(batch.OwnerID)
		if err != nil {
			return fmt.Errorf("invalid prekey owner identity: %w", err)
		}
		derivedID, err := peer.IDFromPublicKey(ownerKeys[0])
		if err != nil || derivedID != ownerID {
			return fmt.Errorf("prekey owner public key does not match owner identity")
		}
		if err := verifyBatchSignatureWithPublicKey(batch, ownerKeys[0]); err != nil {
			return err
		}
		pubBytes, err := crypto.MarshalPublicKey(ownerKeys[0])
		if err != nil {
			return err
		}
		if err := corestore.SavePreKeyOwnerPublicKey(batch.OwnerID, base64.StdEncoding.EncodeToString(pubBytes)); err != nil {
			return err
		}
	}
	keys := make([]corestore.PublicPreKey, 0, len(batch.Keys))
	for _, key := range batch.Keys {
		keys = append(keys, corestore.PublicPreKey{KeyID: key.KeyID, PublicKey: key.PublicKey, Signature: key.Signature})
	}
	return corestore.SavePublicPreKeyBatch(batch.OwnerID, keys)
}

func UploadPreKeys(ctx context.Context, h host.Host, relayID peer.ID, batch PreKeyBatch) error {
	if h == nil || batch.OwnerID != h.ID().String() {
		return fmt.Errorf("prekey upload owner does not match local identity")
	}
	if err := verifyBatchSignatureWithPublicKey(batch, h.Peerstore().PubKey(h.ID())); err != nil {
		return err
	}
	jsonBatch, err := json.Marshal(batch)
	if err != nil || len(jsonBatch) > MaxPreKeyBatchSize {
		return fmt.Errorf("invalid prekey upload size or encoding")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	s, err := openMeshsageStream(dialCtx, h, relayID, PreKeyProtocolID)
	cancel()
	if err != nil {
		return err
	}
	defer s.Close()

	_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(jsonBatch); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	compressedData := buf.Bytes()
	if len(compressedData) > MaxPreKeyCompressedSize {
		return fmt.Errorf("compressed prekey batch exceeds maximum size")
	}

	_, err = s.Write([]byte(fmt.Sprintf("UPLOAD_GZIP %d\n", len(compressedData))))
	if err != nil {
		return err
	}
	_, err = s.Write(compressedData)
	if err != nil {
		return err
	}
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := readBoundedLine(bufio.NewReader(s), MaxPreKeyResponseSize)
	if err != nil {
		return err
	}
	if strings.TrimSpace(resp) != "OK" && !strings.HasPrefix(resp, "OK:") {
		return fmt.Errorf("prekey upload rejected: %s", strings.TrimSpace(resp))
	}
	return nil
}

func FetchPreKey(ctx context.Context, h host.Host, relayID peer.ID, targetID string) (string, string, string, error) {
	target, err := peer.Decode(targetID)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid prekey recipient: %w", err)
	}
	ownerPub, ownerErr := senderPublicKey(h, target)
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	s, err := openMeshsageStream(dialCtx, h, relayID, PreKeyProtocolID)
	cancel()
	if err != nil {
		return "", "", "", err
	}
	defer s.Close()

	_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = s.Write([]byte(fmt.Sprintf("FETCH %s\n", targetID)))
	if err != nil {
		return "", "", "", err
	}

	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := bufio.NewReader(s)
	resp, err := readBoundedLine(buf, MaxPreKeyResponseSize)
	if err != nil {
		return "", "", "", err
	}

	logger.Debug().Str("peerID", relayID.String()).Str("resp", strings.TrimSpace(resp)).Msg("Pre-key relay response")

	if strings.HasPrefix(resp, "ERROR") {
		return "", "", "", fmt.Errorf("%s", resp)
	}

	var data OneTimeKey
	if err := decodeSingleJSON([]byte(resp), &data); err != nil {
		return "", "", "", err
	}
	if data.OwnerPublicKey != "" {
		if len(data.OwnerPublicKey) > MaxPreKeyResponseSize {
			return "", "", "", fmt.Errorf("oversized prekey owner public key")
		}
		encodedPub, err := base64.StdEncoding.Strict().DecodeString(data.OwnerPublicKey)
		if err != nil {
			return "", "", "", err
		}
		providedPub, err := crypto.UnmarshalPublicKey(encodedPub)
		if err != nil {
			return "", "", "", err
		}
		providedID, err := peer.IDFromPublicKey(providedPub)
		if err != nil || providedID != target {
			return "", "", "", fmt.Errorf("prekey owner public key does not match recipient identity")
		}
		ownerPub = providedPub
	} else if ownerErr != nil {
		return "", "", "", ownerErr
	}
	if err := verifyPreKey(ownerPub, data); err != nil {
		return "", "", "", err
	}
	return data.KeyID, data.PublicKey, data.Signature, nil
}

// EnsureLocalPreKeyStock guarantees the local node has at least minCount
// unconsumed signed one-time pre-keys persisted in SQLite so direct P2P X3DH
// handshakes succeed without ever needing a relay connection first.
func EnsureLocalPreKeyStock(localID peer.ID, privKey crypto.PrivKey, minCount int) (int, error) {
	if localID == "" || privKey == nil {
		return 0, fmt.Errorf("missing local peer ID or private key")
	}
	if minCount <= 0 {
		minCount = DefaultMinLocalPreKeys
	}
	if minCount > MaxPreKeyBatchKeys {
		minCount = MaxPreKeyBatchKeys
	}

	if pubKey := privKey.GetPublic(); pubKey != nil {
		if pubBytes, err := crypto.MarshalPublicKey(pubKey); err == nil {
			_ = corestore.SavePreKeyOwnerPublicKey(localID.String(), base64.StdEncoding.EncodeToString(pubBytes))
		}
	}

	current := corestore.GetPreKeyCount(localID.String())
	if current >= minCount {
		return 0, nil
	}

	needed := minCount - current
	generated := 0
	for i := 0; i < needed; i++ {
		priv, pub, err := corecrypto.GenerateEphemeralKeypair()
		if err != nil {
			return generated, err
		}
		pubB64 := base64.StdEncoding.EncodeToString(pub)
		privB64 := base64.StdEncoding.EncodeToString(priv)
		sig, err := corecrypto.Sign(privKey, pub)
		if err != nil {
			return generated, err
		}
		sigB64 := base64.StdEncoding.EncodeToString(sig)
		keyID := fmt.Sprintf("%x", sha256.Sum256(pub))[:12]

		if err := corestore.SavePreKey(localID.String(), keyID, pubB64, privB64, sigB64); err != nil {
			return generated, err
		}
		generated++
	}
	logger.Info().Int("generated", generated).Int("total_local", current+generated).Msg("Initialized local X3DH pre-key stock")
	return generated, nil
}

func AutoRefillPreKeys(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey) error {
	_, err := checkAndRefillPreKeys(ctx, h, relayID, privKey)
	return err
}

// checkAndRefillPreKeys reports whether both local and relay stock are healthy
// after the check. AutoRefillPreKeys retains its public error-only contract.
func checkAndRefillPreKeys(ctx context.Context, h host.Host, relayID peer.ID, privKey crypto.PrivKey) (bool, error) {
	if h == nil || ctx == nil || privKey == nil {
		return false, fmt.Errorf("missing host, context, or private key")
	}
	if relayID == h.ID() {
		return true, nil
	}

	protos, err := h.Peerstore().GetProtocols(relayID)
	if err != nil {
		return false, err
	}

	isInfra := false
	for _, p := range protos {
		if string(p) == "/p2p-core/infra/1.1.0" {
			isInfra = true
			break
		}
	}
	if !isInfra {
		return true, nil
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	s, err := openMeshsageStream(dialCtx, h, relayID, PreKeyProtocolID)
	cancel()
	if err != nil {
		return false, err
	}

	_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = s.Write([]byte(fmt.Sprintf("COUNT %s\n", h.ID().String())))
	if err != nil {
		s.Reset()
		return false, err
	}

	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := bufio.NewReader(s)
	resp, err := readBoundedLine(buf, MaxPreKeyResponseSize)
	s.Close()

	if err != nil {
		return false, err
	}
	count, err := strconv.Atoi(strings.TrimSpace(resp))
	if err != nil || count < 0 {
		return false, fmt.Errorf("invalid prekey count response")
	}

	// Drop our own pre-keys that are long used (after the mailbox window, so
	// replays of the same X3DH still decrypt) or long unused.
	if n, err := corestore.PruneOwnPreKeys(h.ID().String(), OwnPreKeyUsedRetention, OwnPreKeyUnusedRetention); err != nil {
		logger.Warn().Err(err).Msg("Pre-key pruning failed")
	} else if n > 0 {
		logger.Info().Int64("deleted", n).Msg("Pruned old local pre-keys")
	}

	localCount := corestore.GetPreKeyCount(h.ID().String())
	// Only refill if relay stock or local stock is low — never wipe existing keys on startup
	if localCount >= 10 && count >= 10 {
		return true, nil
	}

	logger.Info().Int("relay_count", count).Int("local_count", localCount).Str("peerID", relayID.String()).Msg("Pre-keys stock low, refilling without clearing existing keys")

	type generatedPreKey struct {
		keyID   string
		pubB64  string
		privB64 string
		sigB64  string
	}
	var generatedKeys []generatedPreKey

	batch := PreKeyBatch{
		OwnerID: h.ID().String(),
	}
	var sigBuf bytes.Buffer
	sigBuf.WriteString(batch.OwnerID)

	for i := 0; i < 10; i++ {
		priv, pub, err := corecrypto.GenerateEphemeralKeypair()
		if err != nil {
			return false, err
		}
		pubB64 := base64.StdEncoding.EncodeToString(pub)
		privB64 := base64.StdEncoding.EncodeToString(priv)

		sig, err := corecrypto.Sign(privKey, pub)
		if err != nil {
			return false, err
		}
		sigB64 := base64.StdEncoding.EncodeToString(sig)
		keyID := fmt.Sprintf("%x", sha256.Sum256(pub))[:12]

		generatedKeys = append(generatedKeys, generatedPreKey{
			keyID:   keyID,
			pubB64:  pubB64,
			privB64: privB64,
			sigB64:  sigB64,
		})
		batch.Keys = append(batch.Keys, OneTimeKey{KeyID: keyID, PublicKey: pubB64, Signature: sigB64})
		sigBuf.WriteString(keyID)
		sigBuf.WriteString(pubB64)
	}

	batchSig, err := privKey.Sign(sigBuf.Bytes())
	if err != nil {
		return false, err
	}
	batch.Signature = base64.StdEncoding.EncodeToString(batchSig)

	// Retain the private keys before publishing their public halves. A relay can
	// issue a key as soon as the upload is committed, before its ACK reaches us.
	for _, gk := range generatedKeys {
		if err := corestore.SavePreKey(h.ID().String(), gk.keyID, gk.pubB64, gk.privB64, gk.sigB64); err != nil {
			return false, err
		}
	}
	err = UploadPreKeys(ctx, h, relayID, batch)
	if err == nil {
		logger.Info().Str("peerID", relayID.String()).Msg("Refilled 10 pre-keys successfully")
	} else {
		logger.Error().Err(err).Str("peerID", relayID.String()).Msg("Failed to upload refilled pre-keys to relay")
	}
	return err == nil, err
}

const (
	// OwnPreKeyUsedRetention keeps a used pre-key's private half for longer
	// than mailbox expiry (7 days) so duplicate X3DH deliveries still decrypt.
	OwnPreKeyUsedRetention = 8 * 24 * time.Hour
	// OwnPreKeyUnusedRetention bounds keys a relay never handed out. A very
	// late use falls back to the existing REQUEST_X3DH recovery.
	OwnPreKeyUnusedRetention = 180 * 24 * time.Hour
)
