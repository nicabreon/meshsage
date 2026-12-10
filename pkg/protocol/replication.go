package protocol

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ipfs/go-cid"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const (
	ReplicationProtocol = "/chirp/replicate/1.0.0"
	ClusterSyncTopic    = "p2p-core-cluster-sync"
)

type ClusterEvent struct {
	Type      string `json:"type"` // "MAILBOX_ADD", "MAILBOX_PURGE", "PREKEY_ADD"
	Hash      string `json:"hash,omitempty"`
	OwnerID   string `json:"owner_id,omitempty"`
	Payload   string `json:"payload,omitempty"`
	Sender    string `json:"sender,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// GenerateClusterHMAC menghasilkan tanda tangan HMAC-SHA256 base64 untuk ClusterEvent.
// Signature dihitung dari semua field selain field Signature itu sendiri.
func GenerateClusterHMAC(event ClusterEvent, key []byte) string {
	if len(key) < clusterSecretSize {
		return ""
	}
	sigInput := ClusterEvent{
		Type:    event.Type,
		Hash:    event.Hash,
		OwnerID: event.OwnerID,
		Payload: event.Payload,
		Sender:  event.Sender,
	}
	data, err := json.Marshal(sigInput)
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyClusterHMAC memverifikasi apakah signature pada ClusterEvent cocok dengan HMAC dari data event.
func VerifyClusterHMAC(event ClusterEvent, key []byte) bool {
	if len(key) < clusterSecretSize || event.Signature == "" {
		return false
	}
	expectedSig := GenerateClusterHMAC(event, key)
	return hmac.Equal([]byte(event.Signature), []byte(expectedSig))
}

// SetupReplicationHandler configures the Relay to listen for replication requests
func SetupReplicationHandler(h host.Host) {
	h.SetStreamHandler(ReplicationProtocol, func(s network.Stream) {
		if !corenet.ShouldActAsRelay() {
			s.Reset()
			return
		}
		defer s.Close()

		buf, err := io.ReadAll(s)
		if err != nil {
			return
		}

		manifestCIDStr := string(buf)
		logger.Info().Str("manifestCID", manifestCIDStr).Msg("Received request to cache file")

		go ReplicateFile(h, manifestCIDStr)
	})
	logger.Info().Msg("Relay is ready to Auto-Cache files.")
}

// ReplicateFile is run by the Relay to proactively search DHT, connect to providers, and store chunks
func ReplicateFile(h host.Host, manifestCIDStr string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	mCID, err := cid.Decode(manifestCIDStr)
	if err != nil {
		logger.Error().Err(err).Str("manifestCID", manifestCIDStr).Msg("Invalid CID")
		return
	}

	// Proactive Provider Search & Connection
	if corenet.GlobalDHT != nil {
		logger.Info().Str("cid", manifestCIDStr).Msg("Relay proactively searching DHT for providers...")
		findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
		providers, findErr := corenet.GlobalDHT.FindProviders(findCtx, mCID)
		findCancel()
		if findErr == nil {
			logger.Info().Str("cid", manifestCIDStr).Int("providers", len(providers)).Msg("Relay found providers in DHT")
			for _, provider := range providers {
				if provider.ID == h.ID() {
					continue
				}
				logger.Info().Str("peerID", provider.ID.String()).Msg("Relay proactively connecting to file provider...")
				dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
				if connectErr := h.Connect(dialCtx, provider); connectErr != nil {
					logger.Debug().Err(connectErr).Str("peer", provider.ID.String()).Msg("Failed connecting to provider")
				} else {
					logger.Info().Str("peer", provider.ID.String()).Msg("Connected to provider successfully")
				}
				dialCancel()
			}
		} else {
			logger.Warn().Err(findErr).Str("cid", manifestCIDStr).Msg("Relay failed to find providers in DHT")
		}
	}

	// 1. Fetch Manifest
	mBlock, err := corenet.GlobalBlockService.GetBlock(ctx, mCID)
	if err != nil {
		logger.Error().Err(err).Str("manifestCID", manifestCIDStr).Msg("Failed to fetch manifest")
		return
	}

	var manifest corestore.FileManifest
	if err := json.Unmarshal(mBlock.RawData(), &manifest); err != nil {
		logger.Error().Err(err).Str("manifestCID", manifestCIDStr).Msg("Failed to parse manifest")
		return
	}

	// 2. Fetch all chunks (This automatically pulls them to the Relay's Blockstore)
	logger.Info().Msgf("Fetching %d chunks to local cache...", len(manifest.Chunks))
	var cids []cid.Cid
	for _, cStr := range manifest.Chunks {
		c, _ := cid.Decode(cStr)
		cids = append(cids, c)
	}

	blockChan := corenet.GlobalBlockService.GetBlocks(ctx, cids)

	fetched := 0
	for b := range blockChan {
		// Just by receiving it, GlobalBlockService (Bitswap) has cached it!
		_ = corestore.TrackBlock(b.Cid().String())

		// We also want to explicitly Provide it to the DHT
		if corenet.GlobalDHT != nil {
			_ = corenet.GlobalDHT.Provide(ctx, b.Cid(), true)
		}
		fetched++
	}

	logger.Info().Msgf("Cached %d/%d chunks for %s!", fetched, len(manifest.Chunks), manifest.Name)
}

type clusterSyncRuntime struct {
	topic *pubsub.Topic
	key   []byte
	ctx   context.Context
}

var (
	clusterSyncRuntimeState *clusterSyncRuntime
	clusterSyncRuntimeMutex sync.Mutex
)

func GetClusterSyncTopic() (*pubsub.Topic, error) {
	clusterSyncRuntimeMutex.Lock()
	defer clusterSyncRuntimeMutex.Unlock()
	if clusterSyncRuntimeState == nil || clusterSyncRuntimeState.ctx.Err() != nil {
		return nil, fmt.Errorf("cluster sync is not configured")
	}
	return clusterSyncRuntimeState.topic, nil
}

// SetupClusterSync configures cluster HMAC replication with an explicit,
// validated key. Callers should only invoke it for a dedicated infrastructure
// relay; clients and ordinary nodes must not load the cluster key.
func SetupClusterSync(ctx context.Context, h host.Host, key []byte) error {
	if ctx == nil || ctx.Err() != nil {
		return fmt.Errorf("cluster sync context is unavailable")
	}
	if h == nil {
		return fmt.Errorf("cluster sync host is unavailable")
	}
	if !corenet.IsDedicated || corenet.IsClientOnly() {
		return fmt.Errorf("cluster sync is restricted to dedicated infrastructure relays")
	}
	if !validClusterKey(key) {
		return fmt.Errorf("cluster sync key is invalid")
	}
	clusterSyncRuntimeMutex.Lock()
	if clusterSyncRuntimeState != nil {
		clusterSyncRuntimeMutex.Unlock()
		return fmt.Errorf("cluster sync is already configured")
	}
	if corenet.GlobalPubSub == nil {
		clusterSyncRuntimeMutex.Unlock()
		return fmt.Errorf("GossipSub not initialized")
	}
	topic, err := corenet.GlobalPubSub.Join(ClusterSyncTopic)
	if err != nil {
		clusterSyncRuntimeMutex.Unlock()
		return fmt.Errorf("join cluster sync topic: %w", err)
	}
	sub, err := topic.Subscribe()
	if err != nil {
		_ = topic.Close()
		clusterSyncRuntimeMutex.Unlock()
		return fmt.Errorf("subscribe to cluster sync topic: %w", err)
	}
	runtime := &clusterSyncRuntime{topic: topic, key: append([]byte(nil), key...), ctx: ctx}
	clusterSyncRuntimeState = runtime
	clusterSyncRuntimeMutex.Unlock()

	go func() {
		defer func() {
			sub.Cancel()
			_ = topic.Close()
			clusterSyncRuntimeMutex.Lock()
			if clusterSyncRuntimeState == runtime {
				zeroBytes(clusterSyncRuntimeState.key)
				clusterSyncRuntimeState = nil
			}
			clusterSyncRuntimeMutex.Unlock()
		}()
		for {
			msg, err := sub.Next(ctx)
			if err != nil {
				return
			}
			if msg.ReceivedFrom == h.ID() {
				continue
			}

			var event ClusterEvent
			if err := json.Unmarshal(msg.Data, &event); err != nil {
				continue
			}

			// DESIGN-07 FIX: Verifikasi signature HMAC-SHA256 untuk cluster event
			if !VerifyClusterHMAC(event, runtime.key) {
				logger.Error().Str("type", event.Type).Str("peerID", msg.ReceivedFrom.String()).Msg("Invalid HMAC signature for cluster event")
				continue
			}

			switch event.Type {
			case "MAILBOX_ADD":
				logger.Info().Str("ownerID", event.OwnerID).Msg("Syncing mailbox message from cluster")
				corestore.SaveMailboxMessage(event.Hash, event.OwnerID, event.Sender, event.Payload)
			case "MAILBOX_PURGE":
				logger.Info().Str("hash", event.Hash).Msg("Purging message from cluster")
				corestore.DeleteMailboxMessageByHash(event.Hash)
			case "PREKEY_ADD":
				// BUG-07 FIX: Replicate pre-keys across relay nodes
				if event.OwnerID != "" && event.Hash != "" && event.Payload != "" {
					// event.Hash = KeyID, event.Payload = PublicKey, event.Sender = Signature
					err := corestore.SavePreKey(event.OwnerID, event.Hash, event.Payload, "", event.Sender)
					if err == nil {
						logger.Info().Str("ownerID", event.OwnerID).Str("keyID", shortKeyID(event.Hash)).Msg("Synced pre-key from cluster")
					}
				}
			case "PREKEY_CLEAR":
				if event.OwnerID != "" {
					// Only delete public-key-only entries (relay cache), preserve our own private keys
					_ = corestore.DeletePublicPreKeysByOwner(event.OwnerID)
					logger.Info().Str("ownerID", event.OwnerID).Msg("Synced pre-keys clear from cluster (preserved private keys)")
				}
			case "PREKEY_DELETE":
				if event.Hash != "" {
					_ = corestore.DeletePublicPreKeyByID(event.Hash)
					logger.Info().Str("keyID", shortKeyID(event.Hash)).Msg("Synced pre-key delete from cluster (preserved private keys)")
				}
			}
		}
	}()
	return nil
}

// BroadcastClusterEvent sends a metadata event to the entire cluster
func BroadcastClusterEvent(ctx context.Context, event ClusterEvent) {
	clusterSyncRuntimeMutex.Lock()
	runtime := clusterSyncRuntimeState
	if runtime == nil || runtime.ctx.Err() != nil || ctx == nil || ctx.Err() != nil {
		clusterSyncRuntimeMutex.Unlock()
		return
	}
	topic := runtime.topic
	key := append([]byte(nil), runtime.key...)
	clusterSyncRuntimeMutex.Unlock()
	defer zeroBytes(key)

	event.Signature = GenerateClusterHMAC(event, key)
	if event.Signature == "" {
		return
	}

	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	if err := topic.Publish(ctx, data); err != nil {
		logger.Debug().Err(err).Msg("Failed to publish cluster event")
	}
}

func shortKeyID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// SendReplicationRequest sends a replicate command to a connected relay
func SendReplicationRequest(ctx context.Context, h host.Host, manifestCID string) {
	// Simple approach: Send to all connected peers that support the protocol
	// In a real app, you'd target specific Relay nodes
	peers := h.Network().Peers()
	count := 0
	for _, p := range peers {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		s, err := openMeshsageStream(dialCtx, h, p, ReplicationProtocol)
		cancel()
		if err == nil {
			_ = s.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = s.Write([]byte(manifestCID))
			s.Close()
			count++
		}
	}
	if count > 0 {
		logger.Info().Int("count", count).Msg("Sent replication request to relays")
	}
}
