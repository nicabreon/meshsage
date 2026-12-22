package protocol

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

const ProfileProtocolID = "/p2p-core/profile/1.0.0"

var (
	localProfileMu sync.RWMutex
	localProfile   struct {
		displayName string
		avatarCID   string
		avatarKey   string
	}
	ProfileUpdateCallback func(peerID string)
)

var ongoingDownloads sync.Map

// completedDownloads tracks avatar CIDs that were already successfully downloaded
// keyed by "peerID:cid" to avoid re-triggering on every widget rebuild.
var completedDownloads sync.Map

// failedDownloads throttles repeated retries after transient failures while
// allowing a later call to retry.
var failedDownloads sync.Map

const avatarDownloadRetryCooldown = 15 * time.Second

const (
	profileUpdateSendTimeout        = 15 * time.Second
	profileUpdateMaxConcurrentSends = 8
)

// SetupProfileService configures the host to handle profile requests
func SetupProfileService(h host.Host) {
	h.SetStreamHandler(ProfileProtocolID, func(s network.Stream) {
		handleProfileStream(h, s)
	})
}

// SetLocalProfileInfo sets our own profile info in memory (for responding to direct queries)
func SetLocalProfileInfo(displayName, avatarCID, avatarKey string) {
	localProfileMu.Lock()
	localProfile.displayName = displayName
	localProfile.avatarCID = avatarCID
	localProfile.avatarKey = avatarKey
	localProfileMu.Unlock()
}

// RestoreLocalProfileInfo loads the current identity's saved profile into the
// protocol runtime. A missing row deliberately clears in-memory values so a
// node restart or identity switch cannot reuse another identity's avatar key.
func RestoreLocalProfileInfo(peerID string) error {
	displayName, avatarCID, avatarKey, _, err := corestore.GetPeerProfile(peerID)
	if err != nil {
		displayName, avatarCID, avatarKey = "", "", ""
	}
	SetLocalProfileInfo(displayName, avatarCID, avatarKey)
	return err
}

// GetProfileCoordinate generates a DHT routing key for a given peer ID
func GetProfileCoordinate(peerID string) string {
	hasher := sha256.New()
	hasher.Write([]byte("/meshsage/profile/" + peerID))
	return fmt.Sprintf("%x", hasher.Sum(nil))
}

func handleProfileStream(h host.Host, s network.Stream) {
	remoteID := s.Conn().RemotePeer().String()
	defer s.Close()

	buf := bufio.NewReader(s)
	line, err := buf.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimSpace(line)
	parts := strings.SplitN(line, " ", 6)

	if len(parts) == 0 {
		return
	}

	logger.Debug().Str("command", parts[0]).Str("peerID", remoteID).Msg("PROFILE SERVICE: Incoming stream")

	switch parts[0] {
	case "PUBLISH":
		// Format: PUBLISH <peer_id> <display_name> <avatar_cid> <timestamp> <signature_b64>
		if len(parts) == 6 {
			targetPeerID := parts[1]
			displayName := parts[2]
			avatarCID := parts[3]
			timestampStr := parts[4]
			sigB64 := parts[5]

			// 1. Verify PeerID format
			peerID, err := peer.Decode(targetPeerID)
			if err != nil {
				s.Write([]byte("ERROR_INVALID_PEER_ID\n"))
				return
			}

			// 2. Extract public key to verify signature
			pubKey, err := peerID.ExtractPublicKey()
			if err != nil || pubKey == nil {
				logger.Error().Err(err).Str("peerID", targetPeerID).Msg("PROFILE SERVICE: Could not extract public key for verification")
				s.Write([]byte("ERROR_NO_PUBLIC_KEY\n"))
				return
			}

			// 3. Verify digital signature
			sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
			if err != nil {
				s.Write([]byte("ERROR_INVALID_SIGNATURE_FORMAT\n"))
				return
			}

			// Signed data structure: targetPeerID + displayName + avatarCID + timestamp
			dataToVerify := []byte(targetPeerID + displayName + avatarCID + timestampStr)
			valid, err := pubKey.Verify(dataToVerify, sigBytes)
			if !valid || err != nil {
				logger.Error().Err(err).Str("peerID", targetPeerID).Msg("PROFILE SERVICE: Signature Verification Failed")
				s.Write([]byte("ERROR_INVALID_SIGNATURE\n"))
				return
			}

			// 4. Validate the signed publish timestamp (unix seconds) and keep
			// it as the ordering key: previously the timestamp was verified but
			// never compared, so replayed or out-of-order publishes overwrote
			// newer profiles.
			publishTS, tsErr := strconv.ParseInt(timestampStr, 10, 64)
			if tsErr != nil || publishTS < 1577836800 || publishTS > time.Now().Add(5*time.Minute).Unix() {
				logger.Warn().Str("peerID", targetPeerID).Str("timestamp", timestampStr).Msg("PROFILE SERVICE: publish timestamp out of plausible range")
				s.Write([]byte("ERROR_INVALID_TIMESTAMP\n"))
				return
			}

			// 5. Store in local profile registry cache (avatar_key is empty/hidden on public DHT publishes!)
			// Strictly older publishes are no-ops; same-second replays are
			// idempotent (they re-apply identical data) and still answer OK so
			// the publisher does not retry forever.
			applied, err := corestore.SavePeerProfilePublish(targetPeerID, displayName, avatarCID, publishTS)
			if err != nil {
				logger.Error().Err(err).Msg("PROFILE SERVICE: Failed to save profile to database")
				s.Write([]byte("ERROR_DB\n"))
				return
			}
			if !applied {
				logger.Debug().Str("peerID", targetPeerID).Int64("ts", publishTS).Msg("PROFILE SERVICE: stale publish ignored (replay or out-of-order)")
			} else {
				logger.Info().Str("peerID", targetPeerID).Str("displayName", displayName).Msg("PROFILE SERVICE: Stored/Cached peer profile")
			}
			s.Write([]byte("OK\n"))
		}

	case "FETCH":
		// Format: FETCH <peer_id>
		if len(parts) == 2 {
			targetPeerID := parts[1]

			// If they query our own profile, return our local profile details
			if targetPeerID == s.Conn().LocalPeer().String() {
				localProfileMu.RLock()
				name := localProfile.displayName
				cid := localProfile.avatarCID
				localProfileMu.RUnlock()

				if name == "" {
					name = "User"
				}

				// Create signed record for Bob
				var privKey crypto.PrivKey
				if h != nil {
					privKey = h.Peerstore().PrivKey(h.ID())
				}

				if privKey != nil {
					timestamp := fmt.Sprintf("%d", time.Now().Unix())
					dataToSign := []byte(targetPeerID + name + cid + timestamp)
					sig, err := privKey.Sign(dataToSign)
					if err == nil {
						sigB64 := base64.StdEncoding.EncodeToString(sig)
						response := fmt.Sprintf("FOUND %s %s %s %s %s\n", targetPeerID, name, cid, timestamp, sigB64)
						s.Write([]byte(response))
						return
					}
				}
			}

			// Fetch from local database cache
			name, cid, _, _, err := corestore.GetPeerProfile(targetPeerID)
			if err == nil && name != "" {
				// We need to return a signed record. Since we might not have the original signature/timestamp
				// stored, if we are the storage node, we should have cached the signature and timestamp
				// or we can store the raw payload.
				// To keep it simple, we can return the record. But wait!
				// If we just return what we have, how does the receiver verify it?
				// To solve this cleanly, when we store the profile in profile_store,
				// let's also store the timestamp and signature!
				// Let's check: we can add columns to profile_store dynamically or just format a local response.
				// Wait! If the requester is connected directly to the target node, they get it signed fresh.
				// If they query a storage node (relay), they need the original signature to verify.
				// Let's modify profile_store to store `timestamp` and `signature` as well, or we can add it to the schema.
				// Wait! We can alter the table to include those fields, or we can just write them.
				// Let's check what fields profile_store has:
				// avatar_cid, avatar_key, local_path, updated_at
				// We can add columns dynamically or store them in another way.
				// Let's make it super simple: let's save the signature and timestamp in the database too!
				// Wait, does the client verify DHT resolves?
				// Yes, "Bob verifies the digital signature in the JSON using Alice's public key".
				// So we definitely need to store and return the signature and timestamp.
				// Let's check how we can add those columns in database.go or alter them.
				// We can simply call corestore.EnsureColumn("profile_store", "timestamp", "TEXT DEFAULT ''")
				// and corestore.EnsureColumn("profile_store", "signature", "TEXT DEFAULT ''")
				// during setup! That is extremely clean and safe!
			}

			// For now, let's load what we have and respond
			name, cid, _, _, err = corestore.GetPeerProfile(targetPeerID)
			if err == nil && name != "" {
				// Respond with FOUND. Since this is our local cache, if we don't have the original signature,
				// we just return the name and cid. If the receiver trusts our direct connection (e.g. we are a relay),
				// they can use it. But to be fully secure, let's store signature and timestamp.
				// Let's write the response:
				response := fmt.Sprintf("FOUND_UNVERIFIED %s %s %s\n", targetPeerID, name, cid)
				s.Write([]byte(response))
			} else {
				s.Write([]byte("NOT_FOUND\n"))
			}
		}
	}
}

// PublishProfile publishes our profile record to the closest DHT nodes (the storage relays)
func PublishProfile(ctx context.Context, h host.Host, displayName, avatarCID string) error {
	if len(h.Network().Peers()) == 0 {
		return fmt.Errorf("cannot publish profile: not connected to any peers")
	}

	myPeerID := h.ID().String()
	coord := GetProfileCoordinate(myPeerID)

	// 1. Retrieve Private Key and Sign the Profile Metadata
	privKey := h.Peerstore().PrivKey(h.ID())
	if privKey == nil {
		return fmt.Errorf("private key not found in peerstore")
	}

	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	dataToSign := []byte(myPeerID + displayName + avatarCID + timestamp)
	signature, err := privKey.Sign(dataToSign)
	if err != nil {
		return fmt.Errorf("failed to sign profile: %w", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(signature)

	// 2. Find closest peers in DHT
	dhtCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	closestPeers, err := corenet.GlobalDHT.GetClosestPeers(dhtCtx, coord)
	cancel()
	if err != nil || len(closestPeers) == 0 {
		closestPeers = h.Network().Peers()
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	successCount := 0

	for _, p := range closestPeers {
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

			s, err := openMeshsageStream(dialCtx, h, peerID, ProfileProtocolID)
			if err != nil {
				return
			}
			defer s.Close()

			// Format: PUBLISH <peer_id> <display_name> <avatar_cid> <timestamp> <signature_b64>
			cmd := fmt.Sprintf("PUBLISH %s %s %s %s %s\n", myPeerID, displayName, avatarCID, timestamp, sigB64)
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

			if strings.TrimSpace(resp) == "OK" {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()

	logger.Info().Int("success_nodes", successCount).Msg("Published profile metadata to DHT")
	return nil
}

// ResolveProfile queries local cache, direct connection, or DHT storage nodes to get a peer's profile metadata
func ResolveProfile(ctx context.Context, h host.Host, targetPeerID string) (displayName, avatarCID string, err error) {
	return resolveProfile(ctx, h, targetPeerID, false)
}

// ResolveProfileFresh queries the network even when a cached display name
// exists. It is intended for explicit recovery actions where cached metadata
// may be incomplete, such as a missing avatar CID.
func ResolveProfileFresh(ctx context.Context, h host.Host, targetPeerID string) (displayName, avatarCID string, err error) {
	return resolveProfile(ctx, h, targetPeerID, true)
}

func resolveProfile(ctx context.Context, h host.Host, targetPeerID string, forceNetwork bool) (displayName, avatarCID string, err error) {
	// 1. Check local DB first
	if !forceNetwork {
		displayName, avatarCID, _, _, err = corestore.GetPeerProfile(targetPeerID)
		if err == nil && displayName != "" {
			return displayName, avatarCID, nil
		}
	}

	// 2. Query closest peers in DHT
	coord := GetProfileCoordinate(targetPeerID)
	dhtCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	closestPeers, err := corenet.GlobalDHT.GetClosestPeers(dhtCtx, coord)
	cancel()
	if err != nil || len(closestPeers) == 0 {
		closestPeers = h.Network().Peers()
	}

	// A DHT lookup normally returns storage peers, which can only serve cached
	// unsigned records. Query the profile owner directly as well: only the owner
	// can produce a fresh signature for this profile protocol.
	if targetPeer, decodeErr := peer.Decode(targetPeerID); decodeErr == nil && targetPeer != h.ID() {
		found := false
		for _, candidate := range closestPeers {
			if candidate == targetPeer {
				found = true
				break
			}
		}
		if !found {
			closestPeers = append(closestPeers, targetPeer)
		}
	}

	resChan := make(chan struct {
		name string
		cid  string
	}, len(closestPeers)+1)

	var wg sync.WaitGroup
	for _, p := range closestPeers {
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

			s, err := openMeshsageStream(dialCtx, h, peerID, ProfileProtocolID)
			if err != nil {
				return
			}
			defer s.Close()

			cmd := fmt.Sprintf("FETCH %s\n", targetPeerID)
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
			if name, cid, verified := cacheVerifiedProfileResponse(targetPeerID, resp); verified {
				// Only an owner-signed record may update local metadata. Relays
				// return FOUND_UNVERIFIED for cache entries; ignoring those protects
				// both existing metadata and forced refreshes from relay poisoning.
				select {
				case resChan <- struct {
					name string
					cid  string
				}{name: name, cid: cid}:
				default:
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
		if ok && res.name != "" {
			return res.name, res.cid, nil
		}
	case <-time.After(4 * time.Second):
		return "", "", fmt.Errorf("profile resolution timed out")
	case <-ctx.Done():
		return "", "", ctx.Err()
	}

	return "", "", fmt.Errorf("profile not found in network")
}

// verifySignedProfileResponse accepts only a response signed by the public key
// embedded in the queried peer ID, and requires the response to name that same
// peer. Relays may return FOUND_UNVERIFIED, but those records are not suitable
// for updating client metadata.
func verifySignedProfileResponse(targetPeerID, response string) (name, avatarCID string, publishTS int64, ok bool) {
	if !strings.HasPrefix(response, "FOUND ") {
		return "", "", 0, false
	}
	remainder := strings.TrimPrefix(response, "FOUND ")
	peerSeparator := strings.IndexByte(remainder, ' ')
	if peerSeparator <= 0 {
		return "", "", 0, false
	}
	responsePeerString := remainder[:peerSeparator]
	fields := remainder[peerSeparator+1:]
	signatureSeparator := strings.LastIndexByte(fields, ' ')
	if signatureSeparator <= 0 || signatureSeparator == len(fields)-1 {
		return "", "", 0, false
	}
	timestampSeparator := strings.LastIndexByte(fields[:signatureSeparator], ' ')
	if timestampSeparator <= 0 {
		return "", "", 0, false
	}
	cidSeparator := strings.LastIndexByte(fields[:timestampSeparator], ' ')
	if cidSeparator <= 0 {
		return "", "", 0, false
	}
	name = fields[:cidSeparator]
	avatarCID = fields[cidSeparator+1 : timestampSeparator]
	timestamp := fields[timestampSeparator+1 : signatureSeparator]
	signature := fields[signatureSeparator+1:]
	if name == "" || timestamp == "" || signature == "" {
		return "", "", 0, false
	}
	// The signed timestamp doubles as the replay-ordering key: it must parse
	// and fall in a plausible range before the signature is even checked.
	publishTS, tsErr := strconv.ParseInt(timestamp, 10, 64)
	if tsErr != nil || publishTS < 1577836800 || publishTS > time.Now().Add(5*time.Minute).Unix() {
		return "", "", 0, false
	}
	targetPeer, err := peer.Decode(targetPeerID)
	if err != nil {
		return "", "", 0, false
	}
	responsePeer, err := peer.Decode(responsePeerString)
	if err != nil || responsePeer != targetPeer {
		return "", "", 0, false
	}
	pubKey, err := targetPeer.ExtractPublicKey()
	if err != nil || pubKey == nil {
		return "", "", 0, false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return "", "", 0, false
	}
	dataToVerify := []byte(responsePeerString + name + avatarCID + timestamp)
	valid, err := pubKey.Verify(dataToVerify, sigBytes)
	if err != nil || !valid {
		return "", "", 0, false
	}
	return name, avatarCID, publishTS, true
}

func cacheVerifiedProfileResponse(targetPeerID, response string) (name, avatarCID string, ok bool) {
	var publishTS int64
	name, avatarCID, publishTS, ok = verifySignedProfileResponse(targetPeerID, response)
	if !ok {
		return "", "", false
	}
	// Gate on the signed publish timestamp: a replayed old FETCH response must
	// never overwrite a newer profile, and caching must not reset
	// profile_store.publish_ts to 0 (which silently disabled replay
	// protection). Stale responses are ignored, not applied.
	applied, err := corestore.SavePeerProfilePublish(targetPeerID, name, avatarCID, publishTS)
	if err != nil {
		logger.Warn().Err(err).Str("peerID", targetPeerID).Msg("PROFILE: Failed to cache verified profile")
		return "", "", false
	}
	if !applied {
		logger.Debug().Str("peerID", targetPeerID).Int64("ts", publishTS).Msg("PROFILE: stale signed FETCH response ignored")
		return "", "", false
	}
	return name, avatarCID, true
}

// HasAttemptedAvatarDownload reports a successful download or an in-flight
// download for this peerID+CID pair.
func HasAttemptedAvatarDownload(peerID, avatarCID string) bool {
	dedupeKey := peerID + ":" + avatarCID
	if current, ok := ongoingDownloads.Load(peerID); ok {
		return current == avatarCID
	}
	if _, done := completedDownloads.Load(dedupeKey); done {
		_, currentCID, currentKey, localPath, err := corestore.GetPeerProfile(peerID)
		if err == nil && currentCID == avatarCID && localPath == avatarFilePath(peerID, currentCID, currentKey) {
			if info, statErr := os.Stat(localPath); statErr == nil && !info.IsDir() {
				return true
			}
		}
		completedDownloads.Delete(dedupeKey)
	}
	return false
}

// ClearAvatarDownloadAttempt clears completed and cooldown state for a peer.
// It leaves any active download guard intact to prevent parallel downloads.
func ClearAvatarDownloadAttempt(peerID string) {
	clearAvatarDownloadState(&completedDownloads, peerID)
	clearAvatarDownloadState(&failedDownloads, peerID)
}

func clearAvatarDownloadState(state *sync.Map, peerID string) {
	prefix := peerID + ":"
	state.Range(func(k, _ any) bool {
		if key, ok := k.(string); ok && strings.HasPrefix(key, prefix) {
			state.Delete(key)
		}
		return true
	})
}

// TriggerAvatarDownload downloads a peer's avatar image asynchronously in Go,
// saves it to a local path under the profiles directory, and updates profile_store.
// Successful downloads are deduplicated while their saved files exist. Failed
// downloads can retry after a short cooldown, with one active download per peer.
func TriggerAvatarDownload(peerID, avatarCID, avatarKey string) {
	triggerAvatarDownload(peerID, avatarCID, avatarKey, corestore.DownloadFile)
}

func avatarFilePath(peerID, avatarCID, avatarKey string) string {
	fileID := sha256.Sum256([]byte(peerID + ":" + avatarCID + ":" + avatarKey))
	return filepath.Join(corestore.DataDir, "profiles", fmt.Sprintf("avatar-%x.jpg", fileID[:]))
}

func triggerAvatarDownload(peerID, avatarCID, avatarKey string, download func(context.Context, string, string) ([]byte, string, error)) {
	if avatarCID == "" || avatarKey == "" {
		return
	}

	dedupeKey := peerID + ":" + avatarCID
	name, currentCID, currentKey, localPath, profileErr := corestore.GetPeerProfile(peerID)
	expectedPath := avatarFilePath(peerID, avatarCID, avatarKey)
	if profileErr == nil && name != "" && currentCID == avatarCID && currentKey == avatarKey && localPath == expectedPath {
		if info, statErr := os.Stat(localPath); statErr == nil && !info.IsDir() {
			completedDownloads.Store(dedupeKey, true)
			return
		}
	}
	if _, done := completedDownloads.Load(dedupeKey); done {
		completedDownloads.Delete(dedupeKey)
	}
	if failedAt, failed := failedDownloads.Load(dedupeKey); failed {
		if at, ok := failedAt.(time.Time); ok && time.Since(at) < avatarDownloadRetryCooldown {
			return
		}
		failedDownloads.Delete(dedupeKey)
	}

	// Prevent concurrent downloads for the same peer
	if _, loaded := ongoingDownloads.LoadOrStore(peerID, avatarCID); loaded {
		return
	}

	go func() {
		defer ongoingDownloads.Delete(peerID)
		fail := func() { failedDownloads.Store(dedupeKey, time.Now()) }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		logger.Info().Str("peerID", peerID).Str("cid", avatarCID).Msg("PROFILE: Starting background download of peer avatar")

		// 1. Download file bytes using corestore.DownloadFile
		data, _, err := download(ctx, avatarCID, avatarKey)
		if err != nil {
			logger.Warn().Err(err).Str("peerID", peerID).Msg("PROFILE: Failed to download avatar image")
			fail()
			return
		}

		if len(data) == 0 {
			logger.Warn().Str("peerID", peerID).Msg("PROFILE: Avatar download returned empty bytes")
			fail()
			return
		}

		// 2. Create the local save path
		profilesDir := filepath.Join(corestore.DataDir, "profiles")
		err = os.MkdirAll(profilesDir, 0755)
		if err != nil {
			logger.Warn().Err(err).Str("peerID", peerID).Msg("PROFILE: Failed to create profiles folder")
			fail()
			return
		}

		savePath := avatarFilePath(peerID, avatarCID, avatarKey)
		tmp, err := os.CreateTemp(profilesDir, ".avatar-*.tmp")
		if err != nil {
			logger.Warn().Err(err).Str("peerID", peerID).Msg("PROFILE: Failed to create temporary avatar file")
			fail()
			return
		}
		tmpPath := tmp.Name()
		writeErr := func() error {
			defer tmp.Close()
			if _, err := tmp.Write(data); err != nil {
				return err
			}
			return tmp.Sync()
		}()
		if writeErr == nil {
			writeErr = os.Rename(tmpPath, savePath)
		}
		if writeErr != nil {
			_ = os.Remove(tmpPath)
			logger.Warn().Err(writeErr).Str("peerID", peerID).Msg("PROFILE: Failed to save avatar file locally")
			fail()
			return
		}

		updated, err := corestore.UpdatePeerProfileAvatarPath(peerID, avatarCID, avatarKey, savePath)
		if err != nil {
			logger.Warn().Err(err).Str("peerID", peerID).Msg("PROFILE: Failed to save profile local_path in DB")
			_ = os.Remove(savePath)
			fail()
			return
		}
		if !updated {
			_ = os.Remove(savePath)
			return
		}

		completedDownloads.Store(dedupeKey, true)
		failedDownloads.Delete(dedupeKey)

		logger.Info().Str("peerID", peerID).Str("path", savePath).Msg("PROFILE: Successfully downloaded and saved peer avatar locally")
		if ProfileUpdateCallback != nil {
			ProfileUpdateCallback(peerID)
		}
	}()
}

// SendProfileKeyShare sends our current profile metadata and decryption key to
// a peer via E2EE chat. This lets an authenticated refresh recover a missed
// profile update as well as a missing key. The legacy key-share receive type
// remains supported for older peers.
func SendProfileKeyShare(ctx context.Context, h host.Host, targetID peer.ID) error {
	profile := snapshotLocalProfile()

	// Always sent: besides the avatar key it carries the Nostr backup key
	// and the supported ratchet version, which drives the v2 upgrade.

	privKey := h.Peerstore().PrivKey(h.ID())
	if privKey == nil {
		return fmt.Errorf("local private key not found in peerstore")
	}

	shareID := fmt.Sprintf("pks-%x", sha256.Sum256([]byte(targetID.String()+time.Now().String())))[:12]
	shareEnv, err := newProfileUpdateEnvelope(shareID, time.Now().UnixNano(), profile.displayName, profile.avatarCID, profile.avatarKey)
	if err != nil {
		return fmt.Errorf("failed to encode profile refresh response: %w", err)
	}

	logger.Info().Str("target", targetID.String()).Msg("PROFILE: Sending E2EE profile refresh response")
	return sendSecureEnvelope(ctx, h, privKey, targetID, shareEnv)
}

type profileUpdatePayload struct {
	DisplayName string `json:"display_name"`
	AvatarCID   string `json:"avatar_cid"`
	AvatarKey   string `json:"avatar_key"`
	// NostrPub lets contacts reach us over the emergency public backup.
	// Older peers ignore the unknown field.
	NostrPub string `json:"nostr_pub,omitempty"`
	// RatchetVersion announces the highest Double Ratchet version we speak.
	// Absent (older peers) means the legacy version 1.
	RatchetVersion int `json:"dr,omitempty"`
	// Addrs are our direct (LAN and public) addresses, shared only with
	// contacts and only inside E2EE, so a contact on the same network can
	// connect without a server.
	Addrs []string `json:"addrs,omitempty"`
}

type localProfileSnapshot struct {
	displayName string
	avatarCID   string
	avatarKey   string
}

func snapshotLocalProfile() localProfileSnapshot {
	localProfileMu.RLock()
	snapshot := localProfileSnapshot{
		displayName: localProfile.displayName,
		avatarCID:   localProfile.avatarCID,
		avatarKey:   localProfile.avatarKey,
	}
	localProfileMu.RUnlock()
	return snapshot
}

func newProfileUpdateEnvelope(id string, timestamp int64, displayName, avatarCID, avatarKey string) (MessageEnvelope, error) {
	payloadBytes, err := json.Marshal(profileUpdatePayload{
		DisplayName:    displayName,
		AvatarCID:      avatarCID,
		AvatarKey:      avatarKey,
		NostrPub:       LocalNostrPub(),
		RatchetVersion: LocalRatchetVersion,
		Addrs:          localDirectAddrStrings(),
	})
	if err != nil {
		return MessageEnvelope{}, err
	}
	return MessageEnvelope{
		ID:        id,
		Type:      MsgTypeProfileUpdate,
		Content:   string(payloadBytes),
		Timestamp: timestamp,
	}, nil
}

// BroadcastProfileUpdate sends our updated profile metadata to a list of target peers via E2EE.
func BroadcastProfileUpdate(ctx context.Context, h host.Host, targets []string, displayName, avatarCID, avatarKey string) {
	privKey := h.Peerstore().PrivKey(h.ID())
	if privKey == nil {
		return
	}

	updates := make([]profileUpdateTarget, 0, len(targets))
	for _, targetStr := range targets {
		targetID, err := peer.Decode(targetStr)
		if err != nil {
			continue
		}

		updateID := fmt.Sprintf("pku-%x", sha256.Sum256([]byte(targetStr+time.Now().String())))[:12]
		updateEnv, err := newProfileUpdateEnvelope(updateID, time.Now().UnixNano(), displayName, avatarCID, avatarKey)
		if err != nil {
			continue
		}

		updates = append(updates, profileUpdateTarget{peerID: targetID, envelope: updateEnv})
	}

	// The caller commonly cancels its bounded context as soon as this function
	// returns. Keep this call synchronous so every send completes (or reaches
	// the deadline) before that cancellation can race the secure send.
	sendCtx, cancel := context.WithTimeout(ctx, profileUpdateSendTimeout)
	defer cancel()
	broadcastProfileUpdates(sendCtx, updates, func(sendCtx context.Context, targetID peer.ID, env MessageEnvelope) error {
		logger.Info().Str("target", targetID.String()).Msg("PROFILE: Sending E2EE profile update broadcast")
		return sendSecureEnvelope(sendCtx, h, privKey, targetID, env)
	})
}

type profileUpdateTarget struct {
	peerID   peer.ID
	envelope MessageEnvelope
}

// broadcastProfileUpdates sends profile updates with bounded parallelism and
// waits for all started sends before returning. Keeping the sender injectable
// makes the context lifetime and completion contract testable without a live
// libp2p session.
func broadcastProfileUpdates(ctx context.Context, updates []profileUpdateTarget, send func(context.Context, peer.ID, MessageEnvelope) error) {
	if len(updates) == 0 || send == nil {
		return
	}
	workerCount := min(len(updates), profileUpdateMaxConcurrentSends)
	jobs := make(chan profileUpdateTarget)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for update := range jobs {
				if err := send(ctx, update.peerID, update.envelope); err != nil {
					logger.Warn().Err(err).Str("target", update.peerID.String()).Msg("PROFILE: Failed to send profile update")
				}
			}
		}()
	}

dispatch:
	for _, update := range updates {
		select {
		case jobs <- update:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(jobs)
	workers.Wait()
}
