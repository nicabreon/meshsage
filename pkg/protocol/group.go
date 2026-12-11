package protocol

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

type GroupMessage struct {
	GroupID          string `json:"group_id"`
	SenderID         string `json:"sender_id"`
	Payload          string `json:"payload"`
	Signature        string `json:"signature"`
	CommandID        string `json:"command_id,omitempty"`
	CommandTimestamp int64  `json:"command_timestamp,omitempty"`
}

type GroupSession struct {
	Topic *pubsub.Topic
	Sub   *pubsub.Subscription
	Host  host.Host
}

var (
	activeGroups      = make(map[string]*GroupSession)
	groupsMutex       sync.Mutex
	processedMessages = make(map[string]bool)
	processedOrder    []string // FIFO of signatures for bounded eviction
	processedMutex    sync.Mutex

	// GREQ rate-limiting: prevent spamming key requests when many messages arrive
	// before the sender's key is available.
	greqLastSent  = make(map[string]time.Time) // groupID → last GREQ sent time
	greqRateMutex sync.Mutex
	greqCooldown  = 30 * time.Second

	groupOutboxWorkers  = make(map[string]*groupOutboxWorker)
	groupOutboxWorkerMu sync.Mutex
)

const (
	// maxProcessedEntries bounds the in-memory replay window; the oldest
	// signature is evicted when it overflows instead of clearing the window.
	maxProcessedEntries = 10000
	// greqMaxEntries bounds the GREQ rate-limit map; greqMaxEntryAge clears
	// stale entries on insert.
	greqMaxEntries  = 512
	greqMaxEntryAge = 10 * time.Minute
)

const groupOutboxRetryInterval = 20 * time.Second

type groupOutboxWorker struct {
	ctx context.Context
}

// ---------------------------------------------------------------------------
// PENDING MESSAGE BUFFER
// Stores messages that arrived before the sender's group key was available.
// Flushed automatically once the key arrives via GKEY or GINVITE.
// ---------------------------------------------------------------------------

const (
	pendingMsgTTL          = 5 * time.Minute
	pendingMsgMaxPerSender = 20
	// pendingMsgMaxTotal bounds buffered messages across all groups/senders;
	// pendingMsgStaleBucket clears entries that were never flushed on insert.
	pendingMsgMaxTotal    = 512
	pendingMsgStaleBucket = 10 * time.Minute
)

type pendingGroupMsg struct {
	receivedAt time.Time
	gMsg       GroupMessage
	ctx        context.Context
	session    *GroupSession
	groupID    string
}

var (
	// pendingGroupMessages: groupID → senderID → []pendingGroupMsg
	pendingGroupMessages   = make(map[string]map[string][]pendingGroupMsg)
	pendingGroupMessagesMu sync.Mutex
)

// bufferPendingMessage stores a group message that cannot be decrypted yet (missing key).
func bufferPendingMessage(groupID, senderID string, msg pendingGroupMsg) {
	pendingGroupMessagesMu.Lock()
	defer pendingGroupMessagesMu.Unlock()

	if pendingGroupMessages[groupID] == nil {
		pendingGroupMessages[groupID] = make(map[string][]pendingGroupMsg)
	}

	existing := pendingGroupMessages[groupID][senderID]

	// Prune expired messages
	now := time.Now()
	pruned := existing[:0]
	for _, m := range existing {
		if now.Sub(m.receivedAt) < pendingMsgTTL {
			pruned = append(pruned, m)
		}
	}

	// Enforce max-per-sender cap (drop oldest if over limit)
	if len(pruned) >= pendingMsgMaxPerSender {
		pruned = pruned[1:]
	}

	pendingGroupMessages[groupID][senderID] = append(pruned, msg)

	// Bound the buffer: clear entries older than pendingMsgStaleBucket, drop
	// empty group/sender buckets, and evict the globally oldest entry while
	// over pendingMsgMaxTotal so the maps cannot grow without limit.
	total := 0
	for gid, senders := range pendingGroupMessages {
		for sid, msgs := range senders {
			kept := msgs[:0]
			for _, m := range msgs {
				if now.Sub(m.receivedAt) < pendingMsgStaleBucket {
					kept = append(kept, m)
				}
			}
			if len(kept) == 0 {
				delete(senders, sid)
				continue
			}
			senders[sid] = kept
			total += len(kept)
		}
		if len(senders) == 0 {
			delete(pendingGroupMessages, gid)
		}
	}
	for total > pendingMsgMaxTotal {
		var (
			oldestGID, oldestSID string
			oldestTime           time.Time
			found                bool
		)
		// Slices are ordered oldest→newest, so the head is each bucket's oldest.
		for gid, senders := range pendingGroupMessages {
			for sid, msgs := range senders {
				if len(msgs) == 0 {
					continue
				}
				if !found || msgs[0].receivedAt.Before(oldestTime) {
					oldestGID, oldestSID, oldestTime, found = gid, sid, msgs[0].receivedAt, true
				}
			}
		}
		if !found {
			break
		}
		msgs := pendingGroupMessages[oldestGID][oldestSID]
		pendingGroupMessages[oldestGID][oldestSID] = append(msgs[:0], msgs[1:]...)
		total--
		if len(pendingGroupMessages[oldestGID][oldestSID]) == 0 {
			delete(pendingGroupMessages[oldestGID], oldestSID)
			if len(pendingGroupMessages[oldestGID]) == 0 {
				delete(pendingGroupMessages, oldestGID)
			}
		}
	}

	logger.Debug().
		Str("group", groupID).
		Str("sender", FormatPeerID(senderID)).
		Int("buffered", len(pendingGroupMessages[groupID][senderID])).
		Msg("[Group Buffer] Message buffered (senderKey not yet available)")
}

// FlushPendingGroupMessages tries to decrypt all buffered messages for a given
// group+sender after their key has been received.
// Called from messaging.go after SaveGroupSenderKey().
func FlushPendingGroupMessages(groupID, senderID string) {
	pendingGroupMessagesMu.Lock()
	pending, ok := pendingGroupMessages[groupID][senderID]
	if !ok || len(pending) == 0 {
		pendingGroupMessagesMu.Unlock()
		return
	}
	// Take ownership of the slice and clear from map
	pendingGroupMessages[groupID][senderID] = nil
	pendingGroupMessagesMu.Unlock()

	logger.Info().
		Str("group", groupID).
		Str("sender", FormatPeerID(senderID)).
		Int("count", len(pending)).
		Msg("[Group Buffer] Flushing buffered messages after key received")

	now := time.Now()
	for _, pm := range pending {
		// Drop TTL-expired entries
		if now.Sub(pm.receivedAt) >= pendingMsgTTL {
			logger.Debug().Str("group", groupID).Msg("[Group Buffer] Dropping expired buffered message")
			continue
		}
		decryptAndDispatchGroupMsg(pm.ctx, pm.session, pm.groupID, pm.gMsg)
	}
}

// checkAndMarkProcessed returns true if the message signature has already been processed
func checkAndMarkProcessed(signature string) bool {
	if signature == "" {
		return false
	}
	processedMutex.Lock()
	defer processedMutex.Unlock()
	if processedMessages[signature] {
		return true
	}
	// Bounded eviction: drop the oldest signature when the replay window is
	// full so a burst cannot wholesale clear replay protection.
	for len(processedMessages) >= maxProcessedEntries && len(processedOrder) > 0 {
		oldest := processedOrder[0]
		processedOrder = processedOrder[1:]
		delete(processedMessages, oldest)
	}
	processedMessages[signature] = true
	processedOrder = append(processedOrder, signature)
	return false
}

// JoinGroup is deprecated. Replaced by JoinGroupProper to support metadata governance.
func JoinGroup(ctx context.Context, h host.Host, priv crypto.PrivKey, groupID string, members []string) error {
	if h == nil || priv == nil {
		return fmt.Errorf("group host identity unavailable")
	}
	// Replaced by JoinGroupProper. We keep this empty or delegate to it with default values for compatibility.
	alias := "@" + groupID
	created := time.Now().Unix()
	sig, err := priv.Sign(GroupMetadataSigningData(groupID, alias, h.ID().String(), "SECURE", created))
	if err != nil {
		return err
	}
	return JoinGroupProper(ctx, h, priv, groupID, alias, h.ID().String(), "SECURE", base64.StdEncoding.EncodeToString(sig), created, members)
}

// JoinGroupProper joins a GossipSub topic, initializes Group Metadata/Members, and sets up keys
func JoinGroupProper(ctx context.Context, h host.Host, priv crypto.PrivKey, groupID, groupAlias, creatorID, groupType, signature string, createdAt int64, members []string) error {
	return joinGroupProper(ctx, h, priv, groupID, groupAlias, creatorID, groupType, signature, createdAt, members, true)
}

func joinGroupProper(ctx context.Context, h host.Host, priv crypto.PrivKey, groupID, groupAlias, creatorID, groupType, signature string, createdAt int64, members []string, emitUpdate bool) error {
	if h == nil || priv == nil {
		return fmt.Errorf("group host identity unavailable")
	}
	meta := corestore.GroupMetadata{GroupID: groupID, GroupAlias: groupAlias, CreatorID: creatorID, GroupType: groupType, Signature: signature, CreatedAt: createdAt}
	if err := VerifyGroupMetadata(h, meta); err != nil {
		return err
	}
	if groupType == "SECURE" && h.ID().String() != creatorID {
		invited := false
		for _, member := range members {
			if member == h.ID().String() {
				invited = true
			}
		}
		if !invited {
			return fmt.Errorf("local peer is not an invited member")
		}
	}
	stateLock := getSessionLock("group-state:" + groupID)
	stateLock.Lock()
	defer stateLock.Unlock()
	groupsMutex.Lock()
	defer groupsMutex.Unlock()

	if _, exists := activeGroups[groupID]; exists {
		return nil
	}

	if corenet.GlobalPubSub == nil {
		return fmt.Errorf("PubSub not initialized")
	}

	// 1. Join the GossipSub topic
	topic, err := corenet.GlobalPubSub.Join(groupID)
	if err != nil {
		return err
	}

	// 2. Subscribe
	sub, err := topic.Subscribe()
	if err != nil {
		topic.Close()
		return err
	}

	// Commit metadata, membership and a new local key together before sharing.
	myID := h.ID().String()
	memberSet := map[string]bool{myID: true, creatorID: true}
	for _, member := range members {
		if _, err := peer.Decode(member); err != nil {
			sub.Cancel()
			_ = topic.Close()
			return fmt.Errorf("invalid group member: %w", err)
		}
		memberSet[member] = true
	}
	memberRecords := make([]corestore.GroupMemberV2, 0, len(memberSet))
	for member := range memberSet {
		role := "MEMBER"
		if member == creatorID {
			role = "CREATOR"
		}
		memberRecords = append(memberRecords, corestore.GroupMemberV2{PeerID: member, Role: role})
	}
	var newLocalKey []byte
	if groupType == "SECURE" {
		existingKey, err := corestore.GetGroupLocalKey(groupID)
		if errors.Is(err, sql.ErrNoRows) {
			newLocalKey = make([]byte, 32)
			if _, err := rand.Read(newLocalKey); err != nil {
				sub.Cancel()
				_ = topic.Close()
				return err
			}
		} else if err != nil {
			sub.Cancel()
			_ = topic.Close()
			return err
		} else if len(existingKey) != 32 {
			sub.Cancel()
			_ = topic.Close()
			return fmt.Errorf("invalid group local key length")
		}
	}
	if err := corestore.SaveJoinedGroup(meta, memberRecords, newLocalKey); err != nil {
		sub.Cancel()
		_ = topic.Close()
		return err
	}
	if groupType == "SECURE" {
		for member := range memberSet {
			if member != myID {
				go shareKeyWithMember(ctx, h, priv, groupID, member, nil)
			}
		}
	}

	session := &GroupSession{
		Topic: topic,
		Sub:   sub,
		Host:  h,
	}
	activeGroups[groupID] = session
	startGroupOutboxWorker(ctx, h, groupID)
	if emitUpdate {
		emitGroupUpdated(groupID, myID, "JOIN", "", time.Now().UnixNano())
	}

	// 6. Start listener goroutine
	go listenGroupMessages(ctx, session, groupID)

	logger.Displayf("[Group] Successfully joined room: %s (%s, %s) with %d members\n",
		groupAlias, groupType, FormatPeerID(groupID), len(members))
	return nil
}

func groupKeySharePayload(h host.Host, groupID, memberID string) (string, error) {
	stateLock := getSessionLock("group-state:" + groupID)
	stateLock.Lock()
	defer stateLock.Unlock()
	if h == nil || !isGroupMember(groupID, h.ID().String()) || !isGroupMember(groupID, memberID) {
		return "", fmt.Errorf("group key sharing requires current membership")
	}
	meta, err := corestore.LoadGroupMetadata(groupID)
	if err != nil || meta.GroupType != "SECURE" {
		return "", fmt.Errorf("secure group not found")
	}
	key, err := corestore.GetGroupLocalKey(groupID)
	if err != nil {
		return "", err
	}
	if len(key) != 32 {
		return "", fmt.Errorf("invalid group key length")
	}
	// Historical keys may predate the recipient's membership. Share only the
	// current key; recipients retain their own authorized historical keys.
	return "GKEY:" + groupID + ":" + base64.StdEncoding.EncodeToString(key), nil
}

// BuildGroupInvitation snapshots current membership and its key together. A
// concurrent revocation must never give an invitation the post-revocation key.
func BuildGroupInvitation(h host.Host, groupID, memberID string) (string, error) {
	if h == nil {
		return "", fmt.Errorf("group host unavailable")
	}
	lock := getSessionLock("group-state:" + groupID)
	lock.Lock()
	defer lock.Unlock()
	meta, err := corestore.LoadGroupMetadata(groupID)
	if err != nil {
		return "", err
	}
	if meta.CreatorID != h.ID().String() || !isGroupMember(groupID, h.ID().String()) || !isGroupMember(groupID, memberID) {
		return "", fmt.Errorf("group invitation requires creator and current recipient membership")
	}
	if err := VerifyGroupMetadata(h, meta); err != nil {
		return "", err
	}
	members, err := corestore.GetGroupMembersV2(groupID)
	if err != nil {
		return "", err
	}
	memberIDs := make([]string, 0, len(members))
	for _, member := range members {
		memberIDs = append(memberIDs, member.PeerID)
	}
	var encodedKey string
	if meta.GroupType == "SECURE" {
		key, err := corestore.GetGroupLocalKey(groupID)
		if err != nil {
			return "", err
		}
		if len(key) != 32 {
			return "", fmt.Errorf("invalid group local key length")
		}
		encodedKey = base64.StdEncoding.EncodeToString(key)
	}
	payload, err := json.Marshal(struct {
		Meta    corestore.GroupMetadata `json:"meta"`
		Members []string                `json:"members"`
		GKey    string                  `json:"gkey"`
	}{meta, memberIDs, encodedKey})
	if err != nil {
		return "", err
	}
	return "GINVITE:" + string(payload), nil
}

func shareKeyWithMember(ctx context.Context, h host.Host, priv crypto.PrivKey, groupID, memberID string, key []byte) {
	target, err := peer.Decode(memberID)
	if err != nil {
		return
	}
	payload, err := groupKeySharePayload(h, groupID, memberID)
	if err != nil {
		return
	}
	bgCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := SendMessage(bgCtx, h, priv, target, payload); err != nil {
		logger.Warn().Err(err).Str("group", groupID).Msg("Failed to share group key")
	}
}

// shouldSendGREQ returns true if it is safe to send a GREQ for this group
// (rate-limited to once per greqCooldown to prevent request storms).
func shouldSendGREQ(groupID string) bool {
	greqRateMutex.Lock()
	defer greqRateMutex.Unlock()
	if last, ok := greqLastSent[groupID]; ok {
		if time.Since(last) < greqCooldown {
			return false
		}
	}
	// Bound the map: clear entries older than greqMaxEntryAge, then evict the
	// oldest entries while over greqMaxEntries so it cannot grow without limit.
	now := time.Now()
	for id, ts := range greqLastSent {
		if now.Sub(ts) > greqMaxEntryAge {
			delete(greqLastSent, id)
		}
	}
	for len(greqLastSent) >= greqMaxEntries {
		var oldestID string
		var oldest time.Time
		first := true
		for id, ts := range greqLastSent {
			if first || ts.Before(oldest) {
				oldestID, oldest, first = id, ts, false
			}
		}
		delete(greqLastSent, oldestID)
	}
	greqLastSent[groupID] = now
	return true
}

// sendGroupKeyRequest broadcasts a GREQ control message to ask all existing members
// to share their current group key. Called when a new member joins and has no keys yet.
// Rate-limited via shouldSendGREQ to prevent GREQ spam storms.
func sendGroupKeyRequest(ctx context.Context, h host.Host, groupID string) {
	if h == nil || !isGroupMember(groupID, h.ID().String()) {
		return
	}
	if !shouldSendGREQ(groupID) {
		logger.Debug().Str("group", groupID).Msg("[GREQ] Rate-limited: skipping duplicate key request")
		return
	}

	privKey := h.Peerstore().PrivKey(h.ID())
	if privKey == nil {
		return
	}

	members, err := corestore.GetGroupMembersV2(groupID)
	if err != nil || len(members) == 0 {
		logger.Warn().Str("group", groupID).Msg("[GREQ] Failed to load members or no members found")
		return
	}

	reqMsg := fmt.Sprintf("GCMD:GREQ:%s", groupID)

	for _, m := range members {
		if m.PeerID == h.ID().String() {
			continue
		}
		targetID, errDec := peer.Decode(m.PeerID)
		if errDec != nil {
			continue
		}
		logger.Info().
			Str("group", groupID).
			Str("target", FormatPeerID(m.PeerID)).
			Msg("[GREQ] Sending direct key request to member")

		go func(t peer.ID) {
			bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = SendMessage(bgCtx, h, privKey, t, reqMsg)
		}(targetID)
	}
}

// decryptGroupMsg handles key ratchet (backward history and forward look-ahead) to decrypt secure group messages.
func decryptGroupMsg(meta corestore.GroupMetadata, gMsg GroupMessage) (string, []byte, error) {
	plaintext, next, _, err := decryptGroupMsgWithSkipped(meta, gMsg)
	return plaintext, next, err
}

// decryptGroupMsgWithSkipped is decryptGroupMsg that also returns the chain
// keys the forward look-ahead stepped over. Those belong to messages that have
// not arrived yet (out-of-order delivery via gossip/mailbox fan-out); they must
// be kept in the key history or those messages can never be decrypted.
func decryptGroupMsgWithSkipped(meta corestore.GroupMetadata, gMsg GroupMessage) (string, []byte, [][]byte, error) {
	if meta.GroupType != "SECURE" {
		return gMsg.Payload, nil, nil, nil
	}

	senderKey, err := corestore.GetGroupSenderKey(meta.GroupID, gMsg.SenderID)
	if err != nil {
		return "", nil, nil, err
	}
	var skipped [][]byte

	decrypted := false
	var plaintext string
	var nextSenderKey []byte

	// 1. Try decrypting using active key
	plaintext, err = corecrypto.DecryptMessage(senderKey, gMsg.Payload)
	if err == nil {
		decrypted = true
		// Compute the next sender key, but persist it only with the message.
		hKDF := hmac.New(sha256.New, senderKey)
		hKDF.Write([]byte("GROUP_RATCHET"))
		nextSenderKey = hKDF.Sum(nil)
	} else {
		// 2. Try backward check: check historical keys
		historyKeys, _ := corestore.GetGroupSenderKeyHistory(meta.GroupID, gMsg.SenderID)
		for _, oldKey := range historyKeys {
			plaintext, err = corecrypto.DecryptMessage(oldKey, gMsg.Payload)
			if err == nil {
				decrypted = true
				logger.Debug().Msgf("[Group %s] Decrypted offline/out-of-order message from %s using historical key", meta.GroupAlias, FormatPeerID(gMsg.SenderID))
				break
			}
		}

		// 3. Try forward check: look-ahead ratcheting
		if !decrypted {
			tempKey := senderKey
			var passed [][]byte
			for step := 1; step <= 10; step++ {
				passed = append(passed, tempKey)
				hKDF := hmac.New(sha256.New, tempKey)
				hKDF.Write([]byte("GROUP_RATCHET"))
				tempKey = hKDF.Sum(nil)

				plaintext, err = corecrypto.DecryptMessage(tempKey, gMsg.Payload)
				if err == nil {
					decrypted = true
					logger.Debug().Msgf("[Group %s] Decrypted message from %s using look-ahead key (+%d steps)", meta.GroupAlias, FormatPeerID(gMsg.SenderID), step)
					// Update active key to new forward key + rotate once for next message
					hKDF2 := hmac.New(sha256.New, tempKey)
					hKDF2.Write([]byte("GROUP_RATCHET"))
					nextSenderKey = hKDF2.Sum(nil)
					// passed[0] is the current active key (already in history);
					// the rest are keys of messages still in flight.
					skipped = passed[1:]
					break
				}
			}
		}
	}

	if !decrypted {
		return "", nil, nil, fmt.Errorf("decryption failed (Key mismatch)")
	}
	return plaintext, nextSenderKey, skipped, nil
}

// decryptAndDispatchGroupMsg handles decryption + callback for a single group message.
// Used by both the live listener and the pending-message flusher.
func verifyGroupMessage(h host.Host, groupID string, gMsg GroupMessage, requireMember bool) error {
	if groupID == "" || gMsg.GroupID != groupID || gMsg.Signature == "" || len(gMsg.Payload) > MaxMessageSize {
		return fmt.Errorf("missing or mismatched group signature fields")
	}
	sender, err := peer.Decode(gMsg.SenderID)
	if err != nil {
		return err
	}
	pub, err := senderPublicKey(h, sender)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(gMsg.Signature)
	if err != nil {
		return err
	}
	signingData := GroupMessageSigningData(groupID, gMsg.Payload, gMsg.SenderID)
	if strings.HasPrefix(gMsg.Payload, "GCMD:") {
		commandID, err := hex.DecodeString(gMsg.CommandID)
		if err != nil || len(commandID) != 16 || strings.ToLower(gMsg.CommandID) != gMsg.CommandID {
			return fmt.Errorf("missing or invalid group command ID")
		}
		if gMsg.CommandTimestamp < time.Now().Add(-7*24*time.Hour).UnixNano() || gMsg.CommandTimestamp > time.Now().Add(time.Minute).UnixNano() {
			return fmt.Errorf("group command timestamp outside accepted window")
		}
		signingData = GroupControlSigningData(groupID, gMsg.Payload, gMsg.SenderID, gMsg.CommandID, gMsg.CommandTimestamp)
	}
	valid, err := pub.Verify(signingData, sig)
	if err != nil || !valid {
		return fmt.Errorf("invalid group message signature")
	}
	if requireMember && !isGroupMember(groupID, gMsg.SenderID) {
		return fmt.Errorf("sender is not a group member")
	}
	return nil
}

func decryptAndDispatchGroupMsg(ctx context.Context, session *GroupSession, groupID string, gMsg GroupMessage) bool {
	return dispatchGroupMessage(ctx, session, groupID, gMsg, "")
}

func dispatchGroupMessage(ctx context.Context, session *GroupSession, groupID string, gMsg GroupMessage, msgHash string) bool {
	var h host.Host
	if session != nil {
		h = session.Host
	}
	if err := verifyGroupMessage(h, groupID, gMsg, true); err != nil {
		return false
	}
	meta, err := corestore.LoadGroupMetadata(groupID)
	if err != nil {
		return false
	}
	lock := getSessionLock("group:" + groupID + ":" + gMsg.SenderID)
	lock.Lock()
	defer lock.Unlock()
	dedup := groupID + ":" + gMsg.Signature
	processedMutex.Lock()
	duplicate := processedMessages[dedup]
	processedMutex.Unlock()
	if duplicate {
		return true
	}
	plaintext, nextSenderKey, skippedKeys, err := decryptGroupMsgWithSkipped(meta, gMsg)
	if err != nil {
		if meta.GroupType == "SECURE" {
			bufferPendingMessage(groupID, gMsg.SenderID, pendingGroupMsg{receivedAt: time.Now(), gMsg: gMsg, ctx: ctx, session: session, groupID: groupID})
			if h != nil {
				go sendGroupKeyRequest(ctx, h, groupID)
			}
		}
		return false
	}
	// Full 256-bit dedup ID: the msg_id TEXT column stores the complete hash,
	// avoiding 52-bit truncation collisions in durable deduplication.
	msgID := fmt.Sprintf("gr-%x", sha256.Sum256([]byte(dedup)))
	if msgHash == "" {
		msgHash = dedup
	}
	inserted, err := corestore.SaveReceivedGroupMessage(gMsg.SenderID, groupID, plaintext, msgID, msgHash, "group", "unread", 0, nextSenderKey, skippedKeys...)
	if err != nil {
		return false
	}
	checkAndMarkProcessed(dedup)
	if !inserted {
		return true
	}
	ts := time.Now().Format("02/01 15:04:05")
	TrackMsgRecv()
	logger.Displayf("[%s] [Group %s] %s: %s\n", ts, meta.GroupAlias, FormatSender(gMsg.SenderID), plaintext)
	if MessageCallback != nil {
		MessageCallback(MessageEvent{Type: "group", MsgID: msgID, Timestamp: ts, Sender: gMsg.SenderID, GroupID: groupID, Content: plaintext})
	}
	return true
}

func listenGroupMessages(ctx context.Context, session *GroupSession, groupID string) {
	for {
		msg, err := session.Sub.Next(ctx)
		if err != nil {
			return
		}
		AddBytesRecv(len(msg.Data)) // Track incoming GossipSub bytes

		// Parse the outer envelope
		var gMsg GroupMessage
		err = json.Unmarshal(msg.Data, &gMsg)
		if err != nil {
			continue
		}

		// Don't process our own messages
		if gMsg.SenderID == session.Host.ID().String() {
			continue
		}

		if err := verifyGroupMessage(session.Host, groupID, gMsg, !strings.HasPrefix(gMsg.Payload, "GCMD:")); err != nil {
			continue
		}

		// Check if it is a control command (GCMD:action:target)
		if strings.HasPrefix(gMsg.Payload, "GCMD:") {
			ProcessGroupControlMessage(ctx, session.Host, groupID, gMsg)
			continue
		}

		meta, errLoad := corestore.LoadGroupMetadata(groupID)
		if errLoad != nil {
			continue
		}

		if meta.GroupType == "SECURE" {
			// Check if we have the sender's key
			_, err := corestore.GetGroupSenderKey(groupID, gMsg.SenderID)
			if err != nil {
				// Key not available yet — buffer the message instead of dropping it
				bufferPendingMessage(groupID, gMsg.SenderID, pendingGroupMsg{
					receivedAt: time.Now(),
					gMsg:       gMsg,
					ctx:        ctx,
					session:    session,
					groupID:    groupID,
				})
				// Actively request the key via GREQ so we don't just wait passively
				go sendGroupKeyRequest(ctx, session.Host, groupID)
				continue
			}
		}

		// We have the key (or it's UNSECURE) — decrypt and dispatch
		decryptAndDispatchGroupMsg(ctx, session, groupID, gMsg)
	}
}

func isDirectlyConnected(h host.Host, target peer.ID) bool {
	conns := h.Network().ConnsToPeer(target)
	if len(conns) == 0 {
		return false
	}
	for _, conn := range conns {
		remoteAddr := conn.RemoteMultiaddr()
		if !strings.Contains(remoteAddr.String(), "/p2p-circuit") {
			return true
		}
	}
	return false
}

// SendGroupMessage publishes a message to the group using E2EE (SECURE) or Plaintext (UNSECURE)
func SendGroupMessage(ctx context.Context, h host.Host, groupID string, message string) error {
	if h == nil {
		return fmt.Errorf("group host unavailable")
	}
	stateLock := getSessionLock("group-state:" + groupID)
	stateLock.Lock()
	defer stateLock.Unlock()
	privKey := h.Peerstore().PrivKey(h.ID())
	if privKey == nil {
		return fmt.Errorf("group signing key unavailable")
	}
	groupsMutex.Lock()
	session, exists := activeGroups[groupID]
	groupsMutex.Unlock()

	if !exists || session == nil || session.Topic == nil {
		return fmt.Errorf("not in group %s. Use /group-join or /group-create first", groupID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	meta, errLoad := corestore.LoadGroupMetadata(groupID)
	if errLoad != nil {
		return errLoad
	}

	logger.Info().
		Str("group", meta.GroupAlias).
		Str("type", meta.GroupType).
		Msg("Sending group message")
	var payload string
	var nextLocalKey []byte
	if meta.GroupType == "SECURE" {
		localKey, err := corestore.GetGroupLocalKey(groupID)
		if err != nil {
			return err
		}

		encrypted, err := corecrypto.EncryptMessage(localKey, message)
		if err != nil {
			return err
		}
		payload = encrypted

		// Rotate local key for our next outgoing message
		hKDF := hmac.New(sha256.New, localKey)
		hKDF.Write([]byte("GROUP_RATCHET"))
		nextLocalKey = hKDF.Sum(nil)
	} else {
		payload = message
	}

	// Sign payload + SenderID
	dataToSign := GroupMessageSigningData(groupID, payload, h.ID().String())
	sigBytes, err := privKey.Sign(dataToSign)
	if err != nil {
		return err
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	gMsg := GroupMessage{
		GroupID:   groupID,
		SenderID:  h.ID().String(),
		Payload:   payload,
		Signature: sigB64,
	}
	msgBytes, err := json.Marshal(gMsg)
	if err != nil {
		return err
	}
	if nextLocalKey != nil {
		if err := corestore.SaveGroupLocalKey(groupID, nextLocalKey); err != nil {
			return err
		}
	}

	// Publish to GossipSub
	err = session.Topic.Publish(ctx, msgBytes)
	if err != nil {
		return err
	}
	AddBytesSent(len(msgBytes)) // Track outgoing GossipSub bytes
	TrackMsgSent()              // Track outgoing group message

	// Fan-out via GRPM for members who are not verified online via a direct connection.
	// Get the list of peers currently active in our GossipSub mesh for this topic.
	// GossipSub delivery is highly reliable to peers directly in our mesh.
	meshPeers := session.Topic.ListPeers()
	meshPeerMap := make(map[peer.ID]bool)
	for _, p := range meshPeers {
		meshPeerMap[p] = true
	}

	logger.Info().
		Int("activeMeshPeers", len(meshPeers)).
		Msg("GossipSub mesh membership evaluated")

	// Fan-out via GRPM only for members who are NOT in our GossipSub mesh (offline or backgrounded).
	members, err := corestore.GetGroupMembersV2(groupID)
	if err == nil {
		for _, m := range members {
			if m.PeerID == h.ID().String() {
				continue
			}
			target, errDec := peer.Decode(m.PeerID)
			if errDec != nil {
				continue
			}

			go func(t peer.ID, memberIDStr string) {
				bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				if meshPeerMap[t] {
					logger.Info().
						Str("peer", FormatPeerID(memberIDStr)).
						Str("group", FormatPeerID(groupID)).
						Msg("[Group Fan-out] Skipping GRPM: peer is active in GossipSub mesh")
					return
				}

				// Send GRPM via direct stream (falls back to mailbox if unreachable).
				// NOTE: SendMessage requires E2EE session (X3DH + Double Ratchet). If no session
				// exists yet (e.g. TUI restarted while member was offline), the first attempt
				// triggers X3DH in background. Retry once after 3s to catch session completion.
				grpmPayload := "GRPM:" + groupID + ":" + string(msgBytes)
				_, errSend := SendMessage(bgCtx, h, privKey, t, grpmPayload)
				if errSend != nil {
					logger.Warn().
						Err(errSend).
						Str("peer", FormatPeerID(memberIDStr)).
						Str("group", FormatPeerID(groupID)).
						Msg("[Group Fan-out] GRPM send failed (no session?), retrying in 3s")
					go func() {
						time.Sleep(3 * time.Second)
						retryCtx, retryCancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer retryCancel()
						if _, errRetry := SendMessage(retryCtx, h, privKey, t, grpmPayload); errRetry != nil {
							logger.Warn().Err(errRetry).Str("peer", FormatPeerID(memberIDStr)).
								Str("group", FormatPeerID(groupID)).Msg("[Group Fan-out] GRPM retry failed")
						} else {
							logger.Info().Str("peer", FormatPeerID(memberIDStr)).
								Str("group", FormatPeerID(groupID)).Msg("[Group Fan-out] GRPM retry succeeded")
						}
					}()
				}
			}(target, m.PeerID)
		}
	}

	return nil
}

// ProcessGroupMessage decodes and displays offline group messages
func ProcessGroupMessage(groupID string, msgBytes []byte, msgHash string) bool {
	var gMsg GroupMessage
	if len(msgBytes) > MaxMessageSize || decodeSingleJSON(msgBytes, &gMsg) != nil {
		return false
	}
	groupsMutex.Lock()
	session := activeGroups[groupID]
	groupsMutex.Unlock()
	if strings.HasPrefix(gMsg.Payload, "GCMD:") {
		if session == nil || verifyGroupMessage(session.Host, groupID, gMsg, false) != nil {
			return false
		}
		return processGroupControlMessage(context.Background(), session.Host, groupID, gMsg)
	}
	return dispatchGroupMessage(context.Background(), session, groupID, gMsg, msgHash)
}

// RestoreGroups restores all active group memberships from database on startup
func RestoreGroups(ctx context.Context, h host.Host, priv crypto.PrivKey) error {
	logger.Info().Msg("[RestoreGroups] Querying distinct group_ids from group_members_v2...")
	rows, err := corestore.DB().Query(`SELECT DISTINCT group_id FROM group_members_v2 WHERE peer_id = ?`, h.ID().String())
	if err != nil {
		logger.Error().Err(err).Msg("[RestoreGroups] Failed to query group_members_v2")
		return err
	}
	logger.Info().Msg("[RestoreGroups] Query successful, parsing rows...")
	defer rows.Close()

	var groupIDs []string
	for rows.Next() {
		var gid string
		if err := rows.Scan(&gid); err == nil {
			groupIDs = append(groupIDs, gid)
		}
	}

	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var restoreErr error
	for _, gid := range groupIDs {
		meta, err := corestore.LoadGroupMetadata(gid)
		if err != nil {
			err = fmt.Errorf("restore group %s metadata: %w", gid, err)
			logger.Error().Err(err).Str("groupID", gid).Msg("Failed to auto-restore group")
			if restoreErr == nil {
				restoreErr = err
			}
			continue
		}
		membersV2, err := corestore.GetGroupMembersV2(gid)
		if err != nil {
			err = fmt.Errorf("restore group %s membership: %w", gid, err)
			logger.Error().Err(err).Str("groupID", gid).Msg("Failed to auto-restore group")
			if restoreErr == nil {
				restoreErr = err
			}
			continue
		}
		var members []string
		for _, m := range membersV2 {
			members = append(members, m.PeerID)
		}
		err = joinGroupProper(ctx, h, priv, meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.Signature, meta.CreatedAt, members, false)
		if err != nil {
			err = fmt.Errorf("restore group %s membership: %w", gid, err)
			logger.Error().Err(err).Str("groupID", gid).Msg("Failed to auto-restore group")
			if restoreErr == nil {
				restoreErr = err
			}
		} else {
			logger.Info().Str("groupID", gid).Msg("Auto-restored group membership on startup")
		}
	}
	// Outbox rows can outlive local membership (EXIT/DISBAND). Resume their
	// encrypted deliveries even when the group itself is no longer restorable.
	pendingGroups, err := corestore.PendingGroupCommandGroups()
	if err != nil {
		return err
	}
	for _, gid := range pendingGroups {
		startGroupOutboxWorker(ctx, h, gid)
		go func(groupID string) {
			if err := drainGroupCommandOutbox(ctx, h, groupID); err != nil {
				logger.Debug().Err(err).Str("group", groupID).Msg("Pending group command delivery will retry")
			}
		}(gid)
	}
	return restoreErr
}

// ProcessGroupControlMessage validates and executes signed commands for group administration
func ProcessGroupControlMessage(ctx context.Context, h host.Host, groupID string, gMsg GroupMessage) {
	_ = processGroupControlMessage(ctx, h, groupID, gMsg)
}

func processGroupControlMessage(ctx context.Context, h host.Host, groupID string, gMsg GroupMessage, localDeliveryPayload ...string) bool {
	if h == nil || verifyGroupMessage(h, groupID, gMsg, false) != nil {
		return false
	}
	parts := strings.SplitN(gMsg.Payload, ":", 3)
	if len(parts) != 3 || parts[0] != "GCMD" {
		return false
	}
	action, target := parts[1], parts[2]
	if action != "DISBAND" {
		if _, err := peer.Decode(target); err != nil {
			return false
		}
	}
	// Serialize authorization, durable changes, and post-commit key sharing.
	lock := getSessionLock("group-state:" + groupID)
	lock.Lock()
	defer lock.Unlock()
	var rotatedKey []byte
	if (action == "REMOVE" || action == "EXIT") && target != h.ID().String() {
		rotatedKey = make([]byte, 32)
		if _, err := rand.Read(rotatedKey); err != nil {
			return false
		}
	}
	applied, err := corestore.ApplyGroupCommand(groupID, gMsg.CommandID, gMsg.SenderID, action, target, h.ID().String(), gMsg.CommandTimestamp, rotatedKey, localDeliveryPayload...)
	if err != nil {
		logger.Warn().Err(err).Str("group", groupID).Str("action", action).Msg("Group command rejected or persistence failed")
		return false
	}
	if !applied {
		return true
	} // Durable duplicate: acknowledge without reapplying.
	emitGroupUpdated(groupID, gMsg.SenderID, action, gMsg.CommandID, gMsg.CommandTimestamp)
	if action == "DISBAND" || ((action == "REMOVE" || action == "EXIT") && target == h.ID().String()) {
		closeGroupSession(groupID)
		return true
	}
	priv := h.Peerstore().PrivKey(h.ID())
	if action == "JOIN" || action == "ADD" || action == "GREQ" {
		if target != h.ID().String() {
			go shareKeyWithMember(ctx, h, priv, groupID, target, nil)
		}
	}
	if action == "REMOVE" || action == "EXIT" {
		members, err := corestore.GetGroupMembersV2(groupID)
		if err != nil {
			return false
		}
		for _, member := range members {
			if member.PeerID != h.ID().String() && member.PeerID != target {
				go shareKeyWithMember(ctx, h, priv, groupID, member.PeerID, nil)
			}
		}
	}
	return true
}

func emitGroupUpdated(groupID, senderID, action, commandID string, timestamp int64) {
	if MessageCallback == nil {
		return
	}
	t := time.Now()
	if timestamp > 0 {
		t = time.Unix(timestamp/1e9, timestamp%1e9)
	}
	MessageCallback(MessageEvent{
		Type: "group_updated", GroupID: groupID, Sender: senderID, Content: action,
		MsgID: commandID, Timestamp: t.Local().Format("02/01 15:04:05"), UnixTime: timestamp / 1e6,
	})
}

// GroupControlSigningData binds replay protection to the destination and command.
func GroupControlSigningData(groupID, payload, senderID, commandID string, timestamp int64) []byte {
	data, _ := json.Marshal(struct {
		Domain, GroupID, Payload, SenderID, CommandID string
		Timestamp                                     int64
	}{
		"meshsage-group-control-v2", groupID, payload, senderID, commandID, timestamp})
	return data
}

var groupCommandClockMu sync.Mutex
var groupCommandClock = make(map[string]int64)

// NewGroupControlMessage creates one unique, signed command for both publication
// and local processing. Retry the same value after a failed durable application.
func NewGroupControlMessage(priv crypto.PrivKey, groupID, senderID, action, target string) (GroupMessage, error) {
	if priv == nil {
		return GroupMessage{}, fmt.Errorf("group signing key unavailable")
	}
	identity, err := peer.IDFromPrivateKey(priv)
	if err != nil || identity.String() != senderID {
		return GroupMessage{}, fmt.Errorf("group signing identity mismatch")
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return GroupMessage{}, err
	}
	latest, err := corestore.LatestGroupCommandTimestamp(groupID, senderID)
	if err != nil {
		return GroupMessage{}, err
	}
	clockKey := groupID + "\x00" + senderID
	groupCommandClockMu.Lock()
	timestamp := time.Now().UnixNano()
	if latest >= timestamp {
		timestamp = latest + 1
	}
	if groupCommandClock[clockKey] >= timestamp {
		timestamp = groupCommandClock[clockKey] + 1
	}
	groupCommandClock[clockKey] = timestamp
	groupCommandClockMu.Unlock()
	msg := GroupMessage{GroupID: groupID, SenderID: senderID, Payload: "GCMD:" + action + ":" + target,
		CommandID: hex.EncodeToString(id), CommandTimestamp: timestamp}
	sig, err := priv.Sign(GroupControlSigningData(groupID, msg.Payload, senderID, msg.CommandID, timestamp))
	if err != nil {
		return GroupMessage{}, err
	}
	msg.Signature = base64.StdEncoding.EncodeToString(sig)
	return msg, nil
}

// SendGroupControlMessage applies a signed group command locally and queues
// encrypted per-member deliveries durably before attempting network delivery.
func SendGroupControlMessage(ctx context.Context, h host.Host, groupID string, action string, target string) error {
	if h == nil {
		return fmt.Errorf("group host unavailable")
	}
	// Keep commands created by concurrent callers in their signed timestamp order.
	sendLock := getSessionLock("group-control-send:" + groupID)
	sendLock.Lock()
	defer sendLock.Unlock()
	groupsMutex.Lock()
	session := activeGroups[groupID]
	groupsMutex.Unlock()
	if session == nil || session.Topic == nil {
		return fmt.Errorf("group session not active locally")
	}
	gMsg, err := NewGroupControlMessage(h.Peerstore().PrivKey(h.ID()), groupID, h.ID().String(), action, target)
	if err != nil {
		return err
	}
	if err := verifyGroupMessage(h, groupID, gMsg, false); err != nil {
		return err
	}
	msgBytes, err := json.Marshal(gMsg)
	if err != nil {
		return err
	}
	if !processGroupControlMessage(ctx, h, groupID, gMsg, "GRPM:"+groupID+":"+string(msgBytes)) {
		return fmt.Errorf("group command local application failed")
	}
	// GossipSub remains the low-latency path. Durable E2E outbox delivery below
	// covers members outside the mesh and retries failures across restarts.
	if err := session.Topic.Publish(ctx, msgBytes); err != nil {
		logger.Warn().Err(err).Str("group", groupID).Msg("Group command GossipSub publish failed; durable outbox will retry")
	}
	startGroupOutboxWorker(ctx, h, groupID)
	_ = drainGroupCommandOutbox(ctx, h, groupID)
	return nil
}

func startGroupOutboxWorker(ctx context.Context, h host.Host, groupID string) {
	if ctx == nil || h == nil || ctx.Err() != nil {
		return
	}
	groupOutboxWorkerMu.Lock()
	if worker := groupOutboxWorkers[groupID]; worker != nil && worker.ctx.Err() == nil {
		groupOutboxWorkerMu.Unlock()
		return
	}
	worker := &groupOutboxWorker{ctx: ctx}
	groupOutboxWorkers[groupID] = worker
	groupOutboxWorkerMu.Unlock()
	go func() {
		defer func() {
			groupOutboxWorkerMu.Lock()
			if groupOutboxWorkers[groupID] == worker {
				delete(groupOutboxWorkers, groupID)
			}
			groupOutboxWorkerMu.Unlock()
		}()
		ticker := time.NewTicker(groupOutboxRetryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := drainGroupCommandOutbox(ctx, h, groupID); err != nil {
					logger.Debug().Err(err).Str("group", groupID).Msg("Group command outbox retry deferred")
				}
			}
		}
	}()
}

func drainGroupCommandOutbox(ctx context.Context, h host.Host, groupID string) error {
	if ctx == nil || h == nil || ctx.Err() != nil {
		return fmt.Errorf("group outbox context unavailable")
	}
	priv := h.Peerstore().PrivKey(h.ID())
	if priv == nil {
		return fmt.Errorf("local identity key unavailable")
	}
	if corestore.DB() == nil {
		return fmt.Errorf("database not initialized")
	}
	rows, err := corestore.DB().Query(`SELECT DISTINCT recipient_id FROM group_command_outbox WHERE group_id = ? ORDER BY recipient_id`, groupID)
	if err != nil {
		return err
	}
	var recipients []string
	for rows.Next() {
		var recipient string
		if err := rows.Scan(&recipient); err != nil {
			rows.Close()
			return err
		}
		recipients = append(recipients, recipient)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return drainGroupCommandRecipients(recipients, func(recipient string) error {
		lock := getSessionLock("group-command-outbox:" + groupID + "\x00" + recipient)
		lock.Lock()
		defer lock.Unlock()
		return drainGroupCommandRecipient(ctx, h, groupID, recipient, func(sendCtx context.Context, target peer.ID, payload string) error {
			_, err := SendMessage(sendCtx, h, priv, target, payload)
			return err
		})
	})
}

func drainGroupCommandRecipients(recipients []string, drain func(string) error) error {
	var firstErr error
	for _, recipient := range recipients {
		if err := drain(recipient); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// drainGroupCommandRecipient preserves command order for one peer while
// allowing a failure for that peer to leave other recipients progressing.
func drainGroupCommandRecipient(ctx context.Context, h host.Host, groupID, recipient string, send func(context.Context, peer.ID, string) error) error {
	pending, err := corestore.PendingGroupCommandDeliveries(groupID, recipient)
	if err != nil {
		return err
	}
	target, err := peer.Decode(recipient)
	if err != nil {
		return err
	}
	for _, delivery := range pending {
		payload := delivery.Payload
		if delivery.Kind == "invite" {
			members, err := corestore.GetGroupMembersV2(groupID)
			if err != nil {
				return err
			}
			stillMember := false
			for _, member := range members {
				if member.PeerID == recipient {
					stillMember = true
					break
				}
			}
			if !stillMember {
				if err := corestore.DeleteGroupCommandDelivery(groupID, recipient, delivery.CommandID, delivery.Kind); err != nil {
					return err
				}
				continue
			}
			payload, err = BuildGroupInvitation(h, groupID, recipient)
			if err != nil {
				return err
			}
		}
		if err := send(ctx, target, payload); err != nil {
			return err
		}
		if err := corestore.DeleteGroupCommandDelivery(groupID, recipient, delivery.CommandID, delivery.Kind); err != nil {
			return err
		}
	}
	return nil
}

func closeGroupSession(groupID string) {
	groupsMutex.Lock()
	defer groupsMutex.Unlock()
	if session := activeGroups[groupID]; session != nil {
		if session.Sub != nil {
			session.Sub.Cancel()
		}
		if session.Topic != nil {
			_ = session.Topic.Close()
		}
		delete(activeGroups, groupID)
	}
}

// CloseAllGroupSessions releases process-local GossipSub state when an
// embedded node is stopped. Durable membership and keys remain available for
// RestoreGroups on the next start.
func CloseAllGroupSessions() {
	groupsMutex.Lock()
	groupIDs := make([]string, 0, len(activeGroups))
	for groupID := range activeGroups {
		groupIDs = append(groupIDs, groupID)
	}
	groupsMutex.Unlock()

	for _, groupID := range groupIDs {
		stateLock := getSessionLock("group-state:" + groupID)
		stateLock.Lock()
		closeGroupSession(groupID)
		stateLock.Unlock()
	}
}

// ExitGroupLocally removes durable state before closing its subscription.
func ExitGroupLocally(groupID string) error {
	stateLock := getSessionLock("group-state:" + groupID)
	stateLock.Lock()
	defer stateLock.Unlock()
	if err := corestore.DeleteGroupMetadata(groupID); err != nil {
		return err
	}
	closeGroupSession(groupID)
	emitGroupUpdated(groupID, "", "EXIT", "", time.Now().UnixNano())
	return nil
}
