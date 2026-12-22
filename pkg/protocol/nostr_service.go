package protocol

// Emergency public backup over Nostr (Tier 3).
//
// When this device cannot reach any Meshsage relay but still has Internet
// access, queued direct messages are also published to a few public Nostr
// relays as NIP-59 style gift wraps addressed to the contact's Nostr routing
// key. Every device with the backup enabled periodically reads gift wraps
// addressed to itself and feeds them into the same verification and
// decryption path as offline-mailbox messages, so duplicates (the outbox
// still drains normally once a relay is reachable) are discarded there.
//
// Public relays only ever see an ephemeral sender key, a random-looking
// recipient key and ciphertext. The inner payload is the normal signed,
// recipient-bound, end-to-end encrypted Meshsage envelope.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gorilla/websocket"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const (
	// nostrEmergencyInterval is how often the worker runs while no Meshsage
	// relay is reachable: publish queued messages and read the inbox.
	nostrEmergencyInterval = 2 * time.Minute
	// nostrHealthyPollInterval is how often the inbox is read while relays
	// are healthy, to pick up messages from contacts that are cut off.
	nostrHealthyPollInterval = 15 * time.Minute
	// nostrInboxLookback covers the NIP-59 created_at randomisation (up to
	// 48h in the past) plus a margin.
	nostrInboxLookback    = 50 * time.Hour
	nostrInboxReadTimeout = 6 * time.Second
	nostrInboxMaxEvents   = 200
	// nostrMaxPublishPerRun bounds work and the public relays' rate budget.
	nostrMaxPublishPerRun = 5
	nostrSeenCap          = 4096
)

// nostrBackupPayload is the plaintext carried inside a gift wrap.
type nostrBackupPayload struct {
	// S is the sender's marshalled libp2p public key (base64), as in the
	// offline mailbox.
	S string `json:"s"`
	// E is the recipient-bound signed mailbox envelope.
	E string `json:"e"`
}

var (
	localNostrMu   sync.RWMutex
	localNostrPriv *secp256k1.PrivateKey
	localNostrPub  string
)

// InitNostrIdentity derives this node's Nostr routing key from its identity.
func InitNostrIdentity(priv crypto.PrivKey) error {
	sk, pub, err := DeriveNostrRoutingKey(priv)
	if err != nil {
		return err
	}
	localNostrMu.Lock()
	localNostrPriv, localNostrPub = sk, pub
	localNostrMu.Unlock()
	return nil
}

// LocalNostrPub returns this node's Nostr routing key ("" before init).
func LocalNostrPub() string {
	localNostrMu.RLock()
	defer localNostrMu.RUnlock()
	return localNostrPub
}

func localNostrKey() *secp256k1.PrivateKey {
	localNostrMu.RLock()
	defer localNostrMu.RUnlock()
	return localNostrPriv
}

type nostrFallbackService struct {
	h      host.Host
	client *NostrFallbackClient
	relays []string
	kick   chan struct{}
	dialer *websocket.Dialer
	nowFn  func() time.Time

	mu        sync.Mutex
	published map[int64]struct{} // outbox row IDs already published
	seen      map[string]struct{}
	seenOrder []string
	lastPoll  time.Time
}

var (
	nostrServiceMu sync.Mutex
	nostrService   *nostrFallbackService
)

// StartNostrFallback starts the emergency backup worker for h. It does
// nothing while the public backup setting is off.
func StartNostrFallback(ctx context.Context, h host.Host, relays []string) {
	svc := newNostrFallbackService(h, relays)
	nostrServiceMu.Lock()
	nostrService = svc
	nostrServiceMu.Unlock()
	go svc.loop(ctx)
}

func newNostrFallbackService(h host.Host, relays []string) *nostrFallbackService {
	client := NewNostrFallbackClient(relays)
	return &nostrFallbackService{
		h:         h,
		client:    client,
		relays:    append([]string(nil), client.relays...),
		kick:      make(chan struct{}, 1),
		dialer:    &websocket.Dialer{HandshakeTimeout: 4 * time.Second},
		nowFn:     time.Now,
		published: make(map[int64]struct{}),
		seen:      make(map[string]struct{}),
	}
}

// KickNostrFallback asks the worker to run now (e.g. a message was queued).
func KickNostrFallback() {
	nostrServiceMu.Lock()
	svc := nostrService
	nostrServiceMu.Unlock()
	if svc == nil {
		return
	}
	select {
	case svc.kick <- struct{}{}:
	default:
	}
}

func (s *nostrFallbackService) loop(ctx context.Context) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.kick:
		}
		s.runOnce(ctx)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(nostrEmergencyInterval)
	}
}

// runOnce publishes queued messages when no Meshsage relay is reachable and
// reads the inbox when due.
func (s *nostrFallbackService) runOnce(ctx context.Context) {
	if !corenet.IsPublicBackupEnabled() || localNostrKey() == nil {
		return
	}
	healthy := corenet.ConnectedInfrastructurePeers(s.h)
	if healthy == 0 {
		s.publishQueued(ctx)
	}
	s.mu.Lock()
	due := healthy == 0 || s.lastPoll.IsZero() || s.nowFn().Sub(s.lastPoll) >= nostrHealthyPollInterval
	s.mu.Unlock()
	if due {
		s.pollInbox(ctx)
	}
}

// publishQueued publishes outbox entries that have not been published yet.
// Rows stay in the outbox: once a relay is reachable they are delivered
// normally and the receiver drops the duplicate.
func (s *nostrFallbackService) publishQueued(ctx context.Context) int {
	if corestore.DB() == nil {
		return 0
	}
	entries, err := corestore.LoadOutboxEntries("")
	if err != nil {
		return 0
	}
	published := 0
	for _, entry := range entries {
		if published >= nostrMaxPublishPerRun || ctx.Err() != nil {
			break
		}
		s.mu.Lock()
		_, done := s.published[entry.ID]
		s.mu.Unlock()
		if done {
			continue
		}
		recipientPub, err := corestore.GetContactNostrPub(entry.PeerID)
		if err != nil || recipientPub == "" {
			continue // contact never shared a Nostr key
		}
		target, err := peer.Decode(entry.PeerID)
		if err != nil {
			continue
		}
		payload, err := buildNostrBackupPayload(s.h, entry.Envelope, target)
		if err != nil {
			logger.Debug().Err(err).Str("peerID", FormatPeerID(entry.PeerID)).Msg("Nostr backup: message not eligible")
			s.markPublished(entry.ID) // too large etc.: never eligible
			continue
		}
		pubCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		n, err := s.client.PublishEmergency(pubCtx, corenet.ConnectedInfrastructurePeers(s.h), recipientPub, NostrPayloadText, payload)
		cancel()
		if err != nil {
			logger.Info().Err(err).Str("peerID", FormatPeerID(entry.PeerID)).Msg("Nostr backup: publish failed, will retry")
			break // likely offline or rate-limited: retry on the next run
		}
		s.markPublished(entry.ID)
		published++
		notifyOutboxDelivered(entry.PeerID, entry.MsgID)
		logger.Info().Int("relays", n).Str("peerID", FormatPeerID(entry.PeerID)).Msg("Nostr backup: queued message published")
	}
	return published
}

func (s *nostrFallbackService) markPublished(id int64) {
	s.mu.Lock()
	s.published[id] = struct{}{}
	s.mu.Unlock()
}

// buildNostrBackupPayload signs the queued envelope for target exactly as the
// offline mailbox does and bundles the sender key with it.
func buildNostrBackupPayload(h host.Host, envelope string, target peer.ID) ([]byte, error) {
	priv := h.Peerstore().PrivKey(h.ID())
	if priv == nil {
		return nil, fmt.Errorf("local identity key unavailable")
	}
	signed, err := WrapEnvelopeForRecipient(priv, envelope, target)
	if err != nil {
		return nil, err
	}
	pubBytes, err := crypto.MarshalPublicKey(priv.GetPublic())
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(nostrBackupPayload{S: base64.StdEncoding.EncodeToString(pubBytes), E: signed})
	if err != nil {
		return nil, err
	}
	if err := ValidateNostrPayload(NostrPayloadText, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// pollInbox reads gift wraps addressed to us from each relay.
func (s *nostrFallbackService) pollInbox(ctx context.Context) int {
	sk := localNostrKey()
	pub := LocalNostrPub()
	if sk == nil || pub == "" {
		return 0
	}
	s.mu.Lock()
	s.lastPoll = s.nowFn()
	s.mu.Unlock()

	since := s.nowFn().Add(-nostrInboxLookback).Unix()
	// Read all relays in parallel; process the events one by one.
	results := make([][]*NostrEvent, len(s.relays))
	var wg sync.WaitGroup
	for i, relayURL := range s.relays {
		wg.Add(1)
		go func() {
			defer wg.Done()
			events, err := s.fetchEvents(ctx, relayURL, pub, since)
			if err != nil {
				logger.Debug().Err(err).Str("relay", relayURL).Msg("Nostr backup: inbox read failed")
			}
			results[i] = events
		}()
	}
	wg.Wait()
	delivered := 0
	for _, events := range results {
		for _, ev := range events {
			if s.markSeen(ev.ID) && handleNostrBackupEvent(ctx, s.h, sk, ev) {
				delivered++
			}
		}
	}
	if delivered > 0 {
		logger.Info().Int("messages", delivered).Msg("Nostr backup: messages received from public relays")
	}
	return delivered
}

// markSeen reports whether id is new, remembering a bounded number of IDs.
func (s *nostrFallbackService) markSeen(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[id]; ok {
		return false
	}
	s.seen[id] = struct{}{}
	s.seenOrder = append(s.seenOrder, id)
	if len(s.seenOrder) > nostrSeenCap {
		delete(s.seen, s.seenOrder[0])
		s.seenOrder = s.seenOrder[1:]
	}
	return true
}

func (s *nostrFallbackService) fetchEvents(ctx context.Context, relayURL, recipientPub string, since int64) ([]*NostrEvent, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	conn, _, err := s.dialer.DialContext(dialCtx, relayURL, nil)
	cancel()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	subBytes := make([]byte, 8)
	_, _ = rand.Read(subBytes)
	subID := hex.EncodeToString(subBytes)
	filter := map[string]any{
		"kinds": []int{NostrKindGiftWrap},
		"#p":    []string{recipientPub},
		"since": since,
		"limit": nostrInboxMaxEvents,
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := conn.WriteJSON([]any{"REQ", subID, filter}); err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = conn.WriteJSON([]any{"CLOSE", subID})
	}()

	deadline := time.Now().Add(nostrInboxReadTimeout)
	var events []*NostrEvent
	authed := false
	var challenge string
	for len(events) < nostrInboxMaxEvents {
		_ = conn.SetReadDeadline(deadline)
		var msg []json.RawMessage
		if err := conn.ReadJSON(&msg); err != nil {
			if len(events) > 0 {
				return events, nil
			}
			return nil, err
		}
		if len(msg) < 2 {
			continue
		}
		var kind, arg string
		_ = json.Unmarshal(msg[0], &kind)
		_ = json.Unmarshal(msg[1], &arg)
		switch kind {
		case "AUTH":
			// NIP-42: relays commonly serve gift wraps only to the
			// authenticated recipient. Answer once per connection.
			challenge = arg
			if !authed && challenge != "" {
				if err := s.authenticate(conn, relayURL, challenge); err != nil {
					return events, err
				}
				authed = true
			}
		case "OK":
			// Answer to our AUTH: re-issue the subscription if it was refused.
		case "EVENT":
			if arg != subID || len(msg) < 3 {
				continue
			}
			var ev NostrEvent
			if json.Unmarshal(msg[2], &ev) == nil && ev.Kind == NostrKindGiftWrap {
				events = append(events, &ev)
			}
		case "EOSE":
			if arg == subID {
				return events, nil
			}
		case "CLOSED":
			if arg != subID {
				continue
			}
			var reason string
			if len(msg) > 2 {
				_ = json.Unmarshal(msg[2], &reason)
			}
			if strings.HasPrefix(reason, "auth-required") && authed {
				// Retry once now that we are authenticated.
				subBytes := make([]byte, 8)
				_, _ = rand.Read(subBytes)
				subID = hex.EncodeToString(subBytes)
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if err := conn.WriteJSON([]any{"REQ", subID, filter}); err != nil {
					return events, err
				}
				authed = false // do not loop forever
				challenge = "retried"
				continue
			}
			return events, fmt.Errorf("relay closed subscription: %s", reason)
		}
	}
	return events, nil
}

// authenticate answers a NIP-42 challenge with our Nostr routing key.
func (s *nostrFallbackService) authenticate(conn *websocket.Conn, relayURL, challenge string) error {
	sk := localNostrKey()
	if sk == nil {
		return fmt.Errorf("no Nostr identity")
	}
	ev := &NostrEvent{
		PubKey:    LocalNostrPub(),
		CreatedAt: s.nowFn().Unix(),
		Kind:      22242,
		Tags:      [][]string{{"relay", relayURL}, {"challenge", challenge}},
	}
	ev.ID = ComputeNostrEventID(ev)
	if err := SignNostrEvent(ev, sk); err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	return conn.WriteJSON([]any{"AUTH", ev})
}

// handleNostrBackupEvent processes a verified backup envelope through the
// offline-mailbox path.
func handleNostrBackupEvent(ctx context.Context, h host.Host, sk *secp256k1.PrivateKey, ev *NostrEvent) bool {
	senderID, envelope, err := openNostrBackupEvent(h, sk, ev)
	if err != nil {
		return false
	}
	return ProcessSecureEnvelope(ctx, h, senderID, envelope, "")
}

// openNostrBackupEvent unwraps a gift wrap and returns the sender and the
// signed envelope. Only envelopes signed by the sender and bound to this node
// are accepted.
func openNostrBackupEvent(h host.Host, sk *secp256k1.PrivateKey, ev *NostrEvent) (peer.ID, string, error) {
	plaintext, err := UnwrapNostrGiftWrap(sk, ev)
	if err != nil {
		return "", "", err // not for us, forged, or undecryptable
	}
	var p nostrBackupPayload
	if err := json.Unmarshal(plaintext, &p); err != nil || p.S == "" || p.E == "" {
		return "", "", fmt.Errorf("malformed backup payload")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(p.S)
	if err != nil {
		return "", "", err
	}
	senderPub, err := crypto.UnmarshalPublicKey(pubBytes)
	if err != nil {
		return "", "", err
	}
	senderID, err := peer.IDFromPublicKey(senderPub)
	if err != nil {
		return "", "", err
	}
	if senderID == h.ID() {
		return "", "", fmt.Errorf("own message")
	}
	if _, bound, err := VerifySignedEnvelopeFor(p.E, senderPub, h.ID()); err != nil || !bound {
		logger.Warn().Err(err).Str("sender", FormatPeerID(senderID.String())).Msg("Nostr backup: rejected envelope without valid recipient-bound signature")
		return "", "", fmt.Errorf("envelope not signed for this node")
	}
	h.Peerstore().AddPubKey(senderID, senderPub)
	return senderID, p.E, nil
}
