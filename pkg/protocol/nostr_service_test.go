package protocol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/libp2p/go-libp2p/core/host"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

// fakeNostrRelay is a minimal NIP-01 relay: it stores EVENTs and answers REQs
// filtered by kind and #p.
type fakeNostrRelay struct {
	srv    *httptest.Server
	mu     sync.Mutex
	events []NostrEvent
	reqs   int
	// requireAuth makes the relay behave like nos.lol: an AUTH challenge on
	// connect and gift wraps served only to the authenticated recipient.
	requireAuth bool
}

func newFakeNostrRelay(t *testing.T) *fakeNostrRelay {
	r := &fakeNostrRelay{}
	up := websocket.Upgrader{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := up.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		authedAs := ""
		if r.requireAuth {
			_ = conn.WriteJSON([]any{"AUTH", "challenge-1"})
		}
		for {
			var msg []json.RawMessage
			if conn.ReadJSON(&msg) != nil || len(msg) < 2 {
				return
			}
			var kind string
			_ = json.Unmarshal(msg[0], &kind)
			switch kind {
			case "EVENT":
				var ev NostrEvent
				_ = json.Unmarshal(msg[1], &ev)
				ok := VerifyNostrEvent(&ev)
				if ok {
					r.mu.Lock()
					r.events = append(r.events, ev)
					r.mu.Unlock()
				}
				_ = conn.WriteJSON([]any{"OK", ev.ID, ok, ""})
			case "AUTH":
				var ev NostrEvent
				_ = json.Unmarshal(msg[1], &ev)
				ok := VerifyNostrEvent(&ev) && ev.Kind == 22242
				if ok {
					authedAs = ev.PubKey
				}
				_ = conn.WriteJSON([]any{"OK", ev.ID, ok, ""})
			case "REQ":
				var sub string
				_ = json.Unmarshal(msg[1], &sub)
				var f struct {
					Kinds []int    `json:"kinds"`
					P     []string `json:"#p"`
					Since int64    `json:"since"`
				}
				if len(msg) > 2 {
					_ = json.Unmarshal(msg[2], &f)
				}
				if r.requireAuth && (len(f.P) != 1 || authedAs != f.P[0]) {
					_ = conn.WriteJSON([]any{"CLOSED", sub, "auth-required: gift wraps are served to their recipient"})
					continue
				}
				r.mu.Lock()
				r.reqs++
				matches := []NostrEvent{}
				for _, ev := range r.events {
					for _, tag := range ev.Tags {
						if len(tag) == 2 && tag[0] == "p" && len(f.P) == 1 && tag[1] == f.P[0] && ev.CreatedAt >= f.Since {
							matches = append(matches, ev)
						}
					}
				}
				r.mu.Unlock()
				for _, ev := range matches {
					_ = conn.WriteJSON([]any{"EVENT", sub, ev})
				}
				_ = conn.WriteJSON([]any{"EOSE", sub})
			case "CLOSE":
			}
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeNostrRelay) url() string { return "ws" + strings.TrimPrefix(r.srv.URL, "http") }

func (r *fakeNostrRelay) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func newTestNostrService(h host.Host, relay *fakeNostrRelay) *nostrFallbackService {
	svc := newNostrFallbackService(h, []string{relay.url()})
	svc.client.nip11Fn = nil // the fake relay has no NIP-11 document
	return svc
}

func useNostrIdentity(t *testing.T, h host.Host) {
	t.Helper()
	require.NoError(t, InitNostrIdentity(h.Peerstore().PrivKey(h.ID())))
	t.Cleanup(func() {
		localNostrMu.Lock()
		localNostrPriv, localNostrPub = nil, ""
		localNostrMu.Unlock()
	})
}

func enableBackup(t *testing.T, on bool) {
	prev := corenet.IsPublicBackupEnabled()
	corenet.SetPublicBackupEnabled(on)
	t.Cleanup(func() { corenet.SetPublicBackupEnabled(prev) })
}

// A message queued while no Meshsage relay is reachable is published to the
// public relay once, reported as sent, and the recipient can open it.
func TestNostrBackupDeliversQueuedMessage(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	enableBackup(t, true)
	relay := newFakeNostrRelay(t)

	_, bobNostrPub, err := DeriveNostrRoutingKey(bob.Peerstore().PrivKey(bob.ID()))
	require.NoError(t, err)
	require.NoError(t, corestore.SaveContactNostrPub(bob.ID().String(), bobNostrPub))

	err = transmitEnvelopeWithOptions(context.Background(), alice, bob.ID(), "DR:hello-via-nostr", "m1", true)
	require.ErrorIs(t, err, ErrMessageQueued)

	var statusMu sync.Mutex
	var statuses []StatusEvent
	prevCB := StatusCallback
	StatusCallback = func(ev StatusEvent) { statusMu.Lock(); statuses = append(statuses, ev); statusMu.Unlock() }
	t.Cleanup(func() { StatusCallback = prevCB })

	useNostrIdentity(t, alice)
	sender := newTestNostrService(alice, relay)
	require.Equal(t, 1, sender.publishQueued(context.Background()))
	require.Equal(t, 1, relay.count())
	require.Zero(t, sender.publishQueued(context.Background()), "a message is published only once")
	require.Equal(t, 1, relay.count())
	require.Equal(t, []StatusEvent{{RefID: "m1", Status: StatusSent, Sender: bob.ID().String()}}, statuses)
	left, err := corestore.LoadOutboxEntries(bob.ID().String())
	require.NoError(t, err)
	require.Len(t, left, 1, "the outbox copy stays for normal delivery later")

	// Bob reads his inbox and opens the envelope.
	bobSK, bobPub, err := DeriveNostrRoutingKey(bob.Peerstore().PrivKey(bob.ID()))
	require.NoError(t, err)
	receiver := newTestNostrService(bob, relay)
	events, err := receiver.fetchEvents(context.Background(), relay.url(), bobPub, time.Now().Add(-nostrInboxLookback).Unix())
	require.NoError(t, err)
	require.Len(t, events, 1)
	senderID, envelope, err := openNostrBackupEvent(bob, bobSK, events[0])
	require.NoError(t, err)
	require.Equal(t, alice.ID(), senderID)
	inner, err := VerifySignedEnvelope(envelope, alice.Peerstore().PubKey(alice.ID()))
	require.NoError(t, err)
	require.Equal(t, "DR:hello-via-nostr", inner)

	// Nobody else can open it.
	_, carol, _ := setupOutboxPair(t)
	carolSK, _, err := DeriveNostrRoutingKey(carol.Peerstore().PrivKey(carol.ID()))
	require.NoError(t, err)
	_, _, err = openNostrBackupEvent(carol, carolSK, events[0])
	require.Error(t, err)
}

// An envelope signed for another recipient, or carrying a sender key that did
// not sign it, is rejected even when the gift wrap is addressed to us.
func TestNostrBackupRejectsMisboundOrForgedEnvelopes(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	_, carol, mallory := setupOutboxPair(t)
	bobSK, bobPub, err := DeriveNostrRoutingKey(bob.Peerstore().PrivKey(bob.ID()))
	require.NoError(t, err)

	wrap := func(p nostrBackupPayload) *NostrEvent {
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		ev, err := WrapNostrGiftWrap(bobPub, NostrPayloadText, raw, 0, time.Now())
		require.NoError(t, err)
		return ev
	}

	// Signed by alice for carol, sent to bob.
	forCarol, err := buildNostrBackupPayload(alice, "DR:x", carol.ID())
	require.NoError(t, err)
	var p nostrBackupPayload
	require.NoError(t, json.Unmarshal(forCarol, &p))
	_, _, err = openNostrBackupEvent(bob, bobSK, wrap(p))
	require.Error(t, err)

	// Signed by alice for bob, but claiming mallory as sender.
	forBob, err := buildNostrBackupPayload(alice, "DR:x", bob.ID())
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(forBob, &p))
	malloryPayload, err := buildNostrBackupPayload(mallory, "DR:y", bob.ID())
	require.NoError(t, err)
	var mp nostrBackupPayload
	require.NoError(t, json.Unmarshal(malloryPayload, &mp))
	p.S = mp.S
	_, _, err = openNostrBackupEvent(bob, bobSK, wrap(p))
	require.Error(t, err)
}

// With the setting off, nothing is sent to or read from public relays.
func TestNostrBackupDisabledContactsNoRelay(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	enableBackup(t, false)
	relay := newFakeNostrRelay(t)
	_, bobNostrPub, err := DeriveNostrRoutingKey(bob.Peerstore().PrivKey(bob.ID()))
	require.NoError(t, err)
	require.NoError(t, corestore.SaveContactNostrPub(bob.ID().String(), bobNostrPub))
	err = transmitEnvelopeWithOptions(context.Background(), alice, bob.ID(), "DR:private", "m2", true)
	require.ErrorIs(t, err, ErrMessageQueued)

	useNostrIdentity(t, alice)
	svc := newTestNostrService(alice, relay)
	svc.runOnce(context.Background())
	relay.mu.Lock()
	defer relay.mu.Unlock()
	require.Zero(t, len(relay.events))
	require.Zero(t, relay.reqs)
}

// Contacts learn each other's Nostr key from the E2EE profile update.
func TestProfileUpdateSharesNostrKey(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	useNostrIdentity(t, alice)

	env, err := newProfileUpdateEnvelope("pku-1", time.Now().UnixNano(), "Alice", "", "")
	require.NoError(t, err)
	require.Contains(t, env.Content, LocalNostrPub())

	require.True(t, handleIncomingPayload(context.Background(), bob, alice.ID(), env, ""))
	got, err := corestore.GetContactNostrPub(alice.ID().String())
	require.NoError(t, err)
	require.Equal(t, LocalNostrPub(), got)
}

// Relays that open with an AUTH challenge and serve gift wraps only to the
// authenticated recipient (nos.lol, offchain.pub, nostr.mom) must work for
// both publishing and reading.
func TestNostrBackupWorksWithAuthRequiredRelay(t *testing.T) {
	_, alice, bob := setupOutboxPair(t)
	enableBackup(t, true)
	relay := newFakeNostrRelay(t)
	relay.requireAuth = true

	_, bobNostrPub, err := DeriveNostrRoutingKey(bob.Peerstore().PrivKey(bob.ID()))
	require.NoError(t, err)
	require.NoError(t, corestore.SaveContactNostrPub(bob.ID().String(), bobNostrPub))
	err = transmitEnvelopeWithOptions(context.Background(), alice, bob.ID(), "DR:auth", "m3", true)
	require.ErrorIs(t, err, ErrMessageQueued)

	useNostrIdentity(t, alice)
	require.Equal(t, 1, newTestNostrService(alice, relay).publishQueued(context.Background()))
	require.Equal(t, 1, relay.count())

	useNostrIdentity(t, bob)
	events, err := newTestNostrService(bob, relay).fetchEvents(context.Background(), relay.url(), bobNostrPub, time.Now().Add(-nostrInboxLookback).Unix())
	require.NoError(t, err)
	require.Len(t, events, 1)
	senderID, _, err := openNostrBackupEvent(bob, localNostrKey(), events[0])
	require.NoError(t, err)
	require.Equal(t, alice.ID(), senderID)
}
