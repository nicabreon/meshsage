package protocol

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gorilla/websocket"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	"github.com/stretchr/testify/require"
)

func TestBIP340SchnorrOfficialVector0(t *testing.T) {
	// Official BIP-340 test vector #0
	skHex := "0000000000000000000000000000000000000000000000000000000000000003"
	pkHex := "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
	auxHex := "0000000000000000000000000000000000000000000000000000000000000000"
	msgHex := "0000000000000000000000000000000000000000000000000000000000000000"
	wantSigHex := "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"

	skBytes, err := hex.DecodeString(skHex)
	require.NoError(t, err)
	pkBytes, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	auxBytes, err := hex.DecodeString(auxHex)
	require.NoError(t, err)
	msgBytes, err := hex.DecodeString(msgHex)
	require.NoError(t, err)

	priv := secp256k1.PrivKeyFromBytes(skBytes)
	sig, err := bip340Sign(priv, msgBytes, auxBytes)
	require.NoError(t, err)
	require.Equal(t, strings.ToLower(wantSigHex), hex.EncodeToString(sig))
	require.True(t, bip340Verify(pkBytes, msgBytes, sig))

	// Mutating signature must fail verification.
	sig[0] ^= 0x01
	require.False(t, bip340Verify(pkBytes, msgBytes, sig))
}

func TestNostrGiftWrapNIP59NIP40NIP13AndGuardrails(t *testing.T) {
	idPriv, _, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	recipPriv, recipPubHex, err := DeriveNostrRoutingKey(idPriv)
	require.NoError(t, err)

	now := time.Now().UTC()
	payload := []byte("DR:encrypted-emergency-text")

	ev, err := WrapNostrGiftWrap(recipPubHex, NostrPayloadText, payload, 8, now)
	require.NoError(t, err)
	require.Equal(t, NostrKindGiftWrap, ev.Kind)
	require.NotEqual(t, recipPubHex, ev.PubKey, "ephemeral throwaway key must hide sender")
	require.True(t, VerifyNostrEvent(ev))
	require.GreaterOrEqual(t, CountLeadingZeroBits(ev.ID), 8, "NIP-13 PoW target must be satisfied")

	// Verify NIP-40 expiration tag is present.
	hasExpiration := false
	for _, tag := range ev.Tags {
		if len(tag) >= 2 && tag[0] == "expiration" {
			hasExpiration = true
		}
	}
	require.True(t, hasExpiration, "NIP-40 expiration tag is mandatory")

	plain, err := UnwrapNostrGiftWrap(recipPriv, ev)
	require.NoError(t, err)
	require.Equal(t, payload, plain)

	// Hard 8 KB size ceiling & media ban.
	_, err = WrapNostrGiftWrap(recipPubHex, NostrPayloadText, make([]byte, MaxNostrEmergencyEnvelopeBytes+1), 0, now)
	require.ErrorIs(t, err, ErrNostrEnvelopeTooLarge)
	_, err = WrapNostrGiftWrap(recipPubHex, NostrPayloadMedia, []byte("jpeg-bytes"), 0, now)
	require.ErrorIs(t, err, ErrNostrMediaDisallowed)
}

func TestNostrFallbackClientComplianceAndLiveLoopbackRelay(t *testing.T) {
	idPriv, _, err := corecrypto.GenerateKeyPair()
	require.NoError(t, err)
	recipPriv, recipPubHex, err := DeriveNostrRoutingKey(idPriv)
	require.NoError(t, err)

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	var acceptedCount atomic.Int32
	receivedEvents := make(chan NostrEvent, 8)

	// Mock compliant free relay
	freeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			w.Header().Set("Content-Type", "application/nostr+json")
			_, _ = w.Write([]byte(`{"name":"free-test","limitation":{"max_message_length":65536,"min_pow_difficulty":4,"auth_required":false,"payment_required":false}}`))
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var msg []json.RawMessage
		if err := conn.ReadJSON(&msg); err != nil || len(msg) < 2 {
			return
		}
		var ev NostrEvent
		if err := json.Unmarshal(msg[1], &ev); err != nil {
			return
		}
		if VerifyNostrEvent(&ev) && CountLeadingZeroBits(ev.ID) >= 4 {
			acceptedCount.Add(1)
			select {
			case receivedEvents <- ev:
			default:
			}
			_ = conn.WriteJSON([]any{"OK", ev.ID, true, ""})
		} else {
			_ = conn.WriteJSON([]any{"OK", ev.ID, false, "invalid"})
		}
	}))
	t.Cleanup(freeServer.Close)

	// Mock paid relay that MUST be skipped per NIP-11
	var paidDialed atomic.Int32
	paidServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			w.Header().Set("Content-Type", "application/nostr+json")
			_, _ = w.Write([]byte(`{"name":"paid-test","limitation":{"payment_required":true}}`))
			return
		}
		paidDialed.Add(1)
		http.Error(w, "payment required", http.StatusPaymentRequired)
	}))
	t.Cleanup(paidServer.Close)

	freeWS := "ws" + strings.TrimPrefix(freeServer.URL, "http")
	paidWS := "ws" + strings.TrimPrefix(paidServer.URL, "http")

	client := NewNostrFallbackClient([]string{paidWS, freeWS, freeWS, freeWS, freeWS})

	// 1. Emergency-only gate: must refuse when Meshsage relays are healthy.
	_, err = client.PublishEmergency(context.Background(), 1, recipPubHex, NostrPayloadText, []byte("DR:hello"))
	require.ErrorIs(t, err, ErrNostrNotEmergency)

	// 2. Emergency publish (0 Meshsage relays): skips paid relay, enforces fan-out <= 3, satisfies NIP-13 PoW.
	n, err := client.PublishEmergency(context.Background(), 0, recipPubHex, NostrPayloadText, []byte("DR:urgent-offline"))
	require.NoError(t, err)
	require.LessOrEqual(t, n, MaxNostrFanout)
	require.EqualValues(t, 3, n)
	require.Zero(t, paidDialed.Load(), "paid relay must be skipped via NIP-11")

	gotEv := <-receivedEvents
	plain, err := UnwrapNostrGiftWrap(recipPriv, &gotEv)
	require.NoError(t, err)
	require.Equal(t, []byte("DR:urgent-offline"), plain)

	// 3. Rate limit compliance: >10 events/minute must be blocked locally.
	for i := 1; i < NostrMaxEventsPerMinute; i++ {
		_, err := client.PublishEmergency(context.Background(), 0, recipPubHex, NostrPayloadSignaling, []byte(`{"sdp":"offer"}`))
		require.NoError(t, err)
	}
	_, err = client.PublishEmergency(context.Background(), 0, recipPubHex, NostrPayloadSignaling, []byte(`{"sdp":"overflow"}`))
	require.ErrorIs(t, err, ErrNostrRateLimited)
}

func TestNostrFallbackBlockedWhenPublicBackupDisabled(t *testing.T) {
	prev := corenet.IsPublicBackupEnabled()
	corenet.SetPublicBackupEnabled(false)
	t.Cleanup(func() { corenet.SetPublicBackupEnabled(prev) })

	var touched atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		touched.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	recipPriv, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	recipPubHex := hex.EncodeToString(recipPriv.PubKey().SerializeCompressed()[1:])

	client := NewNostrFallbackClient([]string{"ws" + strings.TrimPrefix(srv.URL, "http")})
	n, err := client.PublishEmergency(context.Background(), 0, recipPubHex, NostrPayloadText, []byte("DR:secret"))
	require.Zero(t, n)
	require.ErrorIs(t, err, corenet.ErrPublicBackupDisabled)
	require.Zero(t, touched.Load(), "zero HTTP/WS traffic allowed when public backup is disabled")
}

func TestNostrGiftWrapUsesUniqueEphemeralKeyAndJitteredTimestamp(t *testing.T) {
	recipPriv, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	recipPubHex := hex.EncodeToString(recipPriv.PubKey().SerializeCompressed()[1:])

	now := time.Now().UTC()
	ev1, err := WrapNostrGiftWrap(recipPubHex, NostrPayloadText, []byte("msg-1"), 0, now)
	require.NoError(t, err)
	ev2, err := WrapNostrGiftWrap(recipPubHex, NostrPayloadText, []byte("msg-2"), 0, now)
	require.NoError(t, err)

	require.NotEqual(t, ev1.PubKey, ev2.PubKey, "every NIP-59 gift wrap must use a fresh ephemeral sender pubkey")
	require.LessOrEqual(t, ev1.CreatedAt, now.Unix())
	require.GreaterOrEqual(t, ev1.CreatedAt, now.Add(-48*time.Hour).Unix()-1)
	require.LessOrEqual(t, ev2.CreatedAt, now.Unix())
	require.GreaterOrEqual(t, ev2.CreatedAt, now.Add(-48*time.Hour).Unix()-1)
}
