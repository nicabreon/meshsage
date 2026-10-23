package main

import (
	"crypto/rand"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestProfileKeyUnavailableForFreshCID(t *testing.T) {
	tests := []struct {
		name        string
		previousCID string
		previousKey string
		currentCID  string
		currentKey  string
		want        bool
	}{
		{name: "same version with cached key", previousCID: "cid-a", previousKey: "key-a", currentCID: "cid-a", currentKey: "key-a", want: false},
		{name: "fresh CID still has old key", previousCID: "cid-a", previousKey: "key-a", currentCID: "cid-b", currentKey: "key-a", want: true},
		{name: "fresh CID already has rotated key", previousCID: "cid-a", previousKey: "key-a", currentCID: "cid-b", currentKey: "key-b", want: false},
		{name: "key missing", previousCID: "cid-a", previousKey: "", currentCID: "cid-a", currentKey: "", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := profileKeyUnavailableForFreshCID(tt.previousCID, tt.previousKey, tt.currentCID, tt.currentKey); got != tt.want {
				t.Fatalf("profileKeyUnavailableForFreshCID() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestProfileRefreshWarmupRequiresExistingSessionAndValidIdentity(t *testing.T) {
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := profileRefreshWarmupTarget(id.String(), false, priv); ok {
		t.Fatal("refresh warmup allowed without an existing authenticated session")
	}
	if _, ok := profileRefreshWarmupTarget(id.String(), true, nil); ok {
		t.Fatal("refresh warmup allowed without the local private key")
	}
	if _, ok := profileRefreshWarmupTarget("not-a-peer-id", true, priv); ok {
		t.Fatal("refresh warmup accepted an invalid peer identity")
	}
	if got, ok := profileRefreshWarmupTarget(id.String(), true, priv); !ok || got != id {
		t.Fatalf("existing-session refresh target rejected: got=%q ok=%t", got, ok)
	}
}
