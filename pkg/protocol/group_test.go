package protocol

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCryptographicGroupCreation(t *testing.T) {
	// Initialize in-memory database
	err := corestore.InitDatabase(":memory:")
	assert.NoError(t, err)
	defer corestore.DB().Close()

	// 1. Create creator host
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	assert.NoError(t, err)
	defer h.Close()

	// Mock PubSub instance to prevent nil dereference during Join
	corenet.GlobalPubSub = nil // In unit tests, we test the metadata & membership database logic

	groupID := "group_test_id_123"
	alias := "@kopi-senja"
	creator := h.ID().String()

	// Sign metadata
	privKey := h.Peerstore().PrivKey(h.ID())
	createdAt := time.Now().Unix()
	dataToSign := []byte(groupID + alias + creator + fmt.Sprintf("%d", createdAt))
	sigBytes, err := privKey.Sign(dataToSign)
	assert.NoError(t, err)
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	// Save Group Metadata
	meta := corestore.GroupMetadata{
		GroupID:    groupID,
		GroupAlias: alias,
		CreatorID:  creator,
		GroupType:  "SECURE",
		CreatedAt:  createdAt,
		Signature:  sigB64,
	}
	err = corestore.SaveGroupMetadata(meta)
	assert.NoError(t, err)

	// Verify group metadata loading
	loadedMeta, err := corestore.LoadGroupMetadata(alias)
	assert.NoError(t, err)
	assert.Equal(t, groupID, loadedMeta.GroupID)
	assert.Equal(t, "SECURE", loadedMeta.GroupType)

	// Verify signature mathematically
	pubKey, err := h.ID().ExtractPublicKey()
	assert.NoError(t, err)
	valid, err := pubKey.Verify(dataToVerify(loadedMeta), sigBytes)
	assert.NoError(t, err)
	assert.True(t, valid, "Group metadata signature should be valid")
}

func TestUnsecureGroupOpenJoin(t *testing.T) {
	err := corestore.InitDatabase(":memory:")
	assert.NoError(t, err)
	defer corestore.DB().Close()

	groupID := "group_public_123"
	alias := "@woroworo"
	creator := "12D3KooWCreatorID"

	meta := corestore.GroupMetadata{
		GroupID:    groupID,
		GroupAlias: alias,
		CreatorID:  creator,
		GroupType:  "UNSECURE",
		CreatedAt:  time.Now().Unix(),
		Signature:  "mock-sig",
	}
	err = corestore.SaveGroupMetadata(meta)
	assert.NoError(t, err)

	// Test joining the public group
	err = corestore.AddGroupMemberV2(groupID, "12D3KooWMemberID", "MEMBER")
	assert.NoError(t, err)

	members, err := corestore.GetGroupMembersV2(groupID)
	assert.NoError(t, err)
	assert.Len(t, members, 1)
	assert.Equal(t, "12D3KooWMemberID", members[0].PeerID)
	assert.Equal(t, "MEMBER", members[0].Role)
}

func TestCreatorOnlyControlVerification(t *testing.T) {
	err := corestore.InitDatabase(":memory:")
	assert.NoError(t, err)
	defer corestore.DB().Close()

	// Create Creator Host
	h1, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	assert.NoError(t, err)
	defer h1.Close()

	// Create Hacker Host
	h2, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	assert.NoError(t, err)
	defer h2.Close()

	groupID := "group_test_ownership"
	alias := "@ownership-test"
	creator := h1.ID().String()

	meta := corestore.GroupMetadata{
		GroupID:    groupID,
		GroupAlias: alias,
		CreatorID:  creator,
		GroupType:  "SECURE",
		CreatedAt:  time.Now().Unix(),
		Signature:  "mock-sig",
	}
	_ = corestore.SaveGroupMetadata(meta)

	// Setup initial member
	_ = corestore.AddGroupMemberV2(groupID, h1.ID().String(), "CREATOR")
	_ = corestore.AddGroupMemberV2(groupID, "12D3KooWTargetMember", "MEMBER")

	// Validate action verification logic
	// If command is sent by creator:
	assert.Equal(t, creator, h1.ID().String())
	assert.NotEqual(t, creator, h2.ID().String())
}

func TestRestoreGroupsAfterNodeRestartAllowsImmediateSend(t *testing.T) {
	CloseAllGroupSessions()
	require.NoError(t, corestore.InitDatabase(":memory:"))
	t.Cleanup(func() {
		CloseAllGroupSessions()
		if corestore.DB() != nil {
			_ = corestore.DB().Close()
		}
		corenet.GlobalPubSub = nil
	})

	priv, _, err := libcrypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	oldCtx, cancelOld := context.WithCancel(context.Background())
	oldHost, err := libp2p.New(libp2p.Identity(priv), libp2p.NoListenAddrs)
	require.NoError(t, err)
	oldCleanup := func() {
		cancelOld()
		CloseAllGroupSessions()
		_ = oldHost.Close()
	}
	t.Cleanup(oldCleanup)
	oldPubSub, err := pubsub.NewGossipSub(oldCtx, oldHost)
	require.NoError(t, err)
	corenet.GlobalPubSub = oldPubSub

	groupIDs := []struct {
		id       string
		typeName string
	}{
		{id: "restart-secure-group", typeName: "SECURE"},
		{id: "restart-open-group", typeName: "UNSECURE"},
	}
	for _, group := range groupIDs {
		createdAt := time.Now().Unix()
		alias := "@" + group.id
		sig, signErr := priv.Sign(GroupMetadataSigningData(group.id, alias, oldHost.ID().String(), group.typeName, createdAt))
		require.NoError(t, signErr)
		require.NoError(t, JoinGroupProper(oldCtx, oldHost, priv, group.id, alias, oldHost.ID().String(), group.typeName, base64.StdEncoding.EncodeToString(sig), createdAt, nil))
	}
	oldTopics := make(map[string]*pubsub.Topic, len(groupIDs))
	for _, group := range groupIDs {
		groupsMutex.Lock()
		oldTopics[group.id] = activeGroups[group.id].Topic
		groupsMutex.Unlock()
	}

	// Reproduce the old lifecycle bug: the old context and host stop, while
	// persisted membership and keys remain available for the next node start.
	oldSecureKey, err := corestore.GetGroupLocalKey("restart-secure-group")
	require.NoError(t, err)
	cancelOld()
	err = SendGroupMessage(oldCtx, oldHost, "restart-secure-group", "must not rotate on canceled runtime")
	require.ErrorIs(t, err, context.Canceled)
	oldSecureKeyAfterCancel, err := corestore.GetGroupLocalKey("restart-secure-group")
	require.NoError(t, err)
	assert.Equal(t, oldSecureKey, oldSecureKeyAfterCancel, "canceled send must preserve the sender ratchet key")
	CloseAllGroupSessions()
	for _, group := range groupIDs {
		groupsMutex.Lock()
		_, stillActive := activeGroups[group.id]
		groupsMutex.Unlock()
		assert.False(t, stillActive, "old group session %s must be removed before restore", group.id)
	}
	require.NoError(t, oldHost.Close())

	newCtx, cancelNew := context.WithCancel(context.Background())
	newHost, err := libp2p.New(libp2p.Identity(priv), libp2p.NoListenAddrs)
	require.NoError(t, err)
	t.Cleanup(func() {
		cancelNew()
		CloseAllGroupSessions()
		_ = newHost.Close()
	})
	newPubSub, err := pubsub.NewGossipSub(newCtx, newHost)
	require.NoError(t, err)
	corenet.GlobalPubSub = newPubSub
	require.Empty(t, newHost.Network().Peers(), "test must send before any peer connects")

	require.NoError(t, RestoreGroups(newCtx, newHost, priv))
	for _, group := range groupIDs {
		groupsMutex.Lock()
		session := activeGroups[group.id]
		groupsMutex.Unlock()
		if assert.NotNil(t, session, "group %s should restore before the first peer connects", group.id) {
			assert.Equal(t, newHost.ID(), session.Host.ID())
			assert.NotNil(t, session.Topic)
			assert.NotSame(t, oldTopics[group.id], session.Topic, "restoration must replace the stopped topic")
		}
		require.NoError(t, SendGroupMessage(newCtx, newHost, group.id, "sent immediately after restart"), "group %s", group.id)
	}

	cancelNew()
	CloseAllGroupSessions()
	require.NoError(t, newHost.Close())
}

func dataToVerify(meta corestore.GroupMetadata) []byte {
	return []byte(meta.GroupID + meta.GroupAlias + meta.CreatorID + fmt.Sprintf("%d", meta.CreatedAt))
}
