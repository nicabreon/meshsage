package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func regressionDB(t *testing.T) {
	t.Helper()
	require.NoError(t, store.InitDatabase(":memory:"))
	t.Cleanup(func() { _ = store.DB().Close() })
}

func regressionHost(t *testing.T) host.Host {
	t.Helper()
	h, err := libp2p.New(libp2p.NoListenAddrs)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func regressionIdentity(t *testing.T) (crypto.PrivKey, peer.ID) {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	id, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	return priv, id
}

func regressionGroup(t *testing.T, groupID, groupType string, creator, member peer.ID) {
	t.Helper()
	require.NoError(t, store.SaveGroupMetadata(store.GroupMetadata{GroupID: groupID, GroupAlias: "@" + groupID, CreatorID: creator.String(), GroupType: groupType}))
	require.NoError(t, store.AddGroupMemberV2(groupID, creator.String(), "CREATOR"))
	require.NoError(t, store.AddGroupMemberV2(groupID, member.String(), "MEMBER"))
}

func regressionSignedGroup(t *testing.T, groupID, payload string, priv crypto.PrivKey, sender peer.ID) GroupMessage {
	t.Helper()
	if strings.HasPrefix(payload, "GCMD:") {
		parts := strings.SplitN(payload, ":", 3)
		msg, err := NewGroupControlMessage(priv, groupID, sender.String(), parts[1], parts[2])
		require.NoError(t, err)
		return msg
	}
	sig, err := priv.Sign(GroupMessageSigningData(groupID, payload, sender.String()))
	require.NoError(t, err)
	return GroupMessage{GroupID: groupID, SenderID: sender.String(), Payload: payload, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func TestGroupMessageAuthenticationAndMembership(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	memberPriv, member := regressionIdentity(t)
	outsiderPriv, outsider := regressionIdentity(t)
	regressionGroup(t, "room", "UNSECURE", creator.ID(), member)
	valid := regressionSignedGroup(t, "room", "hello", memberPriv, member)
	unsigned := valid
	unsigned.Signature = ""
	bad := valid
	bad.Payload = "different"
	wrongGroup := valid
	wrongGroup.GroupID = "other-room"
	outsiderMessage := regressionSignedGroup(t, "room", "hello", outsiderPriv, outsider)
	for _, tc := range []struct {
		name     string
		msg      GroupMessage
		accepted bool
	}{
		{"valid member", valid, true}, {"unsigned", unsigned, false}, {"changed payload", bad, false},
		{"wrong group", wrongGroup, false}, {"nonmember", outsiderMessage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.accepted, verifyGroupMessage(creator, "room", tc.msg, true) == nil)
		})
	}
	old := MessageCallback
	t.Cleanup(func() { MessageCallback = old })
	delivered := 0
	MessageCallback = func(MessageEvent) { delivered++ }
	for _, msg := range []GroupMessage{unsigned, bad, wrongGroup, outsiderMessage, valid, valid} {
		data, err := json.Marshal(msg)
		require.NoError(t, err)
		ProcessGroupMessage("room", data, "")
	}
	require.Equal(t, 1, delivered, "only one authentic member message may be delivered")
}

func TestGroupControlAuthorization(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	creatorPriv := creator.Peerstore().PrivKey(creator.ID())
	memberPriv, member := regressionIdentity(t)
	outsiderPriv, outsider := regressionIdentity(t)
	regressionGroup(t, "admin-room", "UNSECURE", creator.ID(), member)
	for _, tc := range []struct {
		name, action, target string
		priv                 crypto.PrivKey
		sender               peer.ID
	}{
		{"nonmember exits another member", "EXIT", member.String(), outsiderPriv, outsider},
		{"member exits creator", "EXIT", creator.ID().String(), memberPriv, member},
		{"creator exits", "EXIT", creator.ID().String(), creatorPriv, creator.ID()},
		{"noncreator removes", "REMOVE", creator.ID().String(), memberPriv, member},
		{"join on another identity", "JOIN", outsider.String(), memberPriv, member},
		{"request on another identity", "GREQ", outsider.String(), memberPriv, member},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := regressionSignedGroup(t, "admin-room", "GCMD:"+tc.action+":"+tc.target, tc.priv, tc.sender)
			require.False(t, processGroupControlMessage(context.Background(), creator, "admin-room", msg))
			require.True(t, isGroupMember("admin-room", creator.ID().String()))
			require.True(t, isGroupMember("admin-room", member.String()))
		})
	}
	join := regressionSignedGroup(t, "admin-room", "GCMD:JOIN:"+outsider.String(), outsiderPriv, outsider)
	require.True(t, processGroupControlMessage(context.Background(), creator, "admin-room", join))
	require.True(t, isGroupMember("admin-room", outsider.String()))
	exit := regressionSignedGroup(t, "admin-room", "GCMD:EXIT:"+member.String(), memberPriv, member)
	require.True(t, processGroupControlMessage(context.Background(), creator, "admin-room", exit))
	require.False(t, isGroupMember("admin-room", member.String()))
	disband := regressionSignedGroup(t, "admin-room", "GCMD:DISBAND:", creatorPriv, creator.ID())
	require.True(t, processGroupControlMessage(context.Background(), creator, "admin-room", disband))
	_, err := store.LoadGroupMetadata("admin-room")
	require.ErrorIs(t, err, sql.ErrNoRows)
}

func TestGroupKeySharingRequiresCurrentMembership(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	_, member := regressionIdentity(t)
	_, outsider := regressionIdentity(t)
	regressionGroup(t, "keys-room", "SECURE", creator.ID(), member)
	oldKey := bytes.Repeat([]byte{1}, 32)
	currentKey := bytes.Repeat([]byte{2}, 32)
	require.NoError(t, store.SaveGroupLocalKey("keys-room", oldKey))
	require.NoError(t, store.SaveGroupLocalKey("keys-room", currentKey))
	payload, err := groupKeySharePayload(creator, "keys-room", member.String())
	require.NoError(t, err)
	require.Equal(t, "GKEY:keys-room:"+base64.StdEncoding.EncodeToString(currentKey), payload)
	_, err = groupKeySharePayload(creator, "keys-room", outsider.String())
	require.Error(t, err)
	require.NoError(t, store.RemoveGroupMemberV2("keys-room", member.String()))
	_, err = groupKeySharePayload(creator, "keys-room", member.String())
	require.Error(t, err)
	_, err = groupKeySharePayload(nil, "keys-room", member.String())
	require.Error(t, err)
}

func TestGroupKeyRequestWaitsForRevocationSnapshot(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	_, member := regressionIdentity(t)
	regressionGroup(t, "key-race", "SECURE", creator.ID(), member)
	oldKey := bytes.Repeat([]byte{3}, 32)
	rotatedKey := bytes.Repeat([]byte{8}, 32)
	require.NoError(t, store.SaveGroupLocalKey("key-race", oldKey))

	stateLock := getSessionLock("group-state:key-race")
	stateLock.Lock()
	locked := true
	defer func() {
		if locked {
			stateLock.Unlock()
		}
	}()
	type shareResult struct {
		payload string
		err     error
	}
	started := make(chan struct{})
	result := make(chan shareResult, 1)
	go func() {
		close(started)
		payload, err := groupKeySharePayload(creator, "key-race", member.String())
		result <- shareResult{payload, err}
	}()
	<-started
	select {
	case got := <-result:
		stateLock.Unlock()
		locked = false
		require.FailNow(t, "group key request read membership and key while revocation held the state lock", "%+v", got)
	case <-time.After(25 * time.Millisecond):
	}

	_, err := store.DB().Exec(`DELETE FROM group_members_v2 WHERE group_id = ? AND peer_id = ?`, "key-race", member.String())
	require.NoError(t, err)
	require.NoError(t, store.SaveGroupLocalKey("key-race", rotatedKey))
	stateLock.Unlock()
	locked = false

	got := <-result
	require.Error(t, got.err, "revoked member must not receive a key after removal")
}

func TestMissingGroupKeyCanRecoverWithoutSession(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	memberPriv, member := regressionIdentity(t)
	regressionGroup(t, "recovery-room", "SECURE", creator.ID(), member)
	key := bytes.Repeat([]byte{3}, 32)
	ciphertext, err := corecrypto.EncryptMessage(key, "offline hello")
	require.NoError(t, err)
	msg := regressionSignedGroup(t, "recovery-room", ciphertext, memberPriv, member)
	wire, err := json.Marshal(msg)
	require.NoError(t, err)
	require.NotPanics(t, func() { require.False(t, ProcessGroupMessage("recovery-room", wire, "recover-hash")) })
	require.NoError(t, store.SaveGroupSenderKey("recovery-room", member.String(), key))
	require.True(t, ProcessGroupMessage("recovery-room", wire, "recover-hash"), "retry must not be suppressed before authentication")
}

func TestSkippedKeyIsRetainedOnInvalidPayload(t *testing.T) {
	regressionDB(t)
	receiver := regressionHost(t)
	_, sender := regressionIdentity(t)
	_, ratchetPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	key := bytes.Repeat([]byte{4}, 32)
	require.NoError(t, store.SaveSkippedKey(sender.String(), ratchetPub, 7, key))
	makeWire := func(signature string) string {
		env := MessageEnvelope{ID: "skipped-test", Type: MsgTypeText, Content: "hello", Signature: signature}
		// Real senders always mine PoW before transmitting (SendMessage mines
		// 16), so the test envelope must satisfy the receiver's content floor.
		env.MinePoW(16)
		payload, err := json.Marshal(env)
		require.NoError(t, err)
		ciphertext, err := corecrypto.EncryptMessage(key, string(payload))
		require.NoError(t, err)
		header := fmt.Sprintf("%s|0|7|%s", base64.StdEncoding.EncodeToString(ratchetPub), ciphertext)
		return "DR:" + base64.StdEncoding.EncodeToString([]byte(header))
	}
	require.False(t, ProcessSecureEnvelope(context.Background(), receiver, sender, makeWire("invalid-base64"), ""))
	remaining, err := store.PeekSkippedKey(sender.String(), ratchetPub, 7)
	require.NoError(t, err)
	require.Equal(t, key, remaining)
	require.True(t, ProcessSecureEnvelope(context.Background(), receiver, sender, makeWire(""), ""))
	_, err = store.PeekSkippedKey(sender.String(), ratchetPub, 7)
	require.ErrorIs(t, err, sql.ErrNoRows)
}

func TestX3DHAuthenticationFailurePreservesExistingState(t *testing.T) {
	regressionDB(t)
	receiver := regressionHost(t)
	_, sender := regressionIdentity(t)
	priv, pub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	_, ephemeral, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	_, ratchetPub, err := corecrypto.GenerateEphemeralKeypair()
	require.NoError(t, err)
	require.NoError(t, store.SavePreKey(receiver.ID().String(), "test-prekey", base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), ""))
	require.NoError(t, store.SaveSession(sender.String(), "", "existing-root", "existing-send", "existing-recv", "", "", "", 1, 2, 0, 0))
	require.NoError(t, store.SaveSkippedKey(sender.String(), ratchetPub, 1, bytes.Repeat([]byte{5}, 32)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wire := fmt.Sprintf("X3DH:test-prekey:%s:%s:AA==", base64.StdEncoding.EncodeToString(ephemeral), base64.StdEncoding.EncodeToString(ratchetPub))
	require.False(t, ProcessSecureEnvelope(ctx, receiver, sender, wire, ""))
	_, root, _, _, _, _, _, n, m, _, _, err := store.LoadSession(sender.String())
	require.NoError(t, err)
	require.Equal(t, "existing-root", root)
	require.Equal(t, uint32(1), n)
	require.Equal(t, uint32(2), m)
	_, err = store.PeekSkippedKey(sender.String(), ratchetPub, 1)
	require.NoError(t, err)
	_, err = store.FindPrivateKeyByID("test-prekey")
	require.NoError(t, err)
}

func TestBoundedProtocolLines(t *testing.T) {
	for _, tc := range []struct {
		input string
		limit int
		valid bool
	}{
		{"hello\n", 6, true}, {"hello\n", 5, false}, {"unterminated", 100, false},
	} {
		_, err := readBoundedLine(bufio.NewReader(strings.NewReader(tc.input)), tc.limit)
		require.Equal(t, tc.valid, err == nil)
	}
}

func TestGroupMetadataSignatureCoversType(t *testing.T) {
	priv, _ := regressionIdentity(t)
	sig, err := priv.Sign(GroupMetadataSigningData("id", "@alias", "creator", "SECURE", time.Now().Unix()))
	require.NoError(t, err)
	valid, err := priv.GetPublic().Verify(GroupMetadataSigningData("id", "@alias", "creator", "UNSECURE", time.Now().Unix()), sig)
	require.NoError(t, err)
	require.False(t, valid)
}

func TestGroupControlReplayProtectionPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "group-commands.db")
	require.NoError(t, store.InitDatabase(path))
	t.Cleanup(func() { _ = store.DB().Close() })
	creator := regressionHost(t)
	priv := creator.Peerstore().PrivKey(creator.ID())
	_, member := regressionIdentity(t)
	regressionGroup(t, "replay-admin", "UNSECURE", creator.ID(), creator.ID())
	add := regressionSignedGroup(t, "replay-admin", "GCMD:ADD:"+member.String(), priv, creator.ID())
	require.True(t, processGroupControlMessage(context.Background(), creator, "replay-admin", add))
	require.True(t, isGroupMember("replay-admin", member.String()))
	remove := regressionSignedGroup(t, "replay-admin", "GCMD:REMOVE:"+member.String(), priv, creator.ID())
	require.Greater(t, remove.CommandTimestamp, add.CommandTimestamp)
	require.True(t, processGroupControlMessage(context.Background(), creator, "replay-admin", remove))
	require.False(t, isGroupMember("replay-admin", member.String()))
	// A successfully processed duplicate is ACKed, with no membership/key effects.
	require.True(t, processGroupControlMessage(context.Background(), creator, "replay-admin", add))
	require.False(t, isGroupMember("replay-admin", member.String()))
	require.NoError(t, store.InitDatabase(path))
	groupCommandClockMu.Lock()
	groupCommandClock = make(map[string]int64)
	groupCommandClockMu.Unlock()
	require.True(t, processGroupControlMessage(context.Background(), creator, "replay-admin", add))
	require.False(t, isGroupMember("replay-admin", member.String()))

	// A fresh intentional ADD of the same peer remains possible.
	readd := regressionSignedGroup(t, "replay-admin", "GCMD:ADD:"+member.String(), priv, creator.ID())
	require.NotEqual(t, add.CommandID, readd.CommandID)
	require.Greater(t, readd.CommandTimestamp, remove.CommandTimestamp)
	require.True(t, processGroupControlMessage(context.Background(), creator, "replay-admin", readd))
	require.True(t, isGroupMember("replay-admin", member.String()))
}

func TestGroupControlFieldsAreSignedAndOlderUnseenCommandsRejected(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	priv := creator.Peerstore().PrivKey(creator.ID())
	_, member := regressionIdentity(t)
	regressionGroup(t, "ordered-admin", "UNSECURE", creator.ID(), creator.ID())
	olderAdd := regressionSignedGroup(t, "ordered-admin", "GCMD:ADD:"+member.String(), priv, creator.ID())
	newerRemove := regressionSignedGroup(t, "ordered-admin", "GCMD:REMOVE:"+member.String(), priv, creator.ID())
	require.True(t, processGroupControlMessage(context.Background(), creator, "ordered-admin", newerRemove))
	require.False(t, processGroupControlMessage(context.Background(), creator, "ordered-admin", olderAdd))
	require.False(t, isGroupMember("ordered-admin", member.String()))

	fresh := regressionSignedGroup(t, "ordered-admin", "GCMD:ADD:"+member.String(), priv, creator.ID())
	for _, field := range []string{"ID", "timestamp", "legacy missing fields"} {
		t.Run(field, func(t *testing.T) {
			mutated := fresh
			switch field {
			case "ID":
				mutated.CommandID = strings.Repeat("a", 32)
			case "timestamp":
				mutated.CommandTimestamp++
			case "legacy missing fields":
				mutated.CommandID, mutated.CommandTimestamp = "", 0
			}
			require.False(t, processGroupControlMessage(context.Background(), creator, "ordered-admin", mutated))
			require.False(t, isGroupMember("ordered-admin", member.String()))
		})
	}
	require.True(t, processGroupControlMessage(context.Background(), creator, "ordered-admin", fresh))
}

func TestGroupControlReorderingIsPerTargetAndDuplicateEmitsNoUpdate(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	priv := creator.Peerstore().PrivKey(creator.ID())
	_, memberC := regressionIdentity(t)
	_, memberD := regressionIdentity(t)
	regressionGroup(t, "ordered-targets", "UNSECURE", creator.ID(), creator.ID())
	olderC := regressionSignedGroup(t, "ordered-targets", "GCMD:ADD:"+memberC.String(), priv, creator.ID())
	newerD := regressionSignedGroup(t, "ordered-targets", "GCMD:ADD:"+memberD.String(), priv, creator.ID())
	require.Less(t, olderC.CommandTimestamp, newerD.CommandTimestamp)
	oldCallback := MessageCallback
	t.Cleanup(func() { MessageCallback = oldCallback })
	var updates []MessageEvent
	MessageCallback = func(event MessageEvent) {
		if event.Type == "group_updated" {
			updates = append(updates, event)
		}
	}
	require.True(t, processGroupControlMessage(context.Background(), creator, "ordered-targets", newerD))
	require.True(t, processGroupControlMessage(context.Background(), creator, "ordered-targets", olderC), "different-target commands may arrive out of timestamp order")
	require.True(t, isGroupMember("ordered-targets", memberC.String()))
	require.True(t, isGroupMember("ordered-targets", memberD.String()))
	require.True(t, processGroupControlMessage(context.Background(), creator, "ordered-targets", olderC))
	require.Len(t, updates, 2, "an exact receipt duplicate must not trigger a second UI refresh")
	for _, event := range updates {
		require.Equal(t, "ordered-targets", event.GroupID)
		require.Equal(t, "ADD", event.Content)
		require.NotEmpty(t, event.MsgID)
	}
}

func TestGroupOutboxFailureForOneRecipientDoesNotStarveOthers(t *testing.T) {
	regressionDB(t)
	_, firstRecipient := regressionIdentity(t)
	_, secondRecipient := regressionIdentity(t)
	require.NoError(t, store.QueueGroupCommandDelivery("outbox-retry", firstRecipient.String(), "cmd-a", 1, "GRPM:payload-a"))
	require.NoError(t, store.QueueGroupCommandDelivery("outbox-retry", secondRecipient.String(), "cmd-b", 1, "GRPM:payload-b"))
	var attempted []string
	err := drainGroupCommandRecipients([]string{firstRecipient.String(), secondRecipient.String()}, func(recipient string) error {
		attempted = append(attempted, recipient)
		if recipient == firstRecipient.String() {
			return fmt.Errorf("relay unavailable")
		}
		return store.DeleteGroupCommandDelivery("outbox-retry", recipient, "cmd-b", "control")
	})
	require.Error(t, err)
	require.Equal(t, []string{firstRecipient.String(), secondRecipient.String()}, attempted)
	firstPending, err := store.PendingGroupCommandDeliveries("outbox-retry", firstRecipient.String())
	require.NoError(t, err)
	require.Len(t, firstPending, 1, "failed recipient delivery remains retryable")
	secondPending, err := store.PendingGroupCommandDeliveries("outbox-retry", secondRecipient.String())
	require.NoError(t, err)
	require.Empty(t, secondPending, "later recipients still drain successfully")
}

func TestGroupControlFailureRetainsAuthorizationAndAllowsSameCommandRetry(t *testing.T) {
	for _, failure := range []string{"member mutation", "key rotation", "receipt persistence"} {
		t.Run(failure, func(t *testing.T) {
			regressionDB(t)
			creator := regressionHost(t)
			_, member := regressionIdentity(t)
			regressionGroup(t, "atomic-admin", "SECURE", creator.ID(), member)
			key := bytes.Repeat([]byte{9}, 32)
			require.NoError(t, store.SaveGroupLocalKey("atomic-admin", key))
			remove := regressionSignedGroup(t, "atomic-admin", "GCMD:REMOVE:"+member.String(), creator.Peerstore().PrivKey(creator.ID()), creator.ID())
			trigger := map[string]string{
				"member mutation":     `CREATE TRIGGER reject_group BEFORE DELETE ON group_members_v2 BEGIN SELECT RAISE(ABORT, 'fixture member failure'); END`,
				"key rotation":        `CREATE TRIGGER reject_group BEFORE INSERT ON group_local_keys BEGIN SELECT RAISE(ABORT, 'fixture key failure'); END`,
				"receipt persistence": `CREATE TRIGGER reject_group BEFORE INSERT ON group_command_receipts BEGIN SELECT RAISE(ABORT, 'fixture receipt failure'); END`,
			}[failure]
			_, err := store.DB().Exec(trigger)
			require.NoError(t, err)
			require.False(t, processGroupControlMessage(context.Background(), creator, "atomic-admin", remove))
			require.True(t, isGroupMember("atomic-admin", member.String()))
			remaining, err := store.GetGroupLocalKey("atomic-admin")
			require.NoError(t, err)
			require.Equal(t, key, remaining)
			var receipts int
			require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM group_command_receipts WHERE command_id = ?`, remove.CommandID).Scan(&receipts))
			require.Zero(t, receipts)
			_, err = store.DB().Exec(`DROP TRIGGER reject_group`)
			require.NoError(t, err)
			require.True(t, processGroupControlMessage(context.Background(), creator, "atomic-admin", remove), "same signed command must be retryable after rollback")
			require.False(t, isGroupMember("atomic-admin", member.String()))
			rotated, err := store.GetGroupLocalKey("atomic-admin")
			require.NoError(t, err)
			require.NotEqual(t, key, rotated)
			require.True(t, processGroupControlMessage(context.Background(), creator, "atomic-admin", remove))
			afterDuplicate, err := store.GetGroupLocalKey("atomic-admin")
			require.NoError(t, err)
			require.Equal(t, rotated, afterDuplicate)
		})
	}
}

func TestGroupDisbandFailureDoesNotConsumeCommand(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	regressionGroup(t, "disband-retry", "UNSECURE", creator.ID(), creator.ID())
	command := regressionSignedGroup(t, "disband-retry", "GCMD:DISBAND:", creator.Peerstore().PrivKey(creator.ID()), creator.ID())
	_, err := store.DB().Exec(`CREATE TRIGGER reject_disband BEFORE DELETE ON group_metadata BEGIN SELECT RAISE(ABORT, 'fixture disband failure'); END`)
	require.NoError(t, err)
	require.False(t, processGroupControlMessage(context.Background(), creator, "disband-retry", command))
	_, err = store.LoadGroupMetadata("disband-retry")
	require.NoError(t, err)
	_, err = store.DB().Exec(`DROP TRIGGER reject_disband`)
	require.NoError(t, err)
	require.True(t, processGroupControlMessage(context.Background(), creator, "disband-retry", command))
	_, err = store.LoadGroupMetadata("disband-retry")
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.True(t, processGroupControlMessage(context.Background(), creator, "disband-retry", command), "disband receipt survives deleted metadata")
}

func TestGroupJoinFailureRollsBackMetadataMembershipAndKey(t *testing.T) {
	for _, table := range []string{"group_metadata", "group_members_v2", "group_local_keys"} {
		t.Run(table, func(t *testing.T) {
			regressionDB(t)
			_, creator := regressionIdentity(t)
			_, member := regressionIdentity(t)
			meta := store.GroupMetadata{GroupID: "join-retry", GroupAlias: "@join-retry", CreatorID: creator.String(), GroupType: "SECURE"}
			members := []store.GroupMemberV2{{PeerID: creator.String(), Role: "CREATOR"}, {PeerID: member.String(), Role: "MEMBER"}}
			key := bytes.Repeat([]byte{6}, 32)
			_, err := store.DB().Exec("CREATE TRIGGER reject_join BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'fixture join failure'); END")
			require.NoError(t, err)
			require.Error(t, store.SaveJoinedGroup(meta, members, key))
			_, err = store.LoadGroupMetadata(meta.GroupID)
			require.ErrorIs(t, err, sql.ErrNoRows)
			savedMembers, err := store.GetGroupMembersV2(meta.GroupID)
			require.NoError(t, err)
			require.Empty(t, savedMembers)
			_, err = store.GetGroupLocalKey(meta.GroupID)
			require.ErrorIs(t, err, sql.ErrNoRows)
			_, err = store.DB().Exec(`DROP TRIGGER reject_join`)
			require.NoError(t, err)
			require.NoError(t, store.SaveJoinedGroup(meta, members, key))
			require.True(t, isGroupMember(meta.GroupID, member.String()))
			savedKey, err := store.GetGroupLocalKey(meta.GroupID)
			require.NoError(t, err)
			require.Equal(t, key, savedKey)
		})
	}
}

func TestGroupInvitationRejectsRevokedRecipientAndUnreadableKey(t *testing.T) {
	regressionDB(t)
	creator := regressionHost(t)
	_, member := regressionIdentity(t)
	groupID := "invite-current"
	regressionGroup(t, groupID, "SECURE", creator.ID(), member)
	meta, err := store.LoadGroupMetadata(groupID)
	require.NoError(t, err)
	meta.CreatedAt = time.Now().Unix()
	sig, err := creator.Peerstore().PrivKey(creator.ID()).Sign(GroupMetadataSigningData(meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.CreatedAt))
	require.NoError(t, err)
	meta.Signature = base64.StdEncoding.EncodeToString(sig)
	require.NoError(t, store.SaveGroupMetadata(meta))
	key := bytes.Repeat([]byte{7}, 32)
	require.NoError(t, store.SaveGroupLocalKey(groupID, key))
	payload, err := BuildGroupInvitation(creator, groupID, member.String())
	require.NoError(t, err)
	var invitation struct {
		Members []string `json:"members"`
		GKey    string   `json:"gkey"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(payload, "GINVITE:")), &invitation))
	require.Contains(t, invitation.Members, member.String())
	require.Equal(t, base64.StdEncoding.EncodeToString(key), invitation.GKey)
	_, err = store.DB().Exec(`UPDATE group_local_keys SET sender_key = 'enc:corrupt' WHERE group_id = ?`, groupID)
	require.NoError(t, err)
	_, err = BuildGroupInvitation(creator, groupID, member.String())
	require.Error(t, err, "never construct an invite after key read failure")
	require.NoError(t, store.SaveGroupLocalKey(groupID, key))
	remove := regressionSignedGroup(t, groupID, "GCMD:REMOVE:"+member.String(), creator.Peerstore().PrivKey(creator.ID()), creator.ID())
	require.True(t, processGroupControlMessage(context.Background(), creator, groupID, remove))
	_, err = BuildGroupInvitation(creator, groupID, member.String())
	require.Error(t, err, "removed recipients must not receive the new group key")
}

func TestGroupReceiveCommitsMessageAndSenderKeyTogetherAndDeduplicatesAfterRestart(t *testing.T) {
	regressionDB(t)
	h := regressionHost(t)
	senderPriv, senderID := regressionIdentity(t)
	require.NoError(t, h.Peerstore().AddPubKey(senderID, senderPriv.GetPublic()))
	regressionGroup(t, "atomic-receive", "SECURE", h.ID(), senderID)
	activeKey := bytes.Repeat([]byte{4}, 32)
	require.NoError(t, store.SaveGroupSenderKey("atomic-receive", senderID.String(), activeKey))
	ciphertext, err := corecrypto.EncryptMessage(activeKey, "persist once")
	require.NoError(t, err)
	gMsg := regressionSignedGroup(t, "atomic-receive", ciphertext, senderPriv, senderID)
	session := &GroupSession{Host: h}

	_, err = store.DB().Exec(`CREATE TRIGGER reject_group_message BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'fixture message failure'); END`)
	require.NoError(t, err)
	require.False(t, dispatchGroupMessage(context.Background(), session, "atomic-receive", gMsg, "envelope-1"))
	unchanged, err := store.GetGroupSenderKey("atomic-receive", senderID.String())
	require.NoError(t, err)
	require.Equal(t, activeKey, unchanged, "failed message persistence must preserve the sender key")
	var count int
	require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_type = 'group'`).Scan(&count))
	require.Zero(t, count)
	_, err = store.DB().Exec(`DROP TRIGGER reject_group_message`)
	require.NoError(t, err)
	_, err = store.DB().Exec(`CREATE TRIGGER reject_group_key BEFORE INSERT ON group_sender_keys BEGIN SELECT RAISE(ABORT, 'fixture sender-key failure'); END`)
	require.NoError(t, err)
	require.False(t, dispatchGroupMessage(context.Background(), session, "atomic-receive", gMsg, "envelope-1"))
	unchanged, err = store.GetGroupSenderKey("atomic-receive", senderID.String())
	require.NoError(t, err)
	require.Equal(t, activeKey, unchanged)
	require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_type = 'group'`).Scan(&count))
	require.Zero(t, count, "sender-key failure must roll back message insertion")
	_, err = store.DB().Exec(`DROP TRIGGER reject_group_key`)
	require.NoError(t, err)

	deliveries := 0
	oldCallback := MessageCallback
	MessageCallback = func(MessageEvent) { deliveries++ }
	t.Cleanup(func() { MessageCallback = oldCallback })
	require.True(t, dispatchGroupMessage(context.Background(), session, "atomic-receive", gMsg, "envelope-1"))
	advanced, err := store.GetGroupSenderKey("atomic-receive", senderID.String())
	require.NoError(t, err)
	require.NotEqual(t, activeKey, advanced)
	require.Equal(t, 1, deliveries)

	processedMutex.Lock()
	processedMessages = make(map[string]bool)
	processedMutex.Unlock()
	require.True(t, dispatchGroupMessage(context.Background(), session, "atomic-receive", gMsg, "envelope-1"))
	afterDuplicate, err := store.GetGroupSenderKey("atomic-receive", senderID.String())
	require.NoError(t, err)
	require.Equal(t, advanced, afterDuplicate, "persisted duplicate must not ratchet again")
	require.NoError(t, store.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE msg_type = 'group'`).Scan(&count))
	require.Equal(t, 1, count)
	require.Equal(t, 1, deliveries, "persisted duplicate must not notify the UI again")
}
