package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalGroupCommandOutboxIsAtomicOrderedAndPersistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "group-outbox.db")
	require.NoError(t, InitDatabase(path))
	t.Cleanup(func() {
		if DB() != nil {
			_ = DB().Close()
		}
	})
	creator, existing, invited := "creator", "existing", "invited"
	require.NoError(t, SaveGroupMetadata(GroupMetadata{GroupID: "outbox", GroupAlias: "@outbox", CreatorID: creator, GroupType: "UNSECURE"}))
	require.NoError(t, AddGroupMemberV2("outbox", creator, "CREATOR"))
	require.NoError(t, AddGroupMemberV2("outbox", existing, "MEMBER"))

	const commandID = "command-1"
	const payload = `GRPM:outbox:{"command_id":"command-1"}`
	_, err := DB().Exec(`CREATE TRIGGER reject_command BEFORE INSERT ON group_command_receipts BEGIN SELECT RAISE(ABORT, 'fixture receipt failure'); END`)
	require.NoError(t, err)
	_, err = ApplyGroupCommand("outbox", commandID, creator, "ADD", invited, creator, 10, nil, payload)
	require.Error(t, err)
	var queued int
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*) FROM group_command_outbox`).Scan(&queued))
	require.Zero(t, queued, "outbox rows must roll back with a failed local command")
	require.NoError(t, DB().QueryRow(`SELECT COUNT(*) FROM group_members_v2 WHERE group_id = 'outbox' AND peer_id = ?`, invited).Scan(&queued))
	require.Zero(t, queued)
	_, err = DB().Exec(`DROP TRIGGER reject_command`)
	require.NoError(t, err)

	applied, err := ApplyGroupCommand("outbox", commandID, creator, "ADD", invited, creator, 10, nil, payload)
	require.NoError(t, err)
	require.True(t, applied)
	pendingExisting, err := PendingGroupCommandDeliveries("outbox", existing)
	require.NoError(t, err)
	require.Len(t, pendingExisting, 1)
	require.Equal(t, "control", pendingExisting[0].Kind)
	require.Equal(t, payload, pendingExisting[0].Payload)
	pendingInvited, err := PendingGroupCommandDeliveries("outbox", invited)
	require.NoError(t, err)
	require.Len(t, pendingInvited, 2)
	require.Equal(t, "invite", pendingInvited[0].Kind, "new member must receive invitation before the control")
	require.Equal(t, "control", pendingInvited[1].Kind)

	applied, err = ApplyGroupCommand("outbox", commandID, creator, "ADD", invited, creator, 10, nil, payload)
	require.NoError(t, err)
	require.False(t, applied, "an exact receipt duplicate is idempotent")
	require.NoError(t, DB().Close())
	SetDB(nil)
	require.NoError(t, InitDatabase(path))
	pendingInvited, err = PendingGroupCommandDeliveries("outbox", invited)
	require.NoError(t, err)
	require.Len(t, pendingInvited, 2, "unacknowledged deliveries survive database restart")
	require.NoError(t, DeleteGroupCommandDelivery("outbox", invited, commandID, "invite"))
	require.NoError(t, DeleteGroupCommandDelivery("outbox", invited, commandID, "control"))
	pendingInvited, err = PendingGroupCommandDeliveries("outbox", invited)
	require.NoError(t, err)
	require.Empty(t, pendingInvited)
}
