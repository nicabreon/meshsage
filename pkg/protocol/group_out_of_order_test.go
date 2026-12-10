package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"

	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

func nextGroupKey(k []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("GROUP_RATCHET"))
	return m.Sum(nil)
}

// Regression: when look-ahead decryption skipped two or more chain steps, the
// keys in between were never stored, so the delayed messages could never be
// decrypted (gossip + mailbox fan-out make this ordering common).
func TestGroupOutOfOrderMessagesDecryptAfterLookAhead(t *testing.T) {
	regressionDB(t)
	const groupID, senderID = "group_ooo", "sender-ooo"
	meta := corestore.GroupMetadata{GroupID: groupID, GroupType: "SECURE"}

	k := make([]byte, 32)
	_, err := rand.Read(k)
	require.NoError(t, err)
	require.NoError(t, corestore.SaveGroupSenderKey(groupID, senderID, k))

	// Sender encrypts m0..m3 with K0..K3.
	keys := [][]byte{k}
	for i := 1; i < 4; i++ {
		keys = append(keys, nextGroupKey(keys[i-1]))
	}
	msgs := make([]GroupMessage, 4)
	for i := range msgs {
		ct, err := corecrypto.EncryptMessage(keys[i], fmt.Sprintf("m%d", i))
		require.NoError(t, err)
		msgs[i] = GroupMessage{GroupID: groupID, SenderID: senderID, Payload: ct}
	}

	deliver := func(i int) {
		t.Helper()
		pt, next, skipped, err := decryptGroupMsgWithSkipped(meta, msgs[i])
		require.NoError(t, err, "m%d must decrypt", i)
		require.Equal(t, fmt.Sprintf("m%d", i), pt)
		_, err = corestore.SaveReceivedGroupMessage(senderID, groupID, pt, fmt.Sprintf("id%d", i), fmt.Sprintf("h%d", i), "group", "unread", 0, next, skipped...)
		require.NoError(t, err)
	}

	deliver(3) // jumps three steps ahead: K1 and K2 are skipped
	deliver(1)
	deliver(2)
	deliver(0)
}
