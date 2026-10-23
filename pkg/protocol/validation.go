package protocol

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// Read protocol lines incrementally so an untrusted peer cannot allocate an
// arbitrary-sized buffer before the message size is checked.
func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return "", fmt.Errorf("protocol line exceeds %d bytes", limit)
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return string(line), nil
	}
}

func senderPublicKey(h host.Host, senderID peer.ID) (crypto.PubKey, error) {
	pub, err := senderID.ExtractPublicKey()
	if err != nil || pub == nil {
		if h != nil {
			pub = h.Peerstore().PubKey(senderID)
		}
	}
	if pub == nil {
		return nil, fmt.Errorf("public key unavailable for sender")
	}
	derived, err := peer.IDFromPublicKey(pub)
	if err != nil || derived != senderID {
		return nil, fmt.Errorf("sender public key does not match identity")
	}
	return pub, nil
}

func isGroupMember(groupID, peerID string) bool {
	members, err := corestore.GetGroupMembersV2(groupID)
	if err != nil {
		return false
	}
	for _, member := range members {
		if member.PeerID == peerID {
			return true
		}
	}
	return false
}

// Sign both the destination group and all metadata fields that affect security.
func GroupMessageSigningData(groupID, payload, senderID string) []byte {
	data, _ := json.Marshal([]string{"meshsage-group-v2", groupID, payload, senderID})
	return data
}

func GroupMetadataSigningData(groupID, alias, creatorID, groupType string, createdAt int64) []byte {
	data, _ := json.Marshal(struct {
		Domain  string
		ID      string
		Alias   string
		Creator string
		Type    string
		Created int64
	}{"meshsage-group-metadata-v2", groupID, alias, creatorID, groupType, createdAt})
	return data
}

func VerifyGroupMetadata(h host.Host, meta corestore.GroupMetadata) error {
	if meta.GroupID == "" || meta.GroupAlias == "" || meta.CreatedAt <= 0 || (meta.GroupType != "SECURE" && meta.GroupType != "UNSECURE") {
		return fmt.Errorf("invalid group metadata")
	}
	creator, err := peer.Decode(meta.CreatorID)
	if err != nil {
		return err
	}
	pub, err := senderPublicKey(h, creator)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(meta.Signature)
	if err != nil {
		return err
	}
	valid, err := pub.Verify(GroupMetadataSigningData(meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.CreatedAt), sig)
	if err != nil || !valid {
		return fmt.Errorf("invalid group metadata signature; legacy metadata requires creator re-signing")
	}
	return nil
}

func decodeSingleJSON(data []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}
