package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// Node represents the P2P stack instance.
type Node struct {
	host   host.Host
	ctx    context.Context
	priv   crypto.PrivKey
	cancel context.CancelFunc
}

var (
	nodeInstance *Node
	nodeMutex    sync.Mutex
)

// Main function is required for c-shared build mode but not used.
func main() {}

// --- Helper Functions ---

func cString(s string) *C.char {
	return C.CString(s)
}

func goString(s *C.char) string {
	return C.GoString(s)
}

// --- Exported C API ---

//export InitNode
func InitNode(port C.int, dataDir *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()

	if nodeInstance != nil {
		return cString("Node already initialized")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ok := false
	defer func() {
		if !ok {
			cancel()
		}
	}()
	path := goString(dataDir)
	if err := os.MkdirAll(path, 0755); err != nil {
		return cString(err.Error())
	}
	identityFile := filepath.Join(path, "identity.key")
	dbFile := filepath.Join(path, "messages.db")

	var priv crypto.PrivKey
	var err error

	if _, statErr := os.Stat(identityFile); os.IsNotExist(statErr) {
		priv, _, err = corecrypto.GenerateKeyPair()
		if err != nil {
			return cString(err.Error())
		}
		if err = corestore.SavePrivateKey(priv, identityFile); err != nil {
			return cString(err.Error())
		}
	} else {
		priv, err = corestore.LoadPrivateKey(identityFile)
		if err != nil {
			return cString(err.Error())
		}
	}

	cfg := corenet.Config{
		ListenAddr:  fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", int(port)),
		PrivateKey:  priv,
		EnableRelay: true,
	}

	h, err := corenet.NewNode(ctx, cfg)
	if err != nil {
		return cString(err.Error())
	}

	defer func() {
		if !ok {
			_ = h.Close()
		}
	}()
	dhtRouting, err := corenet.SetupDHT(ctx, h)
	if err != nil {
		return cString(err.Error())
	}

	raw, err := priv.Raw()
	if err != nil {
		return cString(err.Error())
	}
	corestore.SetDBEncryptionKey(raw)
	if err := corestore.InitDatabase(dbFile); err != nil {
		return cString(err.Error())
	}
	if err := corenet.SetupBitswap(ctx, h, dhtRouting, path); err != nil {
		return cString(err.Error())
	}
	if err := corenet.SetupPubSub(ctx, h); err != nil {
		return cString(err.Error())
	}

	coreproto.SetupPreKeyService(h)
	coreproto.SetupMessaging(h)
	coreproto.SetupMailbox(h, true)
	coreproto.SetupAliasService(h)
	coreproto.SetupProfileService(h)
	_ = corenet.SetupDiscovery(ctx, h)

	nodeInstance = &Node{host: h, ctx: ctx, priv: priv, cancel: cancel}
	ok = true
	return nil // Success
}

//export GetPeerID
func GetPeerID() *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("")
	}
	return cString(nodeInstance.host.ID().String())
}

//export RegisterAlias
func RegisterAlias(name *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("Node not initialized")
	}
	err := coreproto.RegisterAlias(nodeInstance.ctx, nodeInstance.host, goString(name), nodeInstance.host.ID().String())
	if err != nil {
		return cString(err.Error())
	}
	return nil
}

//export ResolveAlias
func ResolveAlias(name *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("")
	}
	res, err := coreproto.ResolveAlias(nodeInstance.ctx, nodeInstance.host, goString(name))
	if err != nil {
		return cString("")
	}
	return cString(res)
}

//export SendMessage
func SendMessage(target *C.char, message *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("Node not initialized")
	}

	targetStr := goString(target)
	msgStr := goString(message)

	if strings.HasPrefix(targetStr, "@") {
		resolved, err := coreproto.ResolveAlias(nodeInstance.ctx, nodeInstance.host, targetStr)
		if err != nil {
			return cString(err.Error())
		}
		targetStr = resolved
	}

	targetID, err := peer.Decode(targetStr)
	if err != nil {
		return cString(err.Error())
	}

	_, err = coreproto.SendMessage(nodeInstance.ctx, nodeInstance.host, nodeInstance.priv, targetID, msgStr)
	if err != nil {
		return cString(err.Error())
	}
	return nil
}

//export CreateGroup
func CreateGroup(groupID *C.char, membersCSV *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("SDK not initialized")
	}
	gid := C.GoString(groupID)
	mCSV := C.GoString(membersCSV)
	members := strings.Split(mCSV, ",")

	err := coreproto.JoinGroup(nodeInstance.ctx, nodeInstance.host, nodeInstance.priv, gid, members)
	if err != nil {
		return cString(err.Error())
	}
	return nil
}

//export SendGroupMessage
func SendGroupMessage(groupID *C.char, message *C.char) *C.char {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance == nil {
		return cString("SDK not initialized")
	}
	gid := C.GoString(groupID)
	msg := C.GoString(message)

	err := coreproto.SendGroupMessage(nodeInstance.ctx, nodeInstance.host, gid, msg)
	if err != nil {
		return cString(err.Error())
	}
	return nil
}

//export StopNode
func StopNode() {
	nodeMutex.Lock()
	defer nodeMutex.Unlock()
	if nodeInstance != nil {
		nodeInstance.cancel()
		nodeInstance.host.Close()
		if corestore.DB != nil {
			_ = corestore.DB.Close()
		}
		nodeInstance = nil
	}
}
