// Command live-client-test runs an opt-in end-to-end test against a public
// Meshsage relay. It starts each client in a separate process because storage
// and protocol state are package singletons. Only temporary local identities
// and test messages are created.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pcircuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/multiformats/go-multiaddr"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

const defaultRelay = "/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95"

var testRelays = []string{
	defaultRelay,
	"/ip4/103.127.138.103/udp/4005/quic-v1/p2p/12D3KooWKEfQUTesCatvbw8QHeZ8bQ6zGgoFpQQSaFLCLkFdNQ26",
	"/ip4/103.127.138.103/udp/4006/quic-v1/p2p/12D3KooWPW7o84MKBFCkVApr3Kq3u91cbiP1nN1VMLVc6W6wNqSU",
}

type nodeInfo struct {
	PeerID string   `json:"peer_id"`
	Addrs  []string `json:"addrs"`
}

func main() {
	child := flag.Bool("child", false, "run an isolated client worker")
	role := flag.String("role", "", "worker role: serve, send, fetchsend, wait")
	dir := flag.String("dir", "", "worker data directory")
	relay := flag.String("relay", defaultRelay, "public QUIC relay multiaddress")
	ready := flag.String("ready", "", "worker ready/info JSON path")
	stop := flag.String("stop", "", "worker stop signal path")
	target := flag.String("target", "", "recipient peer ID")
	addr := flag.String("addr", "", "recipient circuit multiaddress")
	message := flag.String("message", "", "test message text")
	result := flag.String("result", "", "worker result JSON path")
	flag.Parse()

	if *child {
		if err := worker(*role, *dir, *relay, *ready, *stop, *target, *addr, *message, *result); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var runErr error
	if os.Getenv("MESHSAGE_TEST_GROUP_ONLY") == "1" {
		root, err := os.MkdirTemp("", "meshsage-live-group-")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		relay := os.Getenv("MESHSAGE_TEST_RELAY")
		if relay == "" {
			relay = defaultRelay
		}
		runErr = runLiveGroupTest(os.Args[0], root, relay)
		if os.Getenv("MESHSAGE_TEST_KEEP") != "1" {
			_ = os.RemoveAll(root)
		} else {
			fmt.Printf("Live group test artifacts: %s\n", root)
		}
	} else {
		runErr = runLiveTest()
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "LIVE TEST FAILED:", runErr)
		os.Exit(1)
	}
}

func runLiveTest() error {
	root, err := os.MkdirTemp("", "meshsage-live-client-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	relay := os.Getenv("MESHSAGE_TEST_RELAY")
	if relay == "" {
		relay = defaultRelay
	}

	bobDir := filepath.Join(root, "bob")
	if err := os.MkdirAll(bobDir, 0700); err != nil {
		return err
	}
	bobReady, bobStop := filepath.Join(root, "bob.ready"), filepath.Join(root, "bob.stop")
	bob := startWorker(self, root, "bob", "serve", bobDir, relay, bobReady, bobStop, "", "", "", "")
	defer bob.stop(bobStop)
	info, err := waitInfo(bobReady, bob, 50*time.Second)
	if err != nil {
		return fmt.Errorf("start Bob: %w; output: %s", err, bob.output())
	}
	fmt.Printf("Bob ready: peer=%s addresses=%d\n", info.PeerID, len(info.Addrs))
	circuit := firstCircuit(info)
	if circuit == "" {
		return fmt.Errorf("Bob obtained no relay circuit address; output: %s", bob.output())
	}

	aliceDir := filepath.Join(root, "alice")
	if err := os.MkdirAll(aliceDir, 0700); err != nil {
		return err
	}
	msg1 := fmt.Sprintf("live-direct-%d", time.Now().UnixNano())
	send1Path := filepath.Join(root, "send1.json")
	if err := runWorker(self, root, "alice-online", "send", aliceDir, relay, "", "", info.PeerID, circuit, msg1, send1Path); err != nil {
		return fmt.Errorf("online send: %w", err)
	}
	var firstSend struct {
		PeerID            string `json:"peer_id"`
		DirectStreamReady bool   `json:"direct_stream_ready"`
	}
	if err := readJSON(send1Path, &firstSend); err != nil {
		return err
	}
	if err := waitResult(filepath.Join(bobDir, "seen-"+msg1+".json"), 20*time.Second); err != nil {
		return fmt.Errorf("online delivery: %w; Bob: %s", err, bob.output())
	}
	if firstSend.DirectStreamReady {
		fmt.Println("Online encrypted message delivered and persisted by Bob over relay circuit")
	} else {
		fmt.Println("Circuit messaging stream did not open; online send fell back to mailbox and Bob fetched it")
	}

	if err := bob.stop(bobStop); err != nil {
		return fmt.Errorf("stop Bob before offline send: %w", err)
	}
	msg2 := fmt.Sprintf("live-offline-%d", time.Now().UnixNano())
	if err := runWorker(self, root, "alice-offline", "send", aliceDir, relay, "", "", info.PeerID, "", msg2, filepath.Join(root, "send2.json")); err != nil {
		return fmt.Errorf("offline mailbox send: %w", err)
	}
	var queued struct {
		MessageID string `json:"message_id"`
	}
	if err := readJSON(filepath.Join(root, "send2.json"), &queued); err != nil {
		return err
	}
	if queued.MessageID == "" {
		return errors.New("offline sender returned an empty message ID")
	}
	fmt.Println("Offline encrypted message accepted by relay mailbox")

	// A restarted Bob uses the same key and database, fetches with durable ACK,
	// fetches again to exercise duplicate suppression, then replies.
	bob2Stop := filepath.Join(root, "bob2.stop")
	bob2Ready := filepath.Join(root, "bob2.ready")
	bob2Result := filepath.Join(root, "bob2.result.json")
	// firstSend.PeerID is Alice's identity. info.PeerID is Bob's, and using it
	// here would silently make the restarted Bob reply to himself.
	bob2 := startWorker(self, root, "bob-restarted", "fetchsend", bobDir, relay, bob2Ready, bob2Stop, firstSend.PeerID, "", msg2, bob2Result)
	defer bob2.stop(bob2Stop)
	info2, err := waitInfo(bob2Ready, bob2, 50*time.Second)
	if err != nil {
		return fmt.Errorf("restart Bob: %w; output: %s", err, bob2.output())
	}
	if info2.PeerID != info.PeerID {
		return fmt.Errorf("Bob identity changed across restart: %s -> %s", info.PeerID, info2.PeerID)
	}
	if err := waitResult(bob2Result, 35*time.Second); err != nil {
		return fmt.Errorf("Bob mailbox fetch/reply: %w; output: %s", err, bob2.output())
	}
	var bobResult struct {
		Count   int    `json:"count"`
		ReplyID string `json:"reply_id"`
		Reply   string `json:"reply_content"`
	}
	if err := readJSON(bob2Result, &bobResult); err != nil {
		return err
	}
	if bobResult.Count != 1 || bobResult.ReplyID == "" || bobResult.Reply == "" {
		return fmt.Errorf("unexpected Bob restart result: count=%d reply=%q", bobResult.Count, bobResult.ReplyID)
	}
	fmt.Println("Restart preserved Bob identity; mailbox fetch delivered one copy and ACKed; Bob sent encrypted reply")

	// Alice restarts from the same directory and fetches Bob's reply, then sends
	// a second reply to Bob's active relay circuit to verify bidirectional E2EE.
	aliceStop := filepath.Join(root, "alice-restarted.stop")
	aliceResultPath := filepath.Join(root, "alice.result.json")
	aliceRestart := startWorker(self, root, "alice-restarted", "fetchsend", aliceDir, relay, "", aliceStop, info.PeerID, firstCircuit(info2), bobResult.Reply, aliceResultPath)
	defer aliceRestart.stop(aliceStop)
	if err := waitResult(aliceResultPath, 35*time.Second); err != nil {
		return fmt.Errorf("Alice restart/fetch/reply: %w; output: %s", err, aliceRestart.output())
	}
	var aliceResult struct {
		Count   int    `json:"count"`
		PeerID  string `json:"peer_id"`
		ReplyID string `json:"reply_id"`
		Reply   string `json:"reply_content"`
	}
	if err := readJSON(aliceResultPath, &aliceResult); err != nil {
		return err
	}
	var aliceOriginal struct {
		PeerID string `json:"peer_id"`
	}
	if err := readJSON(send1Path, &aliceOriginal); err != nil {
		return err
	}
	if aliceResult.PeerID == "" || aliceResult.ReplyID == "" || aliceResult.Count != 1 || aliceResult.Reply == "" {
		return fmt.Errorf("unexpected Alice restart result: %+v", aliceResult)
	}
	if aliceResult.PeerID != aliceOriginal.PeerID {
		return fmt.Errorf("Alice identity changed across restart: %s -> %s", aliceOriginal.PeerID, aliceResult.PeerID)
	}
	if err := waitResult(filepath.Join(bobDir, "seen-"+aliceResult.Reply+".json"), 20*time.Second); err != nil {
		return fmt.Errorf("post-restart reply delivery: %w", err)
	}
	if err := aliceRestart.stop(aliceStop); err != nil {
		return fmt.Errorf("stop Alice after reply: %w", err)
	}
	if err := bob2.stop(bob2Stop); err != nil {
		return fmt.Errorf("stop Bob after reply: %w", err)
	}
	fmt.Println("Alice identity/session survived restart; Bob's reply fetched once and Alice's reply delivered")
	if os.Getenv("MESHSAGE_TEST_DIRECT_ONLY") == "1" {
		return nil
	}
	return runLiveGroupTest(self, root, relay)
}

// runLiveGroupTest reproduces the reported offline-roster case with disposable
// identities: B joins A's test group, goes offline, A adds C, and restarted B
// must apply the signed group command from its mailbox.
func runLiveGroupTest(self, root, relay string) error {
	bDir, cDir, aDir := filepath.Join(root, "group-b"), filepath.Join(root, "group-c"), filepath.Join(root, "group-a")
	bReady, bStop := filepath.Join(root, "group-b.ready"), filepath.Join(root, "group-b.stop")
	bBoot := startWorker(self, root, "group-b-bootstrap", "serve", bDir, relay, bReady, bStop, "", "", "", "")
	bInfo, err := waitInfo(bReady, bBoot, 50*time.Second)
	if err != nil {
		return fmt.Errorf("group B bootstrap: %w; output: %s", err, bBoot.output())
	}
	if err := bBoot.stop(bStop); err != nil {
		return err
	}

	groupID := fmt.Sprintf("live-group-%d", time.Now().UnixNano())
	aReady, aStop, metaPath := filepath.Join(root, "group-a.ready"), filepath.Join(root, "group-a.trigger"), filepath.Join(root, "group-meta.json")
	a := startWorker(self, root, "group-a", "groupcreate", aDir, relay, aReady, aStop, bInfo.PeerID, "", groupID, metaPath)
	defer a.stop(aStop)
	if _, err := waitInfo(aReady, a, 50*time.Second); err != nil {
		return fmt.Errorf("group A startup: %w; output: %s", err, a.output())
	}
	if err := waitFile(metaPath, a, 25*time.Second); err != nil {
		return fmt.Errorf("create group fixture: %w; output: %s", err, a.output())
	}

	// Reopen B's same identity/database and join from A-signed metadata, then
	// stop it before ADD(C) is emitted.
	bJoinResult := filepath.Join(root, "group-b-joined.json")
	bJoinStop := filepath.Join(root, "group-b-join.stop")
	bJoin := startWorker(self, root, "group-b-join", "groupjoin", bDir, relay, "", bJoinStop, "", "", metaPath, bJoinResult)
	if err := waitFile(bJoinResult, bJoin, 35*time.Second); err != nil {
		return fmt.Errorf("group B join: %w; output: %s", err, bJoin.output())
	}
	groupSuffix := strings.TrimPrefix(groupID, "live-group-")
	onlineText := "live-group-online-" + groupSuffix
	offlineText := "live-group-offline-" + groupSuffix
	afterRestartText := "live-group-after-restart-" + groupSuffix

	// Send a real SECURE group message while B is joined and listening. The
	// existing A host publishes it, avoiding concurrent hosts on one identity.
	if err := os.WriteFile(aStop, []byte("SEND:"+onlineText), 0600); err != nil {
		return err
	}
	if err := waitFile(filepath.Join(aDir, "group-online-sent.json"), a, 45*time.Second); err != nil {
		return fmt.Errorf("online secure group send: %w; A: %s", err, a.output())
	}
	if err := waitResult(filepath.Join(bDir, "seen-"+onlineText+".json"), 20*time.Second); err != nil {
		return fmt.Errorf("online secure group receive: %w; B: %s", err, bJoin.output())
	}
	fmt.Println("Online SECURE group message decrypted and persisted by B")
	if err := bJoin.stop(bJoinStop); err != nil {
		return fmt.Errorf("stop B before offline group message: %w", err)
	}

	cReady, cStop := filepath.Join(root, "group-c.ready"), filepath.Join(root, "group-c.stop")
	c := startWorker(self, root, "group-c", "groupwait", cDir, relay, cReady, cStop, "", "", groupID, filepath.Join(root, "group-c-joined.json"))
	defer c.stop(cStop)
	cInfo, err := waitInfo(cReady, c, 50*time.Second)
	if err != nil {
		return fmt.Errorf("group C startup: %w; output: %s", err, c.output())
	}

	if err := os.WriteFile(aStop, []byte(cInfo.PeerID), 0600); err != nil {
		return err
	}
	addResult := filepath.Join(aDir, "group-added.json")
	if err := waitFile(addResult, a, 45*time.Second); err != nil {
		return fmt.Errorf("A add C: %w; output: %s", err, a.output())
	}
	if err := a.stop(aStop); err != nil {
		return err
	}
	if err := waitFile(filepath.Join(root, "group-c-joined.json"), c, 35*time.Second); err != nil {
		return fmt.Errorf("C invitation acceptance: %w; C output: %s; A output: %s", err, c.output(), a.output())
	}

	// B is offline now. Publish another SECURE group message; the relay should
	// carry its GRPM envelope in B's encrypted mailbox for restart catch-up.
	if err := sendGroupMessage(self, root, "offline", aDir, relay, groupID, offlineText, ""); err != nil {
		return fmt.Errorf("offline secure group send: %w", err)
	}

	// C should receive an invitation snapshot; B should receive the durable
	// GRPM control only after its original process is gone.
	bCheckResult, bCheckStop := filepath.Join(root, "group-b-check.json"), filepath.Join(root, "group-b-check.stop")
	reverseTrigger := ""
	if os.Getenv("MESHSAGE_TEST_GROUP_REVERSE") == "1" {
		reverseTrigger = filepath.Join(root, "group-b-reverse.trigger")
	}
	bCheck := startWorker(self, root, "group-b-restarted", "groupcheck", bDir, relay, "", bCheckStop, cInfo.PeerID, reverseTrigger, groupID, bCheckResult)
	defer bCheck.stop(bCheckStop)
	if err := waitFile(bCheckResult, bCheck, 45*time.Second); err != nil {
		return fmt.Errorf("offline B group mailbox reconciliation: %w; output: %s", err, bCheck.output())
	}
	var membersResult struct {
		Members             []corestore.GroupMemberV2 `json:"members"`
		Applied             bool                      `json:"applied"`
		OfflineMessageCount int                       `json:"offline_message_count"`
	}
	if err := readJSON(bCheckResult, &membersResult); err != nil {
		return err
	}
	if !membersResult.Applied {
		return fmt.Errorf("restarted B did not observe C in group membership: %+v", membersResult)
	}
	if membersResult.OfflineMessageCount != 1 {
		return fmt.Errorf("restarted B did not persist exactly one offline SECURE group message %q: count=%d; B: %s", offlineText, membersResult.OfflineMessageCount, bCheck.output())
	}
	if os.Getenv("MESHSAGE_TEST_GROUP_REVERSE") == "1" {
		aServeStop := filepath.Join(root, "group-a-serve.stop")
		aServeReady := filepath.Join(root, "group-a-serve.restored.json")
		aServe := startWorker(self, root, "group-a-serve", "groupserve", aDir, relay, "", aServeStop, "", "", groupID, aServeReady)
		defer aServe.stop(aServeStop)
		if err := waitFile(aServeReady, aServe, 45*time.Second); err != nil {
			return fmt.Errorf("A group restore: %w; A: %s", err, aServe.output())
		}
		if err := os.WriteFile(reverseTrigger, []byte("send"), 0600); err != nil {
			return err
		}
		if err := waitResult(filepath.Join(aDir, "seen-"+afterRestartText+".json"), 25*time.Second); err != nil {
			return fmt.Errorf("post-restart group message was not received by A: %w; A: %s; B: %s", err, aServe.output(), bCheck.output())
		}
		fmt.Printf("Online/offline SECURE delivery and optional post-restart send passed; group=%s\n", groupID)
	} else {
		fmt.Printf("Online and offline SECURE group delivery passed; restarted B also applied ADD(C); group=%s\n", groupID)
	}
	return nil
}

func sendGroupMessage(self, root, label, dir, relay, groupID, content, keyRecipient string) error {
	stop, result := filepath.Join(root, "group-send-"+label+".trigger"), filepath.Join(root, "group-send-"+label+".json")
	p := startWorker(self, root, "group-send-"+label, "groupsend", dir, relay, "", stop, keyRecipient, "", groupID, result)
	defer p.stop(stop)
	if keyRecipient != "" {
		if err := waitResult(filepath.Join(root, "group-b", "group-key-ready.json"), 40*time.Second); err != nil {
			return fmt.Errorf("B did not receive creator's SECURE group key: %w; sender: %s", err, p.output())
		}
	}
	if err := os.WriteFile(stop, []byte(content), 0600); err != nil {
		return err
	}
	if err := waitFile(result, p, 45*time.Second); err != nil {
		return fmt.Errorf("%w; output: %s", err, p.output())
	}
	return nil
}

func worker(role, dir, relay, ready, stop, target, addr, message, result string) error {
	if dir == "" {
		return errors.New("worker data directory is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keyPath := filepath.Join(dir, "identity.key")
	var priv crypto.PrivKey
	var err error
	if _, err = os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		priv, _, err = corecrypto.GenerateKeyPair()
		if err == nil {
			err = corestore.SavePrivateKey(priv, keyPath)
		}
	} else if err == nil {
		priv, err = corestore.LoadPrivateKey(keyPath)
	}
	if err != nil {
		return err
	}
	rawKey, err := priv.Raw()
	if err != nil {
		return err
	}
	corestore.SetDBEncryptionKey(rawKey)
	if err := corestore.InitDatabase(filepath.Join(dir, "messages.db")); err != nil {
		return err
	}
	defer func() {
		if corestore.DB() != nil {
			_ = corestore.DB().Close()
		}
	}()

	relayAddr, err := multiaddr.NewMultiaddr(relay)
	if err != nil {
		return fmt.Errorf("invalid relay address: %w", err)
	}
	relayInfo, err := peer.AddrInfoFromP2pAddr(relayAddr)
	if err != nil {
		return err
	}
	var relays []peer.AddrInfo
	for _, relayText := range testRelays {
		ma, parseErr := multiaddr.NewMultiaddr(relayText)
		if parseErr != nil {
			return parseErr
		}
		info, parseErr := peer.AddrInfoFromP2pAddr(ma)
		if parseErr != nil {
			return parseErr
		}
		if info.ID == relayInfo.ID {
			relayInfo = info
			relayAddr = ma
		}
		relays = append(relays, *info)
	}
	relaySource := make(chan peer.AddrInfo, len(relays)+1)
	h, err := corenet.NewNode(ctx, corenet.Config{
		ListenAddr: "/ip4/0.0.0.0/tcp/0", PrivateKey: priv,
		StaticRelays: relays, RelaySource: relaySource,
		DataDir: dir, IsClientOnly: true, EnableRelay: true,
	})
	if err != nil {
		return err
	}
	defer h.Close()
	defer cancel()
	if _, err := corenet.SetupDHT(ctx, h); err != nil {
		return err
	}
	coreproto.SetupMessaging(h)
	coreproto.SetupMailbox(h, true)
	coreproto.SetupPreKeyService(h)
	if strings.HasPrefix(role, "group") {
		if err := corenet.SetupPubSub(ctx, h); err != nil {
			return fmt.Errorf("initialize group pubsub: %w", err)
		}
	}
	for _, relay := range relays {
		if err := h.Connect(ctx, relay); err != nil {
			return fmt.Errorf("connect to relay %s: %w", relay.ID, err)
		}
		if err := waitInfra(ctx, h, relay.ID, 20*time.Second); err != nil {
			return err
		}
		if err := coreproto.AutoRefillPreKeys(ctx, h, relay.ID, priv); err != nil {
			return fmt.Errorf("register test pre-keys on %s: %w", relay.ID, err)
		}
	}
	info := nodeInfo{PeerID: h.ID().String()}
	for _, ma := range h.Addrs() {
		info.Addrs = append(info.Addrs, ma.Encapsulate(multiaddr.StringCast("/p2p/"+h.ID().String())).String())
	}
	// Prefer the standard AutoRelay reservation if the stack has completed it.
	// If it has not, explicitly reserve via the already-connected VPS relay so
	// the direct-message phase proves traffic can traverse this relay's circuit.
	if firstCircuit(info) == "" {
		reserveCtx, reserveCancel := context.WithTimeout(ctx, 12*time.Second)
		reservation, reserveErr := libp2pcircuitclient.Reserve(reserveCtx, h, *relayInfo)
		reserveCancel()
		if reserveErr != nil {
			return fmt.Errorf("relay circuit reservation failed: %w", reserveErr)
		}
		_ = reservation
		circuit := relayAddr.Encapsulate(multiaddr.StringCast("/p2p-circuit/p2p/" + h.ID().String()))
		info.Addrs = append(info.Addrs, circuit.String())
	}
	if ready != "" {
		if err := writeJSON(ready, info); err != nil {
			return err
		}
	}

	switch role {
	case "send":
		to, err := peer.Decode(target)
		if err != nil {
			return err
		}
		if to == h.ID() {
			return fmt.Errorf("live-client test must not target the local identity %s", h.ID())
		}
		directStreamReady := false
		var remoteAddr string
		if addr != "" {
			ma, err := multiaddr.NewMultiaddr(addr)
			if err != nil {
				return err
			}
			pinfo, err := peer.AddrInfoFromP2pAddr(ma)
			if err != nil {
				return err
			}
			if err := h.Connect(ctx, *pinfo); err != nil {
				return fmt.Errorf("connect recipient: %w", err)
			}
			if conns := h.Network().ConnsToPeer(to); len(conns) > 0 {
				remoteAddr = conns[0].RemoteMultiaddr().String()
			}
			warmCtx, warmCancel := context.WithTimeout(ctx, 15*time.Second)
			warmStream, warmErr := h.NewStream(libp2pnetwork.WithAllowLimitedConn(warmCtx, "meshsage-live-test"), to, coreproto.MessagingProtocolID)
			warmCancel()
			if warmErr == nil {
				directStreamReady = true
				_ = warmStream.Close()
			}
		}
		id, err := coreproto.SendMessage(ctx, h, priv, to, message)
		if err != nil {
			return err
		}
		return writeJSON(result, map[string]any{"message_id": id, "peer_id": h.ID().String(), "direct_stream_ready": directStreamReady, "recipient_route": remoteAddr})
	case "serve":
		return serveMessages(ctx, h, stop, dir)
	case "fetchsend":
		fetchAllRelays(ctx, h, priv)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			count, err := contentCount(message)
			if err != nil {
				return err
			}
			if count > 0 {
				// Fetch a second time to verify the durable mailbox receipt is idempotent.
				fetchAllRelays(ctx, h, priv)
				count, err = contentCount(message)
				if err != nil {
					return err
				}
				reply := fmt.Sprintf("live-reply-%d", time.Now().UnixNano())
				to, err := peer.Decode(target)
				if err != nil {
					return err
				}
				if to == h.ID() {
					return fmt.Errorf("live-client test must not target the local identity %s", h.ID())
				}
				if addr != "" {
					ma, err := multiaddr.NewMultiaddr(addr)
					if err != nil {
						return err
					}
					pinfo, err := peer.AddrInfoFromP2pAddr(ma)
					if err != nil {
						return err
					}
					if err := h.Connect(ctx, *pinfo); err != nil {
						return fmt.Errorf("connect reply recipient: %w", err)
					}
				}
				replyID, err := coreproto.SendMessage(ctx, h, priv, to, reply)
				if err != nil {
					return fmt.Errorf("send encrypted reply: %w", err)
				}
				if err := writeJSON(result, map[string]any{"count": count, "peer_id": h.ID().String(), "reply_id": replyID, "reply_content": reply}); err != nil {
					return err
				}
				return serveMessages(ctx, h, stop, dir)
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("timed out waiting for mailbox content %q", message)
	case "groupcreate":
		if err := coreproto.JoinGroup(ctx, h, priv, message, []string{target}); err != nil {
			return fmt.Errorf("join fixture group: %w", err)
		}
		meta, err := corestore.LoadGroupMetadata(message)
		if err != nil {
			return err
		}
		if err := writeJSON(result, meta); err != nil {
			return err
		}
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			payload, err := os.ReadFile(stop)
			if err == nil && len(strings.TrimSpace(string(payload))) > 0 {
				command := strings.TrimSpace(string(payload))
				_ = os.Remove(stop)
				if strings.HasPrefix(command, "SEND:") {
					content := strings.TrimPrefix(command, "SEND:")
					to, err := peer.Decode(target)
					if err != nil {
						return err
					}
					invite, err := coreproto.BuildGroupInvitation(h, message, target)
					if err != nil {
						return fmt.Errorf("build group key invitation: %w", err)
					}
					if _, err := coreproto.SendMessage(ctx, h, priv, to, invite); err != nil {
						return fmt.Errorf("send group key invitation: %w", err)
					}
					if err := waitResult(filepath.Join(filepath.Dir(result), "group-b", "group-key-ready.json"), 40*time.Second); err != nil {
						return fmt.Errorf("B did not receive creator's SECURE group key: %w", err)
					}
					if err := coreproto.SendGroupMessage(ctx, h, message, content); err != nil {
						return err
					}
					// Fan-out via encrypted mailbox completes asynchronously.
					time.Sleep(12 * time.Second)
					if err := writeJSON(filepath.Join(dir, "group-online-sent.json"), map[string]string{"content": content}); err != nil {
						return err
					}
					continue
				}
				member := strings.TrimPrefix(command, "ADD:")
				if err := coreproto.SendGroupControlMessage(ctx, h, message, "ADD", member); err != nil {
					return err
				}
				return writeJSON(filepath.Join(dir, "group-added.json"), map[string]bool{"added": true})
			}
		}
	case "groupjoin":
		var meta corestore.GroupMetadata
		if err := readJSON(message, &meta); err != nil {
			return err
		}
		if err := coreproto.JoinGroupProper(ctx, h, priv, meta.GroupID, meta.GroupAlias, meta.CreatorID, meta.GroupType, meta.Signature, meta.CreatedAt, []string{h.ID().String()}); err != nil {
			return err
		}
		if err := writeJSON(result, map[string]bool{"joined": true}); err != nil {
			return err
		}
		serveDone := make(chan error, 1)
		go func() { serveDone <- serveMessages(ctx, h, stop, dir) }()
		keyDeadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(keyDeadline) {
			if key, keyErr := corestore.GetGroupSenderKey(meta.GroupID, meta.CreatorID); keyErr == nil && len(key) == 32 {
				if err := writeJSON(filepath.Join(dir, "group-key-ready.json"), map[string]bool{"ready": true}); err != nil {
					return err
				}
				return <-serveDone
			}
			select {
			case err := <-serveDone:
				return err
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		return errors.New("timed out waiting for creator's secure group key")
	case "groupcheck":
		if err := coreproto.RestoreGroups(ctx, h, priv); err != nil {
			return err
		}
		suffix := strings.TrimPrefix(message, "live-group-")
		offlineText := "live-group-offline-" + suffix
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			fetchAllRelays(ctx, h, priv)
			members, err := corestore.GetGroupMembersV2(message)
			if err != nil {
				return err
			}
			found := false
			for _, member := range members {
				if member.PeerID == target {
					found = true
					break
				}
			}
			count, countErr := contentCount(offlineText)
			if countErr != nil {
				return countErr
			}
			if found && count > 0 {
				if os.Getenv("MESHSAGE_TEST_GROUP_REVERSE") == "1" {
					afterRestartText := "live-group-after-restart-" + suffix
					if err := writeJSON(result, map[string]any{"members": members, "applied": true, "offline_message_count": count}); err != nil {
						return err
					}
					if err := waitFile(addr, nil, 60*time.Second); err != nil {
						return fmt.Errorf("wait for reverse delivery receiver: %w", err)
					}
					if err := coreproto.SendGroupMessage(ctx, h, message, afterRestartText); err != nil {
						return fmt.Errorf("send group message after restart: %w", err)
					}
					time.Sleep(12 * time.Second)
					return serveMessages(ctx, h, stop, dir)
				}
				return writeJSON(result, map[string]any{"members": members, "applied": true, "offline_message_count": count})
			}
			time.Sleep(300 * time.Millisecond)
		}
		members, _ := corestore.GetGroupMembersV2(message)
		_ = writeJSON(result, map[string]any{"members": members, "applied": false})
		return fmt.Errorf("timed out waiting for offline group command")
	case "groupwait":
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			fetchAllRelays(ctx, h, priv)
			members, err := corestore.GetGroupMembersV2(message)
			if err == nil {
				for _, member := range members {
					if member.PeerID == h.ID().String() {
						if err := writeJSON(result, map[string]any{"members": members, "joined": true}); err != nil {
							return err
						}
						return serveMessages(ctx, h, stop, dir)
					}
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		return fmt.Errorf("timed out waiting for group invitation")
	case "groupserve":
		if err := coreproto.RestoreGroups(ctx, h, priv); err != nil {
			return err
		}
		if err := writeJSON(result, map[string]bool{"restored": true}); err != nil {
			return err
		}
		return serveMessages(ctx, h, stop, dir)
	case "groupsend":
		if err := coreproto.RestoreGroups(ctx, h, priv); err != nil {
			return err
		}
		if target != "" {
			to, err := peer.Decode(target)
			if err != nil {
				return err
			}
			invite, err := coreproto.BuildGroupInvitation(h, message, target)
			if err != nil {
				return fmt.Errorf("build group key invitation: %w", err)
			}
			if _, err := coreproto.SendMessage(ctx, h, priv, to, invite); err != nil {
				return fmt.Errorf("send group key invitation: %w", err)
			}
		}
		if err := waitFile(stop, nil, 45*time.Second); err != nil {
			return err
		}
		content, err := os.ReadFile(stop)
		if err != nil {
			return err
		}
		text := strings.TrimSpace(string(content))
		if text == "" {
			return errors.New("group send trigger had empty message")
		}
		if err := coreproto.SendGroupMessage(ctx, h, message, text); err != nil {
			return err
		}
		// SendGroupMessage launches GRPM mailbox fan-out asynchronously. Keep
		// this isolated sender alive long enough for that goroutine to finish.
		time.Sleep(12 * time.Second)
		return writeJSON(result, map[string]any{"sent": true, "content": text})
	default:
		return fmt.Errorf("unknown worker role %q", role)
	}
}

func serveMessages(ctx context.Context, h host.Host, stop, dataDir string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	fetchTicker := time.NewTicker(2 * time.Second)
	defer fetchTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if stop != "" {
				if _, err := os.Stat(stop); err == nil {
					return nil
				}
			}
			rows, err := corestore.DB().Query(`SELECT content, COUNT(*) FROM messages GROUP BY content`)
			if err != nil {
				return err
			}
			type messageCount struct {
				content string
				count   int
			}
			var counts []messageCount
			for rows.Next() {
				var content string
				var count int
				if err := rows.Scan(&content, &count); err != nil {
					rows.Close()
					return err
				}
				counts = append(counts, messageCount{content: content, count: count})
			}
			rows.Close()
			for _, entry := range counts {
				if strings.HasPrefix(entry.content, "live-") {
					_ = writeJSON(filepath.Join(dataDir, "seen-"+entry.content+".json"), map[string]any{"count": entry.count, "content": entry.content})
				}
			}
		case <-fetchTicker.C:
			fetchAllRelays(ctx, h, h.Peerstore().PrivKey(h.ID()))
		}
	}
}

func contentCount(content string) (int, error) {
	var count int
	err := corestore.DB().QueryRow(`SELECT COUNT(*) FROM messages WHERE content = ?`, content).Scan(&count)
	return count, err
}

func fetchAllRelays(ctx context.Context, h host.Host, priv crypto.PrivKey) {
	for _, p := range h.Network().Peers() {
		protos, _ := h.Peerstore().GetProtocols(p)
		for _, proto := range protos {
			if string(proto) == coreproto.InfrastructureProtocolID {
				coreproto.FetchMailboxMessages(ctx, h, p, priv)
				break
			}
		}
	}
}

func waitInfra(ctx context.Context, h host.Host, id peer.ID, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		protos, _ := h.Peerstore().GetProtocols(id)
		for _, p := range protos {
			if string(p) == coreproto.InfrastructureProtocolID {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("relay %s did not advertise mailbox infrastructure protocols", id)
}

type childProc struct {
	cmd     *exec.Cmd
	logPath string
	stopped bool
	done    chan error
}

func startWorker(self, root, label, role, dir, relay, ready, stop, target, addr, msg, result string) *childProc {
	logPath := filepath.Join(root, label+".log")
	cmd := exec.Command(self, "-child", "-role", role, "-dir", dir, "-relay", relay, "-ready", ready, "-stop", stop, "-target", target, "-addr", addr, "-message", msg, "-result", result)
	logFile, _ := os.Create(logPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	p := &childProc{cmd: cmd, logPath: logPath, done: make(chan error, 1)}
	if err := cmd.Start(); err != nil {
		p.stopped = true
		_ = logFile.Close()
		p.done <- err
	} else {
		go func() { p.done <- cmd.Wait(); _ = logFile.Close() }()
	}
	return p
}
func runWorker(self, root, label, role, dir, relay, ready, stop, target, addr, msg, result string) error {
	p := startWorker(self, root, label, role, dir, relay, ready, stop, target, addr, msg, result)
	if p.cmd.Process == nil {
		return errors.New("failed to start worker")
	}
	select {
	case err := <-p.done:
		p.stopped = true
		if err != nil {
			return fmt.Errorf("%w; output: %s", err, p.output())
		}
		return err
	case <-time.After(60 * time.Second):
		_ = p.cmd.Process.Kill()
		p.stopped = true
		return fmt.Errorf("worker timed out; output: %s", p.output())
	}
}
func (p *childProc) stop(path string) error {
	if p == nil || p.stopped || p.cmd.Process == nil {
		return nil
	}
	_ = os.WriteFile(path, []byte("stop"), 0600)
	select {
	case err := <-p.done:
		p.stopped = true
		return err
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		p.stopped = true
		return errors.New("worker failed to stop cleanly")
	}
}
func (p *childProc) output() string { b, _ := os.ReadFile(p.logPath); return string(b) }

func waitInfo(path string, done *childProc, timeout time.Duration) (nodeInfo, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var info nodeInfo
		if err := readJSON(path, &info); err == nil && info.PeerID != "" {
			return info, nil
		}
		if done != nil && done.cmd.ProcessState != nil {
			return info, errors.New("worker exited before becoming ready")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nodeInfo{}, errors.New("timed out waiting for client ready state")
}
func waitResult(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("timed out waiting for expected delivery result")
}

func waitFile(path string, done *childProc, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if done != nil {
			select {
			case <-done.done:
				if _, err := os.Stat(path); err == nil {
					return nil
				}
				return fmt.Errorf("worker exited before writing %s: %s", path, done.output())
			default:
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", path)
}
func firstCircuit(info nodeInfo) string {
	for _, a := range info.Addrs {
		if strings.Contains(a, "/p2p-circuit/") {
			return a
		}
	}
	return ""
}
func writeJSON(path string, value any) error {
	if path == "" {
		return errors.New("empty result path")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}
