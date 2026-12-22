package network

// Minimal BitTorrent Mainline DHT client for BEP-44 mutable items: an
// iterative Kademlia lookup (parallel queries that converge on the nodes
// closest to the target) plus `get` and `put`.
//
// Items live on the ~8 nodes closest to sha1(pubkey||salt) and expire after
// about two hours, so they must be re-put regularly. A signed item can be
// re-put by anyone holding (value, seq, sig); no private key is needed.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"
)

const (
	dhtK             = 8 // closest nodes that store an item
	dhtAlpha         = 8 // parallel queries per round
	dhtRoundTimeout  = 1200 * time.Millisecond
	dhtMaxRounds     = 14
	dhtMaxCandidates = 256
)

// BEP44Item is a signed mutable item as stored in the DHT.
type BEP44Item struct {
	PublicKey ed25519.PublicKey
	Salt      []byte
	Seq       int64
	Value     []byte // raw bytes, stored as a bencoded byte string
	Sig       []byte
}

// Verify checks the item's BEP-44 signature.
func (it *BEP44Item) Verify() bool {
	return VerifyBEP44Mutable(it.PublicKey, it.Salt, it.Seq, it.Value, it.Sig)
}

type dhtNode struct {
	id    [20]byte
	addr  *net.UDPAddr
	token []byte
}

type dhtLookupResult struct {
	closest []dhtNode // responders, closest first, with write tokens
	best    *BEP44Item
}

func xorLess(target, a, b [20]byte) bool {
	for i := 0; i < 20; i++ {
		da, db := a[i]^target[i], b[i]^target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

// bep44Lookup runs an iterative `get` lookup for target and returns the
// closest responding nodes (with tokens) and the newest valid item seen.
func bep44Lookup(ctx context.Context, routers []string, target [20]byte, pub ed25519.PublicKey, salt []byte) (*dhtLookupResult, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var selfID [20]byte
	_, _ = rand.Read(selfID[:])

	type cand struct {
		node    dhtNode
		hasID   bool
		queried bool
		replied bool
	}
	cands := map[string]*cand{}
	// Learned nodes must be public; configured routers are taken as given.
	addCand := func(addr *net.UDPAddr, id *[20]byte, router bool) {
		if addr == nil || addr.Port == 0 || addr.IP.IsUnspecified() {
			return
		}
		if !router && (addr.IP.IsLoopback() || addr.IP.IsPrivate()) {
			return
		}
		key := addr.String()
		if c, ok := cands[key]; ok {
			if id != nil && !c.hasID {
				c.node.id, c.hasID = *id, true
			}
			return
		}
		if len(cands) >= dhtMaxCandidates {
			return
		}
		c := &cand{node: dhtNode{addr: addr}}
		if id != nil {
			c.node.id, c.hasID = *id, true
		}
		cands[key] = c
	}
	for _, r := range routers {
		if ua, err := net.ResolveUDPAddr("udp4", r); err == nil {
			addCand(ua, nil, true)
		}
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("no reachable DHT bootstrap routers")
	}

	res := &dhtLookupResult{}
	buf := make([]byte, 4096)
	var txSeq uint16
	sorted := func() []*cand {
		list := make([]*cand, 0, len(cands))
		for _, c := range cands {
			list = append(list, c)
		}
		sort.Slice(list, func(i, j int) bool {
			// Routers (no ID yet) go first so the lookup can start.
			if list[i].hasID != list[j].hasID {
				return !list[i].hasID
			}
			return xorLess(target, list[i].node.id, list[j].node.id)
		})
		return list
	}

	for round := 0; round < dhtMaxRounds && ctx.Err() == nil; round++ {
		// Stop once the K closest known nodes have all been queried.
		list := sorted()
		var batch []*cand
		known := 0
		for _, c := range list {
			if c.hasID && c.queried && !c.replied {
				continue // unresponsive: ignore for convergence
			}
			if known >= dhtK && c.hasID {
				break
			}
			if c.hasID {
				known++
			}
			if !c.queried && len(batch) < dhtAlpha {
				batch = append(batch, c)
			}
		}
		if len(batch) == 0 {
			break
		}
		pending := map[string]*cand{}
		for _, c := range batch {
			c.queried = true
			txSeq++
			tx := []byte{byte(txSeq >> 8), byte(txSeq)}
			pending[string(tx)] = c
			_, _ = conn.WriteToUDP(encodeKRPCGet(tx, selfID[:], target[:]), c.node.addr)
		}
		deadline := time.Now().Add(dhtRoundTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		for len(pending) > 0 {
			_ = conn.SetReadDeadline(deadline)
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			msg, err := decodeKRPCMessage(buf[:n])
			if err != nil {
				continue
			}
			c, ok := pending[string(msg.tx)]
			if !ok || !c.node.addr.IP.Equal(from.IP) || c.node.addr.Port != from.Port {
				continue
			}
			delete(pending, string(msg.tx))
			if msg.kind != "r" || len(msg.id) != 20 {
				continue
			}
			c.replied = true
			copy(c.node.id[:], msg.id)
			c.hasID = true
			c.node.token = msg.token
			for _, nd := range msg.nodes {
				id := nd.id
				addCand(nd.addr, &id, false)
			}
			if len(msg.v) > 0 && pub != nil && bytes.Equal(msg.k, pub) {
				item := &BEP44Item{PublicKey: pub, Salt: salt, Seq: msg.seq, Value: msg.v, Sig: msg.sig}
				if item.Verify() && (res.best == nil || item.Seq > res.best.Seq) {
					res.best = item
				}
			}
		}
	}

	for _, c := range sorted() {
		if c.replied && c.hasID {
			res.closest = append(res.closest, c.node)
			if len(res.closest) >= dhtK {
				break
			}
		}
	}
	if len(res.closest) == 0 {
		return res, fmt.Errorf("no DHT node answered")
	}
	return res, nil
}

// GetBEP44Item returns the newest valid item for (pub, salt).
func GetBEP44Item(ctx context.Context, routers []string, pub ed25519.PublicKey, salt []byte) (*BEP44Item, error) {
	target, err := ComputeBEP44Target(pub, salt)
	if err != nil {
		return nil, err
	}
	if len(routers) == 0 {
		routers = DefaultMainlineDHTRouters
	}
	res, err := bep44Lookup(ctx, routers, target, pub, salt)
	if res != nil && res.best != nil {
		return res.best, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("BEP-44 record not found on Mainline DHT")
}

// PutBEP44Item stores (or refreshes) a signed item on the nodes closest to its
// target and returns how many accepted it.
func PutBEP44Item(ctx context.Context, routers []string, item *BEP44Item) (int, error) {
	if item == nil || !item.Verify() {
		return 0, fmt.Errorf("invalid or unsigned BEP-44 item")
	}
	if len(item.Value) > MaxBEP44PayloadBytes {
		return 0, ErrSeedBundleOversized
	}
	target, err := ComputeBEP44Target(item.PublicKey, item.Salt)
	if err != nil {
		return 0, err
	}
	if len(routers) == 0 {
		routers = DefaultMainlineDHTRouters
	}
	res, err := bep44Lookup(ctx, routers, target, item.PublicKey, item.Salt)
	if err != nil {
		return 0, err
	}
	if res.best != nil && res.best.Seq > item.Seq {
		return 0, fmt.Errorf("DHT holds a newer item (seq %d > %d)", res.best.Seq, item.Seq)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var selfID [20]byte
	_, _ = rand.Read(selfID[:])

	pending := map[string]bool{}
	for i, nd := range res.closest {
		if len(nd.token) == 0 {
			continue
		}
		tx := []byte{'p', byte(i)}
		pending[string(tx)] = true
		_, _ = conn.WriteToUDP(encodeKRPCPut(tx, selfID[:], nd.token, item), nd.addr)
	}
	stored := 0
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 2048)
	for len(pending) > 0 {
		_ = conn.SetReadDeadline(deadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		msg, err := decodeKRPCMessage(buf[:n])
		if err != nil || !pending[string(msg.tx)] {
			continue
		}
		delete(pending, string(msg.tx))
		if msg.kind == "r" {
			stored++
		}
	}
	if stored == 0 {
		return 0, fmt.Errorf("no DHT node accepted the item")
	}
	return stored, nil
}

func encodeKRPCPut(tx, selfID, token []byte, item *BEP44Item) []byte {
	a := map[string][]byte{
		"id":    bencodeBytes(selfID),
		"k":     bencodeBytes(item.PublicKey),
		"seq":   []byte("i" + strconv.FormatInt(item.Seq, 10) + "e"),
		"sig":   bencodeBytes(item.Sig),
		"token": bencodeBytes(token),
		"v":     bencodeBytes(item.Value),
	}
	if len(item.Salt) > 0 {
		a["salt"] = bencodeBytes(item.Salt)
	}
	return bencodeDictRaw(map[string][]byte{
		"a": bencodeDictRaw(a),
		"q": bencodeBytes([]byte("put")),
		"t": bencodeBytes(tx),
		"y": bencodeBytes([]byte("q")),
	})
}

type krpcCompactNode struct {
	id   [20]byte
	addr *net.UDPAddr
}

type krpcMessage struct {
	tx    []byte
	kind  string // "r" or "e"
	id    []byte
	token []byte
	nodes []krpcCompactNode
	v     []byte
	k     []byte
	sig   []byte
	seq   int64
}

func decodeKRPCMessage(data []byte) (*krpcMessage, error) {
	top, _, err := parseBencodeDict(data, 0)
	if err != nil {
		return nil, err
	}
	m := &krpcMessage{}
	m.tx, _ = top["t"].([]byte)
	if y, ok := top["y"].([]byte); ok {
		m.kind = string(y)
	}
	r, ok := top["r"].(map[string]any)
	if !ok {
		return m, nil
	}
	m.id, _ = r["id"].([]byte)
	m.token, _ = r["token"].([]byte)
	m.v, _ = r["v"].([]byte)
	m.k, _ = r["k"].([]byte)
	m.sig, _ = r["sig"].([]byte)
	m.seq, _ = r["seq"].(int64)
	if compact, ok := r["nodes"].([]byte); ok {
		for i := 0; i+26 <= len(compact); i += 26 {
			var nd krpcCompactNode
			copy(nd.id[:], compact[i:i+20])
			nd.addr = &net.UDPAddr{
				IP:   net.IPv4(compact[i+20], compact[i+21], compact[i+22], compact[i+23]),
				Port: int(binary.BigEndian.Uint16(compact[i+24 : i+26])),
			}
			m.nodes = append(m.nodes, nd)
		}
	}
	return m, nil
}
