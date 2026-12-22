package network

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeDHTNode answers KRPC get/put like a Mainline node that supports BEP-44.
type fakeDHTNode struct {
	conn  *net.UDPConn
	id    [20]byte
	mu    sync.Mutex
	items map[string]map[string]any // target -> stored put args
	puts  int
}

func newFakeDHTNode(t *testing.T) *fakeDHTNode {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	n := &fakeDHTNode{conn: conn, items: map[string]map[string]any{}}
	_, _ = rand.Read(n.id[:])
	go n.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return n
}

func (n *fakeDHTNode) addr() string { return n.conn.LocalAddr().String() }

func (n *fakeDHTNode) serve() {
	buf := make([]byte, 4096)
	for {
		sz, from, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		top, _, err := parseBencodeDict(buf[:sz], 0)
		if err != nil {
			continue
		}
		tx, _ := top["t"].([]byte)
		q, _ := top["q"].([]byte)
		a, _ := top["a"].(map[string]any)
		r := map[string][]byte{"id": bencodeBytes(n.id[:]), "token": bencodeBytes([]byte("tok"))}
		switch string(q) {
		case "get":
			target, _ := a["target"].([]byte)
			n.mu.Lock()
			if it, ok := n.items[string(target)]; ok {
				for _, k := range []string{"k", "sig", "v"} {
					r[k] = bencodeBytes(it[k].([]byte))
				}
				r["seq"] = []byte("i" + itoa(it["seq"].(int64)) + "e")
			}
			n.mu.Unlock()
		case "put":
			k, _ := a["k"].([]byte)
			salt, _ := a["salt"].([]byte)
			tok, _ := a["token"].([]byte)
			item := &BEP44Item{PublicKey: k, Salt: salt, Seq: a["seq"].(int64), Value: a["v"].([]byte), Sig: a["sig"].([]byte)}
			if string(tok) != "tok" || !item.Verify() {
				continue
			}
			target, _ := ComputeBEP44Target(k, salt)
			n.mu.Lock()
			n.items[string(target[:])] = a
			n.puts++
			n.mu.Unlock()
			delete(r, "token")
		default:
			continue
		}
		resp := bencodeDictRaw(map[string][]byte{"r": bencodeDictRaw(r), "t": bencodeBytes(tx), "y": bencodeBytes([]byte("r"))})
		_, _ = n.conn.WriteToUDP(resp, from)
	}
}

func itoa(v int64) string { return string(appendInt(nil, v)) }

func appendInt(b []byte, v int64) []byte {
	if v < 0 {
		b = append(b, '-')
		v = -v
	}
	if v >= 10 {
		b = appendInt(b, v/10)
	}
	return append(b, byte('0'+v%10))
}

func TestBEP44PutThenGetRoundTrip(t *testing.T) {
	nodes := []*fakeDHTNode{newFakeDHTNode(t), newFakeDHTNode(t), newFakeDHTNode(t)}
	routers := []string{nodes[0].addr(), nodes[1].addr(), nodes[2].addr()}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	salt := []byte(DefaultBEP44Salt)
	sign := func(seq int64, v string) *BEP44Item {
		sig, err := SignBEP44Mutable(priv, salt, seq, []byte(v))
		require.NoError(t, err)
		return &BEP44Item{PublicKey: pub, Salt: salt, Seq: seq, Value: []byte(v), Sig: sig}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	n, err := PutBEP44Item(ctx, routers, sign(5, "relays-v5"))
	require.NoError(t, err)
	require.Equal(t, 3, n)

	got, err := GetBEP44Item(ctx, routers, pub, salt)
	require.NoError(t, err)
	require.Equal(t, "relays-v5", string(got.Value))
	require.Equal(t, int64(5), got.Seq)

	// An older version must not overwrite a newer one.
	_, err = PutBEP44Item(ctx, routers, sign(4, "relays-v4"))
	require.Error(t, err)

	// A tampered item is refused before anything is sent.
	bad := sign(6, "relays-v6")
	bad.Value = []byte("relays-evil")
	_, err = PutBEP44Item(ctx, routers, bad)
	require.Error(t, err)

	// A record signed by someone else is ignored by readers of pub.
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = otherPub
	sig, _ := SignBEP44Mutable(otherPriv, salt, 9, []byte("forged"))
	forged := &BEP44Item{PublicKey: pub, Salt: salt, Seq: 9, Value: []byte("forged"), Sig: sig}
	require.False(t, forged.Verify())
}
