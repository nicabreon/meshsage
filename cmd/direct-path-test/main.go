// Command direct-path-test is an opt-in manual check of the direct-path
// feature: two clients on the same machine/LAN first meet through a public
// relay, exchange their direct addresses over E2EE, and should then talk
// over a direct LAN connection; restarted without any relay they should
// reconnect from cached addresses alone.
//
// Each client is one process (storage is a package singleton), driven by
// command files: write a line to <dir>/cmd and read <dir>/out.log.
//
//	send <peerID> <circuitAddr|-> <text>
//	profile <peerID>
//	status <peerID>
//	stop
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pcircuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/multiformats/go-multiaddr"
	corecrypto "github.com/nicabreon/meshsage/pkg/crypto"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	coreproto "github.com/nicabreon/meshsage/pkg/protocol"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

var relays = []string{
	"/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95",
	"/ip4/103.127.138.103/udp/4005/quic-v1/p2p/12D3KooWKEfQUTesCatvbw8QHeZ8bQ6zGgoFpQQSaFLCLkFdNQ26",
	"/ip4/103.127.138.103/udp/4006/quic-v1/p2p/12D3KooWPW7o84MKBFCkVApr3Kq3u91cbiP1nN1VMLVc6W6wNqSU",
}

func main() {
	dir := flag.String("dir", "", "client data directory")
	port := flag.Int("port", 0, "fixed QUIC port")
	useRelay := flag.Bool("relay", true, "connect to the public relays")
	flag.Parse()
	out, err := os.OpenFile(filepath.Join(*dir, "out.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	say := func(f string, a ...any) { fmt.Fprintf(out, time.Now().Format("15:04:05 ")+f+"\n", a...) }
	if err := run(*dir, *port, *useRelay, say); err != nil {
		say("FATAL %v", err)
		os.Exit(1)
	}
}

func run(dir string, port int, useRelay bool, say func(string, ...any)) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keyPath := filepath.Join(dir, "identity.key")
	var priv crypto.PrivKey
	var err error
	if _, err = os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		if priv, _, err = corecrypto.GenerateKeyPair(); err == nil {
			err = corestore.SavePrivateKey(priv, keyPath)
		}
	} else if err == nil {
		priv, err = corestore.LoadPrivateKey(keyPath)
	}
	if err != nil {
		return err
	}
	raw, err := priv.Raw()
	if err != nil {
		return err
	}
	corestore.SetDBEncryptionKey(raw)
	if err := corestore.InitDatabase(filepath.Join(dir, "messages.db")); err != nil {
		return err
	}
	defer corestore.DB().Close()

	var infos []peer.AddrInfo
	if useRelay {
		for _, r := range relays {
			info, err := peer.AddrInfoFromString(r)
			if err != nil {
				return err
			}
			infos = append(infos, *info)
		}
	}
	h, err := corenet.NewNode(ctx, corenet.Config{
		ListenAddr: fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", port), PrivateKey: priv,
		StaticRelays: infos, RelaySource: make(chan peer.AddrInfo, 4),
		DataDir: dir, IsClientOnly: true, EnableRelay: useRelay,
	})
	if err != nil {
		return err
	}
	defer h.Close()
	coreproto.SetupMessaging(h)
	coreproto.SetupMailbox(h, true)
	coreproto.SetupPreKeyService(h)
	if _, err := coreproto.EnsureLocalPreKeyStock(h.ID(), priv, coreproto.DefaultMinLocalPreKeys); err != nil {
		return err
	}
	isContact := func(p peer.ID) bool { return corestore.HasSession(p.String()) }
	coreproto.SetDirectAddrsHost(h)
	corenet.StartDirectPath(ctx, h, corenet.DirectPathConfig{
		IsContact: isContact, CachedAddrs: coreproto.CachedContactDirectAddrs,
		RecentContacts: coreproto.RecentDirectContacts, OnDirect: coreproto.RecordDirectSuccess,
		OnLocalAddrsChanged: func() { coreproto.AnnounceDirectAddrs(ctx, h, isContact) },
	})

	circuit := ""
	for _, r := range infos {
		if err := h.Connect(ctx, r); err != nil {
			say("relay %s connect failed: %v", r.ID, err)
			continue
		}
		time.Sleep(2 * time.Second)
		_ = coreproto.AutoRefillPreKeys(ctx, h, r.ID, priv)
		if circuit == "" {
			rctx, rcancel := context.WithTimeout(ctx, 12*time.Second)
			_, err := libp2pcircuitclient.Reserve(rctx, h, r)
			rcancel()
			if err == nil {
				circuit = r.Addrs[0].Encapsulate(multiaddr.StringCast("/p2p/" + r.ID.String() + "/p2p-circuit/p2p/" + h.ID().String())).String()
			}
		}
	}
	say("READY %s %s local=%v", h.ID(), orDash(circuit), corenet.LocalDirectAddrs(h))
	return serve(ctx, h, priv, dir, say)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func connSummary(h host.Host, p peer.ID) string {
	var parts []string
	for _, c := range h.Network().ConnsToPeer(p) {
		kind := "DIRECT"
		if strings.Contains(c.RemoteMultiaddr().String(), "/p2p-circuit") {
			kind = "RELAY"
		}
		parts = append(parts, kind+" "+c.RemoteMultiaddr().String())
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, " | ")
}

func serve(ctx context.Context, h host.Host, priv crypto.PrivKey, dir string, say func(string, ...any)) error {
	cmdPath := filepath.Join(dir, "cmd")
	seen := map[string]bool{}
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		if rows, err := corestore.DB().Query(`SELECT content FROM messages`); err == nil {
			for rows.Next() {
				var c string
				if rows.Scan(&c) == nil && strings.HasPrefix(c, "dp-") && !seen[c] {
					seen[c] = true
					say("RECV %s", c)
				}
			}
			rows.Close()
		}
		b, err := os.ReadFile(cmdPath)
		if err != nil || len(b) == 0 {
			continue
		}
		_ = os.Remove(cmdPath)
		f := strings.Fields(strings.TrimSpace(string(b)))
		if len(f) == 0 {
			continue
		}
		var target peer.ID
		if len(f) > 1 {
			if target, err = peer.Decode(f[1]); err != nil {
				say("ERR bad peer: %v", err)
				continue
			}
		}
		switch f[0] {
		case "stop":
			say("STOPPED")
			return nil
		case "status":
			say("STATUS %s", connSummary(h, target))
		case "profile":
			c, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := coreproto.SendProfileKeyShare(c, h, target)
			cancel()
			say("PROFILE err=%v", err)
		case "send":
			if len(f) < 4 {
				say("ERR usage")
				continue
			}
			if f[2] != "-" {
				if info, err := peer.AddrInfoFromString(f[2]); err == nil {
					c, cancel := context.WithTimeout(ctx, 20*time.Second)
					err = h.Connect(c, *info)
					cancel()
					if err != nil {
						say("connect via relay failed: %v", err)
					}
				}
			}
			c, cancel := context.WithTimeout(ctx, 60*time.Second)
			id, err := coreproto.SendMessage(c, h, priv, target, f[3])
			cancel()
			say("SENT %s id=%s err=%v route=%s", f[3], id, err, connSummary(h, target))
		}
	}
	return nil
}
