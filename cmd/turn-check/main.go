// turn-check obtains short-lived credentials from a connected pinned relay,
// performs two TURN allocations, and verifies a packet echo through coturn.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	turnsvc "github.com/nicabreon/meshsage/pkg/turn"
	pionturn "github.com/pion/turn/v4"
)

type stringList []string

func (s *stringList) String() string         { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error { *s = append(*s, value); return nil }

func main() {
	var peers stringList
	flag.Var(&peers, "peer", "pinned relay multiaddress (repeat for failover)")
	realm := flag.String("realm", "meshsage.p2p", "coturn realm configured on the relay")
	flag.Parse()
	if len(peers) == 0 {
		peers = append(peers, "/ip4/103.127.138.103/udp/4004/quic-v1/p2p/12D3KooWFZTmWWGaeNFY7ro95DtiSoV5txAqv6iZCERy6vLWTA95")
		peers = append(peers, "/ip4/103.127.138.103/udp/4005/quic-v1/p2p/12D3KooWKEfQUTesCatvbw8QHeZ8bQ6zGgoFpQQSaFLCLkFdNQ26")
		peers = append(peers, "/ip4/103.127.138.103/udp/4006/quic-v1/p2p/12D3KooWPW7o84MKBFCkVApr3Kq3u91cbiP1nN1VMLVc6W6wNqSU")
	}
	if err := run(peers, *realm); err != nil {
		fmt.Fprintln(os.Stderr, "turn-check:", err)
		os.Exit(1)
	}
}

func run(peerAddrs []string, realm string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		return fmt.Errorf("create client host: %w", err)
	}
	defer h.Close()
	var credentials turnsvc.Credentials
	var relayID peer.ID
	var lastErr error
	for _, raw := range peerAddrs {
		ma, parseErr := multiaddr.NewMultiaddr(raw)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		info, parseErr := peer.AddrInfoFromP2pAddr(ma)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		if err = h.Connect(ctx, *info); err != nil {
			lastErr = err
			continue
		}
		credentials, err = turnsvc.Client(ctx, h, info.ID)
		if err == nil {
			relayID = info.ID
			break
		}
		lastErr = err
	}
	if relayID == "" {
		if lastErr != nil {
			return fmt.Errorf("could not obtain TURN credentials from a pinned relay: %w", lastErr)
		}
		return fmt.Errorf("no valid pinned relay address was provided")
	}
	serverAddr, err := turnAddress(credentials.URLs[0])
	if err != nil {
		return err
	}
	allocA, err := newAllocation(ctx, serverAddr, realm, credentials.Username, credentials.Credential)
	if err != nil {
		return fmt.Errorf("first TURN allocation: %w", err)
	}
	defer allocA.close()
	allocB, err := newAllocation(ctx, serverAddr, realm, credentials.Username, credentials.Credential)
	if err != nil {
		return fmt.Errorf("second TURN allocation: %w", err)
	}
	defer allocB.close()
	if err = permissionWithin(ctx, allocA, allocB.packet.LocalAddr()); err != nil {
		return fmt.Errorf("first TURN permission: %w", err)
	}
	if err = permissionWithin(ctx, allocB, allocA.packet.LocalAddr()); err != nil {
		return fmt.Errorf("second TURN permission: %w", err)
	}
	bytes, err := echoThroughRelay(allocA.packet, allocB.packet)
	if err != nil {
		return fmt.Errorf("TURN data echo: %w", err)
	}
	result := struct {
		Peer             string `json:"peer"`
		AllocationPassed bool   `json:"allocation_passed"`
		EchoPassed       bool   `json:"echo_passed"`
		Bytes            int    `json:"bytes"`
		TTLSeconds       int64  `json:"ttl_seconds"`
	}{relayID.String(), true, true, bytes, credentials.ExpiresAt - time.Now().Unix()}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		return err
	}
	return nil
}

func turnAddress(raw string) (string, error) {
	idx := strings.IndexByte(raw, ':')
	if idx < 0 {
		return "", fmt.Errorf("invalid TURN URL")
	}
	u, err := url.Parse("//" + raw[idx+1:])
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid TURN endpoint")
	}
	return u.Host, nil
}

type allocation struct {
	client *pionturn.Client
	packet net.PacketConn
	base   net.PacketConn
}

func newAllocation(ctx context.Context, addr, realm, username, password string) (*allocation, error) {
	base, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	c, err := pionturn.NewClient(&pionturn.ClientConfig{STUNServerAddr: addr, TURNServerAddr: addr, Username: username, Password: password, Realm: realm, Conn: base, RTO: 400 * time.Millisecond})
	if err != nil {
		base.Close()
		return nil, err
	}
	if err = c.Listen(); err != nil {
		c.Close()
		base.Close()
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type allocationResult struct {
		packet net.PacketConn
		err    error
	}
	resultCh := make(chan allocationResult, 1)
	go func() {
		packet, allocateErr := c.Allocate()
		if opCtx.Err() != nil && packet != nil {
			_ = packet.Close()
		}
		resultCh <- allocationResult{packet, allocateErr}
	}()
	var packet net.PacketConn
	select {
	case result := <-resultCh:
		packet, err = result.packet, result.err
	case <-opCtx.Done():
		c.Close()
		_ = base.Close()
		return nil, fmt.Errorf("allocation deadline: %w", opCtx.Err())
	}
	if err != nil {
		c.Close()
		base.Close()
		return nil, err
	}
	return &allocation{client: c, packet: packet, base: base}, nil
}

func permissionWithin(ctx context.Context, a *allocation, destination net.Addr) error {
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { err := a.client.CreatePermission(destination); result <- err }()
	select {
	case err := <-result:
		return err
	case <-opCtx.Done():
		a.client.Close()
		_ = a.packet.Close()
		_ = a.base.Close()
		return fmt.Errorf("permission deadline: %w", opCtx.Err())
	}
}

func (a *allocation) close() { _ = a.packet.Close(); a.client.Close(); _ = a.base.Close() }

func echoThroughRelay(sender, receiver net.PacketConn) (int, error) {
	deadline := time.Now().Add(5 * time.Second)
	if err := sender.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if err := receiver.SetDeadline(deadline); err != nil {
		return 0, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, err
	}
	payload := append([]byte("meshsage-turn-check:"), []byte(hex.EncodeToString(nonce[:]))...)
	type result struct {
		data []byte
		err  error
	}
	returned := make(chan result, 1)
	go func() {
		buf := make([]byte, 256)
		n, from, err := receiver.ReadFrom(buf)
		if err != nil {
			returned <- result{err: err}
			return
		}
		if string(buf[:n]) != string(payload) {
			returned <- result{err: fmt.Errorf("echo payload mismatch")}
			return
		}
		_, err = receiver.WriteTo(buf[:n], from)
		returned <- result{data: append([]byte(nil), buf[:n]...), err: err}
	}()
	if _, err := sender.WriteTo(payload, receiver.LocalAddr()); err != nil {
		return 0, err
	}
	buf := make([]byte, 256)
	n, _, err := sender.ReadFrom(buf)
	if err != nil {
		return 0, err
	}
	select {
	case r := <-returned:
		if r.err != nil {
			return 0, r.err
		}
		if string(r.data) != string(payload) || string(buf[:n]) != string(payload) {
			return 0, fmt.Errorf("echo did not match sent packet")
		}
		return len(payload) * 2, nil
	case <-time.After(time.Until(deadline)):
		return 0, fmt.Errorf("echo timed out")
	}
}
