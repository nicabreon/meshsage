package network

import (
	"net"
	"sort"
	"strings"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/multiformats/go-multiaddr"
	"github.com/wlynxg/anet"
)

// maxDirectAddrs bounds how many direct addresses are shared with or
// accepted from a contact.
const maxDirectAddrs = 12

// interfaceAddrsFn lists local interface addresses. anet works on Android
// 11+, where net.InterfaceAddrs fails (netlink RTM_GETLINK is blocked by
// SELinux for apps), so without it the phone never learns its Wi-Fi IP.
var interfaceAddrsFn = anet.InterfaceAddrs

// localIPNets returns the usable unicast networks of this device.
func localIPNets() []*net.IPNet {
	addrs, err := interfaceAddrsFn()
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || !usableDirectIP(ipNet.IP) {
			continue
		}
		out = append(out, ipNet)
	}
	return out
}

// usableDirectIP rejects addresses that can never reach another device.
func usableDirectIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

// directTransport reports whether addr is a plain QUIC or TCP address,
// the transports used for direct contact connections.
func directTransport(addr multiaddr.Multiaddr) bool {
	s := addr.String()
	if strings.Contains(s, "/p2p-circuit") || strings.Contains(s, "/webrtc") ||
		strings.Contains(s, "/ws") || strings.Contains(s, "/dns") {
		return false
	}
	return strings.Contains(s, "/quic-v1") || strings.Contains(s, "/tcp/")
}

// LocalDirectAddrs returns the addresses a contact may dial to reach this
// device directly: every listen socket on every local interface (LAN
// included), plus public addresses learned from STUN or identify.
func LocalDirectAddrs(h host.Host) []multiaddr.Multiaddr {
	if h == nil {
		return nil
	}
	nets := localIPNets()
	seen := map[string]struct{}{}
	var out []multiaddr.Multiaddr
	add := func(a multiaddr.Multiaddr) {
		if a == nil || !directTransport(a) || !usableDirectIP(extractIP(a)) {
			return
		}
		if _, dup := seen[a.String()]; dup {
			return
		}
		seen[a.String()] = struct{}{}
		out = append(out, a)
	}
	for _, listen := range h.Network().ListenAddresses() {
		ip := extractIP(listen)
		if ip == nil {
			continue
		}
		if !ip.IsUnspecified() {
			add(listen)
			continue
		}
		wantV4 := ip.To4() != nil
		for _, n := range nets {
			if (n.IP.To4() != nil) == wantV4 {
				add(replaceIP(listen, n.IP))
			}
		}
	}
	for _, a := range h.Addrs() {
		if ip := extractIP(a); ip != nil && !isPrivateIP(ip) {
			add(a)
		}
	}
	return RankDirectCandidates(out, nets)
}

// sameSubnet reports whether ip lies in one of the given local networks.
func sameSubnet(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// RankDirectCandidates orders addresses for a direct dial: same-subnet
// private addresses first, then public ones. Private addresses outside our
// own networks are dropped: they belong to some other LAN and dialing them
// only probes unrelated devices.
func RankDirectCandidates(addrs []multiaddr.Multiaddr, nets []*net.IPNet) []multiaddr.Multiaddr {
	type ranked struct {
		a    multiaddr.Multiaddr
		rank int
	}
	var rs []ranked
	seen := map[string]struct{}{}
	for _, a := range addrs {
		if a == nil || !directTransport(a) {
			continue
		}
		ip := extractIP(a)
		if !usableDirectIP(ip) {
			continue
		}
		if _, dup := seen[a.String()]; dup {
			continue
		}
		private := isPrivateIP(ip) || (ip.To4() == nil && len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc)
		rank := 1
		if private {
			if !sameSubnet(ip, nets) {
				continue
			}
			rank = 0
		}
		seen[a.String()] = struct{}{}
		rs = append(rs, ranked{a, rank})
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].rank < rs[j].rank })
	out := make([]multiaddr.Multiaddr, 0, len(rs))
	for _, r := range rs {
		if len(out) == maxDirectAddrs {
			break
		}
		out = append(out, r.a)
	}
	return out
}

// ParseContactDirectAddrs validates addresses announced by a contact.
func ParseContactDirectAddrs(raw []string) []multiaddr.Multiaddr {
	var out []multiaddr.Multiaddr
	for _, s := range raw {
		if len(out) == maxDirectAddrs {
			break
		}
		if len(s) > 200 {
			continue
		}
		a, err := multiaddr.NewMultiaddr(s)
		if err != nil || !directTransport(a) || !usableDirectIP(extractIP(a)) {
			continue
		}
		if _, err := a.ValueForProtocol(multiaddr.P_P2P); err == nil {
			continue // peer ID is implied by who sent it
		}
		out = append(out, a)
	}
	return out
}
