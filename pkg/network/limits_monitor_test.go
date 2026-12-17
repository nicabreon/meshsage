package network

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	"github.com/multiformats/go-multiaddr"
)

func TestRelayResourceLimitsReachConnectionWatermarks(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cpus       int
		ramGB      uint64
		highWater  int
		reserveMax int
	}{
		{"small", 2, 2, 1000, 1000},
		{"medium CPU", 4, 2, 8000, 10000},
		{"medium RAM", 2, 4, 8000, 10000},
		{"large CPU", 8, 8, 20000, 30000},
		{"large RAM", 2, 16, 20000, 30000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ramBytes := tc.ramGB << 30
			low, high, reservations := relayConnectionLimits(tc.cpus, ramBytes)
			if high != tc.highWater || low >= high || reservations != tc.reserveMax {
				t.Fatalf("unexpected tier: low=%d high=%d reservations=%d", low, high, reservations)
			}
			limiter := rcmgr.NewFixedLimiter(nodeResourceLimits(ramBytes, high, false))
			system := limiter.GetSystemLimits()
			if system.GetConnLimit(libnetwork.DirInbound) <= high || system.GetConnTotalLimit() <= high {
				t.Fatalf("resource manager prevents connection manager reaching %d connections", high)
			}
			if system.GetFDLimit() < high || system.GetMemoryLimit() != int64(ramBytes/8) {
				t.Fatal("invalid file descriptor or memory budget")
			}
			if limiter.GetServiceLimits(relay.ServiceName).GetStreamTotalLimit() < reservations || limiter.GetProtocolLimits("/libp2p/circuit/relay/0.2.0/hop").GetStreamTotalLimit() < reservations {
				t.Fatal("relay stream scopes cap configured reservation capacity")
			}
		})
	}
}

func TestSmallRelayResourceManagerAdmitsWatermark(t *testing.T) {
	const highWater = 1000
	rm, err := rcmgr.NewResourceManager(rcmgr.NewFixedLimiter(nodeResourceLimits(2<<30, highWater, false)))
	if err != nil {
		t.Fatal(err)
	}
	defer rm.Close()
	var scopes []libnetwork.ConnManagementScope
	defer func() {
		for _, scope := range scopes {
			scope.Done()
		}
	}()
	for i := 0; i < highWater; i++ {
		addr := multiaddr.StringCast(fmt.Sprintf("/ip4/10.%d.%d.%d/tcp/4001", i/65536, (i/256)%256, i%256))
		scope, err := rm.OpenConnection(libnetwork.DirInbound, true, addr)
		if err != nil {
			t.Fatalf("inbound connection %d rejected before the watermark: %v", i+1, err)
		}
		scopes = append(scopes, scope)
		if err := scope.SetPeer(peer.ID(fmt.Sprintf("peer-%d", i))); err != nil {
			t.Fatalf("connection %d could not leave the transient scope: %v", i+1, err)
		}
	}
}

func TestClientConnectionLimitsStayLeanForMobile(t *testing.T) {
	low, high := clientConnectionLimits()
	if low < 4 || low >= high || high > 20 {
		t.Fatalf("clientConnectionLimits() = (%d, %d); expected lean mobile bounds 4 <= low < high <= 20", low, high)
	}
	limiter := rcmgr.NewFixedLimiter(nodeResourceLimits(4<<30, high, true))
	if got := limiter.GetSystemLimits().GetConnTotalLimit(); got < high {
		t.Fatalf("client system connection limit %d < highWater %d", got, high)
	}
}

func TestClientResourceLimitsRemainBounded(t *testing.T) {
	limiter := rcmgr.NewFixedLimiter(nodeResourceLimits(16<<30, 40, true))
	system := limiter.GetSystemLimits()
	if system.GetConnLimit(libnetwork.DirInbound) <= 40 || system.GetConnTotalLimit() >= 1000 {
		t.Fatal("client connection limits do not match client capacity")
	}
	if system.GetMemoryLimit() > 128<<20 {
		t.Fatal("client network memory budget exceeded")
	}
}

func TestPeerLatencyIgnoresClosedAndFailedPingResults(t *testing.T) {
	closed := make(chan ping.Result)
	close(closed)
	failed := make(chan ping.Result, 1)
	failed <- ping.Result{Error: errors.New("ping failed")}
	success := make(chan ping.Result, 1)
	success <- ping.Result{RTT: 700 * time.Millisecond}
	channels := map[peer.ID]<-chan ping.Result{"closed": closed, "failed": failed, "success": success}
	total, count := measurePeerLatency(context.Background(), []peer.ID{"closed", "failed", "success"}, func(_ context.Context, id peer.ID) <-chan ping.Result {
		return channels[id]
	})
	if count != 1 || total != 700*time.Millisecond {
		t.Fatalf("closed ping channel biased latency: count=%d total=%v", count, total)
	}
}

func TestPeerLatencyStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	total, count := measurePeerLatency(ctx, []peer.ID{"first", "second"}, func(context.Context, peer.ID) <-chan ping.Result {
		calls++
		cancel()
		return nil
	})
	if calls != 1 || count != 0 || total != 0 {
		t.Fatalf("canceled monitor continued probing: calls=%d count=%d total=%v", calls, count, total)
	}
}

func TestRelayModeHonorsConfiguredLatencyThreshold(t *testing.T) {
	previousClient, previousDedicated, previousForced, previousThreshold := IsClientOnly(), IsDedicated, ForceClientOnly(), MaxLatencyThreshold
	t.Cleanup(func() {
		IsDedicated, MaxLatencyThreshold = previousDedicated, previousThreshold
		SetIsClientOnly(previousClient)
		SetForceClientOnly(previousForced)
	})
	IsDedicated = false
	SetIsClientOnly(false)
	SetForceClientOnly(false)
	MaxLatencyThreshold = time.Second
	updateRelayMode(700 * time.Millisecond)
	if IsClientOnly() {
		t.Fatal("ignored configured latency threshold")
	}
	updateRelayMode(1100 * time.Millisecond)
	if !IsClientOnly() {
		t.Fatal("poor connection did not disable relaying")
	}
	SetForceClientOnly(true)
	updateRelayMode(100 * time.Millisecond)
	if !IsClientOnly() {
		t.Fatal("monitor overrode forced client mode")
	}
	SetForceClientOnly(false)
	updateRelayMode(500 * time.Millisecond)
	if !IsClientOnly() {
		t.Fatal("monitor did not preserve recovery hysteresis")
	}
	updateRelayMode(350 * time.Millisecond)
	if IsClientOnly() {
		t.Fatal("good connection did not restore relaying")
	}
	IsDedicated = true
	updateRelayMode(2 * time.Second)
	if IsClientOnly() {
		t.Fatal("a slow peer permanently demoted a dedicated relay")
	}
}
