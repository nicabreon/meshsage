package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"
)

func TestSyncTimeWithRelaysUsesRelayBeforeNTP(t *testing.T) {
	prevNTP := ntpQueryFunc
	SetVirtualTimeOffset(0)
	t.Cleanup(func() {
		ntpQueryFunc = prevNTP
		SetVirtualTimeOffset(0)
	})

	var ntpCalls atomic.Int32
	ntpQueryFunc = func(server string) (time.Time, error) {
		ntpCalls.Add(1)
		return time.Now().Add(30 * time.Second), nil
	}

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	client, err := mn.GenPeer()
	require.NoError(t, err)
	relay, err := mn.GenPeer()
	require.NoError(t, err)
	require.NoError(t, mn.LinkAll())
	require.NoError(t, mn.ConnectAllButSelf())

	// Relay reports +5s ahead of local clock.
	relay.SetStreamHandler(TimeProtocolID, func(s network.Stream) {
		defer s.Close()
		buf := make([]byte, 256)
		_, _ = s.Read(buf)
		resp, _ := json.Marshal(TimeResponse{
			Version:     "1.0.0",
			RelayTimeMs: time.Now().Add(5 * time.Second).UnixNano() / int64(time.Millisecond),
		})
		_, _ = s.Write(append(resp, '\n'))
	})

	SyncTimeWithRelays(context.Background(), client, []peer.ID{relay.ID()})
	require.Zero(t, ntpCalls.Load(), "NTP fallback must not run when a seed relay succeeds")

	delta := GetVirtualTime().Sub(time.Now())
	require.InDelta(t, (5 * time.Second).Seconds(), delta.Seconds(), 1.5)
}

func TestSyncTimeWithRelaysFallsBackToNTPWhenRelaysUnavailable(t *testing.T) {
	prevNTP := ntpQueryFunc
	SetVirtualTimeOffset(0)
	t.Cleanup(func() {
		ntpQueryFunc = prevNTP
		SetVirtualTimeOffset(0)
	})

	var ntpCalls atomic.Int32
	ntpQueryFunc = func(server string) (time.Time, error) {
		if ntpCalls.Add(1) == 1 {
			return time.Time{}, errors.New("primary ntp timeout")
		}
		return time.Now().Add(12 * time.Second), nil
	}

	mn := mocknet.New()
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	client, err := mn.GenPeer()
	require.NoError(t, err)
	unreachableRelay, err := mn.GenPeer()
	require.NoError(t, err)

	SyncTimeWithRelays(context.Background(), client, []peer.ID{unreachableRelay.ID()})
	require.EqualValues(t, 2, ntpCalls.Load(), "expected failover from first NTP server to second")

	delta := GetVirtualTime().Sub(time.Now())
	require.InDelta(t, (12 * time.Second).Seconds(), delta.Seconds(), 1.5)
}

func TestSyncTimeWithNTPRejectsOutOfBoundAndDegradesGracefullyOffline(t *testing.T) {
	prevNTP := ntpQueryFunc
	SetVirtualTimeOffset(0)
	t.Cleanup(func() {
		ntpQueryFunc = prevNTP
		SetVirtualTimeOffset(0)
	})

	// 1. Out-of-bound sample must be rejected.
	ntpQueryFunc = func(server string) (time.Time, error) {
		return time.Now().Add(100 * time.Hour), nil
	}
	require.False(t, SyncTimeWithNTP(context.Background()))
	delta := GetVirtualTime().Sub(time.Now())
	require.InDelta(t, 0, delta.Seconds(), 0.5)

	// 2. Offline: all NTP servers fail -> graceful degradation to local clock.
	ntpQueryFunc = func(server string) (time.Time, error) {
		return time.Time{}, errors.New("network unreachable")
	}
	SyncTimeWithRelays(context.Background(), nil, nil)
	delta = GetVirtualTime().Sub(time.Now())
	require.InDelta(t, 0, delta.Seconds(), 0.5)
}
