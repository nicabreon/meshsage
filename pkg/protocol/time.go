package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/logger"
)

const TimeProtocolID = "/meshsage/time/1.0.0"

var (
	timeOffset      time.Duration
	timeOffsetMutex sync.RWMutex
)

// GetVirtualTime returns the current local system time adjusted by the calculated offset
func GetVirtualTime() time.Time {
	timeOffsetMutex.RLock()
	offset := timeOffset
	timeOffsetMutex.RUnlock()
	return time.Now().Add(offset)
}

// SetVirtualTimeOffset sets the clock offset to adjust the local system clock
func SetVirtualTimeOffset(offset time.Duration) {
	timeOffsetMutex.Lock()
	timeOffset = offset
	timeOffsetMutex.Unlock()
}

type TimeRequest struct {
	Version      string `json:"version"`
	ClientTimeMs int64  `json:"client_time_ms"`
}

type TimeResponse struct {
	Version     string `json:"version"`
	RelayTimeMs int64  `json:"relay_time_ms"`
}

// SetupTimeService registers the /meshsage/time/1.0.0 protocol handler on the host
func SetupTimeService(h host.Host, isDedicated bool) {
	if isDedicated {
		// Start periodic NTP synchronization
		StartNTPPeriodicSync(context.Background())
	}

	h.SetStreamHandler(TimeProtocolID, func(s network.Stream) {
		defer s.Close()
		buf := bufio.NewReader(s)
		reqLine, err := buf.ReadString('\n')
		if err != nil {
			return
		}
		reqLine = strings.TrimSpace(reqLine)

		var req TimeRequest
		if err := json.Unmarshal([]byte(reqLine), &req); err != nil {
			return
		}

		resp := TimeResponse{
			Version:     "1.0.0",
			RelayTimeMs: GetVirtualTime().UnixNano() / int64(time.Millisecond),
		}

		respBytes, err := json.Marshal(resp)
		if err != nil {
			return
		}

		_, _ = s.Write(append(respBytes, '\n'))
	})
}

// maxNTPAdjust bounds the clock offset this runtime will ever apply from a
// single NTP sample. Legitimate syncs differ by seconds; anything larger than
// this bound comes from a spoofed, corrupted, or misbehaving response.
const maxNTPAdjust = 48 * time.Hour

// ntpQueryFunc defaults to QueryNTP and can be overridden in tests.
var ntpQueryFunc = QueryNTP

var defaultNTPServers = []string{
	"pool.ntp.org:123",
	"time.google.com:123",
}

// SyncTimeWithNTP performs a single bounded NTP sync attempt across default
// public NTP servers. It returns true if a valid offset within maxNTPAdjust
// was applied, or false when NTP is unavailable (allowing graceful fallback to
// the local system clock).
func SyncTimeWithNTP(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	for _, server := range defaultNTPServers {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		t, err := ntpQueryFunc(server)
		if err != nil {
			logger.Debug().Str("server", server).Err(err).Msg("TIME SYNC: NTP server query failed, trying next")
			continue
		}
		offset := t.Sub(time.Now())
		if offset > maxNTPAdjust || offset < -maxNTPAdjust {
			logger.Warn().Str("server", server).Str("offset", offset.String()).Msg("TIME SYNC: NTP offset beyond sanity bound, ignoring sample")
			continue
		}
		SetVirtualTimeOffset(offset)
		logger.Info().Str("server", server).Str("offset", offset.String()).Msg("TIME SYNC: Synchronized virtual clock via public NTP fallback")
		return true
	}
	logger.Info().Msg("TIME SYNC: Public NTP fallback unavailable; continuing with local system clock")
	return false
}

// QueryNTP queries an NTP server and returns the absolute network time.
// The response is validated for length, mode, leap indicator and stratum, and
// the resulting wall-clock window is bounded so a short or spoofed UDP
// datagram cannot shift the local clock by years.
func QueryNTP(server string) (time.Time, error) {
	conn, err := net.Dial("udp", server)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	req := make([]byte, 48)
	req[0] = 0x1B // client mode, version 3

	if _, err := conn.Write(req); err != nil {
		return time.Time{}, err
	}

	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	if err != nil {
		return time.Time{}, err
	}
	if n != len(resp) {
		return time.Time{}, fmt.Errorf("short NTP response: %d of %d bytes", n, len(resp))
	}
	mode := resp[0] & 0x07
	leap := resp[0] >> 6
	stratum := resp[1]
	if leap == 3 || stratum == 0 || mode != 4 {
		return time.Time{}, fmt.Errorf("invalid NTP response (leap=%d stratum=%d mode=%d)", leap, stratum, mode)
	}

	sec := uint64(resp[40])<<24 | uint64(resp[41])<<16 | uint64(resp[42])<<8 | uint64(resp[43])
	frac := uint64(resp[44])<<24 | uint64(resp[45])<<16 | uint64(resp[46])<<8 | uint64(resp[47])

	const ntpEpochOffset = 2208988800
	unixSec := int64(sec - ntpEpochOffset)
	nanosec := int64(frac * 1e9 >> 32)

	t := time.Unix(unixSec, nanosec)
	if t.Year() < 2020 || t.Year() > 2100 {
		return time.Time{}, fmt.Errorf("NTP timestamp outside plausible range: %s", t.Format(time.RFC3339))
	}
	return t, nil
}

// StartNTPPeriodicSync periodically syncs the relay's offset using public NTP servers
func StartNTPPeriodicSync(ctx context.Context) {
	go func() {
		for {
			t, err := QueryNTP("pool.ntp.org:123")
			if err != nil {
				t, err = QueryNTP("time.google.com:123")
			}

			if err == nil {
				offset := t.Sub(time.Now())
				if offset > maxNTPAdjust || offset < -maxNTPAdjust {
					logger.Error().Str("offset", offset.String()).Msg("NTP SYNC: Offset beyond sanity bound, ignoring sample")
				} else {
					SetVirtualTimeOffset(offset)
					logger.Info().Str("offset", offset.String()).Msg("NTP SYNC: Successfully synced with NTP server")
				}
			} else {
				logger.Error().Err(err).Msg("NTP SYNC: Failed to sync with public NTP servers")
			}

			select {
			case <-ctx.Done():
				return
			case <-time.After(1 * time.Hour):
			}
		}
	}()
}

// SyncTimeWithRelays queries all seed peers, calculates estimated times and
// updates the local virtual clock offset using the median. When no seed relay
// is reachable, it falls back to public NTP and finally degrades gracefully to
// the local system clock when completely offline.
func SyncTimeWithRelays(ctx context.Context, h host.Host, seedIDs []peer.ID) {
	if ctx != nil && ctx.Err() != nil {
		return
	}

	var offsets []time.Duration
	var mu sync.Mutex
	var wg sync.WaitGroup

	if h != nil && len(seedIDs) > 0 {
		for _, p := range seedIDs {
			if p == h.ID() {
				continue
			}
			wg.Add(1)
			go func(peerID peer.ID) {
				defer wg.Done()

				dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()

				s, err := openMeshsageStream(dialCtx, h, peerID, TimeProtocolID)
				if err != nil {
					return
				}
				defer s.Close()

				// Bound the response read independently of the dial: a relay that
				// accepts the stream and never answers must not wedge this probe
				// (and the wg.Wait below) forever.
				if err := s.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					return
				}

				t1 := time.Now()
				req := TimeRequest{
					Version:      "1.0.0",
					ClientTimeMs: t1.UnixNano() / int64(time.Millisecond),
				}
				reqBytes, _ := json.Marshal(req)
				_, _ = s.Write(append(reqBytes, '\n'))

				buf := bufio.NewReader(s)
				respLine, err := buf.ReadString('\n')
				if err != nil {
					return
				}
				t2 := time.Now()

				var resp TimeResponse
				if err := json.Unmarshal([]byte(strings.TrimSpace(respLine)), &resp); err != nil {
					return
				}

				rtt := t2.Sub(t1)
				relayTime := time.Unix(0, resp.RelayTimeMs*int64(time.Millisecond))
				estimatedRelayTime := relayTime.Add(rtt / 2)
				offset := estimatedRelayTime.Sub(t2)

				mu.Lock()
				offsets = append(offsets, offset)
				mu.Unlock()
			}(p)
		}

		wg.Wait()
	}

	if len(offsets) == 0 {
		logger.Warn().Msg("TIME SYNC: Failed to sync time with any seed peer; falling back to public NTP")
		SyncTimeWithNTP(ctx)
		return
	}

	sortOffsets(offsets)
	medianOffset := offsets[len(offsets)/2]
	if medianOffset > maxNTPAdjust || medianOffset < -maxNTPAdjust {
		logger.Warn().Str("offset", medianOffset.String()).Msg("TIME SYNC: Relay median offset beyond sanity bound; falling back to public NTP")
		SyncTimeWithNTP(ctx)
		return
	}

	SetVirtualTimeOffset(medianOffset)
	logger.Info().Str("offset", medianOffset.String()).Msg("TIME SYNC: Successfully synchronized virtual clock with seeds")
}

func sortOffsets(offsets []time.Duration) {
	for i := 0; i < len(offsets); i++ {
		for j := i + 1; j < len(offsets); j++ {
			if offsets[i] > offsets[j] {
				offsets[i], offsets[j] = offsets[j], offsets[i]
			}
		}
	}
}
