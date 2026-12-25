package quic

import (
	"context"
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func windowReserveTestConn(t *testing.T, cfg *Config) *Conn {
	t.Helper()
	c := &Conn{
		ctx:         context.Background(),
		config:      populateConfig(cfg.Clone()),
		logger:      utils.DefaultLogger,
		perspective: protocol.PerspectiveClient,
	}
	require.NoError(t, validateConfig(c.config))
	c.peerParams.Store(&wire.TransportParameters{})
	c.preSetup(&pathReceiver{})
	return c
}

func TestConnectionReserveThreePausedStreams(t *testing.T) {
	const mib protocol.ByteCount = 1 << 20
	var deltas []uint64
	cfg := &Config{
		ChromeParrot:               true,
		MaxConnectionReceiveWindow: 21 << 20,
		AllowConnectionWindowIncrease: func(_ *Conn, delta uint64) bool {
			deltas = append(deltas, delta)
			return true
		},
	}
	cfg.ReserveConnectionWindowIncrease()
	c := windowReserveTestConn(t, cfg)
	fc := c.connFlowController
	require.EqualValues(t, 15<<20, c.config.InitialConnectionReceiveWindow)
	require.EqualValues(t, 6<<20, c.config.InitialStreamReceiveWindow)
	require.EqualValues(t, 6<<20, c.config.MaxStreamReceiveWindow)
	require.Equal(t, 15*mib, fc.receiveWindow)
	now := monotime.Now()
	paused := []*streamFlowController{c.newFlowController(0), c.newFlowController(4), c.newFlowController(8)}
	for i, s := range paused {
		n := 5 * mib
		if i == 2 {
			n--
		}
		for range 3 {
			require.NoError(t, s.UpdateHighestReceived(n, false, now))
			require.Zero(t, fc.GetWindowUpdate(now))
		}
	}
	require.Empty(t, deltas)
	require.NoError(t, paused[2].UpdateHighestReceived(5*mib, false, now))
	require.Equal(t, 21*mib, fc.GetWindowUpdate(now))
	for _, s := range paused {
		require.NoError(t, s.UpdateHighestReceived(6*mib, false, now))
		require.Zero(t, s.GetWindowUpdate(now))
		require.Zero(t, fc.GetWindowUpdate(now))
	}
	live := c.newFlowController(12)
	require.NoError(t, live.UpdateHighestReceived(4096, false, now))
	live.AddBytesRead(4096)
	require.Zero(t, fc.GetWindowUpdate(now))
	// Exhaust the new cap and return just the previously read 4 KiB.
	require.NoError(t, live.UpdateHighestReceived(3*mib, false, now))
	require.Equal(t, 21*mib+4096, fc.GetWindowUpdate(now))
	for range 20 {
		require.NoError(t, live.UpdateHighestReceived(3*mib+4096, false, now))
		require.Zero(t, fc.GetWindowUpdate(now))
	}
	require.Equal(t, []uint64{6 << 20}, deltas)
	require.Equal(t, 21*mib, fc.receiveWindowSize)
}

func TestConnectionReservePolicy(t *testing.T) {
	for _, tc := range []struct {
		name         string
		max          uint64
		optIn, allow bool
		wantCalls    int
		wantLimit    protocol.ByteCount
	}{
		{"opt out", 150, false, true, 0, 0},
		{"fixed ceiling", 100, true, true, 0, 0},
		{"denied once", 150, true, false, 1, 0},
		{"smaller cap", 105, true, true, 1, 105},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cfg := &Config{
				InitialConnectionReceiveWindow: 100,
				MaxConnectionReceiveWindow:     tc.max,
				AllowConnectionWindowIncrease: func(_ *Conn, delta uint64) bool {
					calls++
					require.Equal(t, tc.max-100, delta)
					return tc.allow
				},
			}
			if tc.optIn {
				cfg.ReserveConnectionWindowIncrease()
			}
			c := windowReserveTestConn(t, cfg)
			fc := c.connFlowController
			now := monotime.Now()
			replayBlocked := func() {
				t.Helper()
				for _, n := range []protocol.ByteCount{100, 100, protocol.MaxByteCount, 0, fc.receiveWindow} {
					_, err := c.handleFrame(&wire.DataBlockedFrame{MaximumData: n}, protocol.Encryption1RTT, protocol.ConnectionID{}, now)
					require.NoError(t, err)
					require.Zero(t, fc.GetWindowUpdate(now))
				}
			}
			require.NoError(t, fc.IncrementHighestReceived(99, now))
			replayBlocked()
			require.Zero(t, calls)
			require.NoError(t, fc.IncrementHighestReceived(1, now))
			require.Equal(t, tc.wantLimit, fc.GetWindowUpdate(now))
			replayBlocked()
			// Fill any newly granted credit. Poll again after an actual read
			// and a new exhaustion event, including for a denied request.
			if tc.wantLimit > 100 {
				require.NoError(t, fc.IncrementHighestReceived(tc.wantLimit-100, now))
			}
			replayBlocked()
			before := fc.receiveWindow
			require.True(t, fc.AddBytesRead(1))
			require.Equal(t, before+1, fc.GetWindowUpdate(now))
			require.NoError(t, fc.IncrementHighestReceived(1, now))
			replayBlocked()
			require.Equal(t, tc.wantCalls, calls)
		})
	}
}

func TestConnectionReserveReturnsReadCreditFirst(t *testing.T) {
	cfg := &Config{InitialConnectionReceiveWindow: 100, MaxConnectionReceiveWindow: 150}
	cfg.ReserveConnectionWindowIncrease()
	fc := windowReserveTestConn(t, cfg).connFlowController
	fc.rttStats.UpdateRTT(time.Second, 0)
	now := monotime.Now()
	require.NoError(t, fc.IncrementHighestReceived(90, now))
	require.True(t, fc.AddBytesRead(90))
	require.EqualValues(t, 190, fc.GetWindowUpdate(now.Add(time.Millisecond)))
	fc.EnsureMinimumWindowSize(150, now.Add(2*time.Millisecond))
	require.EqualValues(t, 100, fc.receiveWindowSize)
	require.NoError(t, fc.IncrementHighestReceived(100, now))
	require.True(t, fc.AddBytesRead(1))
	require.EqualValues(t, 191, fc.GetWindowUpdate(now))
	require.Zero(t, fc.GetWindowUpdate(now))
	require.NoError(t, fc.IncrementHighestReceived(1, now))
	require.EqualValues(t, 241, fc.GetWindowUpdate(now))
}

func TestConnectionReserveOffsetLimit(t *testing.T) {
	const limit = protocol.MaxByteCount
	var delta uint64
	cfg := &Config{
		InitialConnectionReceiveWindow: 100,
		MaxConnectionReceiveWindow:     150,
		AllowConnectionWindowIncrease:  func(_ *Conn, n uint64) bool { delta = n; return true },
	}
	cfg.ReserveConnectionWindowIncrease()
	fc := windowReserveTestConn(t, cfg).connFlowController
	fc.bytesRead = limit - 102
	fc.receiveWindow = limit - 2
	fc.highestReceived = limit - 2
	require.Equal(t, limit, fc.GetWindowUpdate(monotime.Now()))
	require.EqualValues(t, 2, delta)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
}
