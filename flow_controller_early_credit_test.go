package quic

import (
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestConnectionCreditLiveSibling(t *testing.T) {
	const mib protocol.ByteCount = 1 << 20
	for _, tc := range []struct {
		name          string
		paused        int
		window, batch protocol.ByteCount
	}{
		{"single stream", 0, 15 * mib, 15 * mib / 4},
		{"two paused", 2, 15 * mib, 3 * mib / 2},
		{"three paused", 3, 21 * mib, 3 * mib / 2},
		{"four paused", 4, 27 * mib, 3 * mib / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{ChromeParrot: true, MaxConnectionReceiveWindow: uint64(tc.window)}
			cfg.ReserveConnectionWindowIncrease()
			c := windowReserveTestConn(t, cfg)
			fc := c.connFlowController
			now := monotime.Now()
			for i := range tc.paused {
				s := c.newFlowController(protocol.StreamID(4 * i))
				if i == 2 {
					// No read credit exists when the third stream fills the original window.
					require.NoError(t, s.UpdateHighestReceived(3*mib, false, now))
					require.Equal(t, tc.window, fc.GetWindowUpdate(now))
				}
				require.NoError(t, s.UpdateHighestReceived(6*mib, false, now))
				require.Zero(t, fc.GetWindowUpdate(now))
			}
			if tc.paused != 0 {
				require.Equal(t, 3*mib, fc.receiveWindow-fc.highestReceived)
			}
			live := c.newFlowController(16)
			require.NoError(t, live.UpdateHighestReceived(tc.batch, false, now))
			_, due := live.AddBytesRead(tc.batch - 1)
			require.False(t, due)
			require.Zero(t, fc.GetWindowUpdate(now))
			_, due = live.AddBytesRead(1)
			require.True(t, due)
			require.Equal(t, tc.window+tc.batch, fc.GetWindowUpdate(now))
			require.Zero(t, fc.GetWindowUpdate(now))
		})
	}
}

func TestConnectionCreditSmallBatch(t *testing.T) {
	const window protocol.ByteCount = 1 << 20
	const batch protocol.ByteCount = 64 << 10
	fc := newConnectionFlowController(window, window, nil, utils.NewRTTStats(), utils.DefaultLogger)
	now := monotime.Now()
	require.NoError(t, fc.IncrementHighestReceived(window-1, now))
	require.False(t, fc.AddBytesRead(batch-1))
	require.Zero(t, fc.GetWindowUpdate(now))
	require.True(t, fc.AddBytesRead(1))
	require.Equal(t, window+batch, fc.GetWindowUpdate(now))

	// The next incoming byte can cross the halfway point with no new read.
	require.False(t, fc.AddBytesRead(batch))
	require.Zero(t, fc.GetWindowUpdate(now))
	require.NoError(t, fc.IncrementHighestReceived(1, now))
	require.Equal(t, window+2*batch, fc.GetWindowUpdate(now))
	require.Zero(t, fc.GetWindowUpdate(now))
}
