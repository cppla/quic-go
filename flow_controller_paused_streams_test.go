package quic

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestConnectionCreditAfterPausedReads(t *testing.T) {
	// At the Chrome window sizes, two streams can each receive a stream
	// update before their combined reads trigger a connection update.
	const streamWindow protocol.ByteCount = 6 << 20
	const connWindow protocol.ByteCount = 15 << 20
	const consumed = streamWindow / 4
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	conn := newConnectionFlowController(connWindow, connWindow, nil, rtt, utils.DefaultLogger)
	stream := func(id protocol.StreamID) *streamFlowController {
		return newStreamFlowController(id, conn, streamWindow, streamWindow, 0, rtt, utils.DefaultLogger)
	}
	paused := []*streamFlowController{stream(0), stream(4)}
	for _, s := range paused {
		require.NoError(t, s.UpdateHighestReceived(consumed, false, now))
		streamUpdate, connUpdate := s.AddBytesRead(consumed)
		require.True(t, streamUpdate)
		require.False(t, connUpdate)
		require.Equal(t, streamWindow+consumed, s.GetWindowUpdate(now))
		require.Zero(t, conn.GetWindowUpdate(now))
	}

	// No application read follows the last packet. A send-loop poll has
	// to discover the pending connection credit on its own.
	for _, s := range paused {
		require.NoError(t, s.UpdateHighestReceived(streamWindow+consumed, false, now))
		require.NoError(t, s.UpdateHighestReceived(streamWindow+consumed, false, now))
	}
	require.Equal(t, connWindow, conn.highestReceived)
	require.Equal(t, 2*consumed, conn.bytesRead)
	require.Equal(t, connWindow+2*consumed, conn.GetWindowUpdate(now))
	require.Zero(t, conn.GetWindowUpdate(now))
	for _, s := range paused {
		require.Zero(t, s.GetWindowUpdate(now))
	}
	live := stream(8)
	require.NoError(t, live.UpdateHighestReceived(4096, false, now))
	streamUpdate, connUpdate := live.AddBytesRead(4096)
	require.False(t, streamUpdate)
	require.False(t, connUpdate)
	require.Zero(t, conn.GetWindowUpdate(now))
}

func TestConnectionCreditReadAfterFullWindow(t *testing.T) {
	const window protocol.ByteCount = 1 << 20
	conn := newConnectionFlowController(window, window, nil, utils.NewRTTStats(), utils.DefaultLogger)
	now := monotime.Now()
	require.NoError(t, conn.IncrementHighestReceived(window, now))
	for range 2 {
		require.False(t, conn.AddBytesRead(0))
		require.Zero(t, conn.GetWindowUpdate(now))
	}
	for i := protocol.ByteCount(1); i <= 3; i++ {
		// Even a one-byte read must wake a peer with no remaining credit.
		require.True(t, conn.AddBytesRead(1))
		require.Equal(t, window+i, conn.GetWindowUpdate(now))
		require.Zero(t, conn.GetWindowUpdate(now))
		require.NoError(t, conn.IncrementHighestReceived(1, now))
		require.Zero(t, conn.GetWindowUpdate(now))
	}
}

func TestConnectionCreditRegularBatching(t *testing.T) {
	const chunk protocol.ByteCount = 1024
	const window = 256 * chunk
	conn := newConnectionFlowController(window, window, nil, utils.NewRTTStats(), utils.DefaultLogger)
	now := monotime.Now()
	for n := chunk; n <= 4*window; n += chunk {
		require.NoError(t, conn.IncrementHighestReceived(chunk, now))
		due := n%(window/4) == 0
		require.Equal(t, due, conn.AddBytesRead(chunk))
		if due {
			require.Equal(t, window+n, conn.GetWindowUpdate(now))
		}
		require.Zero(t, conn.GetWindowUpdate(now))
	}
}

func TestConnectionCreditExhaustionAutoTuning(t *testing.T) {
	for _, allow := range []bool{false, true} {
		rtt := utils.NewRTTStats()
		rtt.UpdateRTT(time.Second, 0)
		calls := 0
		conn := newConnectionFlowController(100, 150, func(delta protocol.ByteCount) bool {
			calls++
			require.EqualValues(t, 50, delta)
			return allow
		}, rtt, utils.DefaultLogger)
		now := monotime.Now()
		require.NoError(t, conn.IncrementHighestReceived(100, now))
		for i := 1; i <= 3; i++ {
			require.True(t, conn.AddBytesRead(20))
			// The third read crosses half of the original receive window.
			// The tuner can grow it only to the configured cap, if allowed.
			size := 100
			if i == 3 && allow {
				size = 150
			}
			require.EqualValues(t, size+20*i, conn.GetWindowUpdate(now.Add(time.Millisecond)))
			require.Zero(t, conn.GetWindowUpdate(now))
			if i < 3 {
				require.NoError(t, conn.IncrementHighestReceived(20, now))
			}
		}
		require.Equal(t, 1, calls)
	}
}
