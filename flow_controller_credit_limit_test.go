package quic

import (
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestConnectionCreditOffsetLimit(t *testing.T) {
	now := monotime.Now()
	disabled := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
	require.False(t, disabled.AddBytesRead(0))
	require.Zero(t, disabled.GetWindowUpdate(now))

	const limit = protocol.MaxByteCount
	conn := newConnectionFlowController(limit-2, limit, nil, utils.NewRTTStats(), utils.DefaultLogger)
	require.NoError(t, conn.IncrementHighestReceived(limit-2, now))
	require.Zero(t, conn.GetWindowUpdate(now))
	require.True(t, conn.AddBytesRead(4))
	require.Equal(t, limit, conn.GetWindowUpdate(now))
	require.Equal(t, limit, conn.receiveWindow)
	require.NoError(t, conn.IncrementHighestReceived(2, now))
	require.False(t, conn.AddBytesRead(1))
	require.False(t, conn.AddBytesRead(limit-5))
	require.Zero(t, conn.GetWindowUpdate(now))
	require.Equal(t, limit, conn.receiveWindow)
}
