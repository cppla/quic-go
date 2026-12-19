package quic

import (
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReceiveStreamCancelReadResetStreamAtCredit(t *testing.T) {
	const id protocol.StreamID = 42
	for _, tc := range []struct {
		name        string
		partialRead bool
		resetFirst  bool
	}{
		{"cancel before data", false, false},
		{"cancel with unread data", true, false},
		{"reset before cancel", false, true},
		{"reset with unread data", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			sender := NewMockStreamSender(ctrl)
			fc := newTestStreamFlowControllerWithWindows(id, 0, 6, 6)
			// Fix the window size so autotuning cannot hide a missing or duplicate credit return.
			fc.connection.maxReceiveWindowSize = 6
			str := newReceiveStream(id, sender, fc)
			now := monotime.Now()
			if tc.partialRead {
				require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: id, Data: []byte("foo")}, now))
				sender.EXPECT().onHasStreamControlFrame(id, str)
				sender.EXPECT().onHasConnectionData()
				n, err := str.Read(make([]byte, 2))
				require.NoError(t, err)
				require.Equal(t, 2, n)
				require.Equal(t, protocol.ByteCount(8), fc.connection.GetWindowUpdate(now))
				// Leave the per-stream update queued until we know the final size.
			}

			reset := &wire.ResetStreamFrame{StreamID: id, ErrorCode: 17, FinalSize: 6, ReliableSize: 3}
			if tc.resetFirst {
				require.NoError(t, str.handleResetStreamFrame(reset, now))
				// The application can still read the reliable prefix.
				require.Zero(t, fc.connection.GetWindowUpdate(now))
				sender.EXPECT().onStreamCompleted(id)
				sender.EXPECT().onHasConnectionData()
				str.CancelRead(42)
			} else {
				sender.EXPECT().onHasStreamControlFrame(id, str)
				str.CancelRead(42)
				require.Zero(t, fc.connection.GetWindowUpdate(now))
				sender.EXPECT().onStreamCompleted(id)
				require.NoError(t, str.handleResetStreamFrame(reset, now))
			}
			require.True(t, ctrl.Satisfied())
			// All six bytes have now been accounted for, including any read earlier.
			require.Equal(t, protocol.ByteCount(12), fc.connection.GetWindowUpdate(now))

			if !tc.resetFirst {
				frame, ok, more := str.getControlFrame(now)
				require.True(t, ok)
				require.Equal(t, &wire.StopSendingFrame{StreamID: id, ErrorCode: 42}, frame.Frame)
				require.False(t, more)
			}
			_, ok, more := str.getControlFrame(now)
			require.False(t, ok)
			require.False(t, more)

			// A duplicate or a shorter reliable prefix must not refund credit twice.
			require.NoError(t, str.handleResetStreamFrame(reset, now))
			reset.ReliableSize = 1
			require.NoError(t, str.handleResetStreamFrame(reset, now))
			require.Zero(t, fc.connection.GetWindowUpdate(now))

			other := newStreamFlowController(id+4, fc.connection, 6, 6, 0, utils.NewRTTStats(), utils.DefaultLogger)
			require.NoError(t, other.UpdateHighestReceived(6, true, now))
		})
	}
}
