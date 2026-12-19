package quic

import (
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReceiveStreamReliableResetCreditWakeup(t *testing.T) {
	const id protocol.StreamID = 0
	for _, tc := range []struct {
		name            string
		final, reliable protocol.ByteCount
		cancel, wake    bool
	}{
		{"read prefix", 100, 1, false, true},
		{"cancel before prefix", 100, 1, true, true},
		{"prefix already triggered update", 100, 100, false, true},
		{"read below threshold", 2, 1, false, false},
		{"cancel below threshold", 2, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			sender := NewMockStreamSender(ctrl)
			fc := newTestStreamFlowControllerWithWindows(id, 0, 100, 100)
			// Fix the window size so autotuning cannot hide a missing or duplicate credit return.
			fc.connection.maxReceiveWindowSize = 100
			// Keep the send side open. No stream completion will wake the sender.
			str := newStream(t.Context(), id, sender, fc, true)
			now := monotime.Now()
			reset := &wire.ResetStreamFrame{StreamID: id, ErrorCode: 17, FinalSize: tc.final, ReliableSize: tc.reliable}
			require.NoError(t, str.handleResetStreamFrame(reset, now))
			require.Zero(t, fc.connection.GetWindowUpdate(now))

			if tc.wake {
				sender.EXPECT().onHasConnectionData().Do(func() {
					require.Equal(t, 100+tc.final, fc.connection.GetWindowUpdate(now))
				})
			}
			if tc.cancel {
				str.CancelRead(23)
			} else {
				data := make([]byte, tc.reliable)
				require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: id, Data: data}, now))
				n, err := str.Read(make([]byte, len(data)))
				require.Equal(t, len(data), n)
				require.ErrorIs(t, err, &StreamError{StreamID: id, ErrorCode: 17, Remote: true})
			}
			require.True(t, ctrl.Satisfied())
			str.CancelRead(23)
			require.NoError(t, str.handleResetStreamFrame(reset, now))
			require.Equal(t, tc.final, fc.connection.bytesRead)
			require.Zero(t, fc.connection.GetWindowUpdate(now))
		})
	}
}

func TestReceiveStreamCancelReturnsCreditBeforeStopSending(t *testing.T) {
	const id protocol.StreamID = 0
	ctrl := gomock.NewController(t)
	sender := NewMockStreamSender(ctrl)
	fc := newTestStreamFlowControllerWithWindows(id, 0, 100, 100)
	// Fix the window size so autotuning cannot hide a missing or duplicate credit return.
	fc.connection.maxReceiveWindowSize = 100
	str := newStream(t.Context(), id, sender, fc, true)
	now := monotime.Now()
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: id, Data: make([]byte, 100), Fin: true}, now))
	sender.EXPECT().onHasStreamControlFrame(id, str).Do(func(protocol.StreamID, streamControlFrameGetter) {
		// The send loop can pull MAX_DATA as soon as STOP_SENDING is scheduled.
		require.EqualValues(t, 200, fc.connection.GetWindowUpdate(now))
	})
	str.CancelRead(23)
	require.True(t, ctrl.Satisfied())
	require.Zero(t, fc.connection.GetWindowUpdate(now))
}
