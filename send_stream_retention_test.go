package quic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendStreamCancelWriteReleasesLargeSuffix(t *testing.T) {
	const id protocol.StreamID = 42
	const sent = 17
	const suffix = 128 << 10
	for _, keep := range []int{7, protocol.MaxPacketBufferSize} {
		t.Run(fmt.Sprintf("keep-%d", keep), func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
			sender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
			str := newSendStream(context.Background(), id, sender, fc)
			prefix := make([]byte, sent+keep)
			for i := range prefix {
				prefix[i] = byte(i)
			}
			sender.EXPECT().onHasStreamData(id, str).Times(2)
			require.NoError(t, str.TryWriteAll(prefix))
			str.SetReliableBoundary()
			require.NoError(t, str.TryWriteAll(make([]byte, suffix)))

			// Advance the queue so trimming must preserve a nonzero offset.
			first, _, _ := str.popStreamFrame(expectedFrameHeaderLen(id, 0)+sent, protocol.Version1)
			require.NotNil(t, first.Frame)
			require.Equal(t, prefix[:sent], first.Frame.Data)
			first.Handler.OnAcked(first.Frame)
			sender.EXPECT().onHasStreamControlFrame(id, str)
			str.CancelWrite(10)
			require.NotNil(t, str.nextFrame)
			require.Equal(t, protocol.MaxPacketBufferSize, cap(str.nextFrame.Data))
			require.Equal(t, prefix[sent:], str.nextFrame.Data)
			require.EqualValues(t, sent, str.nextFrame.Offset)
			require.True(t, str.nextFrameReserved)

			reset, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			final := protocol.ByteCount(len(prefix) + suffix)
			require.Equal(t, &wire.ResetStreamFrame{
				StreamID: id, ErrorCode: 10, FinalSize: final, ReliableSize: protocol.ByteCount(len(prefix)),
			}, reset.Frame)
			for off := sent; off < len(prefix); {
				frame, _, more := str.popStreamFrame(1200, protocol.Version1)
				f := frame.Frame
				require.NotNil(t, f)
				require.Equal(t, protocol.MaxPacketBufferSize, cap(f.Data))
				require.EqualValues(t, off, f.Offset)
				require.False(t, f.Fin)
				require.NotEmpty(t, f.Data)
				end := off + len(f.Data)
				require.LessOrEqual(t, end, len(prefix))
				require.Equal(t, prefix[off:end], f.Data)
				require.Equal(t, end < len(prefix), more == sendStateReady)
				frame.Handler.OnAcked(f)
				off = end
			}
			require.Equal(t, final, fc.bytesSent)
			require.Nil(t, str.nextFrame)
			require.False(t, str.nextFrameReserved)
			sender.EXPECT().onStreamCompleted(id)
			reset.Handler.OnAcked(reset.Frame)
		})
	}
}

func TestSendStreamRetransmissionDropsDequeuedReferences(t *testing.T) {
	const id protocol.StreamID = 42
	sender := NewMockStreamSender(gomock.NewController(t))
	fc := newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
	str := newSendStream(context.Background(), id, sender, fc)
	sender.EXPECT().onHasStreamData(id, str)
	require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte{1}, 1800)))
	sender.EXPECT().onHasStreamRetransmission(id, str)
	for range 2 {
		f, _, _ := str.popStreamFrame(1200, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnLost(f.Frame)
	}

	queue := str.retransmissionQueue
	require.Len(t, queue, 2)
	// A split hands out a prefix and leaves the remainder in the original slot.
	part, more := str.popRetransmissionFrame(500, protocol.Version1)
	require.NotNil(t, part.Frame)
	require.True(t, more)
	require.NotNil(t, queue[0])
	require.NotSame(t, queue[0], part.Frame)
	require.Equal(t, part.Frame.DataLen(), queue[0].Offset)
	part.Handler.OnAcked(part.Frame)

	for i := range queue {
		pending := queue[i]
		retry, more := str.popRetransmissionFrame(1200, protocol.Version1)
		require.NotNil(t, retry.Frame)
		require.Same(t, pending, retry.Frame)
		require.Equal(t, i == 0, more)
		require.Nil(t, queue[i])
		retry.Handler.OnAcked(retry.Frame)
	}
	require.Nil(t, str.retransmissionQueue)
	require.Zero(t, str.numOutstandingFrames)
}

func TestSendStreamShutdownReleasesPendingData(t *testing.T) {
	const id protocol.StreamID = 42
	for _, mode := range []string{"open", "closed", "reset queued", "reset acked", "reset lost"} {
		t.Run(mode, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
			sender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
			str := newSendStream(context.Background(), id, sender, fc)
			sender.EXPECT().onHasStreamData(id, str)
			require.NoError(t, str.TryWriteAll(make([]byte, 128<<10)))
			str.SetReliableBoundary()
			if mode == "closed" {
				sender.EXPECT().onHasStreamData(id, str)
				require.NoError(t, str.Close())
			}
			// Keep one lost frame queued and two more in flight across shutdown.
			queued, _, _ := str.popStreamFrame(1200, protocol.Version1)
			acked, _, _ := str.popStreamFrame(1200, protocol.Version1)
			lost, _, _ := str.popStreamFrame(1200, protocol.Version1)
			require.NotNil(t, queued.Frame)
			require.NotNil(t, acked.Frame)
			require.NotNil(t, lost.Frame)
			sender.EXPECT().onHasStreamRetransmission(id, str)
			queued.Handler.OnLost(queued.Frame)
			var reset ackhandler.Frame
			if mode != "open" && mode != "closed" {
				sender.EXPECT().onHasStreamControlFrame(id, str)
				str.CancelWrite(10)
				if mode != "reset queued" {
					var ok bool
					reset, ok, _ = str.getControlFrame(monotime.Now())
					require.True(t, ok)
				}
			}
			require.NotNil(t, str.nextFrame)
			require.Len(t, str.retransmissionQueue, 1)
			shutdown := errors.New("connection shut down")
			str.closeForShutdown(shutdown)
			str.closeForShutdown(errors.New("duplicate"))
			require.Nil(t, str.nextFrame)
			require.False(t, str.nextFrameReserved)
			require.Nil(t, str.retransmissionQueue)
			require.Nil(t, str.queuedResetStreamFrame)
			// Late callbacks must release their frames without rescheduling anything.
			acked.Handler.OnAcked(acked.Frame)
			lost.Handler.OnLost(lost.Frame)
			switch mode {
			case "reset acked":
				reset.Handler.OnAcked(reset.Frame)
			case "reset lost":
				reset.Handler.OnLost(reset.Frame)
			}
			str.CancelWrite(11)
			require.Zero(t, str.numOutstandingFrames)
			require.Nil(t, str.retransmissionQueue)
			require.Nil(t, str.queuedResetStreamFrame)
			f, _, more := str.popStreamFrame(1200, protocol.Version1)
			require.Nil(t, f.Frame)
			require.Equal(t, sendStateIdle, more)
			_, err := str.Write([]byte("x"))
			tryErr := str.TryWriteAll([]byte("x"))
			for _, got := range []error{err, tryErr} {
				switch mode {
				case "closed":
					require.ErrorIs(t, got, ErrStreamClosed)
				case "open":
					require.ErrorIs(t, got, shutdown)
				default:
					require.ErrorIs(t, got, &StreamError{StreamID: id, ErrorCode: 10})
				}
			}
		})
	}
}
