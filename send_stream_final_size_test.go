package quic

import (
	"context"
	"testing"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendStreamStopSendingPreservesResetFinalSize(t *testing.T) {
	const id protocol.StreamID = 42
	for _, tc := range []struct {
		name        string
		reserveTail bool
		sent        protocol.ByteCount
		resetQueued bool
		finalSize   protocol.ByteCount
	}{
		{name: "buffered", finalSize: 6},
		// A queued reset that never advertised or charged a final size can drop the entire tail.
		{name: "reset still queued", resetQueued: true, finalSize: 0},
		{name: "reset queued after sending", resetQueued: true, sent: 2, finalSize: 2},
		{name: "reset queued after reservation", resetQueued: true, reserveTail: true, finalSize: 9},
		{name: "partially sent", sent: 2, finalSize: 6},
		{name: "reserved tail trimmed", reserveTail: true, finalSize: 9},
		{name: "reserved tail dropped", reserveTail: true, sent: 6, finalSize: 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithSendWindow(id, 100)
			sender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
			str := newSendStream(context.Background(), id, sender, fc)
			sender.EXPECT().onHasStreamData(id, str).Times(2)
			_, err := str.Write([]byte("foobar"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			if tc.reserveTail {
				require.NoError(t, str.TryWriteAll([]byte("baz")))
			} else {
				_, err = str.Write([]byte("baz"))
				require.NoError(t, err)
			}
			if tc.sent > 0 {
				f, _, _ := str.popStreamFrame(expectedFrameHeaderLen(id, 0)+tc.sent, protocol.Version1)
				require.Equal(t, tc.sent, f.Frame.DataLen())
				f.Handler.OnAcked(f.Frame)
			}

			sender.EXPECT().onHasStreamControlFrame(id, str)
			str.CancelWrite(42)
			var first ackhandler.Frame
			if !tc.resetQueued {
				var ok bool
				first, ok, _ = str.getControlFrame(monotime.Now())
				require.True(t, ok)
				require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 42, FinalSize: tc.finalSize, ReliableSize: 6}, first.Frame)
			}

			sender.EXPECT().onHasStreamControlFrame(id, str)
			stop := &wire.StopSendingFrame{StreamID: id, ErrorCode: 1234}
			str.handleStopSendingFrame(stop)
			second, ok, more := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.False(t, more)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 42, FinalSize: tc.finalSize}, second.Frame)
			str.SetReliableBoundary()
			str.handleStopSendingFrame(stop)
			if !tc.resetQueued {
				first.Handler.OnLost(first.Frame)
			}
			f, _, state := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.Nil(t, f.Frame)
			require.Equal(t, sendStateIdle, state)

			sender.EXPECT().onHasStreamControlFrame(id, str)
			second.Handler.OnLost(second.Frame)
			retry, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.Equal(t, second.Frame, retry.Frame)
			sender.EXPECT().onStreamCompleted(id)
			retry.Handler.OnAcked(retry.Frame)
		})
	}
}

func TestSendStreamResetStreamAtTruncatedDataHasNoFin(t *testing.T) {
	const id protocol.StreamID = 42
	for _, state := range []string{"buffered", "lost before cancel", "lost after cancel"} {
		t.Run(state, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithSendWindow(id, 100)
			sender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
			str := newSendStream(context.Background(), id, sender, fc)
			sender.EXPECT().onHasStreamData(id, str).Times(3)
			_, err := str.Write([]byte("foo"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			require.NoError(t, str.TryWriteAll([]byte("bar")))
			require.NoError(t, str.Close())

			var sent ackhandler.StreamFrame
			if state != "buffered" {
				sent, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.True(t, sent.Frame.Fin)
				require.Equal(t, []byte("foobar"), sent.Frame.Data)
				sender.EXPECT().onHasStreamRetransmission(id, str)
				if state == "lost before cancel" {
					sent.Handler.OnLost(sent.Frame)
				}
			}
			sender.EXPECT().onHasStreamControlFrame(id, str)
			str.CancelWrite(42)
			reset, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 42, FinalSize: 6, ReliableSize: 3}, reset.Frame)
			if state == "lost after cancel" {
				sent.Handler.OnLost(sent.Frame)
			}

			var f ackhandler.StreamFrame
			if state == "buffered" {
				f, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			} else {
				f, _ = str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
			}
			require.NotNil(t, f.Frame)
			require.Equal(t, []byte("foo"), f.Frame.Data)
			require.False(t, f.Frame.Fin)
			require.Equal(t, protocol.ByteCount(94), fc.SendWindowSize())
			reset.Handler.OnAcked(reset.Frame)
			sender.EXPECT().onStreamCompleted(id)
			f.Handler.OnAcked(f.Frame)
		})
	}
}

func TestSendStreamPlainResetDoesNotAdoptBufferedBoundary(t *testing.T) {
	const id protocol.StreamID = 42
	for _, tc := range []struct {
		name      string
		stopFirst bool
	}{
		{name: "stop before local reset", stopFirst: true},
		{name: "extension enabled after local reset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithSendWindow(id, 100)
			enabled := tc.stopFirst
			sender.EXPECT().supportsResetStreamAt().DoAndReturn(func() bool { return enabled }).AnyTimes()
			str := newSendStream(context.Background(), id, sender, fc)
			sender.EXPECT().onHasStreamData(id, str)
			_, err := str.Write([]byte("foobar"))
			require.NoError(t, err)
			str.SetReliableBoundary()

			stop := &wire.StopSendingFrame{StreamID: id, ErrorCode: 42}
			sender.EXPECT().onHasStreamControlFrame(id, str)
			if tc.stopFirst {
				str.handleStopSendingFrame(stop)
			}
			str.CancelWrite(42)
			reset, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 42}, reset.Frame)
			if !tc.stopFirst {
				enabled = true
			}
			str.handleStopSendingFrame(stop)
			sender.EXPECT().onStreamCompleted(id)
			reset.Handler.OnAcked(reset.Frame)
		})
	}
}
