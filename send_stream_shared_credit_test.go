package quic

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/apernet/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

// Both streams use one connection window. A successful reservation leaves
// three bytes for Write. If Write wins, the reservation must fail atomically.
func TestSendStreamSharedSendCredit(t *testing.T) {
	for i := range 64 {
		fc := newConnectionFlowController(0, 0, nil, nil, nil)
		fc.UpdateSendWindow(9)
		sender := &Conn{framer: newTestFramerWithFlowController(fc)}
		ordinary := newSendStream(context.Background(), 0, sender, newStreamFlowController(0, fc, 0, 0, 32, nil, nil))
		reserved := newSendStream(context.Background(), 4, sender, newStreamFlowController(4, fc, 0, 0, 32, nil, nil))
		n, err := ordinary.Write([]byte("abcdefg"))
		require.NoError(t, err)
		require.Equal(t, 7, n)
		require.Zero(t, fc.bytesSent)

		// Exercise each serial order before racing the two writers.
		result := make(chan error, 1)
		reserve := func() { result <- reserved.TryWriteAll([]byte("123456")) }
		if i == 0 {
			reserve()
		} else if i > 1 {
			go reserve()
		}
		frame, blocked, more := ordinary.popStreamFrame(1200, protocol.Version1)
		if i == 1 {
			reserve()
		}
		err = <-result
		switch i {
		case 0:
			require.NoError(t, err)
		case 1:
			require.ErrorIs(t, err, ErrWouldBlock)
		}
		require.NotNil(t, frame.Frame)
		require.Nil(t, blocked.Frame)
		if err == nil {
			require.Equal(t, "abc", string(frame.Frame.Data))
			require.Equal(t, sendStateConnBlocked, more)
			require.Equal(t, protocol.ByteCount(3), ordinary.flowController.bytesSent)
			require.Equal(t, protocol.ByteCount(6), reserved.flowController.bytesSent)
			require.Zero(t, fc.SendWindowSize())
			r, _, hasMore := reserved.popStreamFrame(1200, protocol.Version1)
			require.NotNil(t, r.Frame)
			require.Equal(t, "123456", string(r.Frame.Data))
			require.Equal(t, sendStateIdle, hasMore)
			r.Handler.OnAcked(r.Frame)
			require.Zero(t, fc.SendWindowSize())

			fc.UpdateSendWindow(13)
			tail, _, hasMore := ordinary.popStreamFrame(1200, protocol.Version1)
			require.NotNil(t, tail.Frame)
			require.Equal(t, protocol.ByteCount(3), tail.Frame.Offset)
			require.Equal(t, "defg", string(tail.Frame.Data))
			require.Equal(t, sendStateIdle, hasMore)
			tail.Handler.OnAcked(tail.Frame)
			require.Zero(t, fc.SendWindowSize())
		} else {
			require.ErrorIs(t, err, ErrWouldBlock)
			require.Equal(t, "abcdefg", string(frame.Frame.Data))
			require.Equal(t, sendStateIdle, more)
			require.Zero(t, reserved.flowController.bytesSent)
			require.Equal(t, protocol.ByteCount(2), fc.SendWindowSize())
		}
		frame.Handler.OnAcked(frame.Frame)
		require.Equal(t, protocol.ByteCount(7), ordinary.flowController.bytesSent)
		require.Equal(t, ordinary.flowController.bytesSent+reserved.flowController.bytesSent, fc.bytesSent)
	}
}

func TestSendStreamLimiterSeesAvailablePrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fc := newConnectionFlowController(0, 0, nil, nil, nil)
		fc.UpdateSendWindow(2)
		sender := &Conn{framer: newTestFramerWithFlowController(fc)}
		s := newSendStream(context.Background(), 0, sender, newStreamFlowController(0, fc, 0, 0, 8, nil, nil))
		_, err := s.Write([]byte("abc"))
		require.NoError(t, err)
		var limits []int
		var n int
		go func() {
			n, err = s.WriteWithLimit([]byte("defghi"), func(available int) int {
				limits = append(limits, available)
				return available - 1
			})
		}()
		synctest.Wait()

		// The buffered Write, exhausted credit and a header-only packet
		// must all leave the pending WriteWithLimit's allowance untouched.
		head, _, more := s.popStreamFrame(1200, protocol.Version1)
		require.NotNil(t, head.Frame)
		require.Equal(t, "ab", string(head.Frame.Data))
		require.Equal(t, sendStateConnBlocked, more)
		head.Handler.OnAcked(head.Frame)
		empty, _, more := s.popStreamFrame(1200, protocol.Version1)
		require.Nil(t, empty.Frame)
		require.Equal(t, sendStateConnBlocked, more)
		fc.UpdateSendWindow(7)
		head, _, more = s.popStreamFrame(1200, protocol.Version1)
		require.NotNil(t, head.Frame)
		require.Equal(t, "c", string(head.Frame.Data))
		require.Equal(t, sendStateReady, more)
		head.Handler.OnAcked(head.Frame)
		empty, _, more = s.popStreamFrame(expectedFrameHeaderLen(0, 3), protocol.Version1)
		require.Nil(t, empty.Frame)
		require.Equal(t, sendStateReady, more)
		require.Empty(t, limits)
		require.Equal(t, protocol.ByteCount(3), fc.bytesSent)

		frame, blocked, more := s.popStreamFrame(1200, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.Equal(t, "def", string(frame.Frame.Data))
		require.Nil(t, blocked.Frame)
		require.Equal(t, sendStateIdle, more)
		synctest.Wait()
		require.Equal(t, 3, n)
		require.ErrorIs(t, err, ErrWriteLimitReached)
		frame.Handler.OnLost(frame.Frame)
		repair, moreRepairs := s.popRetransmissionFrame(1200, protocol.Version1)
		require.NotNil(t, repair.Frame)
		require.Equal(t, "def", string(repair.Frame.Data))
		require.False(t, moreRepairs)
		repair.Handler.OnAcked(repair.Frame)
		require.Equal(t, []int{4}, limits)
		require.Equal(t, protocol.ByteCount(6), s.flowController.bytesSent)
		require.Equal(t, s.flowController.bytesSent, fc.bytesSent)
		require.Equal(t, protocol.ByteCount(1), fc.SendWindowSize())
		require.Zero(t, s.numOutstandingFrames)
	})
}
