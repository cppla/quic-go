package quic

import (
	"context"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestStreamDeadlines(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
	str := newStream(context.Background(), streamID, mockSender, fc)

	// SetDeadline sets both read and write deadlines
	str.SetDeadline(time.Now().Add(-time.Second))
	n, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Zero(t, n)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(make([]byte, 6))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Zero(t, n)
}

func TestStreamReceiveFinalSizeCallback(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
	str := newStream(context.Background(), streamID, mockSender, fc)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))

	var size int64
	str.SetReceiveFinalSizeCallback(func(s int64) { size = s })
	require.EqualValues(t, 6, size)
}

func TestStreamResetStreamAtFlowControl(t *testing.T) {
	mockSender := NewMockStreamSender(gomock.NewController(t))
	str := newStream(context.Background(), 1337, mockSender, newTestStreamFlowControllerWithSendWindow(1337, 3))
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), gomock.Any()).Times(2)
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	str.CancelWrite(42)
	// the Final Size would exceed the flow control limit
	_, ok, hasMore := str.getControlFrame(monotime.Now())
	require.False(t, ok)
	require.False(t, hasMore) // MAX_STREAM_DATA requeues the pending reset.

	str.updateSendWindow(6)
	cf, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 6, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
}

func TestStreamCompletion(t *testing.T) {
	completeReadSide := func(
		t *testing.T,
		str *Stream,
		mockCtrl *gomock.Controller,
	) {
		t.Helper()
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{
			StreamID: str.StreamID(),
			Data:     []byte("foobar"),
			Fin:      true,
		}, monotime.Now()))
		_, err := (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(make([]byte, 6))
		require.ErrorIs(t, err, io.EOF)
		require.True(t, mockCtrl.Satisfied())
	}

	completeWriteSide := func(
		t *testing.T,
		str *Stream,
		mockCtrl *gomock.Controller,
		mockSender *MockStreamSender,
	) {
		t.Helper()
		mockSender.EXPECT().onHasStreamData(str.StreamID(), gomock.Any()).Times(2)
		_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.True(t, f.Frame.Fin)
		f.Handler.OnAcked(f.Frame)
		require.True(t, mockCtrl.Satisfied())
	}

	const streamID protocol.StreamID = 1337

	t.Run("first read, then write", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newStream(context.Background(), streamID, mockSender, fc)

		completeReadSide(t, str, mockCtrl)
		mockSender.EXPECT().onStreamCompleted(streamID)
		completeWriteSide(t, str, mockCtrl, mockSender)
	})

	t.Run("first write, then read", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newStream(context.Background(), streamID, mockSender, fc)

		completeWriteSide(t, str, mockCtrl, mockSender)
		mockSender.EXPECT().onStreamCompleted(streamID)
		completeReadSide(t, str, mockCtrl)
	})
}

func TestStreamReadWithGracefulClose(t *testing.T) {
	const code ApplicationErrorCode = 13
	closeErr := &ApplicationError{Remote: true, ErrorCode: code}
	newTestStream := func(t *testing.T) (*Stream, *MockStreamSender) {
		t.Helper()
		sender := NewMockStreamSender(gomock.NewController(t))
		return newStream(t.Context(), 42, sender, newTestStreamFlowController(42)), sender
	}

	t.Run("reordered and partially read", func(t *testing.T) {
		str, _ := newTestStream(t)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Data: []byte("bar"), Fin: true}, monotime.Now()))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foo")}, monotime.Now()))
		buf := make([]byte, 7)
		_, err := io.ReadFull(str, buf[:1])
		require.NoError(t, err)
		str.closeForShutdown(closeErr)
		_, err = str.Read(buf)
		require.ErrorIs(t, err, closeErr)
		_, err = str.Peek(buf[:1])
		require.ErrorIs(t, err, closeErr)
		_, err = str.ReadWithGracefulClose(buf, 0)
		require.ErrorIs(t, err, closeErr)
		require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
		_, err = str.ReadWithGracefulClose(buf, code)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, str.SetReadDeadline(time.Time{}))
		n, err := str.ReadWithGracefulClose(buf[:2], 0, code)
		require.NoError(t, err)
		require.Equal(t, "oo", string(buf[:n]))
		n, err = str.ReadWithGracefulClose(buf, code)
		require.ErrorIs(t, err, io.EOF)
		require.Equal(t, "bar", string(buf[:n]))
		n, err = str.ReadWithGracefulClose(buf, code)
		require.ErrorIs(t, err, io.EOF)
		require.Zero(t, n)
	})

	for _, tc := range []struct {
		name  string
		frame wire.StreamFrame
		err   error
	}{
		{"gap", wire.StreamFrame{Offset: 1, Data: []byte("b"), Fin: true}, closeErr},
		{"missing FIN", wire.StreamFrame{Data: []byte("a")}, closeErr},
		{"local", wire.StreamFrame{Data: []byte("a"), Fin: true}, &ApplicationError{ErrorCode: code}},
		{"transport", wire.StreamFrame{Data: []byte("a"), Fin: true}, &TransportError{Remote: true, ErrorCode: NoError}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			str, _ := newTestStream(t)
			require.NoError(t, str.handleStreamFrame(&tc.frame, monotime.Now()))
			str.closeForShutdown(tc.err)
			n, err := str.ReadWithGracefulClose(make([]byte, 8), 0, code)
			require.ErrorIs(t, err, tc.err)
			require.Zero(t, n)
		})
	}
	t.Run("partial reset", func(t *testing.T) {
		str, _ := newTestStream(t)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("data")}, monotime.Now()))
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{FinalSize: 4, ReliableSize: 2, ErrorCode: 5}, monotime.Now()))
		str.closeForShutdown(closeErr)
		n, err := str.ReadWithGracefulClose(make([]byte, 8), code)
		require.ErrorIs(t, err, closeErr)
		require.Zero(t, n)
	})
	t.Run("canceled", func(t *testing.T) {
		str, sender := newTestStream(t)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("data"), Fin: true}, monotime.Now()))
		sender.EXPECT().onHasStreamControlFrame(str.StreamID(), str)
		str.CancelRead(5)
		str.closeForShutdown(closeErr)
		n, err := str.ReadWithGracefulClose(make([]byte, 8), code)
		require.ErrorIs(t, err, &StreamError{StreamID: str.StreamID(), ErrorCode: 5})
		require.Zero(t, n)
	})
	t.Run("canceled after peer close", func(t *testing.T) {
		str, _ := newTestStream(t)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("data"), Fin: true}, monotime.Now()))
		str.closeForShutdown(closeErr)
		buf := make([]byte, 4)
		n, err := str.ReadWithGracefulClose(buf[:1], code)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		str.CancelRead(5)
		n, err = str.ReadWithGracefulClose(buf, code)
		require.ErrorIs(t, err, closeErr)
		require.Zero(t, n)
	})
	t.Run("blocked on empty FIN", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str, _ := newTestStream(t)
			done := make(chan error, 1)
			go func() {
				_, err := str.ReadWithGracefulClose(make([]byte, 1), code)
				done <- err
			}()
			synctest.Wait()
			require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Fin: true}, monotime.Now()))
			str.closeForShutdown(closeErr)
			require.ErrorIs(t, <-done, io.EOF)
		})
	})
}
