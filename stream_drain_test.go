package quic

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func newStreamDrainConn(t *testing.T) *Conn {
	t.Helper()
	c := &Conn{framer: newTestFramer()}
	c.streamsMap = newStreamsMap(t.Context(), c, c.updateStreamsBlocked, c.queueMaxStreams,
		func(id protocol.StreamID) *streamFlowController {
			return newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
		}, 1, 1, false, protocol.PerspectiveClient)
	c.streamsMap.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 64, MaxUniStreamNum: 1})

	return c
}

func requireDrainPending(t *testing.T, done <-chan struct{}) {
	t.Helper()
	require.NotNil(t, done)
	select {
	case <-done:
		t.Fatal("premature stream completion")
	default:
	}
}

func requireDrainClosed(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case _, ok := <-done:
		require.False(t, ok)
	default:
		t.Fatal("missing stream completion")
	}
}

func TestOutgoingBidiDrainFIN(t *testing.T) {
	for _, v := range []protocol.Version{protocol.Version1, protocol.Version2} {
		t.Run(v.String(), func(t *testing.T) {
			testOutgoingBidiDrainFIN(t, v)
		})
	}
}

func testOutgoingBidiDrainFIN(t *testing.T, v protocol.Version) {
	c := newStreamDrainConn(t)
	requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())
	// Neither the local control stream nor a peer-initiated bidi stream counts.
	_, err := c.OpenUniStream()
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.HandleStreamFrame(&wire.StreamFrame{
		StreamID: protocol.FirstIncomingBidiStreamClient, Data: []byte("x"),
	}, monotime.Now()))
	requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())

	s, err := c.OpenStream()
	require.NoError(t, err)
	require.NoError(t, s.handleStreamFrame(&wire.StreamFrame{
		StreamID: s.StreamID(), Fin: true, Data: []byte("x"),
	}, monotime.Now()))
	_, err = s.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	_, err = s.Write([]byte("payload"))
	require.NoError(t, err)
	data, _, _ := s.popStreamFrame(1200, v)
	require.NotNil(t, data.Frame)
	require.False(t, data.Frame.Fin)
	require.NoError(t, s.Close())
	require.ErrorIs(t, s.Context().Err(), context.Canceled)
	done := c.OutgoingBidirectionalStreamsDone()
	requireDrainPending(t, done)
	require.Equal(t, done, c.OutgoingBidirectionalStreamsDone())

	fin, _, _ := s.popStreamFrame(1200, v)
	require.NotNil(t, fin.Frame)
	require.True(t, fin.Frame.Fin)
	requireDrainPending(t, done)
	fin.Handler.OnLost(fin.Frame)
	requireDrainPending(t, done)
	retry, _ := s.sendStr.popRetransmissionFrame(1200, v)
	require.NotNil(t, retry.Frame)
	require.True(t, retry.Frame.Fin)
	retry.Handler.OnAcked(retry.Frame)
	requireDrainPending(t, done) // earlier payload is still outstanding
	data.Handler.OnAcked(data.Frame)
	requireDrainClosed(t, done)
	requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())
}

func TestOutgoingBidiDrainLastAck(t *testing.T) {
	for _, reset := range []bool{false, true} {
		c := newStreamDrainConn(t)
		s, err := c.OpenStream()
		require.NoError(t, err)
		s.CancelRead(0)
		require.NoError(t, s.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: s.StreamID()}, monotime.Now()))
		done := c.OutgoingBidirectionalStreamsDone()
		requireDrainPending(t, done)
		if reset {
			s.CancelWrite(0)
			frame, ok, _ := s.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.IsType(t, &wire.ResetStreamFrame{}, frame.Frame)
			requireDrainPending(t, done)
			frame.Handler.OnAcked(frame.Frame)
		} else {
			require.NoError(t, s.Close())
			frame, _, _ := s.popStreamFrame(1200, protocol.Version1)
			require.NotNil(t, frame.Frame)
			require.True(t, frame.Frame.Fin)
			requireDrainPending(t, done)
			frame.Handler.OnAcked(frame.Frame)
		}
		requireDrainClosed(t, done)
	}
}

func TestOutgoingBidiDrainBothHalves(t *testing.T) {
	c := newStreamDrainConn(t)
	a, err := c.OpenStream()
	require.NoError(t, err)
	b, err := c.OpenStream()
	require.NoError(t, err)
	done := c.OutgoingBidirectionalStreamsDone()
	b.CancelRead(0)
	b.CancelWrite(0)
	require.NoError(t, b.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: b.StreamID()}, monotime.Now()))
	reset, ok, _ := b.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.IsType(t, &wire.ResetStreamFrame{}, reset.Frame)
	requireDrainPending(t, done)
	reset.Handler.OnAcked(reset.Frame)
	requireDrainPending(t, done)

	require.NoError(t, a.Close())
	fin, _, _ := a.popStreamFrame(1200, protocol.Version1)
	require.NotNil(t, fin.Frame)
	fin.Handler.OnAcked(fin.Frame)
	requireDrainPending(t, done)
	a.CancelRead(0)
	requireDrainPending(t, done) // peer final offset is still unknown
	require.NoError(t, a.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: a.StreamID()}, monotime.Now()))
	requireDrainClosed(t, done)
}

func TestOutgoingBidiDrainShutdown(t *testing.T) {
	c := newStreamDrainConn(t)
	_, err := c.OpenStream()
	require.NoError(t, err)
	done := c.OutgoingBidirectionalStreamsDone()
	requireDrainPending(t, done)
	c.streamsMap.ResetFor0RTT()
	requireDrainClosed(t, done)
	requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())
	c.streamsMap.UseResetMaps()
	c.streamsMap.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 1})
	_, err = c.OpenStream()
	require.NoError(t, err)
	done = c.OutgoingBidirectionalStreamsDone()
	requireDrainPending(t, done)
	c.streamsMap.CloseWithError(context.Canceled)
	requireDrainClosed(t, done)
	requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())
}

func TestOutgoingBidiDrainConcurrentDelete(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		c := newStreamDrainConn(t)
		const n = 32
		var streams [n]*Stream
		for i := range streams {
			s, err := c.OpenStream()
			require.NoError(t, err)
			streams[i] = s
		}
		done := c.OutgoingBidirectionalStreamsDone()
		requireDrainPending(t, done)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var observers [n]<-chan struct{}
		var errs [n]error
		for i, s := range streams {
			wg.Go(func() {
				<-start
				errs[i] = c.streamsMap.DeleteStream(s.StreamID())
			})
			wg.Go(func() {
				<-start
				observers[i] = c.OutgoingBidirectionalStreamsDone()
			})
		}
		if shutdown {
			wg.Go(func() {
				<-start
				c.streamsMap.CloseWithError(context.Canceled)
			})
		}
		close(start)
		wg.Wait()
		for i, ch := range observers {
			require.NoError(t, errs[i])
			// Observers racing the last delete can see either the original
			// subscription or the already-empty map. Both must be closed.
			requireDrainClosed(t, ch)
			if ch != noPendingBidiStreams {
				require.Equal(t, done, ch)
			}
		}
		requireDrainClosed(t, done)
		requireDrainClosed(t, c.OutgoingBidirectionalStreamsDone())
	}
}
