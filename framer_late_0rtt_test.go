package quic

import (
	"context"
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// The application has released the stream mutex but hasn't notified the
// framer yet. Run the connection's rejection steps at exactly that point.
type late0RTTSender struct {
	streamSender
	beforeNotify func()
}

func (s *late0RTTSender) onHasStreamData(id protocol.StreamID, str *SendStream) {
	if s.beforeNotify != nil {
		s.beforeNotify()
	}
	s.streamSender.onHasStreamData(id, str)
}

func (s *late0RTTSender) onHasStreamControlFrame(id protocol.StreamID, str streamControlFrameGetter) {
	if s.beforeNotify != nil {
		s.beforeNotify()
	}
	s.streamSender.onHasStreamControlFrame(id, str)
}

func newLate0RTTConn(t *testing.T, afterRejection func(*Conn)) *Conn {
	t.Helper()
	fc := newConnectionFlowController(64, 64, nil, nil, nil)
	c := &Conn{
		ctx: t.Context(), handshakeCompleteChan: make(chan struct{}),
		connFlowController: fc, framer: newTestFramerWithFlowController(fc),
	}
	sender := &late0RTTSender{streamSender: c}
	c.streamsMap = newStreamsMap(t.Context(), sender, c.updateStreamsBlocked, c.queueMaxStreams,
		func(id protocol.StreamID) *streamFlowController {
			return newStreamFlowController(id, fc, 64, 64, 64, nil, nil)
		}, 1, 1, false, protocol.PerspectiveClient)
	t.Cleanup(func() { c.streamsMap.CloseWithError(context.Canceled) })
	allowStreams := func() {
		fc.UpdateSendWindow(64)
		c.streamsMap.HandleTransportParameters(&wire.TransportParameters{
			MaxBidiStreamNum: 1, MaxUniStreamNum: 1,
			InitialMaxStreamDataBidiRemote: 64, InitialMaxStreamDataUni: 64,
		})
	}
	allowStreams()
	sender.beforeNotify = func() {
		sender.beforeNotify = nil
		// Same order as Conn.dropEncryptionLevel for rejected 0-RTT.
		c.streamsMap.ResetFor0RTT()
		c.framer.Handle0RTTRejection()
		fc.Reset()
		allowStreams()
		close(c.handshakeCompleteChan)
		_, err := c.NextConnection(t.Context())
		require.NoError(t, err)
		if afterRejection != nil {
			afterRejection(c)
		}
	}
	return c
}

func TestFramerLate0RTTStreamData(t *testing.T) {
	for _, order := range []string{"old notification first", "old notification last"} {
		t.Run(order, func(t *testing.T) {
			var fresh *Stream
			writeFresh := func(c *Conn) {
				s, err := c.OpenStream()
				require.NoError(t, err)
				fresh = s
				_, err = s.Write([]byte("new"))
				require.NoError(t, err)
			}
			var afterRejection func(*Conn)
			if order == "old notification last" {
				afterRejection = writeFresh
			}
			c := newLate0RTTConn(t, afterRejection)
			old, err := c.OpenStream()
			require.NoError(t, err)
			if afterRejection != nil {
				// A late notification with a different priority generation
				// must not replace the new stream's queue entry.
				old.SetPriority(1, false)
			}
			_, _ = old.Write([]byte("old"))
			require.ErrorIs(t, context.Cause(old.Context()), Err0RTTRejected)
			if afterRejection == nil {
				writeFresh(c)
			}
			require.Equal(t, old.StreamID(), fresh.StreamID())

			controls, data, _ := c.framer.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Empty(t, controls)
			require.Len(t, data, 1)
			require.Equal(t, fresh.StreamID(), data[0].Frame.StreamID)
			require.Equal(t, "new", string(data[0].Frame.Data))
			data[0].Handler.OnAcked(data[0].Frame)
			require.False(t, c.framer.HasData())
		})
	}
}

func TestFramerLate0RTTControlFrames(t *testing.T) {
	for _, kind := range []string{"RESET_STREAM", "unidirectional RESET_STREAM", "STOP_SENDING", "no replacement"} {
		t.Run(kind, func(t *testing.T) {
			c := newLate0RTTConn(t, nil)
			var want wire.Frame
			if kind == "unidirectional RESET_STREAM" {
				old, err := c.OpenUniStream()
				require.NoError(t, err)
				old.CancelWrite(11)
				fresh, err := c.OpenUniStream()
				require.NoError(t, err)
				require.Equal(t, old.StreamID(), fresh.StreamID())
				fresh.CancelWrite(22)
				want = &wire.ResetStreamFrame{StreamID: fresh.StreamID(), ErrorCode: 22}
			} else {
				old, err := c.OpenStream()
				require.NoError(t, err)
				if kind == "RESET_STREAM" {
					old.CancelWrite(11)
				} else {
					old.CancelRead(11)
				}
				if kind != "no replacement" {
					fresh, err := c.OpenStream()
					require.NoError(t, err)
					require.Equal(t, old.StreamID(), fresh.StreamID())
					if kind == "RESET_STREAM" {
						fresh.CancelWrite(22)
						want = &wire.ResetStreamFrame{StreamID: fresh.StreamID(), ErrorCode: 22}
					} else {
						fresh.CancelRead(22)
						want = &wire.StopSendingFrame{StreamID: fresh.StreamID(), ErrorCode: 22}
					}
				}
			}
			select {
			case <-c.HandshakeComplete():
			default:
				t.Fatal("expected 0-RTT rejection before the old callback")
			}
			controls, data, _ := c.framer.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Empty(t, data)
			if want == nil {
				require.Empty(t, controls)
			} else {
				require.Len(t, controls, 1)
				require.Equal(t, want, controls[0].Frame)
				if controls[0].Handler != nil {
					controls[0].Handler.OnAcked(controls[0].Frame)
				}
			}
			require.False(t, c.framer.HasData())
		})
	}
}
