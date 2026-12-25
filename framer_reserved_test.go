package quic

import (
	"context"
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func newFramerCreditStream(c *Conn, id protocol.StreamID, urgency int8, incremental bool) *Stream {
	fc := newTestStreamFlowControllerWithSendWindow(id, 32)
	fc.connection = c.framer.connFlowController
	c.peerParams.Store(&wire.TransportParameters{EnableResetStreamAt: true})
	s := newStream(context.Background(), id, c, fc)
	s.SetPriority(urgency, incremental)
	return s
}

func TestFramerNonIncrementalBlockedHead(t *testing.T) {
	for _, tc := range []struct {
		name       string
		priority   int8
		reset, fin bool
	}{
		{name: "TryWriteAll", priority: 3},
		{name: "reliable reset", priority: 3, reset: true},
		{name: "FIN", priority: 3, fin: true},
		{name: "lower urgency", priority: 6, reset: true},
		{name: "higher urgency", priority: 1, reset: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const data = "abcdefgh"
			const size = protocol.ByteCount(len(data))
			fc := newConnectionFlowController(0, 0, nil, nil, nil)
			fr := newTestFramerWithFlowController(fc)
			c := &Conn{framer: fr}
			head := newFramerCreditStream(c, 0, 3, false)
			next := newFramerCreditStream(c, 4, tc.priority, false)
			_, err := head.Write([]byte("a"))
			require.NoError(t, err)
			if tc.fin {
				require.NoError(t, next.Close())
			} else {
				fc.UpdateSendWindow(size)
				if tc.reset {
					_, err = next.Write([]byte(data))
					require.NoError(t, err)
					next.SetReliableBoundary()
					next.CancelWrite(17)
				} else {
					require.NoError(t, next.TryWriteAll([]byte(data)))
				}
			}

			// No fresh connection credit remains once control frames have been packed.
			now := monotime.Now()
			controls, frames, _ := fr.appendTestPacket(1200, now, protocol.Version1)
			if tc.reset {
				require.NotEmpty(t, controls)
				require.Equal(t, &wire.ResetStreamFrame{StreamID: 4, ErrorCode: 17, FinalSize: size, ReliableSize: size}, controls[0].Frame)
				controls[0].Handler.OnAcked(controls[0].Frame)
			}
			require.Len(t, frames, 1)
			f := frames[0].Frame
			require.Equal(t, next.StreamID(), f.StreamID)
			require.Equal(t, tc.fin, f.Fin)
			if tc.fin {
				require.Empty(t, f.Data)
			} else {
				require.Equal(t, data, string(f.Data))
			}
			frames[0].Handler.OnAcked(f)
			require.Zero(t, fc.SendWindowSize())
			require.Zero(t, head.sendStr.flowController.bytesSent)
			if tc.reset || tc.fin {
				require.True(t, next.sendStr.completed)
			}
			_, _, n := fr.appendTestPacket(1200, now, protocol.Version1)
			require.Zero(t, n)
			require.False(t, fr.HasData())
			require.Contains(t, fr.connBlockedStreams, head.StreamID())

			// MAX_DATA alone must be sufficient to retry the skipped heap head.
			fr.UpdateSendWindow(fc.bytesSent + 1)
			_, frames, _ = fr.appendTestPacket(1200, now, protocol.Version1)
			require.Len(t, frames, 1)
			require.Equal(t, head.StreamID(), frames[0].Frame.StreamID)
			require.Equal(t, "a", string(frames[0].Frame.Data))
			frames[0].Handler.OnAcked(frames[0].Frame)
			require.Zero(t, fc.SendWindowSize())
			require.False(t, fr.HasData())
		})
	}
}

func TestFramerMixedBlockedHeads(t *testing.T) {
	fc := newConnectionFlowController(0, 0, nil, nil, nil)
	fc.UpdateSendWindow(1)
	fr := newTestFramerWithFlowController(fc)
	c := &Conn{framer: fr}

	// The incremental entry must not consume a second turn while the two
	// non-incremental heads wait for MAX_DATA.
	for _, id := range []protocol.StreamID{4, 0, 8} {
		s := newFramerCreditStream(c, id, 3, id == 8)
		_, err := s.Write([]byte("a"))
		require.NoError(t, err)
	}
	reserved := newFramerCreditStream(c, 12, 3, false)
	require.NoError(t, reserved.TryWriteAll([]byte("b")))
	now := monotime.Now()
	_, frames, _ := fr.appendTestPacket(1200, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, reserved.StreamID(), frames[0].Frame.StreamID)
	frames[0].Handler.OnAcked(frames[0].Frame)

	fr.UpdateSendWindow(4)
	_, frames, _ = fr.appendTestPacket(1200, now, protocol.Version1)
	var ids []protocol.StreamID
	for _, f := range frames {
		ids = append(ids, f.Frame.StreamID)
		f.Handler.OnAcked(f.Frame)
	}
	require.Equal(t, []protocol.StreamID{8, 0, 4}, ids)
	require.Zero(t, fc.SendWindowSize())
	require.False(t, fr.HasData())
}
