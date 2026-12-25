package quic

import (
	"bytes"
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestFramerPromotedLostFINWithSingleWakeup(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"FIN only", ""},
		{"data and FIN", "payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newConnectionFlowController(0, 0, nil, nil, nil)
			fc.UpdateSendWindow(protocol.ByteCount(len(tc.body)))
			fr := newTestFramerWithFlowController(fc)
			c := &Conn{framer: fr, sendingScheduled: make(chan struct{}, 1)}
			s := newStream(t.Context(), 0, c, newStreamFlowController(0, fc, 0, 0, 32, nil, nil))
			if tc.body != "" {
				n, err := s.Write([]byte(tc.body))
				require.NoError(t, err)
				require.Equal(t, len(tc.body), n)
			}
			require.NoError(t, s.Close())
			require.Len(t, c.sendingScheduled, 1)
			<-c.sendingScheduled
			_, original, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Len(t, original, 1)
			require.True(t, original[0].Frame.Fin)
			require.Zero(t, fc.SendWindowSize())
			require.False(t, fr.HasData())

			// While sending is paused the loss and the priority change share
			// the connection's one-slot wakeup channel.
			original[0].Handler.OnLost(original[0].Frame)
			require.Len(t, c.sendingScheduled, 1)
			s.SetPriority(2, true)
			require.Len(t, c.sendingScheduled, 1)
			<-c.sendingScheduled
			_, retransmitted, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Len(t, retransmitted, 1)
			frame := retransmitted[0].Frame
			require.Equal(t, s.StreamID(), frame.StreamID)
			require.Zero(t, frame.Offset)
			require.True(t, frame.Fin)
			require.Equal(t, tc.body, string(frame.Data))
			require.Empty(t, c.sendingScheduled)
			require.False(t, fr.HasData())
			retransmitted[0].Handler.OnAcked(frame)
			require.True(t, s.sendStr.completed)
			require.Equal(t, protocol.ByteCount(len(tc.body)), fc.bytesSent)
			require.Equal(t, fc.bytesSent, s.sendStr.flowController.bytesSent)
		})
	}
}

func TestFramerPromotedRetransmissionBatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		room protocol.ByteCount
	}{
		{"fits", 1200},
		{"split", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Repeat([]byte("AbCd"), 150)
			fc := newConnectionFlowController(0, 0, nil, nil, nil)
			fc.UpdateSendWindow(protocol.ByteCount(len(body) + 1))
			fr := newTestFramerWithFlowController(fc)
			c := &Conn{framer: fr}
			a := newStream(t.Context(), 0, c, newStreamFlowController(0, fc, 0, 0, 1024, nil, nil))
			b := newStream(t.Context(), 4, c, newStreamFlowController(4, fc, 0, 0, 1024, nil, nil))

			// Lose A, B, A. All of A's repairs must precede B, even when
			// only the start of the promoted stream fits in this packet.
			require.NoError(t, a.TryWriteAll(body[:16]))
			_, first, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Len(t, first, 1)
			require.False(t, first[0].Frame.Fin)
			require.NoError(t, b.TryWriteAll([]byte("B")))
			require.NoError(t, b.Close())
			require.NoError(t, a.TryWriteAll(body[16:]))
			require.NoError(t, a.Close())
			_, rest, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
			require.Len(t, rest, 2)
			require.Equal(t, b.StreamID(), rest[0].Frame.StreamID)
			require.Equal(t, a.StreamID(), rest[1].Frame.StreamID)
			require.Zero(t, fc.SendWindowSize())
			for _, sf := range append(first, rest...) {
				sf.Handler.OnLost(sf.Frame)
			}
			a.SetPriority(1, false)
			_, frames, _ := fr.appendTestPacket(tc.room, monotime.Now(), protocol.Version1)
			if tc.room < 1200 {
				require.Len(t, frames, 2)
				require.Len(t, fr.retransmissionStreams, 2)
				require.Equal(t, 1, fr.retransmissionQueue[1].Len())
				require.Equal(t, a.StreamID(), fr.retransmissionQueue[1].PeekFront())
				require.Equal(t, 1, fr.retransmissionQueue[defaultUrgency].Len())
				require.Equal(t, b.StreamID(), fr.retransmissionQueue[defaultUrgency].PeekFront())
				_, tail, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
				require.Len(t, tail, 2)
				frames = append(frames, tail...)
			} else {
				require.Len(t, frames, 3)
			}

			last := len(frames) - 1
			var received []byte
			for i, sf := range frames[:last] {
				require.Equal(t, a.StreamID(), sf.Frame.StreamID)
				require.Equal(t, protocol.ByteCount(len(received)), sf.Frame.Offset)
				require.Equal(t, i == last-1, sf.Frame.Fin)
				received = append(received, sf.Frame.Data...)
				sf.Handler.OnAcked(sf.Frame)
			}
			require.Equal(t, body, received)
			require.Equal(t, b.StreamID(), frames[last].Frame.StreamID)
			require.Equal(t, "B", string(frames[last].Frame.Data))
			require.True(t, frames[last].Frame.Fin)
			frames[last].Handler.OnAcked(frames[last].Frame)
			require.True(t, a.sendStr.completed)
			require.True(t, b.sendStr.completed)
			require.Equal(t, protocol.ByteCount(len(body)+1), fc.bytesSent)
			require.False(t, fr.HasData())
		})
	}
}
