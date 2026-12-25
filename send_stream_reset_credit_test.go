package quic

import (
	"context"
	"testing"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestStreamResetStreamAtWaitsForCredit(t *testing.T) {
	const id protocol.StreamID = 4
	for _, tc := range []struct {
		name         string
		stream, conn protocol.ByteCount
	}{
		{"MAX_STREAM_DATA", 4, 8},
		{"MAX_DATA", 8, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newTestStreamFlowControllerWithSendWindow(id, tc.stream)
			fc.connection.sendWindow = tc.conn
			fr := newTestFramerWithFlowController(fc.connection)
			c := &Conn{framer: fr}
			c.peerParams.Store(&wire.TransportParameters{EnableResetStreamAt: true})
			s := newStream(context.Background(), id, c, fc)
			_, err := s.Write([]byte("abcdefgh"))
			require.NoError(t, err)
			s.SetReliableBoundary()
			_, err = s.Write([]byte("discard"))
			require.NoError(t, err)
			s.CancelWrite(17)
			s.CancelRead(23) // The other half can still send its control frame.

			now := monotime.Now()
			controls, data, _ := fr.appendTestPacket(1200, now, protocol.Version1)
			require.Len(t, controls, 2)
			require.Equal(t, &wire.StopSendingFrame{StreamID: id, ErrorCode: 23}, controls[0].Frame)
			if tc.stream == 4 {
				require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: id, MaximumStreamData: 4}, controls[1].Frame)
				require.False(t, fr.HasData())
			} else {
				require.Equal(t, &wire.DataBlockedFrame{MaximumData: 4}, controls[1].Frame)
			}
			require.Len(t, data, 1)
			require.Equal(t, "abcd", string(data[0].Frame.Data))
			data[0].Handler.OnAcked(data[0].Frame)
			_, _, n := fr.appendTestPacket(1200, now, protocol.Version1)
			require.Zero(t, n)
			require.EqualValues(t, 4, fc.bytesSent)

			if tc.stream == 4 {
				s.updateSendWindow(8)
			} else {
				fr.UpdateSendWindow(8)
			}
			controls, data, _ = fr.appendTestPacket(1200, now, protocol.Version1)
			require.NotEmpty(t, controls)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 17, FinalSize: 8, ReliableSize: 8}, controls[0].Frame)
			require.Len(t, data, 1)
			require.EqualValues(t, 4, data[0].Frame.Offset)
			require.Equal(t, "efgh", string(data[0].Frame.Data))
			require.False(t, data[0].Frame.Fin)
			require.EqualValues(t, 8, fc.bytesSent)
			require.Zero(t, fc.connection.SendWindowSize())
			controls[0].Handler.OnAcked(controls[0].Frame)
			data[0].Handler.OnAcked(data[0].Frame)
			require.True(t, s.sendStr.completed)
			require.False(t, fr.HasData())
		})
	}
}

func TestStreamStopSendingUsesChargedFinalSize(t *testing.T) {
	const id protocol.StreamID = 4
	for _, tc := range []struct {
		name          string
		window        protocol.ByteCount
		reserveSuffix bool
	}{
		{"waiting for credit", 4, false},
		{"advertised reliable tail", 8, false},
		{"reserved suffix", 12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newTestStreamFlowControllerWithSendWindow(id, tc.window)
			fc.connection.sendWindow = 12
			c := &Conn{framer: newTestFramerWithFlowController(fc.connection)}
			c.peerParams.Store(&wire.TransportParameters{EnableResetStreamAt: true})
			s := newStream(context.Background(), id, c, fc)
			_, err := s.Write([]byte("abcdefgh"))
			require.NoError(t, err)
			s.SetReliableBoundary()
			if tc.reserveSuffix {
				require.NoError(t, s.TryWriteAll([]byte("tail")))
			}
			s.CancelWrite(17)
			now := monotime.Now()
			old, ok, _ := s.getControlFrame(now)
			require.Equal(t, tc.window >= 8, ok)
			if ok {
				require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 17, FinalSize: tc.window, ReliableSize: 8}, old.Frame)
				require.Equal(t, tc.window, fc.bytesSent)
				old.Handler.OnLost(old.Frame)
				old, ok, _ = s.getControlFrame(now)
				require.True(t, ok)
			}
			part, _, _ := s.popStreamFrame(expectedFrameHeaderLen(id, 0)+4, protocol.Version1)
			require.NotNil(t, part.Frame)
			require.Equal(t, "abcd", string(part.Frame.Data))
			s.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: id, ErrorCode: 23})
			if ok {
				old.Handler.OnLost(old.Frame)
			}
			part.Handler.OnLost(part.Frame)
			reset, ok, _ := s.getControlFrame(now)
			require.True(t, ok)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: id, ErrorCode: 17, FinalSize: tc.window}, reset.Frame)
			require.Equal(t, tc.window, fc.bytesSent)
			require.Equal(t, 12-tc.window, fc.connection.SendWindowSize())
			reset.Handler.OnAcked(reset.Frame)
			require.True(t, s.sendStr.completed)
		})
	}
}
