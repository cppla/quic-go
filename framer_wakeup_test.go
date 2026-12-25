package quic

import (
	"fmt"
	"testing"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestFramerBlockedPassSkipsRepeatedProbes(t *testing.T) {
	for _, count := range []int{1, 2, 128} {
		for _, incremental := range []bool{false, true} {
			t.Run(fmt.Sprintf("count=%d/incremental=%v", count, incremental), func(t *testing.T) {
				fc := newConnectionFlowController(0, 0, nil, nil, nil)
				fr := newTestFramerWithFlowController(fc)
				ctrl := gomock.NewController(t)
				for i := range count {
					id := protocol.StreamID(4 * i)
					s := NewMockStreamFrameGetter(ctrl)
					s.EXPECT().priority().Return(defaultUrgency, incremental, uint32(0)).AnyTimes()
					s.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{}, ackhandler.Frame{}, sendStateConnBlocked).Times(1)
					fr.AddActiveStream(id, s)
				}
				now := monotime.Now()
				for attempt := range 3 {
					controls, frames, n := fr.appendTestPacket(1200, now, protocol.Version1)
					require.Empty(t, frames)
					if attempt == 0 {
						require.Len(t, controls, 1)
						require.Equal(t, &wire.DataBlockedFrame{}, controls[0].Frame)
					} else {
						require.Zero(t, n)
					}
					require.Len(t, fr.connBlockedStreams, count)
					require.False(t, fr.HasData())
				}
				require.True(t, ctrl.Satisfied())
				for i := range count {
					fr.RemoveActiveStream(protocol.StreamID(4 * i))
				}
				_, _, n := fr.appendTestPacket(1200, now, protocol.Version1)
				require.Zero(t, n)
				require.False(t, fr.HasData())
			})
		}
	}
}

func TestFramerBlockedPassWakeup(t *testing.T) {
	for _, wake := range []string{"MAX_DATA", "TryWriteAll", "RESET_STREAM_AT", "FIN", "priority change"} {
		t.Run(wake, func(t *testing.T) {
			fc := newConnectionFlowController(0, 0, nil, nil, nil)
			fr := newTestFramerWithFlowController(fc)
			c := &Conn{framer: fr}
			a := newFramerCreditStream(c, 0, 3, false)
			b := newFramerCreditStream(c, 4, 3, false)
			_, err := a.Write([]byte("a"))
			require.NoError(t, err)
			_, err = b.Write([]byte("b"))
			require.NoError(t, err)
			now := monotime.Now()
			for attempt := range 2 {
				controls, frames, n := fr.appendTestPacket(1200, now, protocol.Version1)
				require.Empty(t, frames)
				if attempt == 0 {
					require.Len(t, controls, 1)
					require.Equal(t, &wire.DataBlockedFrame{}, controls[0].Frame)
				} else {
					require.Zero(t, n)
				}
			}

			wantID := b.StreamID()
			want := "b"
			switch wake {
			case "MAX_DATA":
				fr.UpdateSendWindow(1)
				wantID = a.StreamID()
				want = "a"
			case "TryWriteAll":
				fr.UpdateSendWindow(2)
				require.NoError(t, b.TryWriteAll([]byte("!")))
				require.Zero(t, fc.SendWindowSize())
				want = "b!"
			case "RESET_STREAM_AT":
				b.SetReliableBoundary()
				b.CancelWrite(17)
				_, _, n := fr.appendTestPacket(1200, now, protocol.Version1)
				require.Zero(t, n)
				fr.UpdateSendWindow(1)
				// Leave the reserved body for a later packet.
				controls, frames, _ := fr.appendTestPacket(64, now, protocol.Version1)
				require.NotEmpty(t, controls)
				require.Equal(t, &wire.ResetStreamFrame{StreamID: b.StreamID(), ErrorCode: 17, FinalSize: 1, ReliableSize: 1}, controls[0].Frame)
				controls[0].Handler.OnAcked(controls[0].Frame)
				require.Empty(t, frames)
				require.Zero(t, fc.SendWindowSize())
			case "FIN", "priority change":
				urgency := int8(3)
				if wake == "priority change" {
					urgency = 6
				}
				last := newFramerCreditStream(c, 8, urgency, false)
				require.NoError(t, last.Close())
				if wake == "priority change" {
					last.SetPriority(3, false)
				}
				wantID = last.StreamID()
				want = ""
			}
			_, frames, _ := fr.appendTestPacket(1200, now, protocol.Version1)
			require.Len(t, frames, 1)
			require.Equal(t, wantID, frames[0].Frame.StreamID)
			require.Equal(t, want, string(frames[0].Frame.Data))
			require.Equal(t, want == "", frames[0].Frame.Fin)
			frames[0].Handler.OnAcked(frames[0].Frame)
			require.Zero(t, fc.SendWindowSize())
		})
	}
}

// Verify the size on the wire, especially when omitting the final length
// crosses a varint boundary. The first frame must keep its length.
func TestFramerEncodedStreamLength(t *testing.T) {
	for _, size := range []int{0, 1, 63, 64, 16383, 16384} {
		for _, retransmit := range []bool{false, true} {
			t.Run(fmt.Sprintf("last=%d/retransmit=%t", size, retransmit), func(t *testing.T) {
				ctrl := gomock.NewController(t)
				f := newTestFramer()
				for idx, id := range []protocol.StreamID{0, 64} {
					s := NewMockStreamFrameGetter(ctrl)
					s.EXPECT().priority().Return(defaultUrgency, false, uint32(0)).AnyTimes()
					n := size
					if idx == 0 {
						n = 64
					}
					sf := ackhandler.StreamFrame{Frame: &wire.StreamFrame{
						StreamID: id, Offset: 16384, Data: make([]byte, n), Fin: n == 0, DataLenPresent: true,
					}}
					if idx == 0 || retransmit {
						s.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(sf, false)
						f.AddStreamWithRetransmission(id, s)
					} else {
						s.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(sf, ackhandler.Frame{}, sendStateIdle)
						f.AddActiveStream(id, s)
					}
				}
				controls, data, length := f.appendTestPacket(32768, monotime.Now(), protocol.Version1)
				require.Empty(t, controls)
				require.Len(t, data, 2)
				require.True(t, data[0].Frame.DataLenPresent)
				require.False(t, data[1].Frame.DataLenPresent)
				var buf []byte
				for _, sf := range data {
					var err error
					buf, err = sf.Frame.Append(buf, protocol.Version1)
					require.NoError(t, err)
				}
				require.Equal(t, protocol.ByteCount(len(buf)), length)
			})
		}
	}
}

func TestFramerIncrementalRotationAfterMaxData(t *testing.T) {
	fc := newConnectionFlowController(0, 0, nil, nil, nil)
	fr := newTestFramerWithFlowController(fc)
	c := &Conn{framer: fr}
	for _, id := range []protocol.StreamID{0, 4, 8} {
		str := newFramerCreditStream(c, id, 3, true)
		_, err := str.Write([]byte("abcdefgh"))
		require.NoError(t, err)
	}
	for step := range 24 {
		fr.UpdateSendWindow(protocol.ByteCount(step + 1))
		_, frames, _ := fr.appendTestPacket(1200, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		f := frames[0]
		require.Equal(t, protocol.StreamID(4*(step%3)), f.Frame.StreamID, "grant %d", step+1)
		require.Len(t, f.Frame.Data, 1)
		f.Handler.OnAcked(f.Frame)
	}
	require.Empty(t, fr.connBlockedStreams)
}

func TestFramerBlockedOrderCompaction(t *testing.T) {
	fc := newConnectionFlowController(0, 0, nil, nil, nil)
	fr := newTestFramerWithFlowController(fc)
	c := &Conn{framer: fr}
	a := newFramerCreditStream(c, 0, 3, true)
	b := newFramerCreditStream(c, 4, 3, true)
	for _, s := range []*Stream{a, b} {
		_, err := s.Write([]byte("ab"))
		require.NoError(t, err)
	}
	now := monotime.Now()
	// Repeated notifications without a grant must not grow the parked
	// queue or move the waiting peer behind a stream that's woken again.
	for range 100 {
		_, frames, _ := fr.appendTestPacket(1200, now, protocol.Version1)
		require.Empty(t, frames)
		require.Len(t, fr.connBlockedStreams, 2)
		require.LessOrEqual(t, len(fr.blockedOrder), 8)
		fr.AddActiveStream(a.StreamID(), a.sendStr)
	}
	_, _, _ = fr.appendTestPacket(1200, now, protocol.Version1)
	fr.UpdateSendWindow(1)
	_, frames, _ := fr.appendTestPacket(1200, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, b.StreamID(), frames[0].Frame.StreamID)
	frames[0].Handler.OnAcked(frames[0].Frame)
	fr.Handle0RTTRejection()
	require.Empty(t, fr.connBlockedStreams)
	require.Empty(t, fr.blockedOrder)
}
