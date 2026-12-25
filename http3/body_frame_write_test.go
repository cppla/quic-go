package http3

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/apernet/quic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

type bodyWriteRecorder struct {
	datagramStream
	write func([]byte) (int, error)
	reset []quic.StreamErrorCode
}

func (r *bodyWriteRecorder) Write(p []byte) (int, error)           { return r.write(p) }
func (r *bodyWriteRecorder) CancelWrite(code quic.StreamErrorCode) { r.reset = append(r.reset, code) }
func (r *bodyWriteRecorder) StreamID() quic.StreamID               { return 8 }

func TestRequestBodyContiguousFrames(t *testing.T) {
	for _, size := range []int{1, 63, 64, 4095, 4096, 4097, 8187, 8192, 16383, 16384, 32763, 32768, bulkBodyThreshold - 1, bulkBodyThreshold, bulkBodyThreshold + 1, 3*bulkBodyThreshold + 7} {
		for _, length := range []int64{-1, int64(size), int64(size - 1)} {
			t.Run(fmt.Sprintf("size=%d/length=%d", size, length), func(t *testing.T) {
				input := make([]byte, size)
				for i := range input {
					input[i] = byte(i % 251)
				}
				src := &finalChunkReader{data: input}
				var wire [][]byte
				raw := &bodyWriteRecorder{write: func(b []byte) (int, error) {
					wire = append(wire, bytes.Clone(b))
					return len(b), nil
				}}
				var log events.Recorder
				str := &RequestStream{str: &Stream{datagramStream: raw, conn: &rawConn{qloggerProducers: 1}, qlogger: &log}, sentRequest: true}
				n, err := copyRequestBody(str, &cancelingReader{str: str, r: src}, length)
				require.NoError(t, err)
				want := size
				if length >= 0 {
					want = int(length)
				}
				require.Equal(t, int64(want), n)
				require.Equal(t, size-want, len(src.data))
				require.Empty(t, raw.reset)
				created := log.Events(qlog.FrameCreated{})
				var got []byte
				for i := range created {
					require.NotEmpty(t, wire)
					f := wire[0]
					wire = wire[1:]
					require.Equal(t, byte(0), f[0])
					l, h, err := quicvarint.Parse(f[1:])
					require.NoError(t, err)
					if l > 4096 {
						require.Equal(t, 1+h, len(f))
						require.NotEmpty(t, wire)
						f = append(f, wire[0]...)
						wire = wire[1:]
					}
					require.Equal(t, int(l)+1+h, len(f))
					ev := created[i].(qlog.FrameCreated)
					require.Equal(t, quic.StreamID(8), ev.StreamID)
					require.Equal(t, len(f), ev.Raw.Length)
					require.Equal(t, int(l), ev.Raw.PayloadLength)
					got = append(got, f[1+h:]...)
				}
				require.Empty(t, wire)
				require.True(t, bytes.Equal(input[:want], got))
			})
		}
	}
}

func TestRequestBodyContiguousPartialWrite(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 64)
	frame := getDataFrame(data)
	h := len(frame) - len(data)
	for _, at := range []int{0, 1, h - 1, h, h + 1, len(frame) - 1, len(frame)} {
		for _, terminal := range []error{nil, os.ErrDeadlineExceeded} {
			t.Run(fmt.Sprintf("bytes=%d/err=%v", at, terminal), func(t *testing.T) {
				calls := 0
				raw := &bodyWriteRecorder{write: func(b []byte) (int, error) {
					calls++
					require.Equal(t, frame, b)
					return at, terminal
				}}
				s := &RequestStream{str: &Stream{datagramStream: raw}, sentRequest: true}
				n, err := copyRequestBody(s, &cancelingReader{str: s, r: bytes.NewReader(data)}, -1)
				want := terminal
				if want == nil && at < len(frame) {
					want = io.ErrShortWrite
				}
				require.ErrorIs(t, err, want)
				require.Equal(t, int64(max(0, at-h)), n)
				require.Equal(t, 1, calls)
				if at > 0 && at < len(frame) {
					require.Equal(t, []quic.StreamErrorCode{quic.StreamErrorCode(ErrCodeRequestCanceled)}, raw.reset)
					_, err = s.Write(data)
					require.ErrorIs(t, err, io.ErrClosedPipe)
					require.Equal(t, 1, calls)
				} else {
					require.Empty(t, raw.reset)
					raw.write = func(b []byte) (int, error) {
						calls++
						return len(b), nil
					}
					n, err = copyRequestBody(s, &cancelingReader{str: s, r: bytes.NewReader(data)}, -1)
					require.NoError(t, err)
					require.Equal(t, int64(len(data)), n)
					require.Equal(t, 2, calls)
				}
			})
		}
	}
}
