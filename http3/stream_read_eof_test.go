package http3

import (
	"bytes"
	"io"
	"os"
	"testing"
	"testing/iotest"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/require"
)

type frameEOFStream struct {
	datagramStream
	input io.Reader
}

func (s *frameEOFStream) Read(p []byte) (int, error) { return s.input.Read(p) }
func (*frameEOFStream) StreamID() quic.StreamID      { return 0 }

func TestStreamReadFrameEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want string
		err  error
	}{
		{"empty", nil, "", nil},
		{"empty DATA", []byte{0, 0}, "", nil},
		{"complete DATA", []byte{0, 1, 'a'}, "a", nil},
		{"complete extension", []byte{0, 1, 'a', 0x40, 0x40, 2, 'x', 'y'}, "a", nil},
		{"partial type", []byte{0x80, 0, 0}, "", io.ErrUnexpectedEOF},
		{"missing length", []byte{0}, "", io.ErrUnexpectedEOF},
		{"partial length", []byte{0, 0x40}, "", io.ErrUnexpectedEOF},
		{"missing DATA", []byte{0, 1}, "", io.ErrUnexpectedEOF},
		{"partial DATA", []byte{0, 3, 'a'}, "a", io.ErrUnexpectedEOF},
		{"partial extension", []byte{0, 1, 'a', 0x40, 0x40, 2, 'x'}, "a", io.ErrUnexpectedEOF},
		{"partial next header", []byte{0, 1, 'a', 0}, "a", io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// FIN may arrive with the last bytes or on a separate read.
			for _, src := range []io.Reader{bytes.NewReader(tc.wire), iotest.DataErrReader(bytes.NewReader(tc.wire))} {
				str := newReadTestStream(t, &frameEOFStream{input: src})
				got, err := io.ReadAll(newResponseBody(str, -1, nil, nil))
				require.Equal(t, tc.want, string(got))
				require.ErrorIs(t, err, tc.err)
			}
		})
	}
}

func TestStreamReadFrameInterrupted(t *testing.T) {
	for _, prefix := range [][]byte{{0}, {0, 3}, {0x40, 0x40, 2, 'x'}} {
		reset := &quic.StreamError{Remote: true, ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled)}
		for _, end := range []error{io.EOF, reset} {
			raw := &frameEOFStream{input: io.MultiReader(bytes.NewReader(prefix), iotest.ErrReader(os.ErrDeadlineExceeded))}
			str := newReadTestStream(t, raw)
			_, err := str.Read(make([]byte, 8))
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			raw.input = iotest.ErrReader(end)
			n, err := str.Read(make([]byte, 8))
			require.Zero(t, n)
			if end == io.EOF {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			} else {
				require.ErrorIs(t, err, reset)
			}
		}
	}
}

func TestStreamReadTruncatedDATAWithFIN(t *testing.T) {
	client, server := newStreamPair(t)
	str := newReadTestStream(t, newStateTrackingStream(t.Context(), client, &mockStreamClearer{}, nil))
	require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
	_, err := server.Write([]byte{0, 3, 'a'})
	require.NoError(t, err)
	require.NoError(t, server.Close())
	got, err := io.ReadAll(str)
	require.Equal(t, "a", string(got))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func newReadTestStream(t *testing.T, wire datagramStream) *Stream {
	t.Helper()
	str := newStream(wire, &rawConn{}, nil, nil)
	str.frameParser.closeConn = func(code quic.ApplicationErrorCode, _ string) error {
		require.Equal(t, quic.ApplicationErrorCode(ErrCodeFrameError), code)
		return nil
	}
	return str
}
