package http3

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"
)

// Keep accepting bytes even after CancelWrite so a stray retry is visible.
type partialDataStream struct {
	datagramStream
	wire                   bytes.Buffer
	failAt, written, calls int
	err                    error
	resets                 []quic.StreamErrorCode
}

func (s *partialDataStream) Write(p []byte) (int, error) {
	s.calls++
	if s.calls == s.failAt {
		s.wire.Write(p[:s.written])
		return s.written, s.err
	}
	return s.wire.Write(p)
}

func (s *partialDataStream) TryWriteAll(p []byte) error {
	_, err := s.wire.Write(p)
	return err
}

func (s *partialDataStream) CancelWrite(code quic.StreamErrorCode) {
	s.resets = append(s.resets, code)
}

func (s *partialDataStream) SetWriteDeadline(time.Time) error { return nil }

func TestStreamPartialDATAWrite(t *testing.T) {
	payload := []byte("abc")
	frame := []byte{0, 3, 'a', 'b', 'c'}
	timeout := os.ErrDeadlineExceeded
	for _, tc := range []struct {
		name                          string
		call, written, wantN, wireLen int
		err                           error
		reset                         bool
	}{
		{"before header", 1, 0, 0, 0, timeout, false},
		{"partial header", 1, 1, 0, 1, timeout, true},
		{"complete header with error", 1, 2, 0, 2, timeout, true},
		{"before payload", 2, 0, 0, 2, timeout, true},
		{"partial payload", 2, 1, 1, 3, timeout, true},
		{"complete payload with error", 2, 3, 3, 5, timeout, false},
		{"short header without error", 1, 1, 0, 1, nil, true},
		{"short payload without error", 2, 2, 2, 4, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &partialDataStream{failAt: tc.call, written: tc.written, err: tc.err}
			s := &RequestStream{str: &Stream{datagramStream: raw}, sentRequest: true}
			n, err := s.Write(payload)
			require.Equal(t, tc.wantN, n)
			wantErr := tc.err
			if wantErr == nil {
				wantErr = io.ErrShortWrite
			}
			require.ErrorIs(t, err, wantErr)
			require.Equal(t, string(frame[:tc.wireLen]), raw.wire.String())
			require.NoError(t, s.SetWriteDeadline(time.Time{}))

			if tc.reset {
				require.Equal(t, []quic.StreamErrorCode{quic.StreamErrorCode(ErrCodeRequestCanceled)}, raw.resets)
				require.ErrorIs(t, s.TryWriteAll([]byte("x")), io.ErrClosedPipe)
				n, err = s.Write(payload[n:])
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrClosedPipe)
				require.Equal(t, string(frame[:tc.wireLen]), raw.wire.String())
				require.Len(t, raw.resets, 1)
				return
			}
			require.Empty(t, raw.resets)
			if n == 0 {
				n, err = s.Write(payload)
				require.NoError(t, err)
				require.Equal(t, len(payload), n)
			}
			require.NoError(t, s.TryWriteAll([]byte("x")))
			require.Equal(t, append(frame, 0, 1, 'x'), raw.wire.Bytes())
		})
	}
}

func TestResponseWriterPartialDATAWrite(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		buffered             string
		call, written, wantN int
		err                  error
	}{
		{"incomplete header", "", 1, 1, 0, os.ErrDeadlineExceeded},
		{"header completed with error", "", 1, 2, 0, os.ErrDeadlineExceeded},
		{"payload timeout", "", 2, 1, 1, os.ErrDeadlineExceeded},
		{"short payload", "", 2, 1, 1, nil},
		{"buffered prefix", "foo", 2, 1, 0, os.ErrDeadlineExceeded},
		{"after buffered prefix", "foo", 2, 3, 0, os.ErrDeadlineExceeded},
		{"payload after prefix", "foo", 3, 1, 1, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &partialDataStream{failAt: tc.call, written: tc.written, err: tc.err}
			s := &Stream{datagramStream: raw}
			w := newResponseWriter(s, nil, false, nil)
			w.WriteHeader(200)
			w.headerWritten = true
			w.smallResponseBuf = []byte(tc.buffered)
			payload := []byte("abc")
			n, err := w.Write(payload)
			require.Equal(t, tc.wantN, n)
			wantErr := tc.err
			if wantErr == nil {
				wantErr = io.ErrShortWrite
			}
			require.ErrorIs(t, err, wantErr)
			before := raw.wire.String()
			require.NoError(t, w.SetWriteDeadline(time.Time{}))
			n, err = w.Write(payload[n:])
			require.Zero(t, n)
			require.ErrorIs(t, err, io.ErrClosedPipe)
			require.ErrorIs(t, s.TryWriteAll([]byte("x")), io.ErrClosedPipe)
			require.ErrorIs(t, w.FlushError(), io.ErrClosedPipe)
			w.declareTrailer("Checksum")
			w.Header().Set("Checksum", "ignored")
			require.ErrorIs(t, w.writeTrailers(), io.ErrClosedPipe)
			require.Equal(t, before, raw.wire.String())
			require.Equal(t, []quic.StreamErrorCode{quic.StreamErrorCode(ErrCodeRequestCanceled)}, raw.resets)
		})
	}
}

func TestResponseWriterRetryBeforeDATAHeader(t *testing.T) {
	raw := &partialDataStream{failAt: 1, err: os.ErrDeadlineExceeded}
	w := newResponseWriter(&Stream{datagramStream: raw}, nil, false, nil)
	w.Header().Set("Content-Length", "3")
	w.WriteHeader(200)
	w.headerWritten = true
	n, err := w.Write([]byte("abc"))
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, w.SetWriteDeadline(time.Time{}))
	n, err = w.Write([]byte("abc"))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, []byte{0, 3, 'a', 'b', 'c'}, raw.wire.Bytes())
	require.Empty(t, raw.resets)
}
