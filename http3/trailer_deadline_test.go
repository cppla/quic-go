package http3

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/testutils/events"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
)

func TestStreamReadResumesTrailerAfterDeadline(t *testing.T) {
	client, server := newStreamPair(t)
	wire := newStateTrackingStream(t.Context(), client, &mockStreamClearer{}, nil)
	var rec events.Recorder
	var got http.Header
	decoder := qpack.NewDecoder()
	interrupt := false
	str := newStream(wire, nil, nil, func(r io.Reader, f *headersFrame) error {
		if interrupt {
			// Expire the real read deadline one byte into the next chunk of
			// the QPACK block, after the complete HEADERS frame header.
			r = &expireAfterFrameType{datagramStream: wire}
			interrupt = false
		}
		h, err := decodeTrailers(r, f, 4096, decoder, &rec, client.StreamID())
		if err == nil {
			got = h
		}
		return err
	}, &rec)

	want := http.Header{"X-Result": {"ok", "done"}}
	var buf bytes.Buffer
	wrote, err := writeTrailers(&buf, want, server.StreamID(), nil)
	require.NoError(t, err)
	require.True(t, wrote)
	_, err = server.Write(buf.Bytes())
	require.NoError(t, err)
	require.NoError(t, server.Close())

	b := make([]byte, 8)
	for range 2 {
		require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
		interrupt = true
		for range 2 { // Retrying an expired deadline must preserve the prefix.
			n, err := str.Read(b)
			require.Zero(t, n)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.False(t, str.parsedTrailer)
			require.Nil(t, got)
			require.Empty(t, rec.Events(qlog.FrameParsed{}))
		}
	}
	require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
	body, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Empty(t, body)
	require.Equal(t, want, got)
	require.Len(t, rec.Events(qlog.FrameParsed{}), 1)
}

func TestStreamReadTruncatedTrailer(t *testing.T) {
	client, server := newStreamPair(t)
	wire := newStateTrackingStream(t.Context(), client, &mockStreamClearer{}, nil)
	str := newStream(wire, nil, nil, func(r io.Reader, f *headersFrame) error {
		_, err := decodeTrailers(r, f, 4096, qpack.NewDecoder(), nil, client.StreamID())
		return err
	}, nil)
	require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
	_, err := server.Write((&headersFrame{Length: 9}).Append(nil))
	require.NoError(t, err)
	require.NoError(t, server.Close())
	for range 2 {
		n, err := str.Read(make([]byte, 8))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
}
