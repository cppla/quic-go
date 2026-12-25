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
	interrupt := &expireAfterFrameType{datagramStream: wire}
	str := newReadTestStream(t, wire)
	str.conn.decoder = qpack.NewDecoder()
	str.conn.maxFieldSectionSize = 4096
	str.conn.qloggerProducers = 1
	str.qlogger = &rec
	// Read the complete two-byte HEADERS prefix, then expire the deadline
	// immediately after one byte of the payload.
	str.frameParser.r = io.MultiReader(io.LimitReader(wire, 2), interrupt)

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
		interrupt.triggered = false
		for range 2 { // Retrying an expired deadline must preserve the prefix.
			n, err := str.Read(b)
			require.Zero(t, n)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.False(t, str.parsedTrailer)
			require.Nil(t, str.receivedTrailer())
			require.Empty(t, rec.Events(qlog.FrameParsed{}))
		}
	}
	require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
	body, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Empty(t, body)
	require.Equal(t, want, str.receivedTrailer())
	require.Len(t, rec.Events(qlog.FrameParsed{}), 1)
}

func TestStreamReadTruncatedTrailer(t *testing.T) {
	client, server := newStreamPair(t)
	wire := newStateTrackingStream(t.Context(), client, &mockStreamClearer{}, nil)
	str := newReadTestStream(t, wire)
	str.conn.decoder = qpack.NewDecoder()
	str.conn.maxFieldSectionSize = 4096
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
