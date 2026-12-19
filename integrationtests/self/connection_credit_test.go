package self_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/stretchr/testify/require"
)

// Two paused downloads can consume all of the original connection credit
// even though the application has already returned credit to each stream.
func TestPausedStreamsLeaveConnectionCreditForSibling(t *testing.T) {
	// Scale the 6 MiB / 15 MiB receive windows down together. Fix both
	// ceilings so that RTT measurements cannot change the test geometry.
	const (
		streamWindow = 24 << 10
		connWindow   = 60 << 10
		prefix       = streamWindow/4 + 1
		download     = connWindow / 2
		echoSize     = 4096
	)
	counter, trace := newPacketTracer()
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace },
	}))
	require.NoError(t, err)
	defer ln.Close()
	deadline := time.Now().Add(scaleDuration(5 * time.Second))
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		InitialStreamReceiveWindow:     streamWindow,
		MaxStreamReceiveWindow:         streamWindow,
		InitialConnectionReceiveWindow: connWindow,
		MaxConnectionReceiveWindow:     connWindow,
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	// Use a fresh client-initiated stream for each request. The requests
	// travel in the other direction and don't use any download credit.
	request := func(b []byte) (*quic.Stream, *quic.Stream) {
		t.Helper()
		c, err := client.OpenStreamSync(ctx)
		require.NoError(t, err)
		require.NoError(t, c.SetDeadline(deadline))
		n, err := c.Write(b)
		require.NoError(t, err)
		require.Equal(t, len(b), n)
		s, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		require.Equal(t, c.StreamID(), s.StreamID())
		require.NoError(t, s.SetDeadline(deadline))
		got := make([]byte, len(b))
		_, err = io.ReadFull(s, got)
		require.NoError(t, err)
		require.Equal(t, b, got)
		return c, s
	}

	// Each read exceeds 25% of the stream window. Together they consume
	// less than 25% of the connection window. Leave both streams open.
	for i := range 2 {
		c, s := request([]byte{byte(i)})
		data := GeneratePRData(download)
		data[0] = byte(i)
		got := make([]byte, download)
		n, err := s.Write(data[:prefix])
		require.NoError(t, err)
		require.Equal(t, prefix, n)
		_, err = io.ReadFull(c, got[:prefix])
		require.NoError(t, err)
		n, err = s.Write(data[prefix:])
		require.NoError(t, err)
		require.Equal(t, download-prefix, n)
		// Write can return with buffered data. Peek establishes that the
		// entire tail arrived without consuming a single additional byte.
		n, err = c.Peek(got[prefix:])
		require.NoError(t, err)
		require.Equal(t, download-prefix, n)
		require.Equal(t, data, got)
	}

	payload := GeneratePRData(echoSize)
	c, s := request(payload)
	echoDeadline := time.Now().Add(scaleDuration(time.Second))
	require.NoError(t, s.SetWriteDeadline(echoDeadline))
	require.NoError(t, c.SetReadDeadline(echoDeadline))
	written, writeErr := s.Write(payload)
	got := make([]byte, echoSize)
	var readErr error
	if writeErr == nil {
		_, readErr = c.Peek(got)
	}
	// No application reads occurred during the echo. A larger MAX_DATA
	// than this would grant credit for unconsumed bytes.
	maxData := int64(connWindow)
	for _, pkt := range counter.getRcvdShortHeaderPackets() {
		for _, frame := range pkt.frames {
			if md, ok := frame.Frame.(*qlog.MaxDataFrame); ok {
				maxData = max(maxData, int64(md.MaximumData))
			}
		}
	}
	t.Logf("paused streams received %d bytes, consumed %d, server MAX_DATA %d, echo write %d", connWindow, 2*prefix, maxData, written)
	require.NoError(t, writeErr)
	require.Equal(t, echoSize, written)
	require.NoError(t, readErr)
	require.Equal(t, payload, got)
	require.GreaterOrEqual(t, maxData, int64(connWindow+echoSize))
	require.LessOrEqual(t, maxData, int64(connWindow+2*prefix))
}
