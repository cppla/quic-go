package http3

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/require"
)

func TestTransportDrainsEvictedConnectionDuringUpload(t *testing.T) {
	client, server := newConnPair(t)
	streams := make(chan *Stream, 1)
	s := &Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			panic(http.ErrAbortHandler) // reset only the sibling stream
		}
		// Flush the response headers and keep both halves under test control.
		streams <- w.(HTTPStreamer).HTTPStream()
	})}
	go s.ServeQUICConn(server)
	defer s.Close()
	tr := &Transport{
		Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
			return client, nil
		},
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(5*time.Second))
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	stopWrite := context.AfterFunc(ctx, func() { writer.CloseWithError(ctx.Err()) })
	defer stopWrite()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost/upload", reader)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var str *Stream
	select {
	case str = <-streams:
	case <-ctx.Done():
		t.Fatal("server didn't receive the upload")
	}
	deadline, _ := ctx.Deadline()
	require.NoError(t, str.SetDeadline(deadline))

	// Finish the response only after the server has received some request data.
	const first = "before"
	_, err = io.WriteString(writer, first)
	require.NoError(t, err)
	prefix := make([]byte, len(first))
	_, err = io.ReadFull(str, prefix)
	require.NoError(t, err)
	require.Equal(t, first, string(prefix))
	require.NoError(t, str.Close())
	_, err = resp.Body.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, resp.Body.Close())

	sibling, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/fail", nil)
	require.NoError(t, err)
	cached := RoundTripOpt{OnlyCachedConn: true}
	_, err = tr.RoundTripOpt(sibling, cached)
	require.ErrorIs(t, err, &Error{Remote: true, ErrorCode: ErrCodeInternalError})
	_, err = tr.RoundTripOpt(sibling.Clone(ctx), cached)
	require.ErrorIs(t, err, ErrNoCachedConn)
	tr.CloseIdleConnections()
	require.NoError(t, client.Context().Err(), "closed an active upload")

	// The server must receive the last DATA and a clean FIN, even though
	// this upload is the only remaining user of the evicted connection.
	const last = "after"
	_, err = io.WriteString(writer, last)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	suffix, err := io.ReadAll(str)
	require.NoError(t, err, "upload terminated without a clean EOF")
	require.Equal(t, last, string(suffix))
	select {
	case <-client.Context().Done():
	case <-ctx.Done():
		t.Fatal("evicted connection still open after upload finished")
	}
}
