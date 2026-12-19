package http3

import (
	"context"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An OpenRequestStream caller can set a read deadline. Even with the
// request half closed, a response timeout must keep the stream tracked.
func TestRequestStreamReadTimeoutKeepsResponseActive(t *testing.T) {
	client, server := newConnPair(t)
	cc := (&Transport{}).NewClientConn(client)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(4*time.Second))
	defer cancel()
	limit, _ := ctx.Deadline()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
	require.NoError(t, err)
	str, err := cc.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, str.SetDeadline(limit))
	require.NoError(t, str.SendRequestHeader(req))
	require.NoError(t, str.Close())
	peer, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, peer.SetDeadline(limit))
	require.Equal(t, []string{http.MethodGet}, decodeHeader(t, peer)[":method"])
	_, err = peer.Write(encodeResponse(t, http.StatusOK))
	require.NoError(t, err)
	resp, err := str.ReadResponse()
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, cc.hasActiveStreams())
	require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
	for range 2 {
		n, err := str.Read(make([]byte, 8))
		require.Zero(t, n)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.True(t, cc.hasActiveStreams())
	}
	require.NoError(t, str.SetReadDeadline(limit))
	_, err = peer.Write(getDataFrame([]byte("resume")))
	require.NoError(t, err)
	require.NoError(t, peer.Close())
	got, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, "resume", string(got))
	require.False(t, cc.hasActiveStreams())
}
