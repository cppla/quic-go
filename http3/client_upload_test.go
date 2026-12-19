package http3

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type observedUploadPipe struct {
	*io.PipeReader
	reading chan struct{}
	closes  atomic.Int32
}

func (p *observedUploadPipe) Read(b []byte) (int, error) {
	if p.reading != nil {
		close(p.reading)
		p.reading = nil
	}
	return p.PipeReader.Read(b)
}

func (p *observedUploadPipe) Close() error {
	p.closes.Add(1)
	return p.PipeReader.Close()
}

func TestClientBlockedUpload(t *testing.T) {
	for _, action := range []string{"cancel_after_headers", "cancel_after_eof", "connection_close", "stop_sending", "finish_after_eof"} {
		t.Run(action, func(t *testing.T) {
			client, server := newConnPair(t)
			cc := (&Transport{}).NewClientConn(client)
			wait, stop := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
			defer stop()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wrote := make(chan error, 1)
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) { wrote <- info.Err },
			})
			reader, writer := io.Pipe()
			defer writer.Close()
			reading := make(chan struct{})
			body := &observedUploadPipe{PipeReader: reader, reading: reading}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.org", body)
			require.NoError(t, err)
			var resp *http.Response
			headers := make(chan error, 1)
			go func() {
				var err error
				resp, err = cc.RoundTrip(req)
				headers <- err
			}()
			str, err := server.AcceptStream(wait)
			require.NoError(t, err)
			deadline, _ := wait.Deadline()
			require.NoError(t, str.SetDeadline(deadline))
			decodeHeader(t, str)
			select {
			case <-reading:
			case <-wait.Done():
				t.Fatal("upload didn't start")
			}
			_, err = str.Write(encodeResponse(t, http.StatusOK))
			require.NoError(t, err)
			select {
			case err := <-headers:
				require.NoError(t, err)
			case <-wait.Done():
				t.Fatal("didn't receive response headers")
			}
			if action == "cancel_after_eof" || action == "finish_after_eof" {
				require.NoError(t, str.Close())
				_, err = io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
			} else {
				defer resp.Body.Close()
			}
			require.Zero(t, body.closes.Load())
			switch action {
			case "cancel_after_headers", "cancel_after_eof":
				cancel()
			case "connection_close":
				require.NoError(t, server.CloseWithError(0, ""))
			case "stop_sending":
				str.CancelRead(123)
			case "finish_after_eof":
				stopWrite := context.AfterFunc(wait, func() { writer.CloseWithError(wait.Err()) })
				defer stopWrite()
				_, err = writer.Write([]byte("more"))
				require.NoError(t, err)
				require.NoError(t, writer.Close())
				got, err := io.ReadAll(str)
				require.NoError(t, err)
				require.Equal(t, getDataFrame([]byte("more")), got)
			}
			select {
			case err := <-wrote:
				if action == "finish_after_eof" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, io.ErrClosedPipe)
				}
			case <-wait.Done():
				t.Fatal("upload still blocked in Read")
			}
			require.EqualValues(t, 1, body.closes.Load())
		})
	}
}
