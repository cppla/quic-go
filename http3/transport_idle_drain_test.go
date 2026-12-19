package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/require"
)

func TestTransportCloseIdlePendingUploadFIN(t *testing.T) {
	for _, action := range []string{"finish", "force close"} {
		t.Run(action, func(t *testing.T) {
			client, server := newConnPair(t)
			streams := make(chan *Stream, 1)
			s := &Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				streams <- w.(HTTPStreamer).HTTPStream()
			})}
			go s.ServeQUICConn(server)
			defer s.Close()
			tr := &Transport{
				DisableCompression: true,
				Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
					return client, nil
				},
			}
			defer tr.Close()

			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(5*time.Second))
			defer cancel()
			sent := make(chan error, 1)
			resume := make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) {
					sent <- info.Err
					if info.Err == nil {
						select {
						case <-resume:
						case <-ctx.Done():
						}
					}
				},
			})
			const payload = "last DATA"
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost/upload", strings.NewReader(payload))
			require.NoError(t, err)
			resp, err := tr.RoundTrip(req)
			require.NoError(t, err)
			var str *Stream
			select {
			case str = <-streams:
			case <-ctx.Done():
				t.Fatal("server did not receive the request")
			}
			deadline, _ := ctx.Deadline()
			require.NoError(t, str.SetDeadline(deadline))
			select {
			case err := <-sent:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("upload did not reach WroteRequest")
			}
			require.NoError(t, str.Close())
			_, err = io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())

			// Reproduce the exact interval in stateTrackingStream.Close between
			// clearing the HTTP/3 stream and calling the QUIC stream's Close.
			// The upload goroutine resumes at Close after WroteRequest returns.
			hstr := resp.Body.(*hijackableBody).body.str.datagramStream.(*stateTrackingStream)
			hstr.closeSend(errors.New("write on closed stream"))
			tr.CloseIdleConnections()
			require.NoError(t, client.Context().Err(), "closed the connection before the upload FIN")
			tr.mutex.Lock()
			cached := len(tr.clients)
			tr.mutex.Unlock()
			require.Zero(t, cached, "retiring connection remained in the cache")
			if action == "force close" {
				require.NoError(t, tr.Close())
				require.Error(t, client.Context().Err(), "Transport.Close lost the retiring connection")
				return
			}
			release()
			got, err := io.ReadAll(str)
			require.NoError(t, err, "server did not receive a clean FIN")
			require.Equal(t, payload, string(got))
			select {
			case <-client.Context().Done():
			case <-ctx.Done():
				t.Fatal("connection remained open after the upload FIN")
			}
		})
	}
}
