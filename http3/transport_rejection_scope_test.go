package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The first server has read the complete POST. Verify whether a second
// server actually receives a replay, not just whether GetBody was called.
func TestTransportRequestRejectionScope(t *testing.T) {
	for _, scope := range []string{"connection", "stream"} {
		t.Run(scope, func(t *testing.T) {
			first, server := newConnPair(t)
			second, retryServer := newConnPair(t)
			var dials, rewinds, deliveries atomic.Int32
			srv := &Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || string(data) != "upload" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				deliveries.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})}
			go srv.ServeQUICConn(retryServer)
			defer srv.Close()
			tr := &Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
				switch dials.Add(1) {
				case 1:
					return first, nil
				case 2:
					return second, nil
				default:
					return nil, errors.New("unexpected third dial")
				}
			}}
			defer tr.Close()
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", strings.NewReader("upload"))
			require.NoError(t, err)
			rewind := req.GetBody
			require.NotNil(t, rewind)
			req.GetBody = func() (io.ReadCloser, error) {
				rewinds.Add(1)
				return rewind()
			}
			result := make(chan error, 1)
			go func() {
				res, err := tr.RoundTrip(req)
				if err == nil {
					res.Body.Close()
					if res.StatusCode != http.StatusNoContent {
						err = errors.New("retry server did not receive the full POST")
					}
				}
				result <- err
			}()

			str, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			deadline, _ := ctx.Deadline()
			require.NoError(t, str.SetReadDeadline(deadline))
			require.Equal(t, []string{http.MethodPost}, decodeHeader(t, str)[":method"])
			data, err := io.ReadAll(str)
			require.NoError(t, err)
			require.Equal(t, getDataFrame([]byte("upload")), data)
			if scope == "connection" {
				require.NoError(t, server.CloseWithError(quic.ApplicationErrorCode(ErrCodeRequestRejected), ""))
			} else {
				str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
			}
			select {
			case err = <-result:
			case <-ctx.Done():
				t.Fatal("RoundTrip did not finish")
			}
			if scope == "connection" {
				assert.EqualValues(t, 1, dials.Load())
				assert.Zero(t, rewinds.Load())
				assert.Zero(t, deliveries.Load())
				require.ErrorIs(t, err, &quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeRequestRejected)})
			} else {
				require.NoError(t, err)
				require.EqualValues(t, 2, dials.Load())
				require.EqualValues(t, 1, rewinds.Load())
				require.EqualValues(t, 1, deliveries.Load())
			}
		})
	}
}

func TestRetryRequiresRemoteRequestReset(t *testing.T) {
	for _, cause := range []error{
		&Error{Remote: true, ErrorCode: ErrCodeRequestRejected},
		maybeReplaceError(&quic.StreamError{ErrorCode: quic.StreamErrorCode(ErrCodeRequestRejected)}),
		maybeReplaceError(&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeRequestRejected)}),
	} {
		next, err := canRetryRequest(cause, &http.Request{Method: http.MethodPost})
		require.Nil(t, next)
		require.Same(t, cause, err)
	}
}
