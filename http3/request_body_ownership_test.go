package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countedRequestBody struct {
	io.ReadCloser
	reads   atomic.Int32
	closes  atomic.Int32
	reading chan struct{}
}

func (b *countedRequestBody) Read(p []byte) (int, error) {
	if b.reads.Add(1) == 1 && b.reading != nil {
		close(b.reading)
	}
	return b.ReadCloser.Read(p)
}

func (b *countedRequestBody) Close() error {
	b.closes.Add(1)
	return b.ReadCloser.Close()
}

func newCountedRequestBody() *countedRequestBody {
	return &countedRequestBody{ReadCloser: io.NopCloser(strings.NewReader("upload"))}
}

func TestClientConnOpenFailureClosesRequestBody(t *testing.T) {
	client, _ := newConnPair(t)
	cc := (&Transport{}).NewClientConn(client)
	require.NoError(t, cc.CloseWithError(1337, "closed after handshake"))
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
	defer cancel()
	body := newCountedRequestBody()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", body)
	require.NoError(t, err)
	_, err = cc.RoundTrip(req)
	var unusable *errConnUnusable
	require.ErrorAs(t, err, &unusable)
	require.Zero(t, body.reads.Load())
	require.EqualValues(t, 1, body.closes.Load())
}

func TestTransportRequestBodyReset(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    ErrCode
		blocked bool
	}{
		{"retry_dial_error", ErrCodeRequestRejected, false},
		{"reset_before_response_headers", ErrCodeInternalError, false},
		{"stop_during_upload_then_reset", ErrCodeInternalError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			dialErr := errors.New("second dial failed")
			var dials atomic.Int32
			tr := &Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
				if dials.Add(1) == 1 {
					return client, nil
				}
				return nil, dialErr
			}}
			defer tr.Close()
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
			defer cancel()
			wrote := make(chan error, 2)
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) { wrote <- info.Err },
			})
			first, second := newCountedRequestBody(), newCountedRequestBody()
			if tc.blocked {
				reader, writer := io.Pipe()
				defer writer.Close()
				first = &countedRequestBody{ReadCloser: reader, reading: make(chan struct{})}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", first)
			require.NoError(t, err)
			var rewinds atomic.Int32
			req.GetBody = func() (io.ReadCloser, error) {
				rewinds.Add(1)
				return second, nil
			}
			result := make(chan error, 1)
			go func() {
				_, err := tr.RoundTrip(req)
				result <- err
			}()

			str, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			deadline, _ := ctx.Deadline()
			require.NoError(t, str.SetDeadline(deadline))
			decodeHeader(t, str)
			if tc.blocked {
				select {
				case <-first.reading:
				case <-ctx.Done():
					t.Fatal("request body was never read")
				}
				str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
			} else {
				b, err := io.ReadAll(str)
				require.NoError(t, err)
				require.Equal(t, getDataFrame([]byte("upload")), b)
			}
			// Finish the upload (or interrupt its Read) before failing the
			// response. This orders the two potential owners' Close calls.
			select {
			case err := <-wrote:
				if tc.blocked {
					require.ErrorIs(t, err, io.ErrClosedPipe)
				} else {
					require.NoError(t, err)
				}
			case <-ctx.Done():
				t.Fatal("upload did not stop")
			}
			require.EqualValues(t, 1, first.closes.Load())
			str.CancelWrite(quic.StreamErrorCode(tc.code))
			select {
			case err = <-result:
			case <-ctx.Done():
				t.Fatal("RoundTrip did not return after stream reset")
			}
			require.Same(t, first, req.Body)
			assert.EqualValues(t, 1, first.closes.Load(), "original body")
			require.Zero(t, second.reads.Load())
			if tc.code == ErrCodeRequestRejected {
				require.ErrorIs(t, err, dialErr)
				require.EqualValues(t, 2, dials.Load())
				require.EqualValues(t, 1, rewinds.Load())
				require.EqualValues(t, 1, second.closes.Load(), "retry body")
			} else {
				require.ErrorIs(t, err, &Error{Remote: true, ErrorCode: tc.code})
				require.EqualValues(t, 1, dials.Load())
				require.Zero(t, rewinds.Load())
			}
		})
	}
}

func TestClientInvalidHostDoesNotWaitForResponse(t *testing.T) {
	for _, name := range []string{"ClientConn", "Transport"} {
		t.Run(name, func(t *testing.T) {
			client, _ := newConnPair(t)
			tr := &Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
				return client, nil
			}}
			defer tr.Close()
			var rt http.RoundTripper = tr
			if name == "ClientConn" {
				rt = tr.NewClientConn(client)
			}
			// A local encoding failure sends no headers. The peer cannot
			// respond, so reaching the request deadline would mask the bug.
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(time.Second))
			defer cancel()
			body := newCountedRequestBody()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", body)
			require.NoError(t, err)
			req.Host = "foo@bar"
			_, err = rt.RoundTrip(req)
			require.EqualError(t, err, "http3: invalid Host header")
			require.NoError(t, ctx.Err())
			require.Zero(t, body.reads.Load())
			require.EqualValues(t, 1, body.closes.Load())
		})
	}
}

func TestTransportOpenFailureReusesUnreadBody(t *testing.T) {
	// The first connection becomes unusable after the handshake, before
	// a stream opens. A retry can still use the original body without GetBody.
	stale, _ := newConnPair(t)
	require.NoError(t, stale.CloseWithError(1337, "closed after handshake"))
	client, server := newConnPair(t)
	s := &Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(b)
	})}
	go s.ServeQUICConn(server)
	defer s.Close()
	body := newCountedRequestBody()
	var dials atomic.Int32
	tr := &Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		if dials.Add(1) == 1 {
			return stale, nil
		}
		if body.closes.Load() != 0 || body.reads.Load() != 0 {
			return nil, errors.New("first attempt consumed or closed the body")
		}
		return client, nil
	}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", body)
	require.NoError(t, err)
	require.Nil(t, req.GetBody)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "upload", string(data))
	require.EqualValues(t, 2, dials.Load())
	require.EqualValues(t, 1, body.closes.Load())
}
