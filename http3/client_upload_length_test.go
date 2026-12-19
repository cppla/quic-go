package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/apernet/quic-go"

	"github.com/stretchr/testify/require"
)

func TestClientUploadDeclaredLength(t *testing.T) {
	const payload = "12345678"
	probeErr := errors.New("upload source failed after declared length")
	for _, tc := range []struct {
		name    string
		reader  io.Reader // nil holds a pipe open after writing the first excess byte
		wantErr string
	}{
		{"empty", strings.NewReader(""), "http: ContentLength=8 with Body length 0"},
		{"short", strings.NewReader("abc"), "http: ContentLength=8 with Body length 3"},
		{"short_data_and_eof", &finalChunkReader{data: []byte("abc")}, "http: ContentLength=8 with Body length 3"},
		{"exact", strings.NewReader(payload), ""},
		{"exact_data_and_eof", &finalChunkReader{data: []byte(payload)}, ""},
		{"extra", strings.NewReader(payload + "abcd"), "http: ContentLength=8 with Body length 12"},
		{"extra_data_and_eof", &finalChunkReader{data: []byte(payload + "abcd")}, "http: ContentLength=8 with Body length 12"},
		{"extra_open_pipe", nil, "http: ContentLength=8 with Body length 9"},
		{"probe_error", io.MultiReader(strings.NewReader(payload), iotest.ErrReader(probeErr)), probeErr.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			cc := (&Transport{}).NewClientConn(client)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
			defer cancel()
			wrote := make(chan error, 1)
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) { wrote <- info.Err },
			})
			body := &countedRequestBody{}
			var writer *io.PipeWriter
			if tc.reader == nil {
				body.ReadCloser, writer = io.Pipe()
				defer writer.Close()
			} else {
				body.ReadCloser = io.NopCloser(tc.reader)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost", body)
			require.NoError(t, err)
			req.ContentLength = int64(len(payload))
			var resp *http.Response
			result := make(chan error, 1)
			go func() {
				var err error
				resp, err = cc.RoundTrip(req)
				result <- err
			}()

			str, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			deadline, _ := ctx.Deadline()
			require.NoError(t, str.SetDeadline(deadline))
			if writer != nil {
				stop := context.AfterFunc(ctx, func() { writer.CloseWithError(ctx.Err()) })
				defer stop()
				_, err := io.WriteString(writer, payload+"9")
				require.NoError(t, err)
				// Leave the writer open. Detecting the mismatch must not need EOF.
			}
			if tc.wantErr == "" {
				require.Equal(t, []string{"8"}, decodeHeader(t, str)["content-length"])
				data, err := io.ReadAll(str)
				require.NoError(t, err)
				require.Equal(t, getDataFrame([]byte(payload)), data)
			} else {
				// RESET_STREAM may overtake even the initial HEADERS.
				_, err := io.ReadAll(str)
				var reset *quic.StreamError
				require.ErrorAs(t, err, &reset)
				require.True(t, reset.Remote)
				require.Equal(t, quic.StreamErrorCode(ErrCodeRequestCanceled), reset.ErrorCode)
			}
			select {
			case err := <-wrote:
				if tc.wantErr == "" {
					require.NoError(t, err)
				} else {
					require.EqualError(t, err, tc.wantErr)
				}
			case <-ctx.Done():
				t.Fatal("upload didn't finish")
			}
			// A failed upload must still permit an HTTP response.
			_, err = str.Write(encodeResponse(t, http.StatusTeapot))
			require.NoError(t, err)
			require.NoError(t, str.Close())
			select {
			case err := <-result:
				require.NoError(t, err)
				defer resp.Body.Close()
				require.Equal(t, http.StatusTeapot, resp.StatusCode)
			case <-ctx.Done():
				t.Fatal("didn't receive response")
			}
			require.Eventually(t, func() bool { return body.closes.Load() == 1 }, scaleDuration(time.Second), time.Millisecond)
		})
	}
}
