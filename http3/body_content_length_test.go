package http3

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"os"
	"strconv"
	"testing"
	"testing/iotest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReceivedMessageLength(t *testing.T) {
	// Every DATA frame is complete, including when the last read returns EOF.
	wire := append(getDataFrame([]byte("a")), getDataFrame([]byte("bc"))...)
	for _, tc := range []struct {
		name   string
		src    io.Reader
		length int64
		want   string
		err    error
	}{
		{"empty_short", bytes.NewReader(nil), 1, "", io.ErrUnexpectedEOF},
		{"short", bytes.NewReader(wire), 4, "abc", io.ErrUnexpectedEOF},
		{"short_data_and_fin", &finalChunkReader{data: wire}, 4, "abc", io.ErrUnexpectedEOF},
		{"exact", bytes.NewReader(wire), 3, "abc", nil},
		{"exact_data_and_fin", &finalChunkReader{data: wire}, 3, "abc", nil},
		{"unknown", bytes.NewReader(wire), -1, "abc", nil},
		{"empty", bytes.NewReader(nil), 0, "", nil},
		{"deadline", io.MultiReader(bytes.NewReader(wire), iotest.ErrReader(os.ErrDeadlineExceeded)), 4, "abc", os.ErrDeadlineExceeded},
		{"other_error", io.MultiReader(bytes.NewReader(wire), iotest.ErrReader(io.ErrClosedPipe)), 4, "abc", io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
			raw.EXPECT().Read(gomock.Any()).DoAndReturn(tc.src.Read).AnyTimes()
			if tc.err == io.ErrUnexpectedEOF {
				raw.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
				raw.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
			}
			body := newRequestBody(newStream(raw, nil, nil, nil), tc.length, nil, t.Context(), nil, nil)
			got, err := io.ReadAll(body)
			require.Equal(t, tc.want, string(got))
			require.ErrorIs(t, err, tc.err)
			if tc.err == io.ErrUnexpectedEOF {
				n, err := body.Read(make([]byte, 1))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
		})
	}
}

func messageLengthHeaders(t *testing.T, status int, length int, encoded bool) []byte {
	t.Helper()
	var headers bytes.Buffer
	enc := qpack.NewEncoder(&headers)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)}))
	if length >= 0 {
		require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "content-length", Value: strconv.Itoa(length)}))
	}
	if encoded {
		require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "content-encoding", Value: "gzip"}))
	}
	require.NoError(t, enc.Close())
	return append((&headersFrame{Length: uint64(headers.Len())}).Append(nil), headers.Bytes()...)
}

func TestResponseMessageLength(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := writer.Write([]byte("abc"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	for _, tc := range []struct {
		name, method   string
		status, length int
		gzip           bool
		payload        []byte
		want           string
		decoded        bool
		err            error
	}{
		{"head", http.MethodHead, 200, 20, true, nil, "", false, nil},
		{"not_modified", http.MethodGet, 304, 20, true, nil, "", false, nil},
		{"no_content", http.MethodGet, 204, 20, false, nil, "", false, nil},
		{"informational", http.MethodGet, 103, 20, false, nil, "", false, nil},
		{"tunnel", http.MethodConnect, 200, 20, true, []byte("abc"), "abc", false, nil},
		{"tunnel_204", http.MethodConnect, 204, 20, false, []byte("abc"), "abc", false, nil},
		{"denied", http.MethodConnect, 403, 20, false, []byte("abc"), "abc", false, io.ErrUnexpectedEOF},
		{"compressed", http.MethodGet, 200, compressed.Len(), true, compressed.Bytes(), "abc", true, nil},
		{"compressed_short", http.MethodGet, 200, compressed.Len() + 1, true, compressed.Bytes(), "abc", true, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := messageLengthHeaders(t, tc.status, tc.length, tc.gzip)
			if tc.payload != nil {
				wire = append(wire, getDataFrame(tc.payload)...)
			}
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
			raw.EXPECT().Read(gomock.Any()).DoAndReturn(bytes.NewReader(wire).Read).AnyTimes()
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(io.Discard.Write).AnyTimes()
			if tc.err != nil {
				raw.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
				raw.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
			}
			conn := &rawConn{decoder: qpack.NewDecoder(), maxFieldSectionSize: 4096}
			stream := newRequestStream(newStream(raw, conn, nil, nil), conn, newRequestWriter(), nil, false)
			req, err := http.NewRequest(tc.method, "https://example.org", nil)
			require.NoError(t, err)
			require.NoError(t, stream.SendRequestHeader(req))
			resp, err := stream.ReadResponse()
			require.NoError(t, err)
			got, err := io.ReadAll(resp.Body)
			require.Equal(t, tc.want, string(got))
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.decoded, resp.Uncompressed)
			if tc.decoded {
				require.Equal(t, int64(-1), resp.ContentLength)
			} else {
				require.Equal(t, int64(tc.length), resp.ContentLength)
				require.Equal(t, strconv.Itoa(tc.length), resp.Header.Get("Content-Length"))
				if tc.gzip {
					require.Equal(t, "gzip", resp.Header.Get("Content-Encoding"))
				}
			}
		})
	}
}

func TestClientShortMessageWithFIN(t *testing.T) {
	client, server := newConnPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
	defer cancel()
	wire := messageLengthHeaders(t, http.StatusEarlyHints, -1, false)
	wire = append(wire, messageLengthHeaders(t, http.StatusOK, 4, false)...)
	wire = append(wire, getDataFrame([]byte("abc"))...)
	done := make(chan error, 1)
	go func() {
		stream, err := server.AcceptStream(ctx)
		if err == nil {
			_, err = stream.Write(wire)
			if err == nil {
				err = stream.Close()
			}
		}
		done <- err
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.org", nil)
	require.NoError(t, err)
	resp, err := (&Transport{}).NewClientConn(client).RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got, err := io.ReadAll(resp.Body)
	require.Equal(t, "abc", string(got))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NoError(t, <-done)
}
