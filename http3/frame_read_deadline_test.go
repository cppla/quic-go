package http3

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"testing"
	"testing/iotest"
	"time"

	"github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/apernet/quic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

func TestDataFrameHeaderResumesAfterDeadline(t *testing.T) {
	for _, tl := range []int{1, 2, 4, 8} {
		for _, ll := range []int{1, 2, 4, 8} {
			t.Run(fmt.Sprintf("type=%d/length=%d", tl, ll), func(t *testing.T) {
				header := quicvarint.AppendWithLen(nil, 0, tl)
				header = quicvarint.AppendWithLen(header, 3, ll)
				fp := frameParser{}
				// Time out after every byte. Retrying with an unchanged deadline
				// must not forget progress, even in the middle of the second varint.
				for i := 0; i < len(header)-1; i++ {
					fp.r = io.MultiReader(bytes.NewReader(header[i:i+1]), iotest.ErrReader(os.ErrDeadlineExceeded))
					for range 2 {
						_, err := fp.ParseNext(nil)
						require.ErrorIs(t, err, os.ErrDeadlineExceeded, "byte %d", i)
					}
				}
				rest := bytes.NewReader(append(header[len(header)-1:], "abc"...))
				fp.r = rest
				frame, err := fp.ParseNext(nil)
				require.NoError(t, err)
				require.Equal(t, &dataFrame{Length: 3}, frame)
				require.Equal(t, 3, rest.Len())
				// State from the interrupted frame must not survive a successful parse.
				fp.r = bytes.NewReader(getDataFrame([]byte("x")))
				frame, err = fp.ParseNext(nil)
				require.NoError(t, err)
				require.Equal(t, &dataFrame{Length: 1}, frame)
			})
		}
	}
}

func TestSkippedFrameResumesAfterDeadline(t *testing.T) {
	for _, typ := range []uint64{0xdead, 0x3} {
		t.Run(fmt.Sprintf("type=%#x", typ), func(t *testing.T) {
			// The extension payload itself looks like DATA, but must never be returned.
			fake := getDataFrame([]byte("ignore"))
			h := quicvarint.Append(nil, typ)
			h = quicvarint.Append(h, uint64(len(fake)+2))
			var rec events.Recorder
			fp := frameParser{}
			for _, part := range [][]byte{h, {'x'}, {'y'}} {
				fp.r = io.MultiReader(bytes.NewReader(part), iotest.ErrReader(os.ErrDeadlineExceeded))
				_, err := fp.ParseNext(&rec)
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			}
			rest := bytes.NewReader(append(fake, getDataFrame([]byte("abc"))...))
			fp.r = rest
			frame, err := fp.ParseNext(&rec)
			require.NoError(t, err)
			require.Equal(t, &dataFrame{Length: 3}, frame)
			require.Equal(t, 3, rest.Len())
			require.Len(t, rec.Events(qlog.FrameParsed{}), 2)
		})
	}
}

// Expire a real QUIC read deadline immediately after the first byte of the
// DATA frame type. The timeout point doesn't depend on packet boundaries.
type expireAfterFrameType struct {
	datagramStream
	triggered bool
}

func (s *expireAfterFrameType) Read(p []byte) (int, error) {
	if s.triggered || len(p) == 0 {
		return s.datagramStream.Read(p)
	}
	n, err := s.datagramStream.Read(p[:1])
	if n > 0 {
		s.triggered = true
		if deadlineErr := s.SetReadDeadline(time.Now().Add(-time.Second)); deadlineErr != nil {
			return n, deadlineErr
		}
	}
	return n, err
}

func TestStreamReadResumesAfterFrameHeaderDeadline(t *testing.T) {
	client, server := newStreamPair(t)
	str := newStream(&expireAfterFrameType{datagramStream: newStateTrackingStream(t.Context(), client, &mockStreamClearer{}, nil)}, nil, nil, nil, nil)
	require.NoError(t, str.SetReadDeadline(time.Now().Add(scaleDuration(3*time.Second))))
	_, err := server.Write(getDataFrame([]byte("abc")))
	require.NoError(t, err)
	require.NoError(t, server.Close())
	n, err := str.Read(make([]byte, 8))
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, str.SetReadDeadline(time.Time{}))
	data, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, "abc", string(data))
}
