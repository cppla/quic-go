package http3

import (
	"fmt"
	"io"
	"testing"
)

// Model a stream of equally sized application writes as delivered by io.Pipe.
// A Read cannot span two writes, even when its buffer is larger.
type applicationChunkReader struct {
	src            []byte
	consumed, size int
}

func (r *applicationChunkReader) Read(p []byte) (int, error) {
	if r.consumed == len(r.src) {
		return 0, io.EOF
	}
	n := copy(p, r.src[r.consumed:r.consumed+r.size-r.consumed%r.size])
	r.consumed += n
	return n, nil
}

type countDataWrites struct {
	datagramStream
	calls, wireBytes int64
}

func (w *countDataWrites) Write(p []byte) (int, error) {
	w.calls++
	w.wireBytes += int64(len(p))
	return len(p), nil
}

// This isolates frame construction and writer calls. No QUIC transport, TLS,
// blocking pipe or network is involved. A result is not network throughput.
func BenchmarkRequestBodyWriteCalls(b *testing.B) {
	const total = 1 << 20
	for _, size := range []int{64, 4096, 8192, 32768, 1 << 20} {
		for _, known := range []bool{false, true} {
			b.Run(fmt.Sprintf("chunk=%d/known=%v", size, known), func(b *testing.B) {
				var length int64 = -1
				if known {
					length = total
				}
				source := &applicationChunkReader{src: make([]byte, total), size: size}
				raw := &countDataWrites{}
				s := &RequestStream{str: &Stream{datagramStream: raw}, sentRequest: true}
				reader := &cancelingReader{str: s, r: source}
				b.ReportAllocs()
				b.SetBytes(total)
				for b.Loop() {
					reader.eof = false
					source.consumed = 0
					n, err := copyRequestBody(s, reader, length)
					if n != total || err != nil {
						b.Fatalf("copy: %d, %v", n, err)
					}
				}
				b.ReportMetric(float64(raw.calls)/float64(b.N), "writes/MiB")
				b.ReportMetric(float64(raw.wireBytes)/float64(b.N)-total, "header-B/MiB")
			})
		}
	}
}
