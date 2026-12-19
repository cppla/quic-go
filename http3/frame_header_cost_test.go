package http3

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/apernet/quic-go/quicvarint"
)

// Capture the requested widths to catch read-ahead and redundant stream reads.
type frameHeaderProbe struct {
	*bytes.Reader
	widths []int
	cut    int
}

func (r *frameHeaderProbe) Read(p []byte) (int, error) {
	r.widths = append(r.widths, len(p))
	if r.cut > 0 && r.cut < len(p) {
		n, _ := r.Reader.Read(p[:r.cut])
		r.cut = 0
		return n, os.ErrDeadlineExceeded
	}
	return r.Reader.Read(p)
}

func TestDataFrameHeaderReadPlan(t *testing.T) {
	for _, size := range []uint64{0, 1, 63, 64, 4096, 16383, 16384, 32768, 1 << 30, quicvarint.Max} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			h := (&dataFrame{Length: size}).Append(nil)
			r := &frameHeaderProbe{Reader: bytes.NewReader(append(h, 0xab))}
			fp := frameParser{r: r}
			typ, l, width, err := fp.readHeader()
			if err != nil || typ != 0 || l != size || width != len(h) || r.Len() != 1 {
				t.Fatalf("DATA header = %d %d %d %v remaining %d", typ, l, width, err, r.Len())
			}
			count := 1
			if len(h) > 2 {
				count++
			}
			if len(r.widths) != count || r.widths[0] != 2 || (count == 2 && r.widths[1] != len(h)-2) {
				t.Fatalf("DATA %d: unexpected read widths %v", size, r.widths)
			}
		})
	}
}

func TestDataFrameHeaderPartialTimeout(t *testing.T) {
	const size = 32768
	h := (&dataFrame{Length: size}).Append(nil)
	r := &frameHeaderProbe{Reader: bytes.NewReader(append(h, 0xab)), cut: 1}
	fp := frameParser{r: r}
	if _, _, _, err := fp.readHeader(); err != os.ErrDeadlineExceeded {
		t.Fatalf("first timeout: %v", err)
	}
	// Finish the first two bytes, then interrupt the multi-byte length.
	r.cut = 2
	if _, _, _, err := fp.readHeader(); err != os.ErrDeadlineExceeded {
		t.Fatalf("second timeout: %v", err)
	}
	typ, l, width, err := fp.readHeader()
	if err != nil || typ != 0 || l != size || width != len(h) || r.Len() != 1 {
		t.Fatalf("DATA header = %d %d %d %v remaining %d", typ, l, width, err, r.Len())
	}
	want := []int{2, 1, 3, 1}
	if len(r.widths) != len(want) {
		t.Fatalf("read widths %v, want %v", r.widths, want)
	}
	for i, n := range want {
		if r.widths[i] != n {
			t.Fatalf("read widths %v, want %v", r.widths, want)
		}
	}
}

// Compare header parsing alone with BenchmarkDataFrameHeader, which includes
// frame dispatch and construction. Both benchmarks expose only io.Reader.
func BenchmarkReadDataFrameHeader(b *testing.B) {
	for _, size := range []uint64{32, 4096, 16384, 32768} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			h := (&dataFrame{Length: size}).Append(nil)
			var r bytes.Reader
			fp := frameParser{r: struct{ io.Reader }{&r}}
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(h)
				typ, l, n, err := fp.readHeader()
				if err != nil || typ != 0 || l != size || n != len(h) {
					b.Fatalf("DATA header = %d %d %d %v", typ, l, n, err)
				}
			}
		})
	}
}
