package compare

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	fork "github.com/apernet/quic-go"
)

// An official sender talks to a fork receiver with the 6 MiB / 15 MiB / 27 MiB
// receive limits used by Moto. Only the one-shot reserve differs between runs.
// Use ordinary TLS to isolate flow control from the optional handshake profile.
func TestOneShotReserve(t *testing.T) {
	for _, reserve := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled-%t", reserve), func(t *testing.T) {
			var calls atomic.Int32
			var total atomic.Uint64
			cfg := &fork.Config{
				Versions:                   []fork.Version{fork.Version1},
				InitialStreamReceiveWindow: 6 << 20, MaxStreamReceiveWindow: 6 << 20,
				InitialConnectionReceiveWindow: 15 << 20, MaxConnectionReceiveWindow: 27 << 20,
				AllowConnectionWindowIncrease: func(_ *fork.Conn, n uint64) bool { calls.Add(1); total.Add(n); return true },
			}
			if reserve {
				cfg.ReserveConnectionWindowIncrease()
			}
			makeStream := creditPair(t, current, 1, cfg)
			// Peek confirms arrival without ever returning read credit.
			for i := range 3 {
				c, s := makeStream()
				data := bytes.Repeat([]byte{byte(i + 21)}, 5<<20)
				n, err := s.Write(data)
				check(t, err)
				if n != len(data) {
					t.Fatal(io.ErrShortWrite)
				}
				dst := make([]byte, len(data))
				got, err := c.Peek(dst)
				check(t, err)
				if got != len(data) || !bytes.Equal(dst, data) {
					t.Fatal("payload difference")
				}
			}
			c, s := makeStream()
			end := time.Now().Add(time.Second)
			check(t, c.SetDeadline(end))
			check(t, s.SetDeadline(end))
			data := bytes.Repeat([]byte{9}, 4096)
			buf := make([]byte, len(data))
			n, err := s.Write(data)
			received := 0
			if err == nil {
				received, err = c.Peek(buf)
			}
			ne, ok := err.(net.Error)
			timeout := ok && ne.Timeout()
			t.Logf("reserve=%t calls=%d increase=%d write=%d received=%d timeout=%t", reserve, calls.Load(), total.Load(), n, received, timeout)
			if reserve {
				check(t, err)
				if n != len(data) || received != len(data) || !bytes.Equal(buf, data) || calls.Load() != 1 || total.Load() != 12<<20 {
					t.Fatal("unexpected reserve behavior")
				}
			} else if !timeout || calls.Load() != 0 || total.Load() != 0 || n != 0 || received != 0 {
				t.Fatalf("unexpected behavior with reserve off: %v", err)
			}
		})
	}
}
