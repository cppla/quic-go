package compare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	fork "github.com/apernet/quic-go"
	official "github.com/quic-go/quic-go"
)

type stream interface {
	io.Reader
	io.Writer
	Peek([]byte) (int, error)
	SetDeadline(time.Time) error
}

// Keep the sender fixed. Only the receiver and its credit policy vary.
func creditPair(t *testing.T, receiver implementation, v int, cfg *fork.Config) func() (stream, *official.Stream) {
	t.Helper()
	ct, st := credentials("credit-test")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	end, _ := ctx.Deadline()
	fv, ov := fork.Version1, official.Version1
	if v == 2 {
		fv, ov = fork.Version2, official.Version2
	}
	ln, err := official.ListenAddr("127.0.0.1:0", st, &official.Config{Versions: []official.Version{ov}})
	check(t, err)
	t.Cleanup(func() { ln.Close() })
	const streamWindow, connWindow = 24 << 10, 60 << 10
	var open func() (stream, error)
	switch receiver {
	case current:
		if cfg == nil {
			cfg = &fork.Config{
				Versions:                   []fork.Version{fv},
				InitialStreamReceiveWindow: streamWindow, MaxStreamReceiveWindow: streamWindow,
				InitialConnectionReceiveWindow: connWindow, MaxConnectionReceiveWindow: connWindow,
			}
		}
		c, err := fork.DialAddr(ctx, ln.Addr().String(), ct, cfg)
		check(t, err)
		t.Cleanup(func() { c.CloseWithError(0, "") })
		open = func() (stream, error) { return c.OpenStreamSync(ctx) }
	case reference:
		c, err := official.DialAddr(ctx, ln.Addr().String(), ct, &official.Config{
			Versions:                   []official.Version{ov},
			InitialStreamReceiveWindow: streamWindow, MaxStreamReceiveWindow: streamWindow,
			InitialConnectionReceiveWindow: connWindow, MaxConnectionReceiveWindow: connWindow,
		})
		check(t, err)
		t.Cleanup(func() { c.CloseWithError(0, "") })
		open = func() (stream, error) { return c.OpenStreamSync(ctx) }
	default:
		t.Fatal("unknown receiver")
	}
	server, err := ln.Accept(ctx)
	check(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	if server.ConnectionState().Version != ov {
		t.Fatalf("negotiated %s, expected %s", server.ConnectionState().Version, ov)
	}
	var seq byte
	return func() (stream, *official.Stream) {
		t.Helper()
		seq++
		a, err := open()
		check(t, err)
		check(t, a.SetDeadline(end))
		check(t, writeFull(a, []byte{seq}))
		b, err := server.AcceptStream(ctx)
		check(t, err)
		check(t, b.SetDeadline(end))
		var hello [1]byte
		_, err = io.ReadFull(b, hello[:])
		check(t, err)
		if hello[0] != seq {
			t.Fatal("stream mismatch")
		}
		return a, b
	}
}

func TestMixedReceivers(t *testing.T) {
	for _, v := range []int{1, 2} {
		for _, receiver := range implementations {
			for _, extra := range []int{0, 4096} {
				t.Run(fmt.Sprintf("V%d/%s/extra%d", v, receiver, extra), func(t *testing.T) {
					newStream := creditPair(t, receiver, v, nil)
					const prefix = 6145
					for i := range 2 {
						c, s := newStream()
						payload := bytes.Repeat([]byte{byte(i + 1)}, 30<<10)
						buf := make([]byte, len(payload))
						check(t, writeFull(s, payload[:prefix]))
						_, err := io.ReadFull(c, buf[:prefix])
						check(t, err)
						check(t, writeFull(s, payload[prefix:]))
						n, err := c.Peek(buf[prefix:])
						check(t, err)
						if n != len(payload)-prefix || !bytes.Equal(payload, buf) {
							t.Fatal("incomplete initial stream")
						}
						if i == 1 && extra > 0 {
							_, err = io.ReadFull(c, buf[:extra])
							check(t, err)
						}
					}
					c, s := newStream()
					payload := bytes.Repeat([]byte{13}, 4096)
					buf := make([]byte, len(payload))
					end := time.Now().Add(time.Second)
					check(t, s.SetDeadline(end))
					check(t, c.SetDeadline(end))
					written, err := s.Write(payload)
					var received int
					if err == nil {
						received, err = c.Peek(buf)
					}
					timedOut := errors.Is(err, os.ErrDeadlineExceeded)
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						timedOut = true
					}
					if err != nil && !timedOut {
						t.Fatal(err)
					}
					if !timedOut && (written != 4096 || received != 4096 || !bytes.Equal(buf, payload)) {
						t.Fatal("response mismatch")
					}
					wantBlocked := receiver == reference && extra == 0
					if timedOut != wantBlocked || (wantBlocked && (written != 0 || received != 0)) {
						t.Fatalf("timeout=%t, want %t, wrote %d and received %d", timedOut, wantBlocked, written, received)
					}
					t.Logf("version=%d receiver=%s extra=%d written=%d received=%d timeout=%t", v, receiver, extra, written, received, timedOut)
				})
			}
		}
	}
}
