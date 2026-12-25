package compare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"
)

// measure collects end-to-end operation times. Prewarming and percentile
// calculations are outside the timed interval. Bytes count application data.
func measure(b *testing.B, size int64, op func() error) {
	b.Helper()
	check(b, op())
	samples := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.SetBytes(size)
	startCPU := cpuTime()
	b.ResetTimer()
	for i := range samples {
		start := time.Now()
		err := op()
		samples[i] = time.Since(start)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	endCPU := cpuTime()
	if startCPU >= 0 && endCPU >= startCPU {
		b.ReportMetric(float64(endCPU-startCPU)/float64(b.N), "cpu-ns/op")
	}
	slices.Sort(samples)
	for _, pct := range []int{50, 95, 99} {
		b.ReportMetric(float64(samples[(pct*len(samples)-1)/100]), fmt.Sprintf("p%d-ns", pct))
	}
}

func benchHandshake(b *testing.B, impl implementation) {
	addr, accepted := startPeer(b, handshakePeer)
	ct, _ := credentials(peerALPN(handshakePeer))
	ctx, cancel := context.WithTimeout(b.Context(), 2*time.Minute)
	defer cancel()
	measure(b, 0, func() error {
		c, err := impl.dial(ctx, nil, addr, ct, true)
		if err != nil {
			return fmt.Errorf("dial: %w", err)
		}
		if _, err := accepted.ReadByte(); err != nil {
			c.close()
			return fmt.Errorf("accept: %w", err)
		}
		return c.close()
	})
}

func benchEcho(b *testing.B, impl implementation) {
	ctx, cancel := context.WithTimeout(b.Context(), 2*time.Minute)
	defer cancel()
	c := dialPeer(b, ctx, impl, echoPeer)
	client, err := c.open(ctx)
	check(b, err)
	deadline, _ := ctx.Deadline()
	check(b, client.SetDeadline(deadline))
	payload := bytes.Repeat([]byte("01234567"), 8)
	buf := make([]byte, len(payload))
	measure(b, int64(2*len(payload)), func() error {
		if err := writeFull(client, payload); err != nil {
			return err
		}
		if _, err := io.ReadFull(client, buf); err != nil {
			return err
		}
		if !bytes.Equal(payload, buf) {
			return errors.New("echo payload mismatch")
		}
		return nil
	})
}

// Each operation opens fresh streams on one warm connection. The client
// requests a known file and verifies every byte and the final FIN.
func benchDownload(b *testing.B, impl implementation, matched bool, n int) {
	ctx, cancel := context.WithTimeout(b.Context(), 2*time.Minute)
	defer cancel()
	mode := downloadPeer
	if !matched {
		mode = defaultPeer
	} else if n == 8 {
		mode = parallelPeer
	}
	c := dialPeer(b, ctx, impl, mode)
	end, _ := ctx.Deadline()
	const size = 1 << 20
	payload := downloadPayload(n)
	buf := make([]byte, size)
	download := func(i int) error {
		str, err := c.open(ctx)
		if err != nil {
			return err
		}
		if err = str.SetDeadline(end); err != nil {
			return err
		}
		if err = writeFull(str, []byte{1}); err != nil {
			return err
		}
		if err = str.Close(); err != nil {
			return err
		}
		dst := buf[i*len(payload) : (i+1)*len(payload)]
		if _, err = io.ReadFull(str, dst); err != nil {
			return err
		}
		if !bytes.Equal(dst, payload) {
			return errors.New("download payload mismatch")
		}
		return expectEOF(str)
	}
	results := make(chan error, n)
	measure(b, size, func() error {
		if n == 1 {
			return download(0)
		}
		for i := range n {
			go func() { results <- download(i) }()
		}
		var failure error
		for range n {
			if err := <-results; err != nil {
				failure = err
			}
		}
		return failure
	})
}

type connectMode string

const (
	roundTrip connectMode = "RoundTrip"
	lowLevel  connectMode = "RequestStream"
)

var connectModes = []connectMode{roundTrip, lowLevel}

func tunnelOperation(ctx context.Context, c session, mode connectMode, payload []byte) func() error {
	tr, open := c.http()
	buf := make([]byte, len(payload))
	return func() error {
		opctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(opctx, http.MethodConnect, "https://example.test:443", nil)
		if err != nil {
			return err
		}
		var resp *http.Response
		var upload io.WriteCloser
		if mode == roundTrip {
			// A live upload must survive the early response, like Moto.
			r, w := io.Pipe()
			defer w.Close()
			req.Body, req.ContentLength = r, -1
			upload = w
			resp, err = tr.RoundTrip(req)
		} else {
			// AutoCAR drives an individual bidirectional request stream.
			stream, e := open(opctx)
			if e != nil {
				return e
			}
			end, _ := opctx.Deadline()
			if e = stream.SetDeadline(end); e != nil {
				return e
			}
			if e = stream.SendRequestHeader(req); e != nil {
				return e
			}
			upload = stream
			resp, err = stream.ReadResponse()
		}
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 || resp.ProtoMajor != 3 {
			return fmt.Errorf("CONNECT: %s, %s", resp.Proto, resp.Status)
		}
		if err = writeFull(upload, payload); err != nil {
			return err
		}
		if err = upload.Close(); err != nil {
			return err
		}
		if _, err = io.ReadFull(resp.Body, buf); err != nil {
			return err
		}
		if !bytes.Equal(buf, payload) {
			return errors.New("CONNECT payload mismatch")
		}
		return expectEOF(resp.Body)
	}
}

func TestConnectInterop(t *testing.T) {
	for _, client := range implementations {
		for _, mode := range connectModes {
			t.Run(string(client)+"/"+string(mode), func(t *testing.T) {
				server := reference
				if client == reference {
					server = current
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				op := tunnelOperation(ctx, httpPair(t, ctx, client, server), mode, bytes.Repeat([]byte("tunnel"), 8192))
				for range 3 {
					check(t, op())
				}
			})
		}
	}
}

func BenchmarkCompare(b *testing.B) {
	for _, impl := range implementations {
		b.Run(string(impl), func(b *testing.B) {
			b.Run("HandshakeClose", func(b *testing.B) { benchHandshake(b, impl) })
			b.Run("Echo64", func(b *testing.B) { benchEcho(b, impl) })
			for _, tc := range []struct {
				name    string
				matched bool
				n       int
			}{
				{"Download1MiB", true, 1},
				{"Download8x128KiB", true, 8},
				{"Default1MiB", false, 1},
			} {
				b.Run(tc.name, func(b *testing.B) { benchDownload(b, impl, tc.matched, tc.n) })
			}
			for _, mode := range connectModes {
				b.Run("H3"+string(mode), func(b *testing.B) {
					ctx, cancel := context.WithTimeout(b.Context(), 2*time.Minute)
					defer cancel()
					p := bytes.Repeat([]byte("tunnel01"), 4096)
					op := tunnelOperation(ctx, dialPeer(b, ctx, impl, httpPeer), mode, p)
					measure(b, int64(len(p)*2), op)
				})
			}
		})
	}
}
