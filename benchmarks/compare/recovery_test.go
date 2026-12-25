package compare

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	official "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/testutils/simnet"
)

// Inject loss only after the handshake and warmup. Both clients send to
// the very same version of the server, using the upstream simulated network.
type lossRouter struct {
	simnet.PerfectRouter
	mode          string
	armed         atomic.Bool
	start         time.Time
	data, dropped atomic.Int32
}

func (r *lossRouter) SendPacket(p simnet.Packet) error {
	if r.armed.Load() {
		fromClient := p.From.(*net.UDPAddr).Port == 9001
		drop := false
		if fromClient && len(p.Data) >= 200 {
			n := r.data.Add(1)
			drop = r.mode == "Burst" && n >= 32 && n <= 34 || r.mode == "Tail" && n == 1
		}
		if !fromClient && r.mode == "AckGap" && time.Since(r.start) < 100*time.Millisecond {
			drop = true
		}
		if drop {
			r.dropped.Add(1)
			return nil
		}
	}
	return r.PerfectRouter.SendPacket(p)
}

func TestRecovery(t *testing.T) {
	clientTLS, serverTLS := credentials("recovery")
	// Validate the fixture against real time. Only the network uses virtual time.
	now := time.Now()
	clientTLS.Time = func() time.Time { return now }
	serverTLS.Time = clientTLS.Time
	for _, impl := range implementations {
		for _, mode := range []string{"Clean", "Burst", "AckGap", "TailClean", "Tail"} {
			t.Run(string(impl)+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					router := &lossRouter{mode: mode}
					n := &simnet.Simnet{Router: router}
					cfg := simnet.NodeBiDiLinkSettings{Latency: 5 * time.Millisecond}
					cp := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9001}, cfg)
					sp := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 9002}, cfg)
					defer n.Close()
					defer cp.Close()
					defer sp.Close()
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					ln, err := official.Listen(sp, serverTLS.Clone(), officialConfig(true))
					check(t, err)
					defer ln.Close()
					c, err := impl.dial(ctx, cp, ln.Addr(), clientTLS.Clone(), true)
					check(t, err)
					defer c.close()
					s, err := ln.Accept(ctx)
					check(t, err)
					defer s.CloseWithError(0, "")
					send, err := c.open(ctx)
					check(t, err)
					end, _ := ctx.Deadline()
					check(t, send.SetDeadline(end))
					check(t, writeFull(send, []byte{42}))
					recv, err := s.AcceptStream(ctx)
					check(t, err)
					check(t, recv.SetDeadline(end))
					var warmup [1]byte
					_, err = io.ReadFull(recv, warmup[:])
					check(t, err)
					if warmup[0] != 42 {
						t.Fatal("invalid warmup")
					}
					time.Sleep(150 * time.Millisecond)
					count := 1 << 20
					if mode == "Tail" || mode == "TailClean" {
						count = 512
					}
					payload := bytes.Repeat([]byte("12345678"), count/8)
					dst := make([]byte, count)
					sent := make(chan error, 1)
					router.start = time.Now()
					router.armed.Store(true)
					go func() {
						if e := writeFull(send, payload); e != nil {
							sent <- e
							return
						}
						sent <- send.Close()
					}()
					_, err = io.ReadFull(recv, dst)
					check(t, err)
					check(t, expectEOF(recv))
					elapsed := time.Since(router.start)
					router.armed.Store(false)
					check(t, <-sent)
					if !bytes.Equal(payload, dst) {
						t.Fatal("incomplete transfer")
					}
					drops := router.dropped.Load()
					if (mode == "Burst" && drops != 3) || (mode == "Tail" && drops != 1) || (mode == "AckGap" && drops == 0) || ((mode == "Clean" || mode == "TailClean") && drops != 0) {
						t.Fatalf("unexpected injected loss: %d datagrams", drops)
					}
					t.Logf("recovery client=%s case=%s bytes=%d dropped=%d elapsed_us=%d", impl, mode, count, drops, elapsed.Microseconds())
				})
			})
		}
	}
}
