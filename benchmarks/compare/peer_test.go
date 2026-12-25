package compare

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	official "github.com/quic-go/quic-go"
	h3 "github.com/quic-go/quic-go/http3"
)

// Start the fixed official endpoint in a separate process. Otherwise the
// official client can share code, runtime state and pools with its server,
// while the fork cannot. This also isolates client CPU and allocations.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "compare-peer" {
		if err := runPeer(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

const (
	handshakePeer = "handshake"
	echoPeer      = "echo"
	downloadPeer  = "download"
	parallelPeer  = "parallel"
	defaultPeer   = "default"
	httpPeer      = "h3"
)

func peerALPN(mode string) string {
	if mode == httpPeer {
		return h3.NextProtoH3
	}
	return "compare"
}

func startPeer(b *testing.B, mode string) (net.Addr, *bufio.Reader) {
	b.Helper()
	program, err := os.Executable()
	check(b, err)
	// Cleanup runs after the benchmark context has been canceled.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(b.Context()), 3*time.Minute)
	b.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, program, "compare-peer", mode)
	cmd.Stderr = os.Stderr
	stop, err := cmd.StdinPipe()
	check(b, err)
	out, err := cmd.StdoutPipe()
	check(b, err)
	check(b, cmd.Start())
	b.Cleanup(func() {
		stop.Close()
		if err := cmd.Wait(); err != nil {
			b.Errorf("official server: %v", err)
		}
	})
	r := bufio.NewReader(out)
	line, err := r.ReadString('\n')
	check(b, err)
	addr, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(line))
	check(b, err)
	return addr, r
}

func dialPeer(b *testing.B, ctx context.Context, impl implementation, mode string) session {
	b.Helper()
	addr, _ := startPeer(b, mode)
	ct, _ := credentials(peerALPN(mode))
	c, err := impl.dial(ctx, nil, addr, ct, mode != defaultPeer)
	check(b, err)
	b.Cleanup(func() { c.close() })
	return c
}

func runPeer(mode string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// EOF also shuts down the child if the parent exits unexpectedly.
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	_, st := credentials(peerALPN(mode))
	ln, err := official.ListenAddr("127.0.0.1:0", st, officialConfig(mode != defaultPeer))
	if err != nil {
		return err
	}
	defer ln.Close()
	if _, err := fmt.Fprintln(os.Stdout, ln.Addr()); err != nil {
		return err
	}
	if mode == handshakePeer {
		for {
			if _, err := ln.Accept(ctx); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			// Signal handshake completion through a control pipe. The client
			// closes this connection before starting the next handshake.
			if _, err := os.Stdout.Write([]byte{1}); err != nil {
				return err
			}
		}
	}
	c, err := ln.Accept(ctx)
	if err != nil {
		return err
	}
	closeConn := func() { c.CloseWithError(0, "") }
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	defer closeConn()
	switch mode {
	case httpPeer:
		srv := &h3.Server{Handler: http.HandlerFunc(serveConnect)}
		defer srv.Close()
		_ = srv.ServeQUICConn(c)
	case echoPeer:
		str, err := c.AcceptStream(ctx)
		if err != nil {
			return err
		}
		var buf [64]byte
		for {
			if _, err := io.ReadFull(str, buf[:]); err != nil {
				break
			}
			if err := writeFull(str, buf[:]); err != nil {
				return err
			}
		}
	case downloadPeer, parallelPeer, defaultPeer:
		n := 1
		if mode == parallelPeer {
			n = 8
		}
		payload := downloadPayload(n)
		for {
			str, err := c.AcceptStream(ctx)
			if err != nil {
				break
			}
			go sendFile(str, payload)
		}
	default:
		return fmt.Errorf("invalid peer mode %q", mode)
	}
	return nil
}

func downloadPayload(n int) []byte {
	return bytes.Repeat([]byte("0123456789abcdef"), (1<<20)/16/n)
}

func sendFile(str *official.Stream, payload []byte) {
	var request [1]byte
	if _, err := io.ReadFull(str, request[:]); err != nil || request[0] != 1 || expectEOF(str) != nil {
		str.CancelWrite(1)
		return
	}
	if writeFull(str, payload) != nil {
		str.CancelWrite(2)
		return
	}
	str.Close()
}
