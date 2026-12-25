package self_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	quicproxy "github.com/apernet/quic-go/integrationtests/tools/proxy"

	"github.com/stretchr/testify/require"
)

// Exercise the public address methods on real UDP sockets during both path switches.
func TestConnectionMigrationConcurrentStateAccess(t *testing.T) {
	ln, err := quic.ListenAddr("localhost:0", getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	tr1 := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	tr2 := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer tr2.Close()

	// Count client bytes. A late validation response or ACK on an idle path
	// is legitimate, but it must never carry a file meant for the active path.
	var path1, path2 atomic.Int64
	addr1, addr2 := tr1.Conn.LocalAddr(), tr2.Conn.LocalAddr()
	proxy := quicproxy.Proxy{
		Conn:       newUDPConnLocalhost(t),
		ServerAddr: ln.Addr().(*net.UDPAddr),
		DelayPacket: func(dir quicproxy.Direction, from, _ net.Addr, b []byte) time.Duration {
			if dir == quicproxy.DirectionIncoming {
				switch from.(*net.UDPAddr).Port {
				case addr1.(*net.UDPAddr).Port:
					path1.Add(int64(len(b)))
				case addr2.(*net.UDPAddr).Port:
					path2.Add(int64(len(b)))
				}
			}
			return 2 * time.Millisecond
		},
	}
	require.NoError(t, proxy.Start())
	defer proxy.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := tr1.Dial(ctx, proxy.LocalAddr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")

	sendAndReceiveFile := func(t *testing.T, active, other *atomic.Int64) {
		t.Helper()
		before, idle := active.Load(), other.Load()
		str, err := conn.OpenUniStream()
		require.NoError(t, err)

		errChan := make(chan error, 1)
		go func() {
			defer close(errChan)
			sstr, err := sconn.AcceptUniStream(ctx)
			if err != nil {
				errChan <- fmt.Errorf("accepting stream: %w", err)
				return
			}
			data, err := io.ReadAll(sstr)
			if err != nil {
				errChan <- fmt.Errorf("reading stream data: %w", err)
				return
			}
			if !bytes.Equal(data, PRData) {
				errChan <- errors.New("unexpected data")
			}
		}()

		_, err = str.Write(PRData)
		require.NoError(t, err)
		require.NoError(t, str.Close())

		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		require.GreaterOrEqual(t, active.Load()-before, int64(len(PRData)))
		require.Less(t, other.Load()-idle, int64(len(PRData)/10))
	}

	sendAndReceiveFile(t, &path1, &path2)
	require.Zero(t, path2.Load())

	{
		remote := proxy.LocalAddr()
		started := make(chan struct{})
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			readState := func() {
				_ = conn.LocalAddr().String()
				_ = conn.RemoteAddr().String()
				_ = conn.ConnectionState()
				conn.SetRemoteAddr(remote)
			}
			readState()
			close(started)
			for {
				select {
				case <-stop:
					return
				default:
					readState()
				}
			}
		}()
		<-started
		defer func() {
			close(stop)
			<-done
		}()
	}

	// probing the path causes a few packets to be sent on path 2
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.ErrorIs(t, path.Switch(), quic.ErrPathNotValidated)
	require.NoError(t, path.Probe(ctx))
	require.Positive(t, path2.Load())
	sendAndReceiveFile(t, &path1, &path2)

	// Switch signals the connection loop asynchronously.
	require.NoError(t, path.Switch())
	require.Eventually(t, func() bool { return conn.LocalAddr().String() == addr2.String() }, time.Second, time.Millisecond)
	sendAndReceiveFile(t, &path2, &path1)

	back, err := conn.AddPath(tr1)
	require.NoError(t, err)
	require.NoError(t, back.Probe(ctx))
	require.NoError(t, back.Switch())
	require.Eventually(t, func() bool { return conn.LocalAddr().String() == addr1.String() }, time.Second, time.Millisecond)
	sendAndReceiveFile(t, &path1, &path2)
}
