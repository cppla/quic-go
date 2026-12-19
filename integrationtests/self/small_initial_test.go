package self_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	quicproxy "github.com/apernet/quic-go/integrationtests/tools/proxy"

	"github.com/stretchr/testify/require"
)

// A 1280-byte IPv4 interface can carry a 1252-byte UDP payload. A client
// starting at 1250 bytes can reach the server, but a 1280-byte reply cannot
// get back. Path MTU discovery is only available after the handshake.
func TestServerSmallInitialPath(t *testing.T) {
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(v.String()+"/discovery", func(t *testing.T) {
			testServerSmallInitialPath(t, v, 1250, 1280-20-8, false)
		})
		t.Run(v.String()+"/minimum_without_discovery", func(t *testing.T) {
			testServerSmallInitialPath(t, v, 1200, 1200, true)
		})
	}
}

func testServerSmallInitialPath(t *testing.T, v quic.Version, initial uint16, maxPayload int, disablePMTUD bool) {
	conf := getQuicConfig(&quic.Config{Versions: []quic.Version{v}, DisablePathMTUDiscovery: disablePMTUD})
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), conf)
	require.NoError(t, err)
	defer ln.Close()
	var dropped atomic.Int64
	var droppedClient atomic.Int64
	var largest atomic.Int64
	proxy := &quicproxy.Proxy{
		Conn: newUDPConnLocalhost(t), ServerAddr: ln.Addr().(*net.UDPAddr),
		DropPacket: func(dir quicproxy.Direction, _, _ net.Addr, b []byte) bool {
			if len(b) <= maxPayload {
				return false
			}
			if dir == quicproxy.DirectionOutgoing {
				dropped.Add(1)
				if int64(len(b)) > largest.Load() {
					largest.Store(int64(len(b)))
				}
			} else {
				droppedClient.Add(1)
			}
			return true
		},
	}
	require.NoError(t, proxy.Start())
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(3*time.Second))
	defer cancel()
	clientConf := conf.Clone()
	clientConf.InitialPacketSize = initial
	clientConf.HandshakeIdleTimeout = scaleDuration(700 * time.Millisecond)
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), proxy.LocalAddr(), getTLSClientConfig(), clientConf)
	require.NoErrorf(t, err, "dropped %d oversized server packets, largest %d bytes", dropped.Load(), largest.Load())
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	require.Equal(t, v, server.ConnectionState().Version)
	require.Equal(t, v, client.ConnectionState().Version)
	require.EqualValues(t, initial, server.InitialPacketSize())

	send, err := server.OpenUniStream()
	require.NoError(t, err)
	limit, _ := ctx.Deadline()
	require.NoError(t, send.SetWriteDeadline(limit))
	data := bytes.Repeat([]byte("small-path/"), 2048)
	n, err := send.Write(data)
	require.NoError(t, err)
	require.Equal(t, len(data), n)
	require.NoError(t, send.Close())
	recv, err := client.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.NoError(t, recv.SetReadDeadline(limit))
	got, err := io.ReadAll(recv)
	require.NoError(t, err)
	require.Equal(t, data, got)
	if disablePMTUD {
		require.Zero(t, dropped.Load(), "oversized server datagrams")
		require.Zero(t, droppedClient.Load(), "oversized client datagrams")
	}
}

func TestServerSmallInitialIPv6(t *testing.T) {
	const maxPayload = 1280 - 40 - 8
	addr := &net.UDPAddr{IP: net.IPv6loopback}
	srv, err := net.ListenUDP("udp6", addr)
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer srv.Close()
	cli, err := net.ListenUDP("udp6", addr)
	require.NoError(t, err)
	defer cli.Close()

	conf := getQuicConfig(&quic.Config{Versions: []quic.Version{quic.Version2}, DisablePathMTUDiscovery: true})
	ln, err := quic.Listen(srv, getTLSConfigWithLongCertChain(), conf)
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(3*time.Second))
	defer cancel()
	clientConf := conf.Clone()
	clientConf.InitialPacketSize = maxPayload
	client, err := quic.Dial(ctx, cli, ln.Addr(), getTLSClientConfig(), clientConf)
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	require.Equal(t, quic.Version2, server.ConnectionState().Version)
	require.EqualValues(t, maxPayload, server.InitialPacketSize())
}
