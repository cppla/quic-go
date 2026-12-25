//go:build darwin || linux || freebsd

package udp

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/apernet/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestConnECNAndPacketInfo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		ip      netip.Addr // the client's address
	}{
		{name: "IPv4", network: "udp4", ip: netip.MustParseAddr("127.0.0.1")},
		{name: "IPv6", network: "udp6", ip: netip.IPv6Loopback()},
		{name: "dual-stack, IPv4", network: "udp", ip: netip.MustParseAddr("127.0.0.1")},
		{name: "dual-stack, IPv6", network: "udp", ip: netip.IPv6Loopback()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// packet info is only enabled for sockets listening on the unspecified address
			server := listenUDP(t, tc.network, nil)
			client := listenUDP(t, "udp", tc.ip.AsSlice())
			require.True(t, server.Capabilities().ECN)
			serverAddr := netip.AddrPortFrom(tc.ip, uint16(server.LocalAddr().(*net.UDPAddr).Port))

			for _, ecn := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
				_, err := client.WritePacket([]byte("foobar"), net.UDPAddrFromAddrPort(serverAddr), nil, 0, ecn)
				require.NoError(t, err)
				p, err := server.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, ecn, p.ECN)
				require.Equal(t, tc.ip, p.Info.Addr)

				// the reply is sent from the address the packet was received on
				_, err = server.WritePacket([]byte("raboof"), p.RemoteAddr, p.Info.OOB(), 0, ecn)
				require.NoError(t, err)
				p, err = client.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, ecn, p.ECN)
				require.Equal(t, serverAddr, p.RemoteAddr.(*net.UDPAddr).AddrPort())
			}
		})
	}
}

func TestConnECNDisabledUsingEnv(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_ECN", "true")
	require.False(t, listenUDP(t, "udp", nil).Capabilities().ECN)
}

// A reply must be sent from the address the client sent to,
// not from the address the kernel's route lookup would pick.
func TestConnPacketInfoSourceAddress(t *testing.T) {
	// Linux routes all of 127.0.0.0/8 to lo. Other OSes need an alias for 127.0.0.2.
	// CI sets it up, but developer machines usually don't have it, so we only run there on CI.
	if runtime.GOOS != "linux" && os.Getenv("CI") == "" {
		t.Skip("requires 127.0.0.2 on lo0, add it with: sudo ifconfig lo0 alias 127.0.0.2/32")
	}

	ip := netip.MustParseAddr("127.0.0.2")
	ln, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	require.NoError(t, err, "add the address with: ifconfig lo0 alias %s/32", ip)
	ln.Close()

	for _, tc := range []struct{ name, network string }{
		{name: "IPv4", network: "udp4"},
		{name: "dual-stack", network: "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP(t, tc.network, nil)
			client := listenUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
			serverAddr := netip.AddrPortFrom(ip, uint16(server.LocalAddr().(*net.UDPAddr).Port))

			_, err := client.WritePacket([]byte("foobar"), net.UDPAddrFromAddrPort(serverAddr), nil, 0, protocol.ECNUnsupported)
			require.NoError(t, err)
			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.Equal(t, ip, p.Info.Addr)

			_, err = server.WritePacket([]byte("raboof"), p.RemoteAddr, p.Info.OOB(), 0, protocol.ECNUnsupported)
			require.NoError(t, err)
			p, err = client.ReadPacket()
			require.NoError(t, err)
			require.Equal(t, serverAddr, p.RemoteAddr.(*net.UDPAddr).AddrPort())
		})
	}
}

type mockBatchConn struct {
	*net.UDPConn
	t          *testing.T
	numMsgRead int

	callCounter  int
	emptyBatches int
}

var _ batchConn = &mockBatchConn{}

func (c *mockBatchConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	require.Len(c.t, ms, batchSize)
	if c.callCounter < c.emptyBatches {
		c.callCounter++
		return 0, nil
	}
	for i := range c.numMsgRead {
		require.Len(c.t, ms[i].Buffers, 1)
		require.Len(c.t, ms[i].Buffers[0], protocol.MaxPacketBufferSize)
		data := fmt.Appendf(nil, "message %d", c.callCounter*c.numMsgRead+i)
		ms[i].N = copy(ms[i].Buffers[0], data)
	}
	c.callCounter++
	return c.numMsgRead, nil
}

func TestReadsMultipleMessagesInOneBatch(t *testing.T) {
	bc := &mockBatchConn{UDPConn: newUDPConnLocalhost(t), t: t, numMsgRead: batchSize/2 + 1}

	conn, err := Wrap(bc)
	require.NoError(t, err)

	for i := range batchSize + 1 {
		p, err := conn.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("message %d", i), string(p.Data))
		require.Same(t, &p.Buffer.Data[0], &p.Data[0])
		p.Buffer.Release()
	}
	require.Equal(t, 2, bc.callCounter)
}

func TestWrapWithoutNetConn(t *testing.T) {
	_, err := Wrap(struct{ OOBCapablePacketConn }{newUDPConnLocalhost(t)})
	require.EqualError(t, err, "quic: OOBCapablePacketConn must implement net.Conn or ReadBatch")
}

func TestReadPacketAfterTimeout(t *testing.T) {
	server := newUDPConnLocalhost(t)
	c, err := newConn(server, true)
	require.NoError(t, err)
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer client.Close()
	for i := range 3 {
		require.NoError(t, server.SetReadDeadline(time.Now().Add(-time.Second)))
		_, err := c.ReadPacket()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, server.SetReadDeadline(time.Now().Add(time.Second)))
		msg := []byte{byte(i), 1, 2, 3}
		_, err = client.Write(msg)
		require.NoError(t, err)
		p, err := c.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, msg, p.Data, "returned stale batch contents after a timeout")
		require.Equal(t, client.LocalAddr().String(), p.RemoteAddr.String())
		p.Buffer.Release()
	}
}

func BenchmarkReadPacketLoopback(b *testing.B) {
	server := newUDPConnLocalhost(b)
	c, err := newConn(server, true)
	require.NoError(b, err)
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(b, err)
	defer client.Close()
	msg := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		msg[0]++
		if _, err := client.Write(msg); err != nil {
			b.Fatal(err)
		}
		p, err := c.ReadPacket()
		if err != nil || !bytes.Equal(p.Data, msg) {
			b.Fatalf("bad packet: %v", err)
		}
		p.Buffer.Release()
	}
}

func BenchmarkWritePacketLoopback(b *testing.B) {
	peer := newUDPConnLocalhost(b)
	addr := peer.LocalAddr()
	sender, err := newConn(newUDPConnLocalhost(b), true)
	require.NoError(b, err)
	require.NoError(b, peer.SetReadDeadline(time.Now().Add(time.Minute)))
	msg, recv := make([]byte, 1200), make([]byte, 1201)
	b.ReportAllocs()
	for b.Loop() {
		msg[0]++
		if n, err := sender.WritePacket(msg, addr, nil, 0, protocol.ECNUnsupported); err != nil || n != len(msg) {
			b.Fatalf("sent %d bytes: %v", n, err)
		}
		n, _, err := peer.ReadFromUDPAddrPort(recv)
		if err != nil || !bytes.Equal(recv[:n], msg) {
			b.Fatalf("bad packet: %v", err)
		}
	}
}

type oobRecordingConn struct {
	*net.UDPConn
	oobs [][]byte
}

func (c *oobRecordingConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.oobs = append(c.oobs, oob)
	return c.UDPConn.WriteMsgUDP(b, oob, addr)
}

func TestWritePacketNativeAndWrapped(t *testing.T) {
	for _, tc := range []struct {
		network string
		ip      net.IP
	}{
		{"udp4", net.IPv4(127, 0, 0, 1)},
		{"udp6", net.IPv6loopback},
	} {
		t.Run(tc.network, func(t *testing.T) {
			peer := listenUDP(t, tc.network, tc.ip)
			addr := peer.LocalAddr()
			socket, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip})
			require.NoError(t, err)
			defer socket.Close()
			wrapped := &oobRecordingConn{UDPConn: socket}
			for i, pc := range []OOBCapablePacketConn{socket, wrapped} {
				c, err := newConn(pc, true)
				require.NoError(t, err)
				ecn := protocol.ECNUnsupported
				if c.Capabilities().ECN {
					ecn = protocol.ECT0
				}
				data := []byte{byte(i), 1, 2, 3}
				n, err := c.WritePacket(data, addr, nil, 0, ecn)
				require.NoError(t, err)
				require.Equal(t, len(data), n)
				pkt, err := peer.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, data, pkt.Data)
				require.Equal(t, socket.LocalAddr().String(), pkt.RemoteAddr.String())
				if ecn != protocol.ECNUnsupported {
					require.Equal(t, ecn, pkt.ECN)
				}
				pkt.Buffer.Release()

			}
			require.Len(t, wrapped.oobs, 1)
		})
	}
}

func TestReadPacketRetriesEmptyBatch(t *testing.T) {
	c, err := newConn(newUDPConnLocalhost(t), true)
	require.NoError(t, err)
	bc := &mockBatchConn{t: t, numMsgRead: 1, emptyBatches: 1}
	c.batchConn = bc
	p, err := c.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, "message 1", string(p.Data))
	require.Equal(t, 2, bc.callCounter)
	p.Buffer.Release()
}

func TestReadPacketStopsRetryingEmptyBatches(t *testing.T) {
	c, err := newConn(newUDPConnLocalhost(t), true)
	require.NoError(t, err)
	bc := &mockBatchConn{t: t, numMsgRead: 1, emptyBatches: maxConsecutiveEmptyBatches}
	c.batchConn = bc
	_, err = c.ReadPacket()
	require.ErrorIs(t, err, io.ErrNoProgress)
	require.Equal(t, maxConsecutiveEmptyBatches, bc.callCounter)

	p, err := c.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("message %d", maxConsecutiveEmptyBatches), string(p.Data))
	p.Buffer.Release()
}
