//go:build darwin || linux || freebsd

package quic

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/stretchr/testify/require"
)

type emptyThenBlockingBatchConn struct {
	*net.UDPConn
	calls    int
	retrying chan struct{}
}

func (c *emptyThenBlockingBatchConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.calls++
	switch c.calls {
	case 1:
		return 0, nil
	case 2:
		close(c.retrying)
	}
	m := &ms[0]
	var err error
	m.N, m.NN, m.Flags, m.Addr, err = c.ReadMsgUDP(m.Buffers[0], m.OOB)
	if err != nil {
		return 0, err
	}
	return 1, nil
}

func TestTransportCloseAfterEmptyBatch(t *testing.T) {
	conn := &emptyThenBlockingBatchConn{UDPConn: newUDPConnLocalhost(t), retrying: make(chan struct{})}
	tr := &Transport{Conn: conn}
	require.NoError(t, tr.init(true))
	select {
	case <-conn.retrying:
	case <-tr.listening:
		t.Fatalf("transport stopped after an empty batch: %v", tr.closeErr)
	case <-time.After(time.Second):
		t.Fatal("transport didn't retry the empty batch")
	}

	done := make(chan error, 1)
	go func() { done <- tr.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close didn't interrupt the pending batch read")
	}
}
