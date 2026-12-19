package quic

var noPendingBidiStreams = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// OutgoingBidirectionalStreamsDone returns a channel that closes when all
// locally initiated bidirectional streams have finished, or their stream
// map shuts down (including rejection of 0-RTT). It is already closed if
// the map is empty. Stop opening streams before waiting for this event.
//
// During normal operation this includes acknowledgment of outstanding
// stream data and FIN. Shutdown does not guarantee delivery.
func (c *Conn) OutgoingBidirectionalStreamsDone() <-chan struct{} {
	m := c.streamsMap
	m.mutex.Lock()
	out := m.outgoingBidiStreams
	m.mutex.Unlock()
	return out.drain()
}
