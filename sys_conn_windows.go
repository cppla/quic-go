package quic

import "github.com/apernet/quic-go/internal/udp"

// Windows socket options retained for callers using a custom PacketConn.
const (
	IP_DONTFRAGMENT = udp.IP_DONTFRAGMENT
	IPV6_DONTFRAG   = udp.IPV6_DONTFRAG
)
