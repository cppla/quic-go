package ackhandler

import (
	"testing"
	"time"

	cc "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/internal/congestion"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type testController struct {
	cc.CongestionControl
	rtt               cc.RTTStatsProvider
	window, maxPacket cc.ByteCount
	budget            bool
	sendAt            monotime.Time
	sent, acked, lost []cc.PacketNumber
	onLoss            func()
}

func (c *testController) SetRTTStatsProvider(s cc.RTTStatsProvider) { c.rtt = s }
func (c *testController) GetCongestionWindow() cc.ByteCount         { return c.window }
func (c *testController) TimeUntilSend(cc.ByteCount) monotime.Time  { return c.sendAt }
func (c *testController) HasPacingBudget(monotime.Time) bool        { return c.budget }
func (c *testController) CanSend(n cc.ByteCount) bool               { return n < c.window }
func (c *testController) SetMaxDatagramSize(n cc.ByteCount)         { c.maxPacket = n }
func (c *testController) MaybeExitSlowStart()                       {}
func (c *testController) OnPacketSent(_ monotime.Time, _ cc.ByteCount, pn cc.PacketNumber, _ cc.ByteCount, _ bool) {
	c.sent = append(c.sent, pn)
}

func (c *testController) OnPacketAcked(pn cc.PacketNumber, _, _ cc.ByteCount, _ monotime.Time) {
	c.acked = append(c.acked, pn)
}

func (c *testController) OnCongestionEvent(pn cc.PacketNumber, _, _ cc.ByteCount) {
	c.lost = append(c.lost, pn)
	if c.onLoss != nil {
		c.onLoss()
		c.onLoss = nil
	}
}

type batchEvent struct {
	inFlight cc.ByteCount
	at       monotime.Time
	acked    []cc.AckedPacketInfo
	lost     []cc.LostPacketInfo
}

type extendedController struct {
	testController
	events []batchEvent
}

func (c *extendedController) OnCongestionEventEx(prior cc.ByteCount, now monotime.Time, a []cc.AckedPacketInfo, l []cc.LostPacketInfo) {
	// Retain these slices to verify that a later event cannot mutate them.
	c.events = append(c.events, batchEvent{prior, now, a, l})
}

func newCustomHandler() *sentPacketHandler {
	return NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false,
		congestion.AlgorithmNewReno, nil, protocol.PerspectiveClient, false, nil, utils.DefaultLogger).(*sentPacketHandler)
}

func TestCustomCongestionControlPacing(t *testing.T) {
	h := newCustomHandler()
	now := monotime.Now()
	c := &testController{window: 24000, sendAt: now.Add(time.Millisecond)}
	h.SetCongestionControl(c)
	require.Same(t, h.rttStats, c.rtt)
	require.EqualValues(t, c.window, h.connStats.CongestionWindow.Load())
	require.Equal(t, SendPacingLimited, h.SendMode(now))
	require.Equal(t, c.sendAt, h.TimeUntilSend())
	c.budget = true
	require.Equal(t, SendAny, h.SendMode(c.sendAt))
	h.SetMaxDatagramSize(1290)
	require.EqualValues(t, 1290, c.maxPacket)
	h.MigratedPath(now, 1200, false)
	require.Nil(t, h.custom.Load())
	require.NotEqual(t, uint64(c.window), h.connStats.CongestionWindow.Load())
}

func TestCustomCongestionControlPerAckSnapshot(t *testing.T) {
	h := newCustomHandler()
	var first, next extendedController
	first.window, next.window = 19000, 22000
	h.SetCongestionControl(&first)
	first.onLoss = func() { h.SetCongestionControl(&next) }
	start := monotime.Now()
	var pn [6]protocol.PacketNumber
	for i := range pn {
		pn[i] = h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(start.Add(time.Duration(i)*time.Millisecond), pn[i], protocol.InvalidPacketNumber, nil,
			[]Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1000, i == 1, false)
	}
	now := start.Add(time.Second)
	ack := func(i int) {
		t.Helper()
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn[i])}, protocol.Encryption1RTT, now)
		require.NoError(t, err)
	}
	ack(5)
	require.Len(t, first.sent, 6)
	require.Equal(t, []cc.PacketNumber{cc.PacketNumber(pn[5])}, first.acked)
	// A dropped MTU probe counts toward bytes in flight, not congestion.
	require.Equal(t, []cc.PacketNumber{cc.PacketNumber(pn[0]), cc.PacketNumber(pn[2])}, first.lost)
	require.EqualValues(t, 2, h.connStats.PacketsLost.Load())
	require.Empty(t, next.events)
	require.Empty(t, next.acked)
	require.Empty(t, next.lost)
	require.Len(t, first.events, 1)
	ev := first.events[0]
	require.EqualValues(t, 6000, ev.inFlight)
	require.Equal(t, now, ev.at)
	require.Equal(t, []cc.AckedPacketInfo{{PacketNumber: cc.PacketNumber(pn[5]), BytesAcked: 1000, ReceivedTime: now}}, ev.acked)
	require.Len(t, ev.lost, 3)
	for i, loss := range ev.lost {
		require.Equal(t, cc.LostPacketInfo{PacketNumber: cc.PacketNumber(pn[i]), BytesLost: 1000}, loss)
	}
	ack(4)
	ack(4) // a duplicate must not flush an empty batch
	ack(3)
	require.Len(t, next.events, 2)
	for i, event := range next.events {
		require.Empty(t, event.lost)
		require.Len(t, event.acked, 1)
		require.EqualValues(t, pn[4-i], event.acked[0].PacketNumber)
	}
	require.Len(t, first.events, 1)
}
