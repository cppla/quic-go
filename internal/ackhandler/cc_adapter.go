package ackhandler

import (
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
)

// ccAdapter bridges the public controller API and the built-in algorithms.
// The connection loop snapshots the controller once per ACK or loss timeout.
// Only that loop touches the optional event batch.
type ccAdapter struct {
	congestion.CongestionControl
	extended congestion.CongestionControlEx
	acked    []congestion.AckedPacketInfo
	lost     []congestion.LostPacketInfo
}

func (h *sentPacketHandler) SetCongestionControl(cc congestion.CongestionControl) {
	cc.SetRTTStatsProvider(h.rttStats)
	h.connStats.CongestionWindow.Store(uint64(cc.GetCongestionWindow()))
	ex, _ := cc.(congestion.CongestionControlEx)
	h.custom.Store(&ccAdapter{CongestionControl: cc, extended: ex})
}

func (h *sentPacketHandler) congestionWindow() protocol.ByteCount {
	if cc := h.custom.Load(); cc != nil {
		return protocol.ByteCount(cc.GetCongestionWindow())
	}
	return h.congestion.GetCongestionWindow()
}

func (a *ccAdapter) onPacketAcked(pn protocol.PacketNumber, length, prior protocol.ByteCount, now monotime.Time) {
	a.OnPacketAcked(congestion.PacketNumber(pn), congestion.ByteCount(length), congestion.ByteCount(prior), now)
	if a.extended != nil {
		a.acked = append(a.acked, congestion.AckedPacketInfo{
			PacketNumber: congestion.PacketNumber(pn),
			BytesAcked:   congestion.ByteCount(length),
			ReceivedTime: now,
		})
	}
}

func (a *ccAdapter) recordLoss(pn protocol.PacketNumber, length protocol.ByteCount) {
	if a.extended != nil {
		a.lost = append(a.lost, congestion.LostPacketInfo{
			PacketNumber: congestion.PacketNumber(pn),
			BytesLost:    congestion.ByteCount(length),
		})
	}
}

func (a *ccAdapter) finish(prior protocol.ByteCount, now monotime.Time) {
	if len(a.acked) == 0 && len(a.lost) == 0 {
		return
	}
	a.extended.OnCongestionEventEx(congestion.ByteCount(prior), now, a.acked, a.lost)
	// The public API lets controllers retain the event slices.
	a.acked, a.lost = nil, nil
}
