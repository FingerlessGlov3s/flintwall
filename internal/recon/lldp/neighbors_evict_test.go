package lldp

import (
	"net"
	"testing"
	"time"
)

// Four forged identities with the longest lifetime do not hide the real neighbour: the
// real one is taken at the cap by putting out the one heard from longest ago, and stays while it
// refreshes. The forgers' lifetime is clamped, so they lapse without sending too.
func TestForgedNeighboursDoNotHideTheRealOne(t *testing.T) {
	tb := NewTable()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	_, f, _ := Decode(goodFrame(1, 100))
	send := func(id byte, ttl uint16, at time.Time) {
		f2 := f
		f2.Chassis = ID{SubChassisMAC, []byte{2, 0, 0, 0, 0, id}}
		f2.TTL = ttl
		tb.Add("lan0", net.HardwareAddr{2, 0, 0, 0, 9, id}, f2, at)
	}
	for i := byte(1); i <= 4; i++ {
		send(i, 65535, now.Add(time.Duration(i)*time.Second))
	}
	send(99, 120, now.Add(10*time.Second)) // the real neighbour
	held := map[byte]bool{}
	for _, n := range tb.Neighbors() {
		held[n.Frame.Chassis.Value[5]] = true
	}
	if !held[99] || held[1] || len(held) != MaxPerPort {
		t.Errorf("held after the real neighbour: %v", held)
	}
	// Control: an identity that keeps refreshing is not the one put out.
	send(2, 65535, now.Add(20*time.Second))
	send(98, 120, now.Add(21*time.Second))
	held = map[byte]bool{}
	for _, n := range tb.Neighbors() {
		held[n.Frame.Chassis.Value[5]] = true
	}
	if !held[2] || !held[98] || held[3] {
		t.Errorf("held after a refresh: %v", held)
	}
	// The lifetime kept is clamped.
	tb.Sweep(now.Add(11 * time.Minute))
	if n := len(tb.Neighbors()); n != 0 {
		t.Errorf("%d held past the clamp", n)
	}
	if tb.Counters("lan0").TooMany == 0 {
		t.Error("the neighbours put out for room were not counted")
	}
}
