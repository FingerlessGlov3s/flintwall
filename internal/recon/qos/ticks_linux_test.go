//go:build linux

package qos

import "testing"

// A burst longer than the 32-bit tick field holds at the rate saturates and doesn't wrap to a
// short one. The control: a burst that fits reads back, within a tick, as it went in.
func TestAHugeBurstSaturatesRatherThanWraps(t *testing.T) {
	const rate = 125000 // 1 Mbit/s, in bytes a second
	if got := ticksFor(rate, 32<<20); got < 1<<31 {
		t.Errorf("a 268 second burst gave %d ticks, which wrapped", got)
	}
	if got := ticksFor(rate, 64<<20); got != 1<<32-1 {
		t.Errorf("a 537 second burst gave %d ticks, want the field's most", got)
	}
	got := bytesFor(rate, ticksFor(rate, 1<<20))
	if d := int64(got) - 1<<20; d < -64 || d > 64 {
		t.Errorf("a 1 MiB burst reads back as %d", got)
	}
}
