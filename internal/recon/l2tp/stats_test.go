//go:build linux

package l2tp

import (
	"testing"

	gol2tp "github.com/katalix/go-l2tp/l2tp"
)

type countingTunnel struct {
	gol2tp.Tunnel
	retransmits, dropped uint64
}

func (c countingTunnel) Retransmits() uint64 { return c.retransmits }
func (c countingTunnel) RxDropped() uint64   { return c.dropped }

// Status carries the transport's two control counters, each its own: a tunnel that retransmitted 3 and
// dropped 9 says so, and neither is the other. A tunnel with neither counter, and a name with no
// tunnel, add nothing.
func TestStatsCarryControlCounters(t *testing.T) {
	d := New(nil)
	d.live["l2tp0"] = &liveTunnel{tunnel: countingTunnel{retransmits: 3, dropped: 9}, name: "l2tp0"}
	d.live["bare"] = &liveTunnel{tunnel: gol2tp.Tunnel(nil), name: "bare"}
	got := d.Stats("l2tp0")
	if got["control-retransmits"] != uint64(3) || got["control-rx-dropped"] != uint64(9) {
		t.Errorf("stats %v", got)
	}
	if got := d.Stats("bare"); got["control-rx-dropped"] != nil || got["control-retransmits"] != nil {
		t.Errorf("a tunnel without counters: %v", got)
	}
	if got := d.Stats("gone"); len(got) != 0 {
		t.Errorf("no tunnel: %v", got)
	}
}
