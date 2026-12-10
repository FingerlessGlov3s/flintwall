package mdns

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func srvMsg(inst, host string, ttl uint32) *Msg {
	return &Msg{Flags: 0x8400, Answers: []RR{
		{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n(inst + "._googlecast._tcp.local")},
		{Name: n(inst + "._googlecast._tcp.local"), Type: TypeSRV, Class: 1, TTL: ttl, Port: 8009, Target: n(host + ".local")},
	}}
}

// An instance announced again with a new target gives its old target up, and a sender's own
// TTL does not keep a host for longer than a claim lives.
func TestReannouncedInstanceDoesNotLeaveItsOldHost(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	for i := 0; i < 300; i++ {
		m := srvMsg("Hall TV", fmt.Sprintf("host%d", i), 4_000_000_000)
		settle(c, now, m, "lan")
		c.Handle(now, Packet{TTL: 255, Fam: 4 + 2*(i%2), If: "iot", Src: iot4, Data: pack(t, m)})
	}
	s := c.rules[0]
	if len(s.hosts) != 1 || len(s.seen) != 1 || len(s.hostRefs) != 1 {
		t.Errorf("hosts %d, seen %d, refs %d: want 1 each", len(s.hosts), len(s.seen), len(s.hostRefs))
	}
	for h, until := range s.hosts {
		if until.Sub(now) > MaxClaimTTL {
			t.Errorf("host %s kept for %v", h, until.Sub(now))
		}
	}
	// The same host again keeps its entry (the common refresh): the control.
	m := srvMsg("Hall TV", "host299", 120)
	settle(c, now, m, "lan")
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	if _, ok := s.hosts[n("host299.local").Key()]; !ok || len(s.hosts) != 1 {
		t.Errorf("a refresh with the same target lost its host (%d held)", len(s.hosts))
	}
}

// The names a relay has asked a link about are bounded, for the link and for one source, and
// a packet that would pass the bound is not relayed.
func TestCheckedNamesAreBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	flood := func(src netip.AddrPort, from, count int) {
		m := &Msg{Flags: 0x8400}
		for i := from; i < from+count; i++ {
			inst := fmt.Sprintf("i%d-%s._googlecast._tcp.local", i, strings.ReplaceAll(src.Addr().String(), ".", "-"))
			m.Answers = append(m.Answers, RR{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n(inst)},
				RR{Name: n(inst), Type: TypeTXT, Class: 1, TTL: 4500, Data: []byte("fn=TV")})
		}
		c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: src, Data: pack(t, m)})
	}
	for p := 0; p < 100; p++ {
		flood(iot4, p*50, 50)
	}
	if got := len(c.checked["lan"]); got > MaxCheckedPerSource {
		t.Errorf("one source put %d names in the table, share %d", got, MaxCheckedPerSource)
	}
	st, _ := c.Stats("r1", now)
	t.Logf("%+v", st.Dropped)
	if st.Dropped[DropClaimLimit] == 0 {
		t.Error("no packet was refused for the bound")
	}
	// The control: another source's names still go through.
	other := netip.MustParseAddrPort("198.51.100.21:5353")
	before := len(c.checked["lan"])
	flood(other, 0, 5)
	if len(c.checked["lan"]) != before+5 {
		t.Errorf("another source's names were refused: %d -> %d", before, len(c.checked["lan"]))
	}
	// Many sources fill the link's table, and no more than its bound is held.
	for i := 0; i < 20; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)}), 5353)
		for p := 0; p < 30; p++ {
			flood(src, p*40, 40)
		}
	}
	if got := len(c.checked["lan"]); got > MaxCheckedPerInterface {
		t.Errorf("the link holds %d, bound %d", got, MaxCheckedPerInterface)
	}
	// The counts drain with the names.
	c.Tick(now.Add(CheckFor + time.Second))
	if len(c.checked) != 0 || len(c.checkedN) != 0 || len(c.checkedBy) != 0 {
		t.Errorf("after the minute: %d %d %d", len(c.checked), len(c.checkedN), len(c.checkedBy))
	}
}
