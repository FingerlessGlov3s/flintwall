package ra

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Forged advertisements from changing sources fill no more than maxOtherRouters entries
// for an interface and ask for no more than one pass a second; the overflow is counted for status.
// The controls: a router held is refreshed at the cap, another interface has its own table, and a
// lapsed router makes room.
func TestOtherRoutersAreBounded(t *testing.T) {
	m := newMonitor()
	m.advertising([]string{"lan0", "lan1"})
	kicks := 0
	m.onNew = func(string) { kicks++ }
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 50000; i++ {
		src := netip.AddrFrom16([16]byte{0xfe, 0x80, 12: byte(i >> 24), 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
		var ps []string
		for j := 0; j < 60; j++ {
			ps = append(ps, fmt.Sprintf("2001:db8:%x::/64", j))
		}
		m.hear("lan0", otherRouter{Addr: src.String(), Last: now, Lifetime: 1800, Prefixes: ps})
	}
	got := m.others(now)["lan0"]
	if len(got) != maxOtherRouters {
		t.Errorf("%d routers kept, want %d", len(got), maxOtherRouters)
	}
	for _, r := range got {
		if len(r.Prefixes) > maxOtherPrefixes {
			t.Errorf("%s kept %d prefixes", r.Addr, len(r.Prefixes))
		}
	}
	if kicks != 1 {
		t.Errorf("%d passes asked for within one second, want 1", kicks)
	}
	if m.Dropped() == "" {
		t.Error("nothing says routers were turned away")
	}
	// Controls.
	held := got[0].Addr
	m.hear("lan0", otherRouter{Addr: held, Last: now.Add(time.Second), Lifetime: 1800})
	if r := m.heard["lan0"][held]; !r.Last.Equal(now.Add(time.Second)) {
		t.Error("a held router was not refreshed at the cap")
	}
	m.hear("lan1", otherRouter{Addr: "fe80::99", Last: now, Lifetime: 1800})
	if len(m.others(now)["lan1"]) != 1 {
		t.Error("another interface was refused")
	}
	later := now.Add(otherRouterTTL + time.Minute)
	m.hear("lan0", otherRouter{Addr: "fe80::1:1", Last: later, Lifetime: 1800})
	if rs := m.others(later)["lan0"]; len(rs) != 1 || rs[0].Addr != "fe80::1:1" {
		t.Errorf("after the TTL the new router should have the table: %v", rs)
	}
	// A pass later, the gate has reopened.
	m.hear("lan1", otherRouter{Addr: "fe80::9a", Last: later.Add(2 * time.Second), Lifetime: 1800})
	if kicks != 4 {
		t.Errorf("kicks %d, want 4 (the flood, lan1, then lan0 and lan1 again after the gate reopened)", kicks)
	}
}

// The monitor says which device an interface's advertisements leave by: the macvlan with a
// virtual MAC, the interface itself otherwise (the control).
func TestMonitorDeviceOfAnInterface(t *testing.T) {
	m := newMonitor()
	m.devices(devicesOf([]IfaceSpec{{Name: "lan0", Advertise: true, Device: "vmac0"}, {Name: "lan1", Advertise: true}}))
	if got := m.deviceOf("lan0"); got != "vmac0" {
		t.Errorf("lan0: %q", got)
	}
	if got := m.deviceOf("lan1"); got != "lan1" {
		t.Errorf("control, lan1: %q", got)
	}
}
