//go:build linux

package nettest

import (
	"slices"
	"testing"
	"time"
)

// Two ports whose kernel names swap between runs of the core, as a kernel that probes its drivers in another
// order does across a reboot: each row must come back on its own port, by permanent address, with its
// addresses (IPv4 and IPv6) on it, and the apply must not be refused. The positive control is the same box
// restarted with the names as they were: nothing moves.
func TestPortsWhoseKernelNamesSwapKeepTheirRows(t *testing.T) {
	b := newBox(t, "fw")
	b.moveNIC("eth1", "sw0")
	b.moveNIC("eth3", "sw1")
	mac := func(n string) string {
		l := b.NS.LinkJSON(n)
		if p := show(l["permaddr"]); p != "" {
			return p
		}
		return show(l["address"])
	}
	macA, macB := mac("sw0"), mac("sw1")
	if macA == "" || macB == "" || macA == macB {
		t.Fatalf("the two ports have no distinct permanent addresses: %q %q", macA, macB)
	}
	b.Start()
	var ids [2]string
	commitOf(b, func(x *Tx) {
		ids[0] = x.Add("/interface/ethernet", obj{"default-name": "sw0"})
		ids[1] = x.Add("/interface/ethernet", obj{"default-name": "sw1"})
		x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "sw0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "sw0"})
		x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "sw1"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:6::1/64", "interface": "sw1"})
	})
	holds := func(name string, want ...string) bool {
		if !b.NS.Has(name) {
			return false
		}
		got := b.NS.Addrs(name)
		for _, w := range want {
			if !slices.Contains(got, w) {
				return false
			}
		}
		return true
	}
	onRows := func(what string) {
		t.Helper()
		eventually(t, 30*time.Second, what+": each row's addresses on its own port", func() bool {
			return holds("sw0", "192.0.2.1/24", "2001:db8:5::1/64") && holds("sw1", "198.51.100.1/24", "2001:db8:6::1/64") &&
				mac("sw0") == macA && mac("sw1") == macB
		})
	}
	onRows("first run")
	// Control: a restart with the names as they were moves nothing.
	b.Stop()
	b.Start()
	onRows("restart with the same names")
	// The swap: while the core is not running, each port takes the other's kernel name.
	b.Stop()
	for _, n := range []string{"sw0", "sw1"} {
		b.NS.IP("link", "set", n, "down")
	}
	b.NS.IP("link", "set", "sw0", "name", "swtmp")
	b.NS.IP("link", "set", "sw1", "name", "sw0")
	b.NS.IP("link", "set", "swtmp", "name", "sw1")
	if mac("sw0") != macB || mac("sw1") != macA {
		t.Fatalf("the swap did not happen: sw0 is %s, sw1 is %s", mac("sw0"), mac("sw1"))
	}
	b.Start()
	onRows("after the names swapped")
	// The product's spare name is fwp and the interface index, and the test's own is swtmp: the kernel's
	// list is read, so any link left under one fails it.
	if left := spareLinks(b.NS); len(left) != 0 {
		t.Errorf("spare names are left: %v", left)
	}
	for _, id := range ids {
		if st := b.Status("/interface/ethernet", id); st["present"] == false {
			t.Errorf("a port row reads as absent: %v", st)
		}
	}
}
