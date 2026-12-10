//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// A VXLAN segment of IPv6 vteps and no local address or group is refused at commit with its own
// code, and the kernel has no such segment; the controls are the same segment with a local address,
// which applies, and an IPv4 segment of vteps alone, which the kernel can make.
func TestAnIPv6VXLANWithOnlyVtepsIsRefused(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0"})
	x.Commit()

	x = b.Begin()
	x.Add("/interface/vxlan", obj{"name": "vx6", "vni": 600, "vtep": []string{"2001:db8:1::2"}})
	r := x.commitAcked()
	if r.Status == "applied" || !strings.Contains(r.raw, "E-VX-V6LOCAL") {
		t.Errorf("IPv6 vteps alone: %s, want a refusal with E-VX-V6LOCAL\n%s", r.Status, r.raw)
	}
	if !strings.Contains(r.raw, "local-address") {
		t.Errorf("the refusal gives no hint about the fix: %s", r.raw)
	}
	if b.NS.Has("vx6") {
		t.Error("the refused segment exists in the kernel")
	}
	x.Discard()

	for name, row := range map[string]obj{
		"vx6ok": {"name": "vx6ok", "vni": 601, "local-address": "2001:db8:1::1", "vtep": []string{"2001:db8:1::2"}},
		"vx4ok": {"name": "vx4ok", "vni": 602, "vtep": []string{"198.51.100.2"}},
	} {
		y := b.Begin()
		y.Add("/interface/vxlan", row)
		if r := y.commitAcked(); r.Status != "applied" {
			t.Fatalf("%s, the control: %s\n%s", name, r.Status, r.raw)
		}
		if !b.NS.Has(name) {
			t.Errorf("%s applied and is not in the kernel", name)
		}
	}
	if out := b.NS.IP("-d", "link", "show", "vx6ok"); !strings.Contains(out, "local 2001:db8:1::1") {
		t.Errorf("the control segment is not on the local address:\n%s", out)
	}
}
