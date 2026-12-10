package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// The kernel resets an interface's IPv6 MTU file when the link's MTU changes, so a link MTU
// change in a plan makes the pinned value unknown to the settings step, which writes it back after the links
// step. Controls: with no change the pinned value is not rewritten, and an interface with no pin is
// never given the link's old MTU.
func TestPinnedIPv6MTUIsWrittenBackAfterAnMTUChange(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], "01J0000000000000000000000A", map[string]any{"interface": "wan", "mtu": 1400}))
		b.Put("/ip/settings/interface", row(t, o["/ip/settings/interface"], "01J0000000000000000000000B", map[string]any{"interface": "lan"}))
	})
	d := sysctlDesired(e)
	a := &SysctlActual{Ifaces: map[string]IfaceValues{}}
	for _, n := range []string{"wan", "lan"} {
		st := IfaceValues{Exists: true, MTU: 1500}
		st.Values = d.wantOn(n, st)
		a.Ifaces[n] = st
	}
	if got := a.Ifaces["wan"].Values[fileIPv6MTU]; got != "1400" {
		t.Fatalf("the test's kernel doesn't hold the pin: %q", got)
	}
	s := &SysctlIf{}
	if ops := s.Plan(&d, a); len(ops) != 0 {
		t.Fatalf("control: nothing changed and yet %+v", ops)
	}
	after := s.Without(a, []string{mtuScope + "wan", mtuScope + "lan"}).(*SysctlActual)
	ops := s.Plan(&d, after)
	if len(ops) != 1 {
		t.Fatalf("plan after an MTU change: %+v", ops)
	}
	w := ops[0].Data.(sysctlAction).Writes
	if w["ipv6/conf/wan/mtu"] != "1400" || len(w) != 1 {
		t.Errorf("writes %v, want only the pinned value back", w)
	}
	// And the links plan names the interface when it changes its MTU.
	if refs := resetsIPv6MTU("wan"); len(refs) != 1 || refs[0].Subsystem != "ipsettings" || refs[0].Object != mtuScope+"wan" {
		t.Errorf("refs %v", refs)
	}
}

func TestAnMTUChangeInALinkPlanResetsTheIPv6MTU(t *testing.T) {
	marked := func(ops []recon.Op) bool {
		for _, op := range ops {
			for _, m := range op.Makes {
				if m.Subsystem == "ipsettings" && m.Object == mtuScope+"v5" {
					return true
				}
			}
		}
		return false
	}
	// The kernel has 1400; the row asks for 1300 (lowered), 1500 (raised) or 1400 (no change).
	d0, s := vlanBox(t, 5, 1400)
	a := actualFrom(d0)
	for _, c := range []struct {
		to   int
		want bool
	}{{1300, true}, {1500, true}, {1400, false}} {
		d, _ := vlanBox(t, 5, c.to)
		if got := marked(s.Plan(d, a)); got != c.want {
			t.Errorf("an MTU of %d: IPv6 MTU file marked %v, want %v", c.to, got, c.want)
		}
	}
	// Bringing a link up marks it too, and a link staying as it is does not.
	d, _ := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth0", "mtu": 1400}))
	})
	down := actualFrom(d)
	v := down.Links["v5"]
	v.Up = false
	down.Links["v5"] = v
	if !marked(s.Plan(d, down)) {
		t.Error("bringing a link up doesn't mark the IPv6 MTU file")
	}
}
