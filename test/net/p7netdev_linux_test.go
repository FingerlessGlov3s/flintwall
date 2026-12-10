//go:build linux

package nettest

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A link made in a commit has its own settings row's values before it is brought up. A monitor in the
// box's namespace sees every IPv6 address event for the whole commit: the VLAN whose row says disable-ipv6 has
// none, where the VLAN with no row gets its link-local address (the positive control: the monitor can see
// what the finding was about). The forwarding the row says no to is 0 for both families, and the box answers.
func TestANewLinkGetsItsSettingsBeforeItIsUp(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "p0"})
	x.Commit()
	b.NS.IP("link", "set", "p0", "up")
	mon := exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "-6", "monitor", "address")
	var out lockedBuffer
	mon.Stdout = &out
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	time.Sleep(500 * time.Millisecond)
	x = b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	x.Add("/interface/vlan", obj{"name": "v5", "vlan-id": 5, "parent": "p0"})
	x.Add("/interface/vlan", obj{"name": "v6", "vlan-id": 6, "parent": "p0"})
	x.Add("/ipv6/settings/interface", obj{"interface": "v5", "disable-ipv6": true, "forwarding": "no"})
	x.Add("/ip/settings/interface", obj{"interface": "v5", "forwarding": "no"})
	x.Commit()
	time.Sleep(1500 * time.Millisecond)
	mon.Process.Kill()
	mon.Wait()
	var v5, v6 []string
	for _, l := range strings.Split(out.String(), "\n") {
		switch {
		case strings.Contains(l, " v5 ") || strings.HasSuffix(l, " v5"):
			v5 = append(v5, l)
		case strings.Contains(l, " v6 ") || strings.HasSuffix(l, " v6"):
			v6 = append(v6, l)
		}
	}
	if len(v6) == 0 {
		t.Fatalf("the monitor saw no IPv6 address on the VLAN with no row, so it checks nothing: %q", out.String())
	}
	if len(v5) != 0 {
		t.Errorf("the VLAN whose row says disable-ipv6 had IPv6 address events while it was made: %v", v5)
	}
	for _, f := range []string{"net.ipv4.conf.v5.forwarding", "net.ipv6.conf.v5.forwarding"} {
		if got := b.NS.Sysctl(f); got != "0" {
			t.Errorf("%s is %s, want 0", f, got)
		}
	}
	if got := b.NS.Sysctl("net.ipv6.conf.v5.disable_ipv6"); got != "1" {
		t.Errorf("disable_ipv6 on v5 is %s", got)
	}
}

// A pinned ipv6-mtu is written back in the same commit that changes the link's MTU, which the kernel
// answers by setting the IPv6 MTU to the link's. The control is an interface with no pin: its IPv6 MTU follows
// the link, as the kernel does it.
func TestAPinnedIPv6MTUSurvivesAnMTUChangeInTheSameCommit(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	x.Add("/interface/vlan", obj{"name": "v5", "vlan-id": 5, "parent": "p0", "mtu": 1400})
	x.Add("/interface/vlan", obj{"name": "v6", "vlan-id": 6, "parent": "p0", "mtu": 1400})
	x.Add("/ipv6/settings/interface", obj{"interface": "v5", "mtu": 1300})
	x.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.v5.mtu"); got != "1300" {
		t.Fatalf("the pin was not written: %s", got)
	}
	r2 := commitOf(b, func(x *Tx) {
		x.Set("/interface/vlan", "v5", obj{"mtu": 1450})
		x.Set("/interface/vlan", "v6", obj{"mtu": 1450})
	})
	if b.NS.MTU("v5") != 1450 {
		t.Fatalf("the link MTU did not change: %d", b.NS.MTU("v5"))
	}
	if !r2.Touches("ipsettings") {
		t.Errorf("the commit that changed the MTU planned no settings write: %v", r2)
	}
	if got := b.NS.Sysctl("net.ipv6.conf.v5.mtu"); got != "1300" {
		t.Errorf("the pinned IPv6 MTU is %s after the commit, want 1300", got)
	}
	if got := b.NS.Sysctl("net.ipv6.conf.v6.mtu"); got != "1450" {
		t.Errorf("with no pin the IPv6 MTU is %s, want it to follow the link, 1450", got)
	}
}
