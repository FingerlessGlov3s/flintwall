//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-WANCHECK-2. hold-down on a WAN's default, a check that goes down and flaps, on both families: DHCPv4's
// default through default-route-check, and an advertised IPv6 default through ra-default-check. hold-down is
// the time a check stays down from the moment it went down, so:
//
//   - the target answers again two seconds after the check went down, and the default stays out while it
//     answers (two answers would bring a check with no hold-down up; the unit test and TestChecksSettings
//     have the check with none beside it);
//   - it fails again, which neither restarts the hold nor shortens it;
//   - the target answers for good once the hold has run, measured from going down, and the default is back
//     in a few seconds. A hold that ran from the last failure would keep it out another hold (14 s), which
//     the deadline below does not allow.
//
// The default is read from the kernel (the IPv4 default in the client's table, the IPv6 one in main), and the
// check's state from its own status.
func holdDownFlap(t *testing.T, hold time.Duration, defaultIn func() bool, state func() string, silence func() (restore func())) {
	t.Helper()
	until(t, 60*time.Second, "the default in, with its check up", func() (bool, string) { return defaultIn() && state() == "up", state() })
	restore := silence()
	var down time.Time
	until(t, 30*time.Second, "the target silent: the check down and the default out", func() (bool, string) {
		if state() == "down" && !defaultIn() {
			if down.IsZero() {
				down = time.Now()
			}
			return true, ""
		}
		return false, state()
	})
	// Two seconds after it went down the target answers again; it answers for 4 s more, which is two
	// samples over the recover threshold twice, and the check stays down.
	time.Sleep(2 * time.Second)
	restore()
	time.Sleep(4 * time.Second)
	if state() != "down" || defaultIn() {
		t.Errorf("the target answered for 4 s inside a %s hold-down: state %s, default in %v", hold, state(), defaultIn())
	}
	// It fails again inside the hold, and stays silent until the hold has run: it still counts from going down.
	restore = silence()
	time.Sleep(time.Until(down.Add(hold + 1*time.Second)))
	if state() != "down" || defaultIn() {
		t.Errorf("the target silent again: state %s, default in %v", state(), defaultIn())
	}
	restore()
	answered := time.Now()
	until(t, 7*time.Second, fmt.Sprintf("the target answering %s after the check went down, a %s hold-down: the check up and the default back (a hold from the last failure would keep it out until %s after)", answered.Sub(down).Round(time.Second), hold, hold), func() (bool, string) {
		return state() == "up" && defaultIn(), state()
	})
	t.Logf("down for %s, the target answering for the last %s", time.Since(down).Round(100*time.Millisecond), time.Since(answered).Round(100*time.Millisecond))
	// down is when this test first saw it, up to two seconds after the check's own moment.
	if took := time.Since(down); took < hold-2*time.Second {
		t.Errorf("the check came up %s after it went down, inside its %s hold-down", took.Round(100*time.Millisecond), hold)
	}
}

// IPv4: a DHCP client's default with a check of a far target, silenced and restored on the ISP's side.
func TestDHCPDefaultHoldDownFlap(t *testing.T) {
	l := newDHCPLab(t, false)
	l.isp.IP("addr", "add", "192.0.2.2/24", "dev", "isp0")
	l.isp.IP("addr", "add", "203.0.113.250/32", "dev", "lo")
	l.isp.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	l.b.Start()
	x := l.b.Begin()
	hold := 14 * time.Second
	check := x.Add("/routing/check", obj{"name": "far", "target": "203.0.113.250", "gateway": "dhcp", "source-interface": "wan0",
		"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2, "hold-down": hold.String()})
	client := x.Add("/ip/dhcp-client", obj{"interface": "wan0", "add-default-route": "yes", "default-route-check": check})
	x.Commit()
	l.dnsmasq(t, "192.0.2.100", "192.0.2.150")
	dflt := func() bool { return l.b.NS.route(ipv4, "main", "default", -1) != nil }
	state := func() string { return fmt.Sprint(l.b.Status("/routing/check", check)["state"]) }
	holdDownFlap(t, hold, dflt, state, func() func() {
		nftOn(t, l.isp, "table ip silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip daddr 203.0.113.250 drop\n\t}\n}\n")
		return func() { l.isp.Try("nft", "delete", "table", "ip", "silent") }
	})
	// The control that the check is what takes the default out: with the check taken off the client, the
	// target silent changes nothing.
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", client, obj{"default-route-check": nil})
	x.Commit()
	until(t, 20*time.Second, "the control: the default in with no check", dflt0(dflt))
	nftOn(t, l.isp, "table ip silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip daddr 203.0.113.250 drop\n\t}\n}\n")
	time.Sleep(6 * time.Second)
	if !dflt() {
		t.Errorf("the control: the default went with the target silent and no check on the client")
	}
}

func dflt0(f func() bool) func() (bool, string) { return func() (bool, string) { return f(), "" } }

// IPv6: the advertised default, checked by ra-default-check.
func TestRADefaultHoldDownFlap(t *testing.T) {
	b := newBox(t, "fw")
	up := newISP(t, b)
	up.ns.IP("-6", "addr", "add", "2001:db8:fa::250/128", "dev", "lo")
	b.Start()
	up.start()
	gw := linkLocal(t, up.ns, "u0")
	x := b.Begin()
	hold := 14 * time.Second
	x.Add("/ipv6/address", obj{"address": "2001:db8:ffff::2/64", "interface": "wan0", "no-dad": true})
	chk := x.Add("/routing/check", obj{"name": "far", "target": "2001:db8:fa::250", "gateway": gw, "source-interface": "wan0",
		"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2, "hold-down": hold.String()})
	set := x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2", "ra-default-check": chk})
	x.Commit()
	dflt := func() bool {
		out, _ := b.NS.Try("ip", "-6", "route", "show", "default")
		return strings.Contains(out, "via "+gw+" dev wan0")
	}
	state := func() string { return fmt.Sprint(b.Status("/routing/check", chk)["state"]) }
	silent := "table ip6 silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip6 daddr 2001:db8:fa::250 drop\n\t}\n}\n"
	holdDownFlap(t, hold, dflt, state, func() func() {
		nftOn(t, up.ns, silent)
		return func() { up.ns.Try("nft", "delete", "table", "ip6", "silent") }
	})
	// The control: with no check on the advertised default, the target silent changes nothing.
	x = b.Begin()
	x.Set("/ipv6/settings/interface", set, obj{"ra-default-check": nil})
	x.Commit()
	until(t, 30*time.Second, "the control: the kernel's own default", func() (bool, string) {
		out, _ := b.NS.Try("ip", "-6", "route", "show", "default")
		return strings.Contains(out, "proto ra"), out
	})
	nftOn(t, up.ns, silent)
	time.Sleep(6 * time.Second)
	if out, _ := b.NS.Try("ip", "-6", "route", "show", "default"); !strings.Contains(out, "proto ra") {
		t.Errorf("the control: the default went with the target silent and no check: %s", out)
	}
}
