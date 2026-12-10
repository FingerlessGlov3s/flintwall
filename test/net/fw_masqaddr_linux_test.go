//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// A-861: a masquerade with no address of its family says so, at commit and while it lasts. The
// expected results come from the kernel's own addresses (ip), not from the product: remove the
// IPv6 address, and the row's no-address status and its alarm name wan0 and ipv6, and not ipv4;
// remove the IPv4 one, and it's the other way round; put both back, and both clear.

func masqStatus(b *Box, id string) []string {
	var out []string
	l, _ := b.Status("/firewall/nat", id)["no-address"].([]any)
	for _, v := range l {
		out = append(out, v.(string))
	}
	return out
}

func hasAlarmFor(b *Box, id string) bool {
	for _, k := range b.alarms() {
		if k == "masquerade-no-address:"+id {
			return true
		}
	}
	return false
}

// wanGlobalOn is what the kernel says: whether wan0 in the box's namespace holds a global address of
// the family.
func wanGlobalOn(t *testing.T, b *Box, flag string) bool {
	t.Helper()
	out, err := b.NS.Try("ip", flag, "-o", "addr", "show", "dev", "wan0", "scope", "global")
	if err != nil {
		t.Fatalf("ip addr: %v %s", err, out)
	}
	return strings.Contains(out, "inet")
}

func TestMasqueradeNoAddress(t *testing.T) {
	l := newNATLab(t)
	b := l.b
	x := b.Begin()
	id := x.Add("/firewall/nat", obj{"name": "out", "action": "masquerade", "family": "both", "out-interface": "wan0"})
	x.apply()
	if !wanGlobalOn(t, b, "-4") || !wanGlobalOn(t, b, "-6") {
		t.Fatal("setup: wan0 should hold both a global IPv4 and IPv6 address")
	}
	// Control: both families have an address, so nothing is said.
	time.Sleep(1500 * time.Millisecond)
	if s := masqStatus(b, id); len(s) != 0 || hasAlarmFor(b, id) {
		t.Fatalf("control: wan0 has both addresses, and status is %v, alarm %v", s, hasAlarmFor(b, id))
	}
	rows := func() (v4, v6 string) {
		for _, r := range b.Rows("/rest/ip/address") {
			if strv(r, "interface") == "wan0" {
				v4 = strv(r, "id")
			}
		}
		for _, r := range b.Rows("/rest/ipv6/address") {
			if strv(r, "interface") == "wan0" && !strings.HasPrefix(strv(r, "address"), "fe80") {
				v6 = strv(r, "id")
			}
		}
		return
	}
	v4row, v6row := rows()
	if v4row == "" || v6row == "" {
		t.Fatalf("setup: wan0's address rows: %q %q", v4row, v6row)
	}
	// IPv6 gone: the kernel's link-local address is all that's left, as on a delegation-only session.
	y := b.Begin()
	y.Del("/ipv6/address", v6row)
	y.apply()
	if wanGlobalOn(t, b, "-6") {
		t.Fatal("the IPv6 address is still on wan0, so this proves nothing")
	}
	eventually(t, 10*time.Second, "ipv6 reported", func() bool { return hasAlarmFor(b, id) })
	if s := masqStatus(b, id); len(s) != 1 || s[0] != "wan0 ipv6" {
		t.Errorf("status with no IPv6: %v", s)
	}
	// IPv4 gone, IPv6 back: the other way round.
	y = b.Begin()
	y.Add("/ipv6/address", obj{"address": l.wan.gw6 + "/64", "interface": "wan0", "no-dad": true})
	y.Del("/ip/address", v4row)
	y.apply()
	eventually(t, 10*time.Second, "ipv4 reported", func() bool {
		s := masqStatus(b, id)
		return len(s) == 1 && s[0] == "wan0 ipv4"
	})
	if !hasAlarmFor(b, id) {
		t.Error("no alarm with IPv4 gone")
	}
	// Both back: it clears.
	y = b.Begin()
	y.Add("/ip/address", obj{"address": l.wan.gw4 + "/24", "interface": "wan0"})
	y.apply()
	eventually(t, 10*time.Second, "cleared", func() bool { return len(masqStatus(b, id)) == 0 && !hasAlarmFor(b, id) })
	// A row for IPv4 alone doesn't mind a missing IPv6 address (the control for the family test).
	y = b.Begin()
	y.Set("/firewall/nat", id, obj{"family": "ipv4"})
	_, r6id := rows()
	y.Del("/ipv6/address", r6id)
	y.apply()
	time.Sleep(1500 * time.Millisecond)
	if s := masqStatus(b, id); len(s) != 0 || hasAlarmFor(b, id) {
		t.Errorf("an IPv4 masquerade was reported for IPv6: %v", s)
	}
}

// W-FW-69 at commit, from config alone: autoconf off, and no DHCPv6 address request. The controls
// differ in one thing: SLAAC left on, a DHCPv6 client asking for an address, the row IPv4 only.
func TestMasqueradeDelegationOnlyWarning(t *testing.T) {
	l := newNATLab(t)
	b := l.b
	run := func(ppp obj, extra func(*Tx), masq obj) *Report {
		x := b.Begin()
		p := obj{"name": "pp0", "interface": "wan0", "user": "u"}
		for k, v := range ppp {
			p[k] = v
		}
		x.Add("/interface/pppoe-client", p)
		if extra != nil {
			extra(x)
		}
		m := obj{"action": "masquerade", "family": "both", "out-interface": "pp0"}
		for k, v := range masq {
			m[k] = v
		}
		x.Add("/firewall/nat", m)
		return x.CommitRaw()
	}
	if r := run(obj{"ipv6-autoconf": false}, nil, nil); !r.hasProblem("W-FW-69", "warning") {
		t.Errorf("no W-FW-69 for a delegation-only session: %s", r)
	}
	if r := run(obj{"ipv6-autoconf": false}, func(x *Tx) { x.Add("/ipv6/dhcp-client", obj{"interface": "pp0", "request": []string{"prefix"}}) }, nil); !r.hasProblem("W-FW-69", "warning") {
		t.Errorf("no W-FW-69 for a DHCPv6 client that asks for a prefix alone: %s", r)
	}
	if r := run(nil, nil, nil); r.hasProblem("W-FW-69", "") {
		t.Errorf("control: SLAAC is on, and W-FW-69 fired: %s", r)
	}
	if r := run(obj{"ipv6-autoconf": false}, func(x *Tx) {
		x.Add("/ipv6/dhcp-client", obj{"interface": "pp0", "request": []string{"address", "prefix"}})
	}, nil); r.hasProblem("W-FW-69", "") {
		t.Errorf("control: a DHCPv6 client asks for an address, and W-FW-69 fired: %s", r)
	}
	if r := run(obj{"ipv6-autoconf": false}, nil, obj{"family": "ipv4"}); r.hasProblem("W-FW-69", "") {
		t.Errorf("control: an IPv4 masquerade, and W-FW-69 fired: %s", r)
	}
}
