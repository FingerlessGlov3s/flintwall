//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-PPP-6, the part that's built: a PPPoE reconnect that brings a new IPv4 address and a new
// delegated prefix, with a reconnect that keeps both as the control. The ISP is accel-ppp, which
// delegates over DHCPv6 on the session and advertises on it, so the box's kernel takes the
// session's IPv6 default from its RA (A-226) and dhcpcd asks for the delegation on ppp0.
//
// Read from the kernel, the LAN host's captured RAs and the box's status: the session's address,
// the default routes of both families, the LAN's /64 from the pool moving to the new prefix at its
// subnet-id with the old one advertised at preferred 0 (A-104), and a static GUA and a ULA on the
// same LAN not moving, advertised as before (A-105). Nothing is committed between the reconnects.
func TestPPPReconnectRenumbers(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	lan := newNS(t, "lan")
	trunk(t, b, isp, 1508)
	veth(t, b.NS, "lan0", lan, "e0")
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", Pool4: "198.51.100.10-10", Delegate: "2001:db8:a10::/56,56"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Add("/ipv6/pool", obj{"name": "isp"})
	x.Add("/ipv6/pool", obj{"name": "ula", "prefix": "fd00:db8:9::/48"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "ula", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": "lan0", "no-dad": true})
	client := x.Add("/ipv6/dhcp-client", obj{"interface": "ppp0", "pool-name": "isp", "prefix-length": 56})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always"})
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	defer func() {
		if t.Failed() {
			ps, _ := b.NS.Try("sh", "-c", "ps -o pid,args | grep [d]hcpcd")
			log, _ := b.NS.Try("sh", "-c", "tail -n 40 "+b.dir+"/wan/dhcpcd/dhcpcd-ppp0-6.log")
			conf, _ := b.NS.Try("cat", b.dir+"/wan/radvd/radvd.conf")
			t.Logf("dhcpcd processes:\n%s\ndhcpcd's log on ppp0:\n%s\nradvd.conf:\n%s\npool isp: %v\nlan0 status: %v", ps, log, conf,
				b.Status("/ipv6/pool", "isp"), b.Rows("/rest/ipv6/nd"))
		}
	}()


	session := func(addr, prefix string) {
		t.Helper()
		var st obj
		until(t, 60*time.Second, "a session with "+addr+" and "+prefix, func() (bool, string) {
			st = statusOf(b, "ppp0")
			dh := b.Status("/ipv6/dhcp-client", client)
			return st["status"] == "connected" && st["local-address"] == addr && fmt.Sprint(dh["prefix"]) == prefix,
				fmt.Sprintf("ppp0: %v %v\ndhcp-client: %v\n%s", st["status"], st["local-address"], dh, tail(b.Log(), 25))
		})
		if !strings.Contains(strings.Join(b.NS.Addrs("ppp0"), " "), addr) {
			t.Errorf("the kernel's ppp0 has %v, not %s", b.NS.Addrs("ppp0"), addr)
		}
		eventually(t, 15*time.Second, "an IPv4 default by ppp0", func() bool { ok, _ := defaultVia(t, b.NS, "-4", "main", "ppp0"); return ok })
		eventually(t, 15*time.Second, "an IPv6 default by ppp0", func() bool { ok, _ := defaultVia(t, b.NS, "-6", "main", "ppp0"); return ok })
	}
	lanHas := func(want ...string) {
		t.Helper()
		eventually(t, 20*time.Second, "the LAN's addresses "+strings.Join(want, " "), func() bool {
			have := map[string]kaddr{}
			for _, a := range b.NS.addrsJSON("lan0") {
				have[fmt.Sprintf("%s/%d", a.Local, a.Prefixlen)] = a
			}
			for _, w := range want {
				if a, ok := have[w]; !ok || lifeSecs(a.Preferred) == 0 {
					return false
				}
			}
			return true
		})
	}
	reconnect := func() {
		t.Helper()
		before := num(statusOf(b, "ppp0")["reconnect-count"])
		b.Action("/rest/interface/pppoe-client/ppp0/action/reconnect", obj{})
		eventually(t, 60*time.Second, "a new session", func() bool {
			st := statusOf(b, "ppp0")
			return num(st["reconnect-count"]) > before && st["status"] == "connected"
		})
	}
	statics := []string{"fd00:db8:9:1::1/64", "2001:db8:77::1/64"}

	session("198.51.100.10", "2001:db8:a10::/56")
	lanHas(append([]string{"2001:db8:a10:1::1/64"}, statics...)...)

	// The control: the ISP gives the same address and prefix again, and nothing on the LAN moves,
	// not even for a moment: the delegation has over an hour left when the session drops, so it's
	// kept (RFC 9096), read from the kernel every 50 ms through the reconnect.
	done := make(chan struct{})
	watched := make(chan [2]int)
	go func() {
		seen, lost := 0, 0
		for {
			select {
			case <-done:
				watched <- [2]int{seen, lost}
				return
			case <-time.After(50 * time.Millisecond):
			}
			ok := false
			for _, a := range b.NS.addrsJSON("lan0") {
				if a.Local == "2001:db8:a10:1::1" && lifeSecs(a.Preferred) != 0 {
					ok = true
				}
			}
			if ok {
				seen++
			} else {
				lost++
			}
		}
	}()
	reconnect()
	session("198.51.100.10", "2001:db8:a10::/56")
	time.Sleep(2 * time.Second)
	close(done)
	if w := <-watched; w[0] == 0 || w[1] != 0 {
		t.Errorf("through a reconnect that kept the prefix, the LAN's address was there in %d reads and gone or deprecated in %d", w[0], w[1])
	}
	lanHas(append([]string{"2001:db8:a10:1::1/64"}, statics...)...)
	if prev := b.Status("/ipv6/pool", "isp")["previous-prefix"]; fmt.Sprint(prev) != "[]" {
		t.Errorf("a reconnect that kept the prefix left the pool a previous one: %v", prev)
	}

	// The ISP now hands out another address and another prefix.
	stopRA := captureRAs(t, lan, "e0")
	k.Stop()
	startConcentrator(t, isp, concConf{Iface: "isp0.7", Pool4: "198.51.100.30-30", Delegate: "2001:db8:b20::/56,56"})
	reconnect()
	session("198.51.100.30", "2001:db8:b20::/56")
	if strings.Contains(strings.Join(b.NS.Addrs("ppp0"), " "), "198.51.100.10/") {
		t.Errorf("the old address stayed on ppp0: %v", b.NS.Addrs("ppp0"))
	}
	lanHas(append([]string{"2001:db8:b20:1::1/64"}, statics...)...)
	if prev := fmt.Sprint(b.Status("/ipv6/pool", "isp")["previous-prefix"]); !strings.Contains(prev, "2001:db8:a10::/56") {
		t.Errorf("the pool's previous-prefix is %s, without the old delegation", prev)
	}
	// The LAN host's view: an RA with the new /64 preferred and the old one at preferred 0, and the
	// static GUA and the ULA as they were.
	var last raPacket
	found := false
	var seen []raPacket
	// Whole windows of several RA intervals: a capture restarted each poll would see none.
	for try := 0; try < 4 && !found; try++ {
		time.Sleep(9 * time.Second)
		ras := stopRA()
		seen = append(seen, ras...)
		for _, p := range ras {
			n, okN := p.prefix("2001:db8:b20:1::/64")
			o, okO := p.prefix("2001:db8:a10:1::/64")
			if okN && okO && n.Preferred > 0 && o.Preferred == 0 && o.Valid > 0 {
				last, found = p, true
			}
		}
		if !found {
			stopRA = captureRAs(t, lan, "e0")
		}
	}
	if !found {
		t.Errorf("no RA had the new /64 preferred and the old one at preferred 0, in %d RAs", len(seen))
		if len(seen) > 0 {
			t.Logf("the last: %+v", seen[len(seen)-1].Prefixes)
		}
	}
	if found {
		// T-RA-3 on the wire: the delegation is 7200 s valid and 3600 s preferred, so RFC 9096's
		// caps decide, and nothing advertised from it outlasts what the ISP gave.
		n, _ := last.prefix("2001:db8:b20:1::/64")
		if n.Valid > 5400 || n.Preferred > 2700 || n.Valid == 0 {
			t.Errorf("the new /64 is advertised %d s valid and %d s preferred, over RFC 9096's 5400 and 2700", n.Valid, n.Preferred)
		}
		for _, s := range []string{"fd00:db8:9:1::/64", "2001:db8:77::/64"} {
			if p, ok := last.prefix(s); !ok || p.Preferred == 0 {
				t.Errorf("%s isn't advertised as preferred beside the new prefix: %+v", s, last.Prefixes)
			}
		}
	}
	// The host makes an address in the new /64, and keeps the static GUA and ULA ones.
	eventually(t, 20*time.Second, "the LAN host's address in the new /64", func() bool {
		var have []string
		for _, a := range lan.addrsJSON("e0") {
			if a.Scope == "global" && lifeSecs(a.Preferred) != 0 {
				have = append(have, a.Local)
			}
		}
		s := strings.Join(have, " ")
		return strings.Contains(s, "2001:db8:b20:1:") && strings.Contains(s, "2001:db8:77:") && strings.Contains(s, "fd00:db8:9:1:")
	})
}
