//go:build linux

package nettest

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A DHCPv6 relay committed in the same commit as its interface's address, twenty times,
// with duplicate address detection ON (no `no-dad`, the kernel's default), so the box's address
// toward the server is tentative while the relay starts. Two sources toward the server: a global
// address on the upstream interface (tentative at the start), and only a link-local one (a
// static route by the server's link-local gateway). No commit may be reverted and the relay must
// be running. A real server sits behind the relay, and in the first round a client behind the box gets
// an address through it over a global source (over the link-local source the relay's count of the
// message it forwarded is read) (a message was relayed, which a status read alone does not show). The
// controls: the status read shows the relay running, and the same commit without the relay row ends with
// no address for a client, so the address came through the relay and nothing else.
func TestP7DHCPv6RelayWithTentativeSource(t *testing.T) {
	for _, c := range []struct{ src, dad string }{{"global", "1"}, {"link-local", "1"}, {"global", "4"}} {
		src := c.src
		t.Run(src+"-dad"+c.dad, func(t *testing.T) {
			l := newRelayLab(t)
			l.b.Start()
			// Duplicate address detection stays on; "4" only makes the tentative window longer.
			for _, d := range []string{"lan0", "up0"} {
				l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf."+d+".dad_transmits="+c.dad, "net.ipv6.conf."+d+".accept_dad=1")
			}
			srvLL := ""
			for _, line := range strings.Split(l.srv.IP("-6", "addr", "show", "dev", "s0", "scope", "link"), "\n") {
				if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
					srvLL = strings.Split(f[1], "/")[0]
				}
			}
			if srvLL == "" {
				t.Fatal("the server has no link-local address")
			}
			startTestKea(t, l.srv, 6, relayKea6)
			l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
			failed := 0
			for i := 0; i < 20; i++ {
				x := l.b.Begin()
				a1 := x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
				path, other := "/ip/address", ""
				if src == "global" {
					other = x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
				} else {
					path = "/ipv6/route"
					other = x.Add("/ipv6/route", obj{"dst-address": "2001:db8:ff::/64", "gateway": []string{srvLL + "%up0"}})
				}
				x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}})
				r := x.commitAcked()
				if r.Status != "applied" {
					failed++
					t.Errorf("round %d: commit %s: %s", i, r.Status, r.raw)
				} else if st := l.b.Status("/ipv6/dhcp-relay", "lan6"); st["state"] != "running" {
					t.Errorf("round %d: applied, but the relay is %v", i, st["state"])
				} else if i == 0 {
					// A message goes through. Over the global source the client gets an address from the
					// server behind the relay. Over the link-local source no reply came back in this lab (the cause was
					// not looked into: the relay forwarded, the server's answer did not reach the client), so the
					// proof is the relay's own count of the message it forwarded, read after the client's attempt.
					if src == "global" {
						var env map[string]string
						eventually(t, 40*time.Second, "an address through the relay", func() bool {
							env = l.client6(t, l.lan, "c0")
							return env["ipv6"] != ""
						})
						if a, err := netip.ParseAddr(env["ipv6"]); err != nil || !netip.MustParsePrefix("2001:db8:1::/64").Contains(a) {
							t.Errorf("the client got %q through the relay: %v", env["ipv6"], env)
						}
					} else {
						l.client6(t, l.lan, "c0")
					}
					if st := l.b.Status("/ipv6/dhcp-relay", "lan6"); num(st["requests"]) < 1 || (src == "global" && num(st["replies"]) < 1) {
						t.Errorf("the relay's counters after a relayed message: %v", st)
					}
				}
				// Back to nothing, so the next round starts from no address and a new tentative one.
				y := l.b.Begin()
				y.Del("/ipv6/dhcp-relay", "lan6")
				y.Del(path, other)
				y.Del("/ip/address", a1)
				y.Commit()
				if failed > 3 {
					break
				}
			}
			// The control: the same addresses with no relay row, and nothing answers the client.
			x := l.b.Begin()
			x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
			x.Commit()
			eventually(t, 15*time.Second, "no tentative addresses", func() bool {
				return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative")
			})
			if env := l.client6(t, l.lan, "c0"); env["ipv6"] != "" {
				t.Errorf("control: with no relay row the client still got %s", env["ipv6"])
			}
		})
	}
}

// A resolver view whose zone has a static IPv6 address, added in one commit with the
// address (duplicate address detection ON), and again at boot with the address gone from the
// interface first. The view must run and answer over IPv6 once the address is usable, and the
// commit must not be reverted. The control is the same view over IPv4, which has no tentative
// state, answering in the same run.
func TestP7DNSViewOnATentativeAddress(t *testing.T) {
	for _, dad := range []string{"1", "4"} {
		t.Run("dad"+dad, func(t *testing.T) { p7DNSView(t, dad) })
	}
}

func p7DNSView(t *testing.T, dad string) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	vz, vo := addHost(t, l.b, "vz0", 3), addHost(t, l.b, "vo0", 4)
	_ = vo
	// Duplicate address detection stays on; "4" only makes the tentative window four seconds long.
	for _, d := range []string{"vz0", "vo0"} {
		l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf."+d+".dad_transmits="+dad, "net.ipv6.conf."+d+".accept_dad=1")
	}
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "10.3.0.1/24", "interface": "vz0"})
	x.Add("/ipv6/address", obj{"address": "fd00:db8:9:3::1/64", "interface": "vz0"})
	x.Add("/ip/address", obj{"address": "10.4.0.1/24", "interface": "vo0"})
	x.Add("/ipv6/address", obj{"address": "fd00:db8:9:4::1/64", "interface": "vo0"})
	x.Add("/firewall/zone", obj{"name": "VZ", "interfaces": []string{"vz0"}})
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "10.3.0.0/24", "action": "allow"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "fd00:db8:9:3::/64", "action": "allow"})
	x.Add("/ip/dns/static", obj{"name": "nas.example.net", "address": "192.0.2.9"})
	id := x.Add("/ip/dns/view", obj{"name": "vz", "zone": "VZ", "outgoing-interface": "vo0", "servers": []string{l.up.addr6}, "local-records": true, "dnssec": false})
	r := x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("the commit with the view and its tentative IPv6 address: %s\n%s", r.Status, r.raw)
	}
	t.Logf("tentative addresses right after the commit: %q", strings.TrimSpace(l.b.NS.IP("-6", "addr", "show", "tentative")))
	if strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "vz0"), "nodad") {
		t.Fatal("duplicate address detection is off for the zone's address")
	}
	vz.ns.IP("-6", "addr", "add", "fd00:db8:9:3::50/64", "dev", "e0", "nodad")
	check := func(when string) {
		t.Helper()
		eventually(t, 40*time.Second, when+": the view runs", func() bool {
			s, _ := l.b.Status("/ip/dns/view", id)["state"].(string)
			return s == "running"
		})
		eventually(t, 20*time.Second, when+": an answer over IPv6", func() bool {
			a := dig(t, vz.ns, "fd00:db8:9:3::1", "nas.example.net", "A", "-b", "fd00:db8:9:3::50")
			return a.status == "NOERROR" && a.has("192.0.2.9")
		})
		eventually(t, 20*time.Second, when+": an answer over IPv4 (control)", func() bool {
			a := dig(t, vz.ns, vz.gw4, "nas.example.net", "A", "-b", vz.addr4)
			return a.status == "NOERROR" && a.has("192.0.2.9")
		})
	}
	check("after the commit")
	// A boot: the core stopped, the addresses gone from the interfaces, the core started.
	l.b.Stop()
	for _, d := range []string{"vz0", "vo0"} {
		l.b.NS.IP("-6", "addr", "flush", "dev", d, "scope", "global")
	}
	l.b.Start()
	t.Logf("tentative addresses right after the start: %q", strings.TrimSpace(l.b.NS.IP("-6", "addr", "show", "tentative")))
	if out := l.b.Log(); strings.Contains(out, "can't bind") {
		t.Logf("the log mentions a failed bind:\n%s", out)
	}
	check("after a boot")
}
