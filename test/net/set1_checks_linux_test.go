//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-SET-1 for A-118's health check settings, on both families. What a probe carries is read off
// the wire on the far side, against a check with the defaults beside it as the control. What a
// threshold does is read from the check's state and its error, against a check that differs only
// in that threshold, with the far end made slow, lossy or jittery by hand.
func TestCheckSettings(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Commit()
	for _, f := range both {
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			gw := w.gw(f)
			base := func(name string, more obj) obj {
				o := obj{"name": name + f.pick("4", "6"), "target": gw, "source-interface": w.dev, "interval": "1s", "timeout": "500ms", "fail-threshold": 1, "recover-threshold": 1}
				for k, v := range more {
					o[k] = v
				}
				return o
			}
			state := func(id string) (string, string) {
				st := b.Status("/routing/check", id)
				return fmt.Sprint(st["state"]), fmt.Sprint(st["last-error"])
			}
			up := func(id string) bool { s, _ := state(id); return s == "up" }
			down := func(id string) bool { s, _ := state(id); return s == "down" }

			// What a probe carries, read off the wire, beside a check with the defaults.
			t.Run("on the wire", func(t *testing.T) {
				b.t, b.NS.t = t, t
				stop := capture(t, w.NS, w.far, f.pick("icmp[0] == 8", "icmp6 and ip6[40] == 128"))
				y := b.Begin()
				plain := y.Add("/routing/check", base("plain", nil))
				set := y.Add("/routing/check", base("set", obj{"dscp": 10, "ttl": 9, "packet-size": 100, "packet-count": 3, "packet-interval": "100ms", "interval": "2s"}))
				y.Commit()
				time.Sleep(3500 * time.Millisecond)
				lines := stop()
				var dflt, mine []string
				for i, l := range lines {
					if !strings.Contains(l, "echo request") {
						continue
					}
					// tcpdump -v puts IPv4's header on the line before the ICMP one, and IPv6's on
					// the same line.
					hdr := l
					if i > 0 && !strings.Contains(l, "hlim ") {
						hdr = lines[i-1] + " " + l
					}
					if strings.Contains(hdr, f.pick("ttl 9,", "hlim 9,")) {
						mine = append(mine, hdr)
					} else if strings.Contains(hdr, f.pick("ttl 64,", "hlim 64,")) {
						dflt = append(dflt, hdr)
					}
				}
				if len(dflt) == 0 || len(mine) == 0 {
					t.Fatalf("both checks' probes should be on the wire: %d with the defaults, %d set\n%s", len(dflt), len(mine), strings.Join(lines, "\n"))
				}
				if !strings.Contains(dflt[0], "length 64") || strings.Contains(dflt[0], f.pick("tos 0x28", "class 0x28")) {
					t.Errorf("the control, a check with the defaults, should send 56 bytes and no DSCP: %s", dflt[0])
				}
				for _, want := range []string{f.pick("tos 0x28,", "class 0x28,"), f.pick("length 108", "length 108")} {
					if !strings.Contains(mine[0], want) {
						t.Errorf("dscp 10 and packet-size 100 should send %q: %s", want, mine[0])
					}
				}
				// Three a round, every 2s, against one a second: in 3.5s, 6 against about 3.
				if len(mine) < 5 || len(dflt) > 5 {
					t.Errorf("packet-count 3 every 2s should send 5 or more in 3.5s, and the control 5 or fewer: %d and %d", len(mine), len(dflt))
				}
				t.Logf("in 3.5s: %d probes with packet-count 3, %d with the defaults", len(mine), len(dflt))
				z := b.Begin()
				z.Del("/routing/check", plain)
				z.Del("/routing/check", set)
				z.Commit()
			})

			// fwmark steers by a rule of the row's own: the target is reachable only by that table.
			t.Run("fwmark", func(t *testing.T) {
				b.t, b.NS.t = t, t
				far := f.pick("203.0.113.50", "2001:db8:ff::50")
				w.NS.IP("addr", "add", far+f.pick("/32", "/128"), "dev", "lo")
				y := b.Begin()
				if f.v == 4 {
					// The reply comes from an address main has no route to, so IPv4's reverse path
					// filter would drop it, as it should: this path is only for marked traffic.
					y.Add("/ip/settings/interface", obj{"interface": w.dev, "rp-filter": "no"})
				}
				y.Add("/routing/table", obj{"name": "mk" + f.pick("4", "6")})
				y.Add(f.route(), obj{"dst-address": far + f.pick("/32", "/128"), "gateway": []string{gw}, "routing-table": "mk" + f.pick("4", "6")})
				y.Add("/routing/rule", obj{"fwmark": 0x77, "table": "mk" + f.pick("4", "6"), "family": f.name})
				// Not bound to the interface: bound, IPv4 takes a destination with no route as on the
				// link, and the far end answers ARP for its loopback's address, so the control would be up.
				free := func(name string, more obj) obj {
					o := base(name, more)
					delete(o, "source-interface")
					return o
				}
				marked := y.Add("/routing/check", free("marked", obj{"target": far, "fwmark": 0x77}))
				unmarked := y.Add("/routing/check", free("unmarked", obj{"target": far}))
				y.Commit()
				eventually(t, 10*time.Second, "the marked check up by its table", func() bool { return up(marked) })
				if s, e := state(unmarked); s != "down" {
					t.Errorf("the control: unmarked, nothing reaches %s, so it's down: %s, %s", far, s, e)
				}
			})

			// tcp-send and tcp-expect, against a server that says back what it got.
			t.Run("tcp", func(t *testing.T) {
				b.t, b.NS.t = t, t
				serve(t, w.NS, "tcp", joinPort(gw, 7101), "echo")
				y := b.Begin()
				good := y.Add("/routing/check", base("tcpgood", obj{"type": "tcp", "port": 7101, "tcp-send": "hello", "tcp-expect": "got hello"}))
				bad := y.Add("/routing/check", base("tcpbad", obj{"type": "tcp", "port": 7101, "tcp-send": "hello", "tcp-expect": "got goodbye"}))
				y.Commit()
				eventually(t, 10*time.Second, "tcp-expect met", func() bool { return up(good) })
				eventually(t, 10*time.Second, "the control, tcp-expect not met, down", func() bool {
					s, e := state(bad)
					return s == "down" && strings.Contains(e, "wrong-reply")
				})
			})

			// dns-expect, against a server that answers with one address.
			t.Run("dns", func(t *testing.T) {
				b.t, b.NS.t = t, t
				answer := f.pick("192.0.2.77", "2001:db8::77")
				serve(t, w.NS, "udp", joinPort(gw, 5355), "dnsa="+answer)
				y := b.Begin()
				q := obj{"type": "dns", "port": 5355, "dns-name": "example.test", "dns-type": f.pick("A", "AAAA")}
				good := y.Add("/routing/check", base("dnsgood", merge(q, obj{"dns-expect": answer})))
				bad := y.Add("/routing/check", base("dnsbad", merge(q, obj{"dns-expect": f.pick("192.0.2.78", "2001:db8::78")})))
				y.Commit()
				eventually(t, 10*time.Second, "dns-expect met", func() bool { return up(good) })
				eventually(t, 10*time.Second, "the control, another address, down", func() bool {
					s, e := state(bad)
					return s == "down" && strings.Contains(e, "wrong-answer")
				})
			})

			// The thresholds, with the far end slowed, made lossy or jittery by netem and nft.
			t.Run("thresholds", func(t *testing.T) {
				b.t, b.NS.t = t, t
				y := b.Begin()
				lat := y.Add("/routing/check", base("lat", obj{"latency-threshold": "20ms"}))
				latOK := y.Add("/routing/check", base("latok", obj{"latency-threshold": "300ms"}))
				// Each lossy check has a DSCP of its own, so the far end can drop every other one of
				// its probes and no one else's. Three failures in a row would take it down whatever
				// the threshold, and every other one never is.
				lossy := obj{"window": 10, "packet-count": 4, "packet-interval": "100ms", "fail-threshold": 3}
				loss := y.Add("/routing/check", base("loss", merge(lossy, obj{"loss-threshold": 20, "dscp": 20})))
				lossOK := y.Add("/routing/check", base("lossok", merge(lossy, obj{"loss-threshold": 70, "dscp": 22})))
				y.Commit()
				for _, id := range []string{lat, latOK, loss, lossOK} {
					id := id
					eventually(t, 10*time.Second, "each up before anything's done", func() bool { return up(id) })
				}
				w.NS.Run("tc", "qdisc", "add", "dev", w.far, "root", "netem", "delay", "60ms")
				eventually(t, 10*time.Second, "60ms replies over a 20ms threshold, down", func() bool {
					s, e := state(lat)
					return s == "down" && strings.Contains(e, "slow")
				})
				if !up(latOK) {
					t.Errorf("the control: 60ms is under 300ms, so it stays up")
				}
				w.NS.Run("tc", "qdisc", "del", "dev", w.far, "root")
				// Jitter: replies between 10 and 50ms apart from each other.
				z := b.Begin()
				jit := z.Add("/routing/check", base("jit", obj{"jitter-threshold": "5ms", "window": 10, "fail-threshold": 3}))
				jitOK := z.Add("/routing/check", base("jitok", obj{"jitter-threshold": "500ms", "window": 10, "fail-threshold": 3}))
				z.Commit()
				eventually(t, 10*time.Second, "both jitter checks up", func() bool { return up(jit) && up(jitOK) })
				w.NS.Run("tc", "qdisc", "add", "dev", w.far, "root", "netem", "delay", "30ms", "20ms")
				eventually(t, 20*time.Second, "jitter over 5ms, down", func() bool {
					s, e := state(jit)
					return s == "down" && strings.Contains(e, "jitter")
				})
				if !up(jitOK) {
					s, e := state(jitOK)
					t.Errorf("the control: jitter under 500ms keeps it up: %s, %s", s, e)
				}
				w.NS.Run("tc", "qdisc", "del", "dev", w.far, "root")
				// Every other echo request dropped: 50% loss, and never two in a row.
				w.NS.Run("nft", "add", "table", "inet", "lossy")
				w.NS.Run("nft", "add", "chain", "inet", "lossy", "in", "{ type filter hook input priority 0 ; }")
				for _, d := range []string{"20", "22"} {
					w.NS.Run("nft", "add", "rule", "inet", "lossy", "in", f.pick("ip", "ip6"), "dscp", d, "numgen", "inc", "mod", "2", "==", "0", "drop")
				}
				eventually(t, 15*time.Second, "50% loss over a 20% threshold, down", func() bool {
					s, e := state(loss)
					return s == "down" && strings.Contains(e, "loss")
				})
				if !up(lossOK) {
					s, e := state(lossOK)
					t.Errorf("the control: 50%% is under 70%%, and no two are lost in a row, so it stays up: %s, %s", s, e)
				}
				w.NS.Run("nft", "delete", "table", "inet", "lossy")
				eventually(t, 20*time.Second, "loss gone, back up", func() bool { return up(loss) })
			})

			// hold-down and startup-delay, read from how long the state takes to move.
			t.Run("hold-down and startup-delay", func(t *testing.T) {
				b.t, b.NS.t = t, t
				y := b.Begin()
				held := y.Add("/routing/check", base("held", obj{"hold-down": "6s"}))
				free := y.Add("/routing/check", base("free", nil))
				y.Commit()
				eventually(t, 10*time.Second, "both up", func() bool { return up(held) && up(free) })
				w.NS.Run("nft", "add", "table", "inet", "dead")
				w.NS.Run("nft", "add", "chain", "inet", "dead", "in", "{ type filter hook input priority 0 ; }")
				w.NS.Run("nft", "add", "rule", "inet", "dead", "in", "icmp", "type", "echo-request", "drop")
				w.NS.Run("nft", "add", "rule", "inet", "dead", "in", "icmpv6", "type", "echo-request", "drop")
				eventually(t, 10*time.Second, "both down", func() bool { return down(held) && down(free) })
				w.NS.Run("nft", "delete", "table", "inet", "dead")
				back := time.Now()
				eventually(t, 10*time.Second, "the control, with no hold-down, up again", func() bool { return up(free) })
				if up(held) {
					t.Errorf("held down for 6s, it's up %s after the target came back", time.Since(back))
				}
				eventually(t, 15*time.Second, "the held one up after its hold-down", func() bool { return up(held) })
				if d := time.Since(back); d < 4*time.Second {
					t.Errorf("held down for 6s, it came up after %s", d)
				}
				// startup-delay: a dead target, starting up, stays up for the delay.
				z := b.Begin()
				slowStart := z.Add("/routing/check", base("slow", obj{"target": f.pick("198.51.100.29", "2001:db8:101::99"), "initial-state": "up", "startup-delay": "5s"}))
				fast := z.Add("/routing/check", base("fast", obj{"target": f.pick("198.51.100.29", "2001:db8:101::99"), "initial-state": "up"}))
				z.Commit()
				start := time.Now()
				eventually(t, 10*time.Second, "the control, with no delay, down", func() bool { return down(fast) })
				if down(slowStart) {
					t.Errorf("with a 5s startup-delay, it's down after %s", time.Since(start))
				}
				eventually(t, 15*time.Second, "the delayed one down after its delay", func() bool { return down(slowStart) })
				if d := time.Since(start); d < 4*time.Second {
					t.Errorf("with a 5s startup-delay, it went down after %s", d)
				}
			})
		})
		b.t, b.NS.t = t, t
	}
}

func merge(a, b obj) obj {
	out := obj{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
