//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// T-TOOL-1, ping's discover-mtu: the path's MTU found through a router on both families, against values
// the test set on the links itself and not ones read back from the tool.
//
//	hint:      the router's far link is 1280, so it answers a big probe with Fragmentation Needed or Packet Too Big
//	black hole: both links are 1500 and the router silently drops anything over 1300, as a modem network does
//	full size: nothing in the way, so the first size tried gets through
//
// A host that isn't there is the control: it answers no small ping, so no MTU is reported, rather than a tiny one.
func TestToolPingDiscoverMTU(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			head := 28
			if f.v == 6 {
				head = 48
			}
			setMTU := func(n int) {
				l.router.IP("link", "set", "r1", "mtu", fmt.Sprint(n))
				l.host.IP("link", "set", "h0", "mtu", fmt.Sprint(n))
				// A refusal teaches the box a path MTU that it keeps for ten minutes, which would answer the next
				// case for the path instead of the path itself.
				l.b.NS.Try("ip", f.flag, "route", "flush", "cache")
			}
			blackHole := func(on bool) {
				l.router.Try("nft", "delete", "table", "inet", "bh")
				if on {
					l.router.Run("nft", "add", "table", "inet", "bh")
					l.router.Run("nft", "add", "chain", "inet", "bh", "f", "{ type filter hook forward priority 0 ; }")
					l.router.Run("nft", "add", "rule", "inet", "bh", "f", "meta", "length", "gt", "1300", "drop")
				}
			}
			run := func(more obj) obj {
				o := obj{"address": f.host, "discover-mtu": true}
				for k, v := range more {
					o[k] = v
				}
				return l.run("ping", o)
			}
			defer blackHole(false)

			// The control: a host that isn't there answers no small ping, and the run says so.
			blackHole(false)
			setMTU(1500)
			if msg := l.fails("ping", obj{"address": f.dead, "discover-mtu": true, "timeout": "1s", "tries": 1}); !strings.Contains(msg, "no reply to a small ping") {
				t.Errorf("a host that isn't there: %s", msg)
			}

			// Nothing in the way: the first size gets through, and nothing is bisected.
			out := run(nil)
			if num(out["path-mtu"]) != 1500 || out["mtu-source"] != "full-size" || num(out["payload"]) != 1500-head {
				t.Errorf("a clear 1500 path: %v", out)
			}
			if n := len(toolLines(out)); n != 2 {
				t.Errorf("a path that carries the first size takes two probes, the small one and that: %d lines", n)
			}

			// A router names its far link's MTU, in its own refusal.
			setMTU(1280)
			out = run(nil)
			if num(out["path-mtu"]) != 1280 || out["mtu-source"] != "router-hint" || num(out["payload"]) != 1280-head {
				t.Errorf("a 1280 far link, named by the router: %v", out)
			}
			named := false
			for _, ln := range toolLines(out) {
				if num(ln["mtu"]) == 1280 && ln["host"] == f.router {
					named = true
				}
			}
			if !named {
				t.Errorf("no line shows the router %s naming 1280: %v", f.router, toolLines(out))
			}
			// The box learned 1280 for that host, so the same run again reads it from its own route and says so.
			again := run(nil)
			if num(again["path-mtu"]) != 1280 || again["mtu-source"] != "local" || again["warnings"] == nil {
				t.Errorf("the kernel's cached path MTU: %v", again)
			}

			// The path under that one gets through when the links are bigger, which is the cache's control.
			setMTU(1500)
			if out = run(nil); num(out["path-mtu"]) != 1500 {
				t.Errorf("the cache wasn't cleared, or the path isn't 1500: %v", out)
			}

			// A black hole: both links are 1500 and the router drops anything over 1300 without a word. Only
			// probing finds it, and it says so.
			blackHole(true)
			out = run(obj{"timeout": "1s"})
			if num(out["path-mtu"]) != 1300 || out["mtu-source"] != "probing" || out["warnings"] == nil {
				t.Errorf("a silent 1300 limit: %v", out)
			}
			// The control for the above: the same rule doesn't touch a packet at the limit.
			if o := l.run("ping", obj{"address": f.host, "count": 1, "size": 1300 - head, "do-not-fragment": true, "timeout": "2s"}); num(o["received"]) != 1 {
				t.Errorf("a packet of 1300 should cross the black hole: %v", o)
			}
			if o := l.run("ping", obj{"address": f.host, "count": 1, "size": 1301 - head, "do-not-fragment": true, "timeout": "1s"}); num(o["received"]) != 0 {
				t.Errorf("a packet of 1301 should not: %v", o)
			}
			blackHole(false)

			// max-mtu is where the search starts: under a clear 1500 path, 1400 is the answer, found at once.
			if out = run(obj{"max-mtu": 1400}); num(out["path-mtu"]) != 1400 || out["mtu-source"] != "full-size" {
				t.Errorf("max-mtu 1400: %v", out)
			}
			// With an interface the start is its MTU, which is not the default one: with t0 at 1400 the clear
			// path says 1400, and a search that ignored the interface would start at 1500 and report the
			// box's own refusal as `local`. Its MTU goes back after.
			l.b.NS.IP("link", "set", "t0", "mtu", "1400")
			out = run(obj{"interface": "t0"})
			l.b.NS.IP("link", "set", "t0", "mtu", "1500")
			if num(out["path-mtu"]) != 1400 || out["mtu-source"] != "full-size" {
				t.Errorf("interface t0 at 1400: %v", out)
			}

			// What it won't mix with.
			for _, bad := range []obj{{"size": 100}, {"count": 3}, {"pattern": "ab"}, {"deadline": "30s"}} {
				bad["discover-mtu"], bad["address"] = true, f.host
				if msg := l.fails("ping", bad); !strings.Contains(msg, "discover-mtu") {
					t.Errorf("%v: %s", bad, msg)
				}
			}
			if msg := l.fails("ping", obj{"address": f.host, "tries": 3}); !strings.Contains(msg, "discover-mtu") {
				t.Errorf("tries without discover-mtu: %s", msg)
			}
		})
	}
}
