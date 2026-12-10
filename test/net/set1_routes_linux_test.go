//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// routeJSON finds one route in the main table by ip -j -d, by its destination.
func kRouteJSON(b *Box, dst string) map[string]any {
	args := []string{"-j", "-d", "route", "show", "table", "main"}
	if strings.Contains(dst, ":") {
		args = append([]string{"-6"}, args...)
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(b.NS.IP(args...)), &out); err != nil {
		b.t.Fatal(err)
	}
	for _, r := range out {
		if r["dst"] == dst {
			return r
		}
	}
	return nil
}

// routeField reads one field of a route, or of its metrics.
func kRouteField(dst, key string) reader {
	return func(b *Box, _ string) string {
		r := kRouteJSON(b, dst)
		if r == nil {
			return "no route"
		}
		return show(r[key])
	}
}

func kRouteMetric(dst, key string) reader {
	return func(b *Box, _ string) string {
		r := kRouteJSON(b, dst)
		if r == nil {
			return "no route"
		}
		ms, _ := r["metrics"].([]any)
		for _, m := range ms {
			if mm, ok := m.(map[string]any); ok {
				if v, there := mm[key]; there {
					if v == nil {
						return "yes" // a flag, such as ecn, is a key with no value
					}
					return show(v)
				}
			}
		}
		return ""
	}
}

// routeText reads whether ip's plain listing of a route has some words, as JSON leaves out the
// lock on a metric.
func kRouteText(dst, words string) reader {
	return func(b *Box, _ string) string {
		args := []string{"route", "show", dst, "table", "main"}
		if strings.Contains(dst, ":") {
			args = append([]string{"-6"}, args...)
		}
		if strings.Contains(b.NS.IP(args...), words) {
			return "yes"
		}
		return "no"
	}
}

func kRouteExpires(dst string) reader {
	return func(b *Box, _ string) string {
		r := kRouteJSON(b, dst)
		if r == nil {
			return "no route"
		}
		if n := num(r["expires"]); n > 0 && n <= 100 {
			return "yes"
		}
		return "no"
	}
}

func routeSetBackGroups() []sbGroup {
	v4, v6 := "198.51.100.0/24", "2001:db8:a::/48"
	return []sbGroup{
		{name: "route-v4", path: "/ip/route", iface: "srt", base: obj{"dst-address": v4, "gateway": []string{"192.0.2.2"}},
			extra: func(x *Tx) {
				x.Add("/interface/loopback", obj{"name": "srt"})
				x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "srt"})
			},
			cases: []sbCase{
				{field: "hoplimit", value: 9, read: kRouteMetric(v4, "hoplimit"), want: "9", back: nil, wantBack: ""},
				{field: "window", value: 1000, read: kRouteMetric(v4, "window"), want: "1000", back: nil, wantBack: ""},
				{field: "cwnd", value: 10, read: kRouteMetric(v4, "cwnd"), want: "10", back: nil, wantBack: ""},
				{field: "initcwnd", value: 11, read: kRouteMetric(v4, "initcwnd"), want: "11", back: nil, wantBack: ""},
				{field: "initrwnd", value: 12, read: kRouteMetric(v4, "initrwnd"), want: "12", back: nil, wantBack: ""},
				{field: "ssthresh", value: 13, read: kRouteMetric(v4, "ssthresh"), want: "13", back: nil, wantBack: ""},
				{field: "reordering", value: 4, read: kRouteMetric(v4, "reordering"), want: "4", back: nil, wantBack: ""},
				{field: "rtt", value: "100ms", read: kRouteMetric(v4, "rtt"), want: "100", back: nil, wantBack: ""},
				{field: "rttvar", value: "50ms", read: kRouteMetric(v4, "rttvar"), want: "50", back: nil, wantBack: ""},
				{field: "rto-min", value: "200ms", read: kRouteMetric(v4, "rto_min"), want: "200", back: nil, wantBack: ""},
				{field: "quickack", value: true, read: kRouteMetric(v4, "quickack"), want: "1", back: nil, wantBack: ""},
				{field: "congctl", value: "reno", read: kRouteMetric(v4, "congestion"), want: "reno", back: nil, wantBack: ""},
				{field: "fastopen-no-cookie", value: true, read: kRouteMetric(v4, "fastopen_no_cookie"), want: "1", back: nil, wantBack: ""},
				{field: "ecn", value: true, read: kRouteMetric(v4, "ecn"), want: "yes", back: nil, wantBack: ""},
				{field: "mtu-lock", value: true, also: obj{"mtu": 1400}, read: kRouteText(v4, "mtu lock 1400"), want: "yes", back: false, alsoBack: obj{"mtu": nil}, wantBack: "no"},
				{field: "realm", value: "5", read: kRouteField(v4, "flow"), want: `{"to":"5"}`, back: nil, wantBack: ""},
				{field: "realm", value: "2/5", read: kRouteField(v4, "flow"), want: `{"from":"2","to":"5"}`, back: nil, wantBack: ""},
				{field: "tos", value: 16, read: kRouteField(v4, "tos"), want: "0x10", back: 0, wantBack: ""},
				{field: "kernel-scope", value: "site", read: kRouteField(v4, "scope"), want: "site", back: "auto", wantBack: "global"},
			}},
		{name: "route-v6", path: "/ipv6/route", iface: "srt6", base: obj{"dst-address": v6, "gateway": []string{"2001:db8:9::2"}},
			extra: func(x *Tx) {
				x.Add("/interface/loopback", obj{"name": "srt6"})
				x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "srt6", "no-dad": true})
			},
			cases: []sbCase{
				{field: "route-pref", value: "high", read: kRouteField(v6, "pref"), want: "high", back: "medium", wantBack: "medium"},
				{field: "route-pref", value: "low", read: kRouteField(v6, "pref"), want: "low", back: "medium", wantBack: "medium"},
				{field: "expires", value: "100s", read: kRouteExpires(v6), want: "yes", back: nil, wantBack: "no"},
				{field: "src-address", value: "2001:DB8:B::/48", read: kRouteField(v6, "from"), want: "2001:db8:b::/48", back: nil, wantBack: ""},
				{field: "hoplimit", value: 9, read: kRouteMetric(v6, "hoplimit"), want: "9", back: nil, wantBack: ""},
				{field: "initcwnd", value: 11, read: kRouteMetric(v6, "initcwnd"), want: "11", back: nil, wantBack: ""},
				{field: "window", value: 1000, read: kRouteMetric(v6, "window"), want: "1000", back: nil, wantBack: ""},
				{field: "cwnd", value: 10, read: kRouteMetric(v6, "cwnd"), want: "10", back: nil, wantBack: ""},
				{field: "initrwnd", value: 12, read: kRouteMetric(v6, "initrwnd"), want: "12", back: nil, wantBack: ""},
				{field: "ssthresh", value: 13, read: kRouteMetric(v6, "ssthresh"), want: "13", back: nil, wantBack: ""},
				{field: "reordering", value: 4, read: kRouteMetric(v6, "reordering"), want: "4", back: nil, wantBack: ""},
				{field: "rtt", value: "100ms", read: kRouteMetric(v6, "rtt"), want: "100", back: nil, wantBack: ""},
				{field: "rttvar", value: "50ms", read: kRouteMetric(v6, "rttvar"), want: "50", back: nil, wantBack: ""},
				{field: "rto-min", value: "200ms", read: kRouteMetric(v6, "rto_min"), want: "200", back: nil, wantBack: ""},
				{field: "quickack", value: true, read: kRouteMetric(v6, "quickack"), want: "1", back: nil, wantBack: ""},
				{field: "congctl", value: "reno", read: kRouteMetric(v6, "congestion"), want: "reno", back: nil, wantBack: ""},
				{field: "fastopen-no-cookie", value: true, read: kRouteMetric(v6, "fastopen_no_cookie"), want: "1", back: nil, wantBack: ""},
				{field: "ecn", value: true, read: kRouteMetric(v6, "ecn"), want: "yes", back: nil, wantBack: ""},
				{field: "mtu-lock", value: true, also: obj{"mtu": 1400}, read: kRouteText(v6, "mtu lock 1400"), want: "yes", back: false, alsoBack: obj{"mtu": nil}, wantBack: "no"},
			}},
	}
}

// T-SET-1 for a route's metrics, key and IPv6 settings, read back with ip, on both families.
func TestRouteSettingsSetBack(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	n := 0
	for _, g := range routeSetBackGroups() {
		t.Run(g.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			x := b.Begin()
			g.extra(x)
			sel := x.Add(g.path, g.base)
			x.Commit()
			for _, c := range g.cases {
				n++
				runSetBack(t, b, g.path, sel, g.iface, c)
			}
		})
		b.t, b.NS.t = t, t
	}
	t.Logf("T-SET-1: %d route settings set, read back and set back", n)
}

// A route keyed on TOS or a source prefix is its own route beside one without: both are in the
// kernel at once, and traffic picks by the key. Read on IPv4 for TOS and IPv6 for the source, as
// that's where each lives.
func TestRouteKeysAreTheKernels(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "srk"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "srk"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "srk", "no-dad": true})
	x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.2"}})
	x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.3"}, "tos": 16})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:a::/48", "gateway": []string{"2001:db8:9::2"}})
	srcRoute := x.Add("/ipv6/route", obj{"dst-address": "2001:db8:a::/48", "gateway": []string{"2001:db8:9::3"}, "src-address": "2001:db8:b::/48"})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:9::4"}})
	x.Commit()
	get := func(args ...string) string { return b.NS.IP(append([]string{"route", "get"}, args...)...) }
	if out := get("198.51.100.9"); !strings.Contains(out, "via 192.0.2.2") {
		t.Errorf("the control: plain traffic should take the route with no TOS: %s", out)
	}
	if out := get("198.51.100.9", "tos", "0x10"); !strings.Contains(out, "via 192.0.2.3") {
		t.Errorf("TOS 0x10 should take the TOS route: %s", out)
	}
	if out := get("2001:db8:a::9", "from", "2001:db8:b::5"); !strings.Contains(out, "via 2001:db8:9::3") {
		t.Errorf("traffic from 2001:db8:b::/48 should take the source route: %s", out)
	}
	// Measured on 6.18.60: once a destination has a source route, the kernel's lookup for anything
	// else from there goes past the route without one, to what's less specific, which W-ROUTE-SHADOW
	// says. Here that's the default.
	if out := get("2001:db8:a::9"); !strings.Contains(out, "via 2001:db8:9::4") {
		t.Errorf("traffic from elsewhere should go past the shadowed route to the default: %s", out)
	}
	z := b.Begin()
	z.Del("/ipv6/route", srcRoute)
	z.Commit()
	if out := get("2001:db8:a::9"); !strings.Contains(out, "via 2001:db8:9::2") {
		t.Errorf("the control: with no source route, the plain one is used again: %s", out)
	}
	// An unrelated commit changes neither, as each is found by its own key.
	ours := func() string {
		var keep []string
		for _, l := range strings.Split(b.NS.IP("-6", "route", "show", "table", "main")+b.NS.IP("route", "show", "table", "main"), "\n") {
			if strings.Contains(l, "proto static") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	before := ours()
	y := b.Begin()
	y.Add("/interface/loopback", obj{"name": "srk2"})
	r := y.Commit()
	if r.Touches("routes") {
		t.Errorf("an unrelated commit planned routes: %+v", r.Plan)
	}
	if after := ours(); after != before {
		t.Errorf("an unrelated commit changed the routes:\n%s\n%s", before, after)
	}
}

// check-mode, read from the route being there or not: a route with an explicit check that fails
// and a gateway check that answers is out with all, the control, and in with any.
func TestCheckModeAny(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "cm1", peer, "cm2")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "cm2")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "cm1"})
	chk := x.Add("/routing/check", obj{"name": "nowhere", "target": "192.0.2.77", "interval": "1s", "timeout": "200ms", "fail-threshold": 1, "recover-threshold": 1})
	sel := x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.2"}, "check": chk, "check-gateway": "icmp"})
	x.Commit()
	present := func() bool { return kRouteJSON(b, "198.51.100.0/24") != nil }
	if present() {
		t.Error("with check-mode all and the explicit check down, the route is in the kernel")
	}
	y := b.Begin()
	y.Set("/ip/route", sel, obj{"check-mode": "any"})
	y.Commit()
	eventually(t, 25*time.Second, "the route, with any and the gateway's check up", present)
	z := b.Begin()
	z.Set("/ip/route", sel, obj{"check-mode": "all"})
	z.Commit()
	eventually(t, 10*time.Second, "the route gone again with all", func() bool { return !present() })
}
