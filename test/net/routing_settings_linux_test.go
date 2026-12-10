//go:build linux

package nettest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Readers for T-APPLY-4's routing rows. Each goes to ip, and the row's own number comes from the
// kernel view, as it's what's being looked for.

func routeField(f family, table, dst string, metric int, key string) reader {
	return func(b *Box, _ string) string {
		r := b.NS.route(f, table, dst, metric)
		if r == nil {
			return ""
		}
		return show(r[key])
	}
}

func routeMetric(f family, table, dst string, metric int, key string) reader {
	return func(b *Box, _ string) string {
		r := b.NS.route(f, table, dst, metric)
		if r == nil {
			return ""
		}
		for _, m := range r["metrics"].([]any) {
			if v, ok := m.(map[string]any)[key]; ok {
				return show(v)
			}
		}
		return ""
	}
}

func nextHopWeights(f family, dst string) reader {
	return func(b *Box, _ string) string {
		r := b.NS.route(f, "main", dst, 1000)
		if r == nil {
			return ""
		}
		var out []string
		nh, _ := r["nexthops"].([]any)
		for _, h := range nh {
			out = append(out, show(h.(map[string]any)["weight"]))
		}
		return strings.Join(out, ",")
	}
}

func tableOf(b *Box, name string) string {
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		if r["name"] == name {
			return strconv.Itoa(num(r["id"]))
		}
	}
	return "no-such-table"
}

// inTable reads a route from a table found by name.
func inTable(f family, name, dst string, metric int, key string) reader {
	return func(b *Box, _ string) string {
		r := b.NS.route(f, tableOf(b, name), dst, metric)
		if r == nil {
			return ""
		}
		return show(r[key])
	}
}

// ruleOf finds the one rule of ours on a family, for a row that's the only one there is.
func ruleOf(b *Box, f family) map[string]any {
	for _, r := range b.NS.rules(f) {
		if r["protocol"] == "240" {
			return r
		}
	}
	return nil
}

func ruleField(f family, key string) reader {
	return func(b *Box, _ string) string {
		r := ruleOf(b, f)
		if r == nil {
			return ""
		}
		return show(r[key])
	}
}

func rulePresent(f family) reader {
	return func(b *Box, _ string) string {
		if ruleOf(b, f) == nil {
			return "no"
		}
		return "yes"
	}
}

func rulePriorityBand(f family) reader {
	return func(b *Box, _ string) string {
		r := ruleOf(b, f)
		if r == nil {
			return ""
		}
		if num(r["priority"]) < 10000 {
			return "ahead"
		}
		return "behind"
	}
}

func ruleTableName(f family) reader {
	return func(b *Box, _ string) string {
		r := ruleOf(b, f)
		if r == nil {
			return ""
		}
		id := show(r["table"])
		if id == tableOf(b, "rt2") {
			return "rt2"
		}
		return id
	}
}

func portRange(key string) reader {
	return func(b *Box, _ string) string {
		r := ruleOf(b, ipv4)
		if r == nil {
			return ""
		}
		start := show(r[key+"_start"])
		if start == "" {
			start = show(r[key])
		}
		if end := show(r[key+"_end"]); end != "" && end != start {
			return start + "-" + end
		}
		return start
	}
}

// routingGroups are T-APPLY-4's rows for M4's objects.
func routingGroups() []group {
	return []group{
		{name: "routing-table", path: "/routing/table", base: obj{"name": "tt"},
			extra: func(x *Tx) { x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "tp14"}) },
			cases: []fieldCase{
				{field: "terminal", value: "blackhole", read: inTable(ipv4, "tt", "default", 4294967295, "type"), want: "blackhole"},
				{field: "terminal", value: "unreachable", read: inTable(ipv6, "tt", "default", 4294967295, "type"), want: "unreachable"},
				{field: "terminal", value: "prohibit", read: inTable(ipv4, "tt", "default", 4294967295, "type"), want: "prohibit"},
				{field: "terminal-family", value: "ipv4", read: inTable(ipv6, "tt", "default", 4294967295, "type"), want: ""},
				{field: "terminal-family", value: "both", read: inTable(ipv6, "tt", "default", 4294967295, "type"), want: "prohibit"},
				{field: "table-id", value: 5000, read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: "prohibit"},
				{field: "name", value: "tt2", read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: "prohibit"},
				{field: "fib", value: false, read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: ""},
				{field: "fib", value: true, read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: "prohibit"},
				{field: "disabled", value: true, read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: ""},
				{field: "disabled", value: false, read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: "prohibit"},
				{field: "terminal", value: "none", read: routeField(ipv4, "5000", "default", 4294967295, "type"), want: ""},
			}},
		{name: "routing-route-v4", path: "/ip/route", base: obj{"dst-address": "203.0.113.0/24", "gateway": []string{"198.51.100.2"}},
			extra: func(x *Tx) {
				x.Add("/routing/table", obj{"name": "rtt"})
				x.Add("/ipv6/address", obj{"address": "2001:db8:e0::1/64", "interface": "tp14", "no-dad": true})
			},
			cases: []fieldCase{
				{field: "gateway", value: []string{"198.51.100.3"}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "gateway"), want: "198.51.100.3"},
				{field: "pref-src", value: "198.51.100.1", read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "prefsrc"), want: "198.51.100.1"},
				{field: "mtu", value: 1400, read: routeMetric(ipv4, "main", "203.0.113.0/24", 1000, "mtu"), want: "1400"},
				{field: "advmss", value: 1300, read: routeMetric(ipv4, "main", "203.0.113.0/24", 1000, "advmss"), want: "1300"},
				{field: "onlink", value: true, also: obj{"gateway": []string{"192.0.2.9%tp14"}, "pref-src": nil}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "flags"), want: "onlink"},
				{field: "onlink", value: false, also: obj{"gateway": []string{"198.51.100.3"}}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "flags"), want: ""},
				{field: "weight", value: []int{4, 2}, also: obj{"gateway": []string{"198.51.100.3", "198.51.100.4"}}, read: nextHopWeights(ipv4, "203.0.113.0/24"), want: "4,2"},
				{field: "weight", value: nil, also: obj{"gateway": []string{"198.51.100.3"}}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "gateway"), want: "198.51.100.3"},
				{field: "type", value: "blackhole", also: obj{"gateway": nil}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "type"), want: "blackhole"},
				{field: "type", value: "unreachable", read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "type"), want: "unreachable"},
				{field: "type", value: "unicast", also: obj{"gateway": []string{"198.51.100.3"}}, read: routeField(ipv4, "main", "203.0.113.0/24", 1000, "gateway"), want: "198.51.100.3"},
				{field: "distance", value: 7, read: routeField(ipv4, "main", "203.0.113.0/24", 7000, "gateway"), want: "198.51.100.3"},
				{field: "routing-table", value: "rtt", read: inTable(ipv4, "rtt", "203.0.113.0/24", 7000, "gateway"), want: "198.51.100.3"},
				{field: "disabled", value: true, read: inTable(ipv4, "rtt", "203.0.113.0/24", 7000, "gateway"), want: ""},
				{field: "disabled", value: false, read: inTable(ipv4, "rtt", "203.0.113.0/24", 7000, "gateway"), want: "198.51.100.3"},
				{field: "dst-address", value: "203.0.113.128/25", read: inTable(ipv4, "rtt", "203.0.113.128/25", 7000, "gateway"), want: "198.51.100.3"},
			}},
		{name: "routing-route-v6", path: "/ipv6/route", base: obj{"dst-address": "2001:db8:e1::/48", "gateway": []string{"2001:db8:e0::2"}},
			cases: []fieldCase{
				{field: "gateway", value: []string{"2001:db8:e0::3"}, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "gateway"), want: "2001:db8:e0::3"},
				{field: "pref-src", value: "2001:db8:e0::1", read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "prefsrc"), want: "2001:db8:e0::1"},
				{field: "mtu", value: 1400, read: routeMetric(ipv6, "main", "2001:db8:e1::/48", 1000, "mtu"), want: "1400"},
				{field: "advmss", value: 1300, read: routeMetric(ipv6, "main", "2001:db8:e1::/48", 1000, "advmss"), want: "1300"},
				{field: "gateway", value: []string{"fe80::9%tp14"}, also: obj{"pref-src": nil}, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "gateway"), want: "fe80::9"},
				{field: "onlink", value: true, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "flags"), want: "onlink"},
				{field: "onlink", value: false, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "flags"), want: ""},
				{field: "weight", value: []int{4, 2}, also: obj{"gateway": []string{"fe80::9%tp14", "fe80::a%tp14"}}, read: nextHopWeights(ipv6, "2001:db8:e1::/48"), want: "4,2"},
				{field: "weight", value: nil, also: obj{"gateway": []string{"fe80::9%tp14"}}, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "gateway"), want: "fe80::9"},
				{field: "type", value: "prohibit", also: obj{"gateway": nil}, read: routeField(ipv6, "main", "2001:db8:e1::/48", 1000, "type"), want: "prohibit"},
				{field: "distance", value: 7, read: routeField(ipv6, "main", "2001:db8:e1::/48", 7000, "type"), want: "prohibit"},
				{field: "disabled", value: true, read: routeField(ipv6, "main", "2001:db8:e1::/48", 7000, "type"), want: ""},
				{field: "disabled", value: false, read: routeField(ipv6, "main", "2001:db8:e1::/48", 7000, "type"), want: "prohibit"},
				{field: "routing-table", value: "rtt", read: inTable(ipv6, "rtt", "2001:db8:e1::/48", 7000, "type"), want: "prohibit"},
				{field: "dst-address", value: "2001:db8:e2::/48", read: inTable(ipv6, "rtt", "2001:db8:e2::/48", 7000, "type"), want: "prohibit"},
			}},
		{name: "routing-rule", path: "/routing/rule", base: obj{"src-address": "192.0.2.128/25", "table": "rt1"},
			extra: func(x *Tx) {
				x.Add("/routing/table", obj{"name": "rt1"})
				x.Add("/routing/table", obj{"name": "rt2"})
			},
			cases: []fieldCase{
				{field: "table", value: "rt2", read: ruleTableName(ipv4), want: "rt2"},
				{field: "action", value: "lookup-only-in-table", read: inTable(ipv4, "rt2", "default", 4294967295, "type"), want: "blackhole"},
				{field: "action", value: "unreachable", also: obj{"table": nil}, read: ruleField(ipv4, "action"), want: "unreachable"},
				{field: "action", value: "prohibit", read: ruleField(ipv4, "action"), want: "prohibit"},
				{field: "action", value: "drop", read: ruleField(ipv4, "action"), want: "blackhole"},
				{field: "action", value: "lookup", also: obj{"table": "rt2"}, read: ruleTableName(ipv4), want: "rt2"},
				{field: "src-address", value: "198.51.100.128/25", read: ruleField(ipv4, "src"), want: "198.51.100.128"},
				{field: "dst-address", value: "203.0.113.0/25", read: ruleField(ipv4, "dst"), want: "203.0.113.0"},
				{field: "interface", value: "tp1", read: ruleField(ipv4, "iif"), want: "tp1"},
				{field: "oif", value: "tp2", also: obj{"interface": nil}, read: ruleField(ipv4, "oif"), want: "tp2"},
				{field: "fwmark", value: 0x7, also: obj{"oif": nil}, read: ruleField(ipv4, "fwmark"), want: "0x7"},
				{field: "fwmask", value: 0xf, read: ruleField(ipv4, "fwmask"), want: "0xf"},
				{field: "routing-mark", value: "m1", also: obj{"fwmark": nil, "fwmask": nil}, read: ruleField(ipv4, "fwmask"), want: "0xff000"},
				{field: "dst-port", value: "1000-2000", also: obj{"routing-mark": nil, "ip-protocol": "tcp"}, read: portRange("dport"), want: "1000-2000"},
				{field: "src-port", value: "53", read: portRange("sport"), want: "53"},
				{field: "ip-protocol", value: "udp", read: ruleField(ipv4, "ipproto"), want: "udp"},
				{field: "uid-range", value: "1000-1999", also: obj{"dst-port": nil, "src-port": nil, "ip-protocol": nil}, read: ruleField(ipv4, "uid_start"), want: "1000"},
				{field: "dst-service", value: []string{"https"}, also: obj{"uid-range": nil}, read: portRange("dport"), want: "443"},
				{field: "src-service", value: []string{"ntp"}, also: obj{"dst-service": nil}, read: portRange("sport"), want: "123"},
				{field: "tos", value: 0x10, also: obj{"src-service": nil}, read: ruleField(ipv4, "tos"), want: "0x10"},
				{field: "suppress-prefixlength", value: 8, also: obj{"tos": nil}, read: ruleField(ipv4, "suppress_prefixlen"), want: "8"},
				{field: "before-vrf", value: true, also: obj{"suppress-prefixlength": nil}, read: rulePriorityBand(ipv4), want: "ahead"},
				{field: "before-vrf", value: false, read: rulePriorityBand(ipv4), want: "behind"},
				{field: "family", value: "ipv4", also: obj{"src-address": nil, "dst-address": nil}, read: rulePresent(ipv6), want: "no"},
				{field: "family", value: "ipv6", read: rulePresent(ipv4), want: "no"},
				{field: "family", value: "both", read: rulePresent(ipv4), want: "yes"},
				{field: "family", value: "auto", also: obj{"src-address": "2001:db8:e2::/48"}, read: ruleField(ipv6, "src"), want: "2001:db8:e2::"},
				{field: "disabled", value: true, read: rulePresent(ipv6), want: "no"},
				{field: "disabled", value: false, read: rulePresent(ipv6), want: "yes"},
			}},
	}
}

// routingNotKernel says where the rest of M4's fields are read back.
var routingNotKernel = map[string]string{
	"/routing/ospf/interface rx-buffer":           "not readable in the lab: the lab router keeps its packets to the size the box announces, so nothing larger than the buffer arrives",
	"/routing/ospf/interface strict-nonbroadcast": "not readable in the lab: the adjacency reaches Full with the setting on and off, as FRR polls the box on a non-broadcast network",
	"/container/registry fetch-memory-max":        "read back as its effect in TestContainerFetchMemoryLimit, a pull stopped at the limit by the kernel's memory cgroup",
	"/routing/table comment":                      "kept by the control plane",
	"/ip/route comment":                           "kept by the control plane",
	"/ipv6/route comment":                         "kept by the control plane",
	"/routing/rule comment":                       "kept by the control plane",
	"/routing/check comment":                      "kept by the control plane",
	"/ip/route scope":                             "the resolver's, so read back as its effect in TestRecursiveGateways",
	"/ipv6/route scope":                           "the resolver's, so read back as its effect in TestRecursiveGateways",
	"/ip/route target-scope":                      "the resolver's, so read back as its effect in TestRecursiveGateways",
	"/ipv6/route target-scope":                    "the resolver's, so read back as its effect in TestRecursiveGateways",
	"/ip/route check":                             "read back as its effect in TestCheckControlsItsRoute",
	"/ipv6/route check":                           "read back as its effect in TestCheckControlsItsRoute",
	"/ip/route check-gateway":                     "read back as its effect in TestCheckGateway",
	"/ipv6/route check-gateway":                   "read back as its effect in TestCheckGateway",
	"/routing/check name":                         "shown by the private table's name in TestCheckControlsItsRoute",
	"/routing/check target":                       "read from a capture in TestCheckPathAndTiming",
	"/routing/check type":                         "each type has its own server in TestEveryCheckType",
	"/routing/check port":                         "a real server in TestEveryCheckType",
	"/routing/check source-address":               "read from a capture in TestCheckPathAndTiming",
	"/routing/check source-interface":             "read as its failure on a missing one in TestEveryCheckType, and from a capture in TestCheckPathAndTiming",
	"/routing/check gateway":                      "the private route is read in TestCheckControlsItsRoute",
	"/routing/check routing-table":                "the rule it makes is read in TestCheckPathAndTiming",
	"/routing/check interval":                     "probes counted from a capture in TestCheckPathAndTiming",
	"/routing/check timeout":                      "measured against a silent target in TestCheckPathAndTiming",
	"/routing/check fail-threshold":               "probes counted in TestCheckPathAndTiming, and every step in TestStateMachine",
	"/routing/check recover-threshold":            "probes counted in TestCheckPathAndTiming, and every step in TestStateMachine",
	"/routing/check initial-state":                "the route is in from the start in TestCheckPathAndTiming, and every step in TestStateMachine",
	"/routing/check window":                       "loss over a window in TestStateMachine",
	"/routing/check dns-name":                     "read from a capture in TestCheckPathAndTiming",
	"/routing/check dns-type":                     "read from a capture in TestCheckPathAndTiming",
	"/routing/check http-url-path":                "the server decides on it in TestCheckHTTPDetail",
	"/routing/check http-host":                    "the server decides on it in TestCheckHTTPDetail",
	"/routing/check http-tls":                     "a TLS server in TestCheckHTTPDetail",
	"/routing/check http-tls-verify":              "a self-signed certificate both ways in TestCheckHTTPDetail",
	"/routing/check http-expect-status":           "both ways in TestEveryCheckType",
	"/routing/check event":                        "the bus has no surface until M6, so TestChecksNotify holds it on the worker",
	"/routing/check disabled":                     "stops the probes, counted from a capture in TestCheckPathAndTiming",
	"/ip/settings/interface routed-prefix":        "read from ip rule in TestRoutedPrefixLeavesByItsWAN",
	"/ipv6/settings/interface routed-prefix":      "read from ip -6 rule in TestRoutedPrefixLeavesByItsWAN",
}

// Where a check's settings go is read from what it sends, on both families.
func TestCheckPathAndTiming(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			b.Start()
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			x.Add("/ip/address", obj{"address": f.pick("192.0.2.1/32", "2001:db8:f0::1/128"), "interface": w1.dev})
			w1.NS.IP(f.flag, "route", "replace", f.pick("192.0.2.1", "2001:db8:f0::1"), "via", w1.addr(f))
			r := x.Add("/routing/table", obj{"name": "mine"})
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "routing-table": "mine"})
			x.Commit()
			_ = r
			// From this source, by this table, to this target, every second.
			stop := pcapCount(t, w2.NS, w2.far, f.pick("icmp", "icmp6")+" and dst host "+farIP(f))
			x = b.Begin()
			c := x.Add("/routing/check", obj{"name": "tab", "target": farIP(f), "routing-table": "mine", "interval": "1s", "timeout": "500ms", "fail-threshold": 3, "recover-threshold": 2})
			x.Commit()
			time.Sleep(3500 * time.Millisecond)
			if n := stop(); n < 3 || n > 6 {
				t.Errorf("%d probes in 3.5 s at one a second, by the table the check names", n)
			}
			eventually(t, 5*time.Second, "up after two", func() bool { return b.Status("/routing/check", c)["state"] == "up" })
			// A rule is what takes it to that table, ahead of everything, and a second stops it there.
			found := 0
			tid := tableOf(b, "mine")
			for _, rule := range b.NS.rules(f) {
				if rule["protocol"] == "240" && num(rule["priority"]) < 1000 && rule["iif"] == nil {
					found++
					if rule["fwmark"] == nil || show(rule["fwmask"]) != "0xff000" {
						t.Errorf("a check's rule isn't on the routing mark: %v", rule)
					}
					if show(rule["table"]) != tid && rule["action"] != "blackhole" {
						t.Errorf("a check's rule goes somewhere else: %v", rule)
					}
				}
			}
			if found != 2 {
				t.Errorf("%d rules for the check: %v", found, b.NS.rules(f))
			}
			// Disabled stops the probes, and it stays in its last state.
			x = b.Begin()
			x.Set("/routing/check", c, obj{"disabled": true})
			x.Commit()
			stop = pcapCount(t, w2.NS, w2.far, f.pick("icmp", "icmp6")+" and dst host "+farIP(f))
			time.Sleep(2500 * time.Millisecond)
			if n := stop(); n != 0 {
				t.Errorf("%d probes from a disabled check", n)
			}
			if st := b.Status("/routing/check", c); st["state"] != "up" {
				t.Errorf("a disabled check stays in its last state: %v", st)
			}
			x = b.Begin()
			x.Del("/routing/check", c)
			x.Commit()
			// Bound to an address and an interface: read from the capture.
			src := f.pick("192.0.2.1", "2001:db8:f0::1")
			stop = pcapCount(t, w1.NS, w1.far, f.pick("icmp", "icmp6")+" and src host "+src+" and dst host "+w1.gw(f))
			wrong := pcapCount(t, w2.NS, w2.far, f.pick("icmp", "icmp6")+" and src host "+src)
			x = b.Begin()
			c2 := x.Add("/routing/check", obj{"name": "bound", "target": w1.gw(f), "source-interface": w1.dev, "source-address": src, "interval": "1s", "timeout": "500ms", "fail-threshold": 1, "recover-threshold": 1, "initial-state": "up"})
			route := x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.128/25", "2001:db8:f1::/48"), "gateway": []string{w1.gw(f)}, "check": "bound"})
			x.Commit()
			// initial-state=up: in from the very first commit, with no success yet needed.
			if !hasRoute(b.NS, f, "main", f.pick("203.0.113.128/25", "2001:db8:f1::/48"), 1000) {
				t.Errorf("initial-state=up should have the route in at once: %v", b.Status(f.route(), route))
			}
			time.Sleep(2500 * time.Millisecond)
			if n := stop(); n == 0 {
				t.Errorf("no probes from the bound source: %v", b.Status("/routing/check", c2))
			}
			if n := wrong(); n != 0 {
				t.Errorf("%d probes left by another interface", n)
			}
			// A silent target: each probe takes the timeout, and no more.
			x = b.Begin()
			x.Set("/routing/check", c2, obj{"target": f.pick("198.51.100.29", "2001:db8:101::99"), "timeout": "300ms"})
			x.Commit()
			start := time.Now()
			got := b.Action("/rest/routing/check/"+c2+"/action/probe-now", obj{})
			took := time.Since(start)
			if got["ok"] != false || got["error"] != "timeout" || took > 2*time.Second {
				t.Errorf("a silent target: %v in %v", got, took)
			}
			// A check that's never answered keeps its route out, however long it goes on.
			x = b.Begin()
			dead := x.Add("/routing/check", obj{"name": "dead", "target": f.pick("198.51.100.29", "2001:db8:101::99"), "source-interface": w1.dev, "interval": "1s", "timeout": "300ms", "fail-threshold": 1, "recover-threshold": 1})
			held := x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.0/26", "2001:db8:f2::/48"), "gateway": []string{w1.gw(f)}, "check": "dead"})
			x.Commit()
			time.Sleep(2500 * time.Millisecond)
			if hasRoute(b.NS, f, "main", f.pick("203.0.113.0/26", "2001:db8:f2::/48"), 1000) {
				t.Errorf("a route went in on a check that's never answered")
			}
			if st := b.Status(f.route(), held); st["inactive-reason"] != "check-failed" {
				t.Errorf("status: %v", st)
			}
			if st := b.Status("/routing/check", dead); st["state"] != "down" {
				t.Errorf("check status: %v", st)
			}
			// What a DNS check asks, read off the wire. tcpdump prints the question itself.
			serve(t, w1.NS, "udp", joinPort(w1.gw(f), 5353), "dns")
			lines := capture(t, w1.NS, w1.far, "udp port 5353")
			x = b.Begin()
			dns := x.Add("/routing/check", obj{"name": "d", "type": "dns", "target": w1.gw(f), "port": 5353, "source-interface": w1.dev, "dns-name": "host.example.test", "dns-type": "AAAA", "interval": "1s", "fail-threshold": 1, "recover-threshold": 1})
			x.Commit()
			eventually(t, 10*time.Second, "the dns check up", func() bool { return b.Status("/routing/check", dns)["state"] == "up" })
			time.Sleep(200 * time.Millisecond)
			text := strings.Join(lines(), "\n")
			if !strings.Contains(text, "AAAA") || !strings.Contains(text, "host.example.test") {
				t.Errorf("the question on the wire: %s", text)
			}
		})
	}
}

// TestHelperHTTPDetail is a server that only says yes to one path and one host.
func TestHelperHTTPDetail(t *testing.T) {
	spec := os.Getenv("FLINTWALL_HTTP")
	if spec == "" {
		t.Skip("a helper, run by the routing tests")
	}
	parts := strings.Split(spec, ",")
	addr, useTLS := parts[0], parts[1] == "tls"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && r.Host == "box.example.test" {
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(404)
	})
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "box.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"box.example.test"}}
		der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	}
	fmt.Println("READY")
	http.Serve(l, h)
}

func serveHTTPDetail(t *testing.T, n *NS, addr, mode string) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperHTTPDetail$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_HTTP="+addr+","+mode)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "READY") {
				ready <- true
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("the helper server didn't come up")
	}
}

// http-url-path, http-host and TLS, each seen by a server that only says yes to the right ones.
func TestCheckHTTPDetail(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Commit()
	for _, f := range both {
		addrPlain, addrTLS := joinPort(w.gw(f), 8090), joinPort(w.gw(f), 8443)
		serveHTTPDetail(t, w.NS, addrPlain, "plain")
		serveHTTPDetail(t, w.NS, addrTLS, "tls")
		base := func(name string, port int, more obj) obj {
			o := obj{"name": name + f.pick("4", "6"), "type": "http", "target": w.gw(f), "port": port, "source-interface": w.dev, "interval": "1s", "timeout": "800ms", "fail-threshold": 1, "recover-threshold": 1}
			for k, v := range more {
				o[k] = v
			}
			return o
		}
		x := b.Begin()
		ok := x.Add("/routing/check", base("ok", 8090, obj{"http-url-path": "/health", "http-host": "box.example.test"}))
		wrongPath := x.Add("/routing/check", base("wrongpath", 8090, obj{"http-url-path": "/other", "http-host": "box.example.test"}))
		wrongHost := x.Add("/routing/check", base("wronghost", 8090, obj{"http-url-path": "/health", "http-host": "other.example.test"}))
		tlsOff := x.Add("/routing/check", base("tlsoff", 8443, obj{"http-tls": true, "http-tls-verify": false, "http-url-path": "/health", "http-host": "box.example.test"}))
		tlsOn := x.Add("/routing/check", base("tlson", 8443, obj{"http-tls": true, "http-url-path": "/health", "http-host": "box.example.test"}))
		plainToTLS := x.Add("/routing/check", base("plaintotls", 8443, obj{"http-url-path": "/health", "http-host": "box.example.test"}))
		x.Commit()
		state := func(id string) string { return fmt.Sprint(b.Status("/routing/check", id)["state"]) }
		eventually(t, 15*time.Second, f.name+": the right path and host", func() bool { return state(ok) == "up" })
		eventually(t, 15*time.Second, f.name+": a self-signed certificate with verify off", func() bool { return state(tlsOff) == "up" })
		for name, id := range map[string]string{"wrong path": wrongPath, "wrong host": wrongHost, "self-signed with verify on": tlsOn, "no TLS to a TLS port": plainToTLS} {
			id := id
			eventually(t, 15*time.Second, f.name+": "+name+" stays down", func() bool { return state(id) == "down" })
		}
	}
}

// The names ip route prints for what Flintwall makes. The daemon has to write them where ip looks,
// which is overlaid per namespace by ip netns exec, so this reads them with ip itself.
func TestIPPrintsNames(t *testing.T) {
	b := newBox(t, "fw")
	over := "/etc/netns/" + b.NS.Name + "/iproute2"
	if err := os.MkdirAll(over, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll("/etc/netns/" + b.NS.Name) })
	// ip netns exec binds the overlay over this, so it has to be there. It's empty on Alpine until a
	// package puts files in it (the frr package does), so what is there now is what has to be there at
	// the end: if anything else lands in it the bind didn't happen, and every later test would see
	// these names.
	_, statErr := os.Stat("/etc/iproute2")
	if err := os.MkdirAll("/etc/iproute2", 0o755); err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		var out []string
		filepath.WalkDir("/etc/iproute2", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				data, _ := os.ReadFile(p)
				out = append(out, p+"="+string(data))
			}
			return nil
		})
		return out
	}
	before := names()
	t.Cleanup(func() {
		if left := names(); !slices.Equal(left, before) {
			t.Errorf("the overlay didn't hold: /etc/iproute2 held %v and now holds %v", before, left)
		}
		if statErr != nil {
			os.Remove("/etc/iproute2")
		}
		os.Remove("/etc/netns")
	})
	b.Args = append(b.Args, "--iproute-dir", "/etc/iproute2")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/routing/table", obj{"name": "vpnout", "terminal": "blackhole"})
	x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{w.gw4}, "routing-table": "vpnout"})
	x.Add("/routing/rule", obj{"src-address": "192.0.2.0/24", "action": "lookup-only-in-table", "table": "vpnout"})
	x.Commit()
	if got := b.NS.IP("route", "show", "table", "vpnout"); !strings.Contains(got, "proto flintwall") || !strings.Contains(got, "blackhole") {
		t.Errorf("ip doesn't know the table's name or the protocol's: %q", got)
	}
	if got := b.NS.IP("rule", "show"); !strings.Contains(got, "lookup vpnout") {
		t.Errorf("ip rule doesn't print the name: %q", got)
	}
	// A rename is what ip prints next, with the number the same.
	x = b.Begin()
	x.Set("/routing/table", "vpnout", obj{"name": "vpn2"})
	x.Commit()
	if got := b.NS.IP("route", "show", "table", "vpn2"); !strings.Contains(got, "blackhole") {
		t.Errorf("after a rename: %q", got)
	}
	if data, err := os.ReadFile(over + "/rt_tables.d/flintwall.conf"); err != nil || !strings.Contains(string(data), "vpn2") {
		t.Errorf("the file itself: %v %q", err, data)
	}
}

// The other actions, and the views' agreement with the kernel, on both families.
func TestRoutingActionsAndViews(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	table := x.Add("/routing/table", obj{"name": "blue"})
	routes := map[int]string{}
	for _, f := range both {
		routes[f.v] = x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.0/24", "2001:db8:a0::/48"), "gateway": []string{w.gw(f)}, "routing-table": "blue"})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.0/24", "2001:db8:a1::/48"), "gateway": []string{w.gw(f)}})
	}
	rule := x.Add("/routing/rule", obj{"fwmark": 0x5, "table": "blue"})
	x.Commit()
	got := b.Action("/rest/routing/table/"+table+"/action/show-routes", obj{})
	text := fmt.Sprint(got["routes"])
	if !strings.Contains(text, "192.0.2.0/24") || !strings.Contains(text, "2001:db8:a0::/48") {
		t.Errorf("show-routes: %v", got)
	}
	st := b.Status("/routing/table", table)
	if num(st["route-count-ipv4"]) != 1 || num(st["route-count-ipv6"]) != 1 || st["used"] != true || !strings.Contains(fmt.Sprint(st["referenced-by"]), "rule") {
		t.Errorf("table status: %v", st)
	}
	rs := b.Status("/routing/rule", rule)
	if rs["installed"] != "ipv4 yes, ipv6 yes" || num(rs["fwmark-value"]) != 5 || !strings.Contains(fmt.Sprint(rs["kernel-rule-list"]), "fwmark 0x5") {
		t.Errorf("rule status: %v", rs)
	}
	for _, f := range both {
		// The lookup's answer against ip's own.
		res := b.Action("/rest/routing/rule/action/lookup", obj{"destination": f.pick("192.0.2.9", "2001:db8:a0::9"), "mark": 5})
		ipSays := b.NS.routeGet(f, f.pick("192.0.2.9", "2001:db8:a0::9"), "mark", "5")
		if !strings.Contains(ipSays, w.gw(f)) || res["gateway"] != w.gw(f) || res["interface"] != w.dev {
			t.Errorf("%s lookup: %v, and ip says %q", f.name, res, ipSays)
		}
		if !strings.Contains(fmt.Sprint(res["rule"]), "fwmark 0x5") {
			t.Errorf("%s lookup names the wrong rule: %v", f.name, res)
		}
		// No mark, no route: it says so, and doesn't make up a rule's table.
		res = b.Action("/rest"+f.route()+"/action/lookup", obj{"destination": f.pick("192.0.2.9", "2001:db8:a0::9")})
		if res["result"] == "ok" {
			t.Errorf("%s lookup with no route: %v", f.name, res)
		}
		// Reapply puts back what was taken, and says it did. The next pass would too, so it's the
		// answer being checked, and the route being there straight after.
		tid := tableOf(b, "blue")
		dst := f.pick("192.0.2.0/24", "2001:db8:a0::/48")
		b.NS.IP(f.flag, "route", "del", dst, "table", tid, "metric", "1000")
		a := b.Action("/rest"+f.route()+"/"+routes[f.v]+"/action/reapply", obj{})
		if a["result"] != "ok" || !hasRoute(b.NS, f, tid, dst, 1000) {
			t.Errorf("%s reapply: %v", f.name, a)
		}
	}
	// The kernel view holds what no row asked for, with its origin.
	b.NS.IP("route", "add", "198.18.5.0/24", "via", w.gw4, "proto", "boot")
	found := map[string]string{}
	for _, f := range both { // each family's kernel view
		for _, r := range b.Rows("/rest" + f.route() + "?view=kernel") {
			found[fmt.Sprint(r["dst-address"])] = fmt.Sprint(r["origin"])
		}
	}
	for dst, origin := range map[string]string{"203.0.113.0/24": "static", "2001:db8:a1::/48": "static", "198.18.5.0/24": "external", w.addr4[:len(w.addr4)-1] + "0/28": ""} {
		if origin != "" && found[dst] != origin {
			t.Errorf("%s in the view: %q, of %v", dst, found[dst], found)
		}
	}
	connected := false
	for _, o := range found {
		connected = connected || o == "connected"
	}
	if !connected {
		t.Errorf("no connected routes in the view: %v", found)
	}
	// Built-ins are there, read-only, and a row can't take their names.
	seen := map[string]obj{}
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		seen[fmt.Sprint(r["name"])] = r
	}
	for _, n := range []string{"main", "local", "default"} {
		if seen[n]["read-only"] != true {
			t.Errorf("%s in the view: %v", n, seen[n])
		}
	}
	x = b.Begin()
	x.Add("/routing/table", obj{"name": "main"})
	if r := x.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-TABLE-BUILTIN", "error") {
		t.Errorf("a row named main: %s", r)
	}
	// The rule view is the kernel's order, with the kernel's own rules in it.
	var order []int
	var origins []string
	for _, r := range b.Rows("/rest/routing/rule?view=kernel") {
		order = append(order, num(r["preference"]))
		origins = append(origins, fmt.Sprint(r["origin"]))
	}
	for i := 1; i < len(order); i++ {
		if order[i] < order[i-1] {
			t.Errorf("not in order: %v", order)
		}
	}
	if !strings.Contains(fmt.Sprint(origins), "kernel") || !strings.Contains(fmt.Sprint(origins), "config") {
		t.Errorf("origins: %v", origins)
	}
	data, _ := json.Marshal(b.Rows("/rest/routing/rule?view=kernel"))
	_ = data
}
