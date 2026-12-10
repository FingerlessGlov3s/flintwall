package tool

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	tschema "flintwall.org/flintwall/internal/schema/tool"
)

func TestPingArgv(t *testing.T) {
	p := pingSpec{Target: netip.MustParseAddr("192.0.2.1"), Count: 3, Interval: 200 * time.Millisecond, Timeout: 2 * time.Second}
	got := strings.Join(pingArgv(p), " ")
	if got != "-O -4 -n -c 3 -i 0.2 -W 2 192.0.2.1" {
		t.Errorf("plain: %s", got)
	}
	p = pingSpec{Target: netip.MustParseAddr("2001:db8::1"), Count: 1, Interval: time.Second, Timeout: time.Second, Size: 1200, HasSize: true, DF: true, Src: "2001:db8::9",
		TTL: 5, HasTTL: true, Mark: 0x80000000, DSCP: 10, HasDSCP: true, Deadline: 7 * time.Second, Pattern: "ab", DNS: true}
	got = strings.Join(pingArgv(p), " ")
	want := "-O -6 -c 1 -i 1 -W 1 -s 1200 -M do -I 2001:db8::9 -t 5 -m 2147483648 -Q 40 -w 7 -p ab 2001:db8::1"
	if got != want {
		t.Errorf("every setting:\n got %s\nwant %s", got, want)
	}
	// An interface is -I when no address is given.
	if got := strings.Join(pingArgv(pingSpec{Target: netip.MustParseAddr("192.0.2.1"), Count: 1, Interval: time.Second, Timeout: time.Second, Iface: "wan0"}), " "); !strings.Contains(got, "-I wan0") {
		t.Errorf("interface: %s", got)
	}
}

// Ping's lines on both families: replies, a router's refusal with the MTU it names, a timeout and a duplicate.
func TestParsePing(t *testing.T) {
	out := `PING 192.0.2.2 (192.0.2.2) 56(84) bytes of data.
64 bytes from 192.0.2.2: icmp_seq=1 ttl=63 time=0.412 ms
From 198.51.100.1 icmp_seq=2 Frag needed and DF set (mtu = 1400)
no answer yet for icmp_seq=3
64 bytes from 192.0.2.2: icmp_seq=1 ttl=63 time=0.9 ms (DUP!)
From 198.51.100.1 icmp_seq=4 Destination Host Unreachable
From 2001:db8::1 icmp_seq=5 Packet too big: mtu=1280
From 2001:db8::1 icmp_seq=6 Time exceeded: Hop limit

--- 192.0.2.2 ping statistics ---
6 packets transmitted, 1 received, +2 errors, 83.3333% packet loss, time 5005ms
rtt min/avg/max/mdev = 0.412/0.412/0.412/0.000 ms
`
	lines, sum, _ := parsePing(out)
	if len(lines) != 7 {
		t.Fatalf("%d lines: %v", len(lines), lines)
	}
	check := func(i int, kv ...any) {
		t.Helper()
		for j := 0; j < len(kv); j += 2 {
			if !reflect.DeepEqual(lines[i][kv[j].(string)], kv[j+1]) {
				t.Errorf("line %d %s is %v (%T), want %v: %v", i, kv[j], lines[i][kv[j].(string)], lines[i][kv[j].(string)], kv[j+1], lines[i])
			}
		}
	}
	check(0, "seq", 1, "host", "192.0.2.2", "ttl", 63, "time", 0.412, "status", "ok", "duplicate", false)
	check(1, "error-from", "198.51.100.1", "error-type", "fragmentation-needed", "mtu", 1400, "seq", 2)
	check(2, "status", "timeout", "seq", 3)
	check(3, "duplicate", true, "status", "duplicate")
	check(4, "error-type", "host-unreachable", "error-from", "198.51.100.1")
	check(5, "error-type", "packet-too-big", "mtu", 1280, "error-from", "2001:db8::1")
	check(6, "error-type", "ttl-exceeded")
	if sum["sent"] != 6 || sum["received"] != 1 || sum["min-rtt"] != "0.412" || sum["packet-loss"] != "83.3333" {
		t.Errorf("%v", sum)
	}
}

// ICMP errors are read the same way on both families, and only the quoted probe's own ports count.
func TestParseICMPErrorAndClassify(t *testing.T) {
	v4 := append([]byte{11, 0, 0, 0, 0, 0, 0, 0}, 0x45, 0, 0, 40, 0, 0, 0, 0, 1, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 7, 0x9c, 0x40, 0x82, 0x9a, 0, 8, 0, 0)
	e, ok := parseICMPError(false, v4)
	if !ok || e.typ != 11 || len(e.transport) != 8 || e.transport[0] != 0x9c {
		t.Fatalf("%+v %v", e, ok)
	}
	hop, target := netip.MustParseAddr("192.0.2.254"), netip.MustParseAddr("198.51.100.7")
	if r := classify(false, e, hop, target); r.Status != "ok" || r.Reached || r.Final {
		t.Errorf("time exceeded: %+v", r)
	}
	port := icmpErr{typ: 3, code: 3, transport: e.transport}
	if r := classify(false, port, target, target); !r.Reached || r.Status != "reached" || r.Final {
		t.Errorf("port unreachable from the target: %+v", r)
	}
	if r := classify(false, port, hop, target); r.Reached || !r.Final {
		t.Errorf("port unreachable from a router is not the target: %+v", r)
	}
	for code, want := range map[byte]string{0: "!N", 1: "!H", 4: "!F", 13: "!X"} {
		if r := classify(false, icmpErr{typ: 3, code: code}, hop, target); r.Status != want || !r.Final {
			t.Errorf("v4 code %d: %+v", code, r)
		}
	}
	// IPv6: the quote starts with the 40-byte header.
	b := []byte{3, 0, 0, 0, 0, 0, 0, 0}
	inner := make([]byte, 40)
	inner[0] = 0x60
	b = append(append(b, inner...), 0x9c, 0x40, 0x82, 0x9a, 0, 8, 0, 0)
	e6, ok := parseICMPError(true, b)
	if !ok || e6.transport[0] != 0x9c || e6.typ != 3 {
		t.Fatalf("%+v %v", e6, ok)
	}
	h6, t6 := netip.MustParseAddr("2001:db8::fe"), netip.MustParseAddr("2001:db8:1::7")
	if r := classify(true, e6, h6, t6); r.Status != "ok" || r.Reached {
		t.Errorf("hop limit exceeded: %+v", r)
	}
	for code, want := range map[byte]string{0: "!N", 3: "!H", 1: "!X"} {
		if r := classify(true, icmpErr{typ: 1, code: code}, h6, t6); r.Status != want || !r.Final {
			t.Errorf("v6 code %d: %+v", code, r)
		}
	}
	if r := classify(true, icmpErr{typ: 1, code: 4}, t6, t6); !r.Reached {
		t.Errorf("v6 port unreachable from the target: %+v", r)
	}
	// A message that is too short, or quotes nothing known, isn't an error about a probe.
	if _, ok := parseICMPError(false, []byte{11, 0, 0, 0}); ok {
		t.Error("a short message was read")
	}
	if _, ok := parseICMPError(true, append([]byte{4, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 60)...)); ok {
		t.Error("a parameter problem was taken for a probe's answer")
	}
}

// The walk stops where it should, on a fake path of three routers and a target, on both families.
func TestTraceWalk(t *testing.T) {
	for _, tc := range []struct{ name, hop, target string }{{"v4", "192.0.2.%d", "198.51.100.9"}, {"v6", "2001:db8::%d", "2001:db8:9::9"}} {
		t.Run(tc.name, func(t *testing.T) {
			addr := func(h int) netip.Addr {
				s := strings.Replace(tc.hop, "%d", string(rune('0'+h)), 1)
				return netip.MustParseAddr(s)
			}
			target := netip.MustParseAddr(tc.target)
			// Hop 2 never answers; hop 4 is the target.
			path := func(_ context.Context, sp traceSpec, ttl, _ int) probeResult {
				switch {
				case ttl == 2:
					return probeResult{}
				case ttl < 4:
					return probeResult{Addr: addr(ttl), RTT: time.Duration(ttl) * time.Millisecond, Status: "ok"}
				}
				return probeResult{Addr: target, RTT: 4 * time.Millisecond, Status: "reached", Reached: true}
			}
			sp := traceSpec{Target: target, MaxHops: 30, FirstHop: 1, Queries: 3, Simul: 16}
			lines := traceOnce(context.Background(), sp, path)
			if len(lines) != 12 {
				t.Fatalf("%d lines, want 3 probes for each of 4 hops: %v", len(lines), lines)
			}
			if lines[3]["status"] != "timeout" || lines[3]["address"] != nil || lines[0]["address"] != addr(1).String() || lines[11]["status"] != "reached" {
				t.Errorf("%v", lines)
			}
			// A refusal from every answer at a hop ends the path there; one that answered ok doesn't.
			refuse := func(_ context.Context, _ traceSpec, ttl, _ int) probeResult {
				if ttl < 3 {
					return probeResult{Addr: addr(ttl), Status: "ok"}
				}
				return probeResult{Addr: addr(3), Status: "!H", Final: true}
			}
			lines = traceOnce(context.Background(), sp, refuse)
			if len(lines) != 9 || lines[8]["status"] != "!H" {
				t.Errorf("%d lines: %v", len(lines), lines)
			}
			// With nobody answering, it goes to max-hops.
			sp.MaxHops = 5
			if lines = traceOnce(context.Background(), sp, func(context.Context, traceSpec, int, int) probeResult { return probeResult{} }); len(lines) != 15 {
				t.Errorf("%d lines", len(lines))
			}
		})
	}
}

// The repeating mode's numbers: hop 1 loses one probe in four, and its latencies are known.
func TestTraceRepeatStats(t *testing.T) {
	target := netip.MustParseAddr("2001:db8:9::9")
	var seen [3]int
	probe := func(_ context.Context, _ traceSpec, ttl, _ int) probeResult {
		if ttl == 1 {
			seen[0]++
			if seen[0] == 3 {
				return probeResult{}
			}
			return probeResult{Addr: netip.MustParseAddr("2001:db8::1"), RTT: time.Duration(seen[0]) * 10 * time.Millisecond, Status: "ok"}
		}
		return probeResult{Addr: target, RTT: 5 * time.Millisecond, Status: "reached", Reached: true}
	}
	sp := traceSpec{Target: target, MaxHops: 30, FirstHop: 1, Queries: 1, Simul: 1}
	lines := traceRepeat(context.Background(), sp, probe, 4, time.Millisecond)
	if len(lines) != 2 {
		t.Fatalf("%v", lines)
	}
	h1 := lines[0]
	// Discovery used call 1 for hop 1. Rounds then saw calls 2, 3 (lost), 4 and 5: sent 4, got 3.
	if h1["sent"] != 4 || h1["loss"] != "25.0" || h1["best"] != 20.0 || h1["worst"] != 50.0 || h1["avg"] != 36.667 || h1["address"] != "2001:db8::1" {
		t.Errorf("%v", h1)
	}
	if lines[1]["loss"] != "0.0" || lines[1]["status"] != "reached" || lines[1]["std-dev"] != 0.0 {
		t.Errorf("%v", lines[1])
	}
}

func TestParseIperf(t *testing.T) {
	tcp := `{"start":{"test_start":{"reverse":0,"bidir":0}},"intervals":[{"sum":{"start":0,"end":1,"bits_per_second":900000000,"retransmits":2}},{"sum":{"start":1,"end":2,"bits_per_second":940000000,"retransmits":0}}],
"end":{"sum_sent":{"bits_per_second":920000000,"retransmits":2},"sum_received":{"bits_per_second":919000000},"cpu_utilization_percent":{"host_total":12.5,"remote_total":7.25}}}`
	out, err := parseIperf([]byte(tcp))
	if err != nil {
		t.Fatal(err)
	}
	if out["tx-current"] != int64(940000000) || out["rx-current"] != int64(0) || out["tx-total-average"] != int64(920000000) || out["rx-total-average"] != int64(919000000) ||
		out["retransmits"] != 2 || out["local-cpu-load"] != "12.5" || out["status"] != "done" || len(out["intervals"].([]map[string]any)) != 2 {
		t.Errorf("%v", out)
	}
	udpRev := `{"start":{"test_start":{"reverse":1,"bidir":0}},"intervals":[{"sum":{"start":0,"end":1,"bits_per_second":1000000}}],"end":{"sum":{"bits_per_second":998000,"lost_packets":3},"cpu_utilization_percent":{"host_total":1,"remote_total":2}}}`
	if out, err = parseIperf([]byte(udpRev)); err != nil || out["rx-total-average"] != int64(998000) || out["tx-total-average"] != int64(0) || out["lost-packets"] != 3 || out["rx-current"] != int64(1000000) {
		t.Errorf("%v %v", out, err)
	}
	if _, err = parseIperf([]byte(`{"error":"unable to connect to server"}`)); err == nil || !strings.Contains(err.Error(), "unable to connect") {
		t.Errorf("an error result: %v", err)
	}
}

// Run limits: the total is capped and stop reaches a run that is going.
func TestRunsAreCappedAndStopped(t *testing.T) {
	s := New(Options{MaxRuns: 2})
	_, end1, err := s.begin(context.Background(), "/tool/ping")
	if err != nil {
		t.Fatal(err)
	}
	ctx2, end2, err := s.begin(context.Background(), "/tool/traceroute")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.begin(context.Background(), "/tool/ping"); err == nil {
		t.Fatal("a third run was allowed")
	}
	if n := s.stopAll("/tool/traceroute"); n != 1 || ctx2.Err() == nil {
		t.Errorf("stop reached %d runs, and the run's context is %v", n, ctx2.Err())
	}
	end2()
	end1()
	if _, end, err := s.begin(context.Background(), "/tool/ping"); err != nil {
		t.Errorf("a run's slot wasn't given back: %v", err)
	} else {
		end()
	}
}

func TestRefusals(t *testing.T) {
	s := New(Options{})
	ctx := context.Background()
	for _, tc := range []struct {
		name, path string
		args       map[string]any
		want       string
	}{
		{"ping src and interface", "/tool/ping", map[string]any{"address": "192.0.2.1", "src-address": "192.0.2.9", "interface": "lan0"}, "src-address and interface"},
		{"ping interface and table", "/tool/ping", map[string]any{"address": "192.0.2.1", "interface": "lan0", "table": "isp"}, "interface and table"},
		{"arp with ttl", "/tool/ping", map[string]any{"address": "192.0.2.1", "arp-ping": true, "interface": "lan0", "ttl": 5}, "ttl"},
		{"arp and nd", "/tool/ping", map[string]any{"address": "192.0.2.1", "arp-ping": true, "nd-ping": true}, "pick one"},
		{"arp needs v4", "/tool/ping", map[string]any{"address": "2001:db8::1", "arp-ping": true, "interface": "lan0"}, "IPv4"},
		{"nd needs v6", "/tool/ping", map[string]any{"address": "192.0.2.1", "nd-ping": true, "interface": "lan0"}, "IPv6"},
		{"nd needs an interface", "/tool/ping", map[string]any{"address": "2001:db8::1", "nd-ping": true}, "interface"},
		{"ping family", "/tool/ping", map[string]any{"address": "192.0.2.1", "ipv6": true}, "not an IPv6"},
		{"trace port with icmp", "/tool/traceroute", map[string]any{"address": "192.0.2.1", "port": 80}, "port with protocol icmp"},
		{"trace interface and table", "/tool/traceroute", map[string]any{"address": "192.0.2.1", "interface": "lan0", "table": "isp"}, "interface and table"},
		{"trace count without repeat", "/tool/traceroute", map[string]any{"address": "192.0.2.1", "count": 4}, "for repeat"},
		{"trace size", "/tool/traceroute", map[string]any{"address": "2001:db8::1", "size": 40}, "below"},
		{"bandwidth mss on udp", "/tool/bandwidth-test", map[string]any{"address": "192.0.2.1", "protocol": "udp", "mss": 1200}, "mss"},
		{"bandwidth src and interface", "/tool/bandwidth-test", map[string]any{"address": "192.0.2.1", "src-address": "192.0.2.9", "interface": "lan0"}, "one"},
	} {
		_, err := s.Action(ctx, tc.path, "run", nil, "", tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to say %q", tc.name, err, tc.want)
		}
	}
}

// A bandwidth server opens a port in the firewall, so its run has an end even when the
// caller is watching and never stops it. The cap is the one an unwatched run has. The controls: a
// run that already ends sooner keeps its sooner end, and the cause names the cap.
func TestServerRunHasAnEnd(t *testing.T) {
	watched := recon.WithStream(context.Background(), func(map[string]any) {})
	ctx, cancel := serverContext(watched, MaxRun)
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok || time.Until(dl) > MaxRun || time.Until(dl) < MaxRun-time.Minute {
		t.Fatalf("a watched server's deadline: %v %v", dl, ok)
	}
	soon, c0 := context.WithTimeout(watched, time.Minute)
	defer c0()
	ctx2, cancel2 := serverContext(soon, MaxRun)
	defer cancel2()
	if dl2, _ := ctx2.Deadline(); time.Until(dl2) > time.Minute {
		t.Fatalf("control: a sooner end was pushed out to %v", dl2)
	}
	short, c3 := serverContext(watched, time.Millisecond)
	defer c3()
	<-short.Done()
	if cause := context.Cause(short); cause == nil || !strings.Contains(cause.Error(), "bandwidth server") {
		t.Fatalf("cause %v", cause)
	}
}

// serverConfig is a running config with two zones, a disabled one and one with no interfaces.
func serverConfig(t *testing.T) *schema.Effective { return serverConfigOnly(t, "") }

// serverConfigOnly is serverConfig with just the named zone, or all of them for "".
func serverConfigOnly(t *testing.T, only string) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, z := range []struct {
		name     string
		ifs      []any
		disabled bool
	}{{"LAN", []any{"lan0", "lan1"}, false}, {"WAN", []any{"wan0"}, false}, {"OFF", []any{"off0"}, true}, {"EMPTY", nil, false}} {
		if only != "" && z.name != only {
			continue
		}
		o := reg.Object(fwschema.ZonePath)
		rw := schema.NewRow(fmt.Sprintf("0000000000000000000000000%d", i), z.name)
		set := func(k string, v any) {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", z.name, k, err)
			}
			rw = rw.With(k, val)
		}
		set("name", z.name)
		if z.name == "WAN" {
			set("role", "wan")
		}
		if z.ifs != nil {
			set("interfaces", z.ifs)
		}
		if z.disabled {
			set("disabled", true)
		}
		b.Put(fwschema.ZonePath, rw)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

// TOOL-1 (A-520): the server's accept is limited to a zone's interfaces, or to one interface, and
// the rule says so for both families, as iifname is no family's. The control is the rule with no
// limit, which has no iifname, and so is the one that reaches every interface.
func TestServerRuleIsLimitedToAZonesInterfaces(t *testing.T) {
	e := serverConfig(t)
	open := portRule(5201, netip.Prefix{}, nil)
	if strings.Contains(open, "iifname") || !strings.Contains(open, "th dport 5201") {
		t.Fatalf("control, no limit: %s", open)
	}
	scope, err := serverScopeOf(e, map[string]any{"zone": "LAN"})
	if err != nil || scope.Zone != "LAN" || !reflect.DeepEqual(scope.Ifaces, []string{"lan0", "lan1"}) {
		t.Fatalf("zone LAN: %+v %v", scope, err)
	}
	got := portRule(5201, netip.Prefix{}, scope.Ifaces)
	if !strings.HasPrefix(got, `iifname { "lan0", "lan1" } meta l4proto { tcp, udp } th dport 5201 `) || strings.Contains(got, "saddr") {
		t.Errorf("zone rule: %s", got)
	}
	for _, src := range []string{"192.0.2.7", "2001:db8::7"} {
		p, _ := serverSource(src)
		got := portRule(5201, p, scope.Ifaces)
		want := map[bool]string{true: "ip saddr 192.0.2.7/32", false: "ip6 saddr 2001:db8::7/128"}[p.Addr().Is4()]
		if !strings.Contains(got, `iifname { "lan0", "lan1" }`) || !strings.Contains(got, want) {
			t.Errorf("zone and source %s: %s", src, got)
		}
	}
	one, err := serverScopeOf(e, map[string]any{"in-interface": "ppp0"})
	if err != nil || one.Zone != "" || !reflect.DeepEqual(one.Ifaces, []string{"ppp0"}) {
		t.Fatalf("interface: %+v %v", one, err)
	}
	if got := portRule(5201, netip.Prefix{}, one.Ifaces); !strings.HasPrefix(got, `iifname { "ppp0" } `) {
		t.Errorf("interface rule: %s", got)
	}
	// A-2062: with nothing named, only the enabled zones that are not WAN-role. The disabled zone, the
	// empty one and the WAN zone are left out; the WAN zone named on purpose is reached (the control).
	none, err := serverScopeOf(e, map[string]any{})
	if err != nil || !reflect.DeepEqual(none.Ifaces, []string{"lan0", "lan1"}) || !reflect.DeepEqual(none.Zones, []string{"LAN"}) {
		t.Errorf("default scope: %+v %v", none, err)
	}
	if got := portRule(5201, netip.Prefix{}, none.Ifaces); !strings.HasPrefix(got, `iifname { "lan0", "lan1" } meta l4proto { tcp, udp } th dport 5201 `) || strings.Contains(got, "wan0") {
		t.Errorf("default rule: %s", got)
	}
	wan, err := serverScopeOf(e, map[string]any{"zone": "WAN"})
	if err != nil || !reflect.DeepEqual(wan.Ifaces, []string{"wan0"}) || len(wan.Zones) != 0 {
		t.Errorf("zone=WAN on purpose: %+v %v", wan, err)
	}
	// A source alone leaves where as it was: every interface, who limited.
	srcOnly, err := serverScopeOf(e, map[string]any{"source": "2001:db8::7"})
	if err != nil || len(srcOnly.Ifaces) != 0 || len(srcOnly.Zones) != 0 {
		t.Errorf("source alone: %+v %v", srcOnly, err)
	}
	// Nothing to reach is refused rather than opened to nobody, and so is a config that cannot be read.
	onlyWAN := serverConfigOnly(t, "WAN")
	if _, err := serverScopeOf(onlyWAN, map[string]any{}); err == nil || !strings.Contains(err.Error(), "not a WAN zone") {
		t.Errorf("only a WAN zone: %v", err)
	}
	if sc, err := serverScopeOf(onlyWAN, map[string]any{"zone": "WAN"}); err != nil || len(sc.Ifaces) != 1 {
		t.Errorf("control, WAN named: %+v %v", sc, err)
	}
	if _, err := serverScopeOf(nil, map[string]any{}); err == nil || !strings.Contains(err.Error(), "running configuration") {
		t.Errorf("no config, nothing named: %v", err)
	}
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"unknown":   {map[string]any{"zone": "NOPE"}, "no zone NOPE"},
		"disabled":  {map[string]any{"zone": "OFF"}, "disabled"},
		"empty":     {map[string]any{"zone": "EMPTY"}, "no interfaces"},
		"both":      {map[string]any{"zone": "LAN", "in-interface": "lan0"}, "not both"},
		"no config": {nil, ""},
	} {
		if name == "no config" {
			if _, err := serverScopeOf(nil, map[string]any{"zone": "LAN"}); err == nil || !strings.Contains(err.Error(), "running configuration") {
				t.Errorf("no running config: %v", err)
			}
			continue
		}
		if _, err := serverScopeOf(e, tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.want)
		}
	}
}

// TOOL-1 (A-520): max-run is one hour unless set, a duration, or none. The default is what the cap
// was before (A-520); none has no end but stop and the caller going. Controls: an explicit duration
// is kept, and a nonsense value is refused rather than becoming the default.
func TestServerMaxRun(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want time.Duration
		none bool
	}{{nil, time.Hour, false}, {"", time.Hour, false}, {"90m", 90 * time.Minute, false}, {"2d", 48 * time.Hour, false}, {"unlimited", 0, true}} {
		d, none, err := serverMaxRun(map[string]any{"max-run": tc.in})
		if err != nil || d != tc.want || none != tc.none {
			t.Errorf("max-run %v: %v %v %v, want %v %v", tc.in, d, none, err, tc.want, tc.none)
		}
	}
	for _, bad := range []string{"soon", "0s", "-5m", "forever"} {
		if _, _, err := serverMaxRun(map[string]any{"max-run": bad}); err == nil {
			t.Errorf("max-run %q was accepted", bad)
		}
	}
}

// With max-run=none the run goes on past the old cap, on a clock the test moves; with the default it
// ends at the hour, and the cause names it. The fake clock is a context that ends only when told.
func TestServerContextNoneRunsPastTheOldCap(t *testing.T) {
	base := context.Background()
	ctx, cancel := serverRunContext(base, time.Hour, true)
	defer cancel()
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("max-run=none has a deadline")
	}
	timed, cancel2 := serverRunContext(base, time.Hour, false)
	defer cancel2()
	if dl, ok := timed.Deadline(); !ok || time.Until(dl) > time.Hour {
		t.Errorf("control: the default has no one-hour deadline: %v %v", dl, ok)
	}
}

// The notice says what is open, to whom, where and for how long. With nothing limiting it and no end,
// it says in so many words that it is every interface including the WAN, with no end time.
func TestServerNotice(t *testing.T) {
	anyone := serverNotice(5201, netip.Prefix{}, serverScope{}, time.Hour, false)
	if !strings.Contains(anyone, "is open to anyone") || !strings.Contains(anyone, "every interface") || !strings.Contains(anyone, "WAN") || !strings.Contains(anyone, "at most 1h") || strings.Contains(anyone, "no end time") {
		t.Errorf("default: %s", anyone)
	}
	// A-2062: the default says it is the zones that are not WAN zones, and not the WAN.
	def := serverNotice(5201, netip.Prefix{}, serverScope{Zones: []string{"LAN"}, Ifaces: []string{"lan0", "lan1"}}, 0, true)
	for _, w := range []string{"Port 5201", "not WAN zones (LAN: lan0, lan1)", "not on the WAN", "no end time"} {
		if !strings.Contains(def, w) {
			t.Errorf("default scope: %q missing from %s", w, def)
		}
	}
	if strings.Contains(def, "including the WAN") || strings.Contains(def, "WARNING") {
		t.Errorf("default scope claims the WAN: %s", def)
	}
	zoned := serverNotice(5201, netip.Prefix{}, serverScope{Zone: "LAN", Ifaces: []string{"lan0", "lan1"}}, 0, true)
	if strings.Contains(zoned, "WAN") || strings.Contains(zoned, "WARNING") || !strings.Contains(zoned, "zone LAN (lan0, lan1)") || !strings.Contains(zoned, "no end time") {
		t.Errorf("none with a zone: %s", zoned)
	}
	src, _ := serverSource("2001:db8::7")
	srced := serverNotice(5201, src, serverScope{}, 0, true)
	if strings.Contains(srced, "WARNING") || !strings.Contains(srced, "2001:db8::7/128") || !strings.Contains(srced, "every interface") {
		t.Errorf("none with a source only: %s", srced)
	}
	if !strings.HasPrefix(anyone, "Port 5201, TCP and UDP, is open to anyone") {
		t.Errorf("the line the lab tests wait for has changed: %s", anyone)
	}
}

// An unwatched run is capped by the generic MaxRun, except the bandwidth server, whose cap is its own
// max-run: otherwise max-run=none would still end at an hour when nobody is watching. Control: an
// unwatched ping keeps the cap.
func TestUnwatchedServerHasNoGenericCap(t *testing.T) {
	s := New(Options{MaxRuns: 4})
	ctx, end, err := s.begin(context.Background(), tschema.ServerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if _, ok := ctx.Deadline(); ok {
		t.Error("an unwatched bandwidth server got the generic cap, so max-run=none could not be longer")
	}
	pctx, pend, err := s.begin(context.Background(), tschema.PingPath)
	if err != nil {
		t.Fatal(err)
	}
	defer pend()
	if dl, ok := pctx.Deadline(); !ok || time.Until(dl) > MaxRun {
		t.Errorf("control: an unwatched ping has no cap: %v %v", dl, ok)
	}
}
