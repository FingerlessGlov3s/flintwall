//go:build linux

package nettest

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// watchLinks records every link and address event in a namespace, using ip monitor. Waiting
// for its first line proves it's running.
func watchLinks(t testing.TB, n *NS) (stop func() string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "monitor.txt")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", n.Name, "ip", "-o", "monitor", "link", "address", "neigh")
	cmd.Stdout = f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	return func() string {
		time.Sleep(150 * time.Millisecond)
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		data, _ := os.ReadFile(file)
		return string(data)
	}
}

// tunnelBox is a box with every tunnel type, with live traffic where a tunnel has a far end.
type tunnelBox struct {
	b     *Box
	far   *NS
	names []string
	farWG *wgFar
	wgID  string
}

func newTunnelBox(t *testing.T) *tunnelBox {
	t.Helper()
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
	far.IP("addr", "add", "2001:db8:1::2/64", "dev", "u1")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0"})
	x.Add("/interface/gre", obj{"name": "t-gre", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "key": 5})
	x.Add("/interface/gre", obj{"name": "t-gre6", "local-address": "2001:db8:1::1", "remote-address": "2001:db8:1::2", "key": 6})
	x.Add("/interface/ipip", obj{"name": "t-ipip", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"})
	x.Add("/interface/sit", obj{"name": "t-sit", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"})
	x.Add("/interface/vxlan", obj{"name": "t-vx", "vni": 900, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2"}})
	wg := x.Add("/interface/wireguard", obj{"name": "t-wg", "listen-port": 51820})
	x.Add("/ip/address", obj{"address": "192.0.2.1/30", "interface": "t-gre"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "t-wg"})
	x.Add("/ip/address", obj{"address": "192.0.2.5/30", "interface": "t-wg"})
	x.Commit()
	tb := &tunnelBox{b: b, far: far, wgID: wg, names: []string{"t-gre", "t-gre6", "t-ipip", "t-sit", "t-vx", "t-wg"}}
	tb.farWG = newFar(t, far, 51821, "192.0.2.6/30", "2001:db8:9::2/64")
	x = b.Begin()
	x.Add("/interface/wireguard/peer", obj{"interface": wg, "public-key": tb.farWG.pub, "allowed-address": []string{"192.0.2.6/32", "2001:db8:9::2/128"}, "endpoint-address": "198.51.100.2", "endpoint-port": 51821})
	x.Commit()
	tb.farWG.hub(strings.TrimSpace(b.NS.Run("wg", "show", "t-wg", "public-key")), "198.51.100.1:51820", "192.0.2.4/30,2001:db8:9::/64", 1)
	eventually(t, 10*time.Second, "the handshake", func() bool { return dumpPeers(t, b.NS, "t-wg")[tb.farWG.pub].Handshake != "0" })
	return tb
}

// tunnelsNow reads what must not change about each tunnel, from the kernel: everything ip -d
// knows except counters and queue state.
func (tb *tunnelBox) tunnelsNow(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, n := range tb.names {
		s := tb.b.NS.IP("-d", "-j", "link", "show", "dev", n)
		// Counters and bridge timers tick by themselves, and aren't config.
		s = regexp.MustCompile(`"(?:stats64|gc_timer|hello_timer|tcn_timer)":[^,}]*[,}]`).ReplaceAllString(s, "")
		out[n] = s + " addrs=" + tb.b.NS.IP("-o", "addr", "show", "dev", n)
	}
	out["wg-peers"] = strings.Join(wgPeerLines(tb.b.NS, "t-wg"), "|")
	return out
}

// wgPeerLines is every peer's key, endpoint, allowed list, keepalive and handshake time.
func wgPeerLines(n *NS, dev string) []string {
	var out []string
	for pub, p := range dumpPeers(n.t, n, dev) {
		out = append(out, pub+" "+p.Endpoint+" "+p.Allowed+" "+p.Keepalive+" "+p.Handshake)
	}
	return out
}

// R-01: an unrelated commit changes nothing on any tunnel. Watched by ip monitor and by reading
// each tunnel from the kernel, and not only by looking at the plan. The positive control is a
// commit that does touch a tunnel, seen by the same watcher.
func TestUnrelatedCommitChangesNothingOnAnyTunnel(t *testing.T) {
	tb := newTunnelBox(t)
	b := tb.b
	before := tb.tunnelsNow(t)
	stop := watchLinks(t, b.NS)
	// The commit is about other things altogether: a new loopback, its address, the name of
	// the box and a global setting.
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "other0"})
	x.Add("/ip/address", obj{"address": "203.0.113.1/32", "interface": "other0"})
	x.Set("/system/identity", "", obj{"name": "elsewhere"})
	x.Set("/ip/settings", "", obj{"tcp-syncookies": "force"})
	rep := x.Commit()
	if rep.Touches("wireguard") {
		t.Errorf("the plan touches wireguard: %+v", rep.Plan)
	}
	for _, p := range rep.Plan {
		for _, n := range tb.names {
			if strings.Contains(p.Object, n) {
				t.Errorf("the plan touches %s: %+v", n, p)
			}
		}
	}
	events := stop()
	for _, n := range tb.names {
		if strings.Contains(events, " "+n+":") || strings.Contains(events, " "+n+" ") {
			t.Errorf("the kernel saw a change on %s:\n%s", n, events)
		}
	}
	if !strings.Contains(events, "other0") {
		t.Errorf("the watcher saw nothing at all, so it proves nothing:\n%s", events)
	}
	after := tb.tunnelsNow(t)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed:\nbefore: %s\nafter:  %s", k, v, after[k])
		}
	}
	if !b.NS.Ping("192.0.2.6") {
		t.Error("the tunnel doesn't work after the commit")
	}
	// Positive control: a change to a tunnel does show in the same watcher.
	stop = watchLinks(t, b.NS)
	commitOf(b, func(x *Tx) { x.Set("/interface/gre", "t-gre", obj{"mtu": 1300}) })
	if events := stop(); !strings.Contains(events, "t-gre") {
		t.Errorf("positive control: the watcher missed a real change:\n%s", events)
	}
}

// T-APPLY-1: for each object type, an unrelated commit: no ifindex moves, WireGuard's handshake
// and roamed endpoint stay, and conntrack entries survive.
func TestUnrelatedCommitsLeaveTrafficAlone(t *testing.T) {
	tb := newTunnelBox(t)
	b := tb.b
	// Traffic the kernel tracks: a rule that uses conntrack, and a real flow, on both families.
	b.NS.Run("nft", "add", "table", "inet", "trk")
	b.NS.Run("nft", "add chain inet trk out { type filter hook output priority 0; }")
	b.NS.Run("nft", "add rule inet trk out ct state new counter")
	flows := func() (v4, v6 int) {
		out, _ := b.NS.Try("conntrack", "-L", "-p", "icmp")
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "src=") {
				v4++
			}
		}
		out, _ = b.NS.Try("conntrack", "-L", "-f", "ipv6", "-p", "icmpv6")
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "src=") {
				v6++
			}
		}
		return
	}
	pingers := []*exec.Cmd{
		exec.Command("ip", "netns", "exec", b.NS.Name, "ping", "-i", "0.2", "192.0.2.6"),
		exec.Command("ip", "netns", "exec", b.NS.Name, "ping", "-6", "-i", "0.2", "2001:db8:9::2"),
	}
	for _, p := range pingers {
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Process.Kill(); p.Wait() })
	}
	eventually(t, 5*time.Second, "tracked flows on both families", func() bool { v4, v6 := flows(); return v4 > 0 && v6 > 0 })

	ifindex := map[string]int{}
	for _, n := range tb.names {
		ifindex[n] = b.NS.Index(n)
	}
	peerBefore := dumpPeers(t, b.NS, "t-wg")[tb.farWG.pub]

	// One unrelated row of each kind this box can make, added then removed. Each of these
	// commits has to leave everything above alone.
	peerNS := newNS(t, "extra")
	veth(t, b.NS, "e1", peerNS, "x1")
	veth(t, b.NS, "e2", peerNS, "x2")
	veth(t, b.NS, "e3", peerNS, "x3")
	type step struct {
		name string
		path string
		row  obj
	}
	steps := []step{
		{"loopback", "/interface/loopback", obj{"name": "x-lo"}},
		{"vlan", "/interface/vlan", obj{"name": "x-vl", "vlan-id": 5, "parent": "e1"}},
		{"bridge", "/interface/bridge", obj{"name": "x-br"}},
		{"bond", "/interface/bond", obj{"name": "x-bd", "mode": "active-backup", "slaves": []string{"e2"}}},
		{"gre", "/interface/gre", obj{"name": "x-gre", "local-address": "198.51.100.1", "remote-address": "198.51.100.77"}},
		{"ipip", "/interface/ipip", obj{"name": "x-ip", "local-address": "198.51.100.1", "remote-address": "198.51.100.77"}},
		{"sit", "/interface/sit", obj{"name": "x-st", "local-address": "198.51.100.1", "remote-address": "198.51.100.77"}},
		{"vxlan", "/interface/vxlan", obj{"name": "x-vx", "vni": 901, "local-address": "198.51.100.1"}},
		{"wireguard", "/interface/wireguard", obj{"name": "x-wg"}},
		{"address", "/ip/address", obj{"address": "203.0.113.9/32", "interface": "e3"}},
		{"address-v6", "/ipv6/address", obj{"address": "2001:db8:ee::9/128", "interface": "e3"}},
		{"neighbor", "/ip/neighbor", obj{"address": "192.0.2.77", "interface": "e3", "mac-address": "02:00:00:00:00:77"}},
		{"settings", "/ip/settings/interface", obj{"interface": "e3", "proxy-arp": true}},
	}
	check := func(when string) {
		t.Helper()
		for _, n := range tb.names {
			if got := b.NS.Index(n); got != ifindex[n] {
				t.Errorf("%s: %s's ifindex moved from %d to %d", when, n, ifindex[n], got)
			}
		}
		p := dumpPeers(t, b.NS, "t-wg")[tb.farWG.pub]
		if p.Endpoint != peerBefore.Endpoint {
			t.Errorf("%s: the endpoint moved from %s to %s", when, peerBefore.Endpoint, p.Endpoint)
		}
		// A handshake renews by itself at two minutes, so only a sooner one would be ours.
		if p.Handshake != peerBefore.Handshake {
			hs, _ := strconv.ParseInt(p.Handshake, 10, 64)
			was, _ := strconv.ParseInt(peerBefore.Handshake, 10, 64)
			if hs-was < 100 {
				t.Errorf("%s: the handshake moved after only %d seconds", when, hs-was)
			}
			peerBefore = p
		}
		v4, v6 := flows()
		if v4 == 0 || v6 == 0 {
			t.Errorf("%s: tracked flows are gone: %d IPv4, %d IPv6", when, v4, v6)
		}
	}
	// The VLAN step's parent needs an interface row, so it gets one first, as a commit that has to
	// leave everything alone too.
	{
		x := b.Begin()
		x.Add("/interface/ethernet", obj{"default-name": "e1"})
		x.Commit()
		check("adding the ethernet row of e1")
	}
	for _, s := range steps {
		x := b.Begin()
		id := x.Add(s.path, s.row)
		x.Commit()
		check("adding " + s.name)
		x = b.Begin()
		x.Del(s.path, id)
		x.Commit()
		check("removing " + s.name)
	}
	if !t.Failed() {
		t.Logf("T-APPLY-1: %d object types added and removed, with every tunnel, flow and session unchanged", len(steps))
	}
	// BGP and PPP sessions are in the same requirement, and arrive with M7 and M11.
}

// T-APPLY-2's half that M3 has: a failure after apply is caught by verify, and reverts. A route
// of every type on every interface type waits for routes, at M4. Each injection runs in the
// real engine, on the real kernel, between apply and verify.
func TestVerifyCatchesWhatApplyLeftWrong(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_VERIFY_INNER") == "" {
		ns := newNS(t, "verify")
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestVerifyCatchesWhatApplyLeftWrong$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_VERIFY_INNER=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	key := store.KeyFile{Path: filepath.Join(dir, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(dir, "secrets"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	set, err := netdev.New(netdev.Options{Root: dir, Secrets: secrets, IprouteDir: filepath.Join(dir, "iproute2")})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := recon.NewGraph(set.Subsystems...)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var inject atomic.Pointer[func()]
	e, err := commit.Open(commit.Options{Root: dir, Registry: reg, KeySource: key, Secrets: secrets, Graph: graph,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Probe: func(point string) {
			if strings.HasSuffix(point, "verify:before") {
				if f := inject.Swap(nil); f != nil {
					(*f)()
				}
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	admin := commit.Actor{User: "test", Via: "api", Perms: commit.AllPerms()}
	sh := func(args ...string) {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	apply := func(f func(id string) error, hit func()) *commit.Report {
		t.Helper()
		c, err := e.NewCandidate(admin)
		if err != nil {
			t.Fatal(err)
		}
		if err := f(c.ID); err != nil {
			t.Fatal(err)
		}
		if hit != nil {
			inject.Store(&hit)
		}
		rep, err := e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t"})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Status == commit.StatusNeedsAck {
			var acks []string
			for _, p := range rep.Problems {
				acks = append(acks, p.Code)
			}
			if rep, err = e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t", Acknowledge: acks}); err != nil {
				t.Fatal(err)
			}
		}
		return rep
	}
	// The first commit makes what the injections go after. It has a positive control built in:
	// with no injection, verify passes on all of this.
	_, pub := genKey(t)
	var wg string
	rep := apply(func(c string) error {
		var err error
		if _, _, err = e.Add(admin, c, "/interface/loopback", map[string]any{"name": "t-lo"}, commit.Placement{}); err != nil {
			return err
		}
		if _, _, err = e.Add(admin, c, "/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "t-lo"}, commit.Placement{}); err != nil {
			return err
		}
		if _, _, err = e.Add(admin, c, "/ipv6/address", map[string]any{"address": "2001:db8::1/64", "interface": "t-lo"}, commit.Placement{}); err != nil {
			return err
		}
		if wg, _, err = e.Add(admin, c, "/interface/wireguard", map[string]any{"name": "t-wg", "listen-port": jsonNum(40000)}, commit.Placement{}); err != nil {
			return err
		}
		if _, _, err = e.Add(admin, c, "/interface/wireguard/peer", map[string]any{"interface": wg, "public-key": pub, "allowed-address": []any{"192.0.2.9/32"}}, commit.Placement{}); err != nil {
			return err
		}
		if _, _, err = e.Add(admin, c, "/routing/table", map[string]any{"name": "t-kill"}, commit.Placement{}); err != nil {
			return err
		}
		for _, route := range []map[string]any{
			{"dst-address": "203.0.113.0/24", "gateway": []any{"t-lo"}},
			{"dst-address": "2001:db8:1::/48", "gateway": []any{"t-lo"}},
			{"dst-address": "198.51.100.0/24", "type": "blackhole"},
		} {
			if _, _, err = e.Add(admin, c, routePath(route["dst-address"].(string)), route, commit.Placement{}); err != nil {
				return err
			}
		}
		_, _, err = e.Add(admin, c, "/routing/rule", map[string]any{"src-address": "192.0.2.128/25", "action": "lookup-only-in-table", "table": "t-kill"}, commit.Placement{})
		return err
	}, nil)
	if rep.Status != commit.StatusApplied {
		t.Fatalf("the positive control didn't apply: %+v", rep)
	}
	type inj struct {
		name   string
		change map[string]any
		hit    func()
		back   func() bool
	}
	has := func(args ...string) bool {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		return err == nil && len(out) > 0
	}
	mtuOf := func(name string) string {
		b, _ := os.ReadFile("/sys/class/net/" + name + "/mtu")
		return strings.TrimSpace(string(b))
	}
	wgAllowed := func() string {
		out, _ := exec.Command("wg", "show", "t-wg", "allowed-ips").CombinedOutput()
		return string(out)
	}
	injs := []inj{
		{"a tunnel's MTU changes back", map[string]any{"mtu": jsonNum(1300)}, func() { sh("ip", "link", "set", "t-wg", "mtu", "1400") }, func() bool { return mtuOf("t-wg") == "1420" }},
		{"a peer vanishes", map[string]any{"mtu": jsonNum(1301)}, func() { sh("wg", "set", "t-wg", "peer", pub, "remove") }, func() bool { return strings.Contains(wgAllowed(), pub) && mtuOf("t-wg") == "1420" }},
		{"a peer's allowed list changes", map[string]any{"mtu": jsonNum(1302)}, func() { sh("wg", "set", "t-wg", "peer", pub, "allowed-ips", "203.0.113.0/24") }, func() bool { return strings.Contains(wgAllowed(), "192.0.2.9/32") }},
		{"the tunnel goes down", map[string]any{"mtu": jsonNum(1303)}, func() { sh("ip", "link", "set", "t-wg", "down") }, func() bool { return has("sh", "-c", "ip link show t-wg | grep -q ',UP'  && echo up") }},
		{"an address vanishes", map[string]any{"mtu": jsonNum(1304)}, func() { sh("ip", "addr", "del", "192.0.2.1/24", "dev", "t-lo") }, func() bool { return has("sh", "-c", "ip -4 addr show t-lo | grep 192.0.2.1") }},
		{"an IPv6 address vanishes", map[string]any{"mtu": jsonNum(1305)}, func() { sh("ip", "addr", "del", "2001:db8::1/64", "dev", "t-lo") }, func() bool { return has("sh", "-c", "ip -6 addr show t-lo | grep 2001:db8::1") }},
		{"the tunnel vanishes", map[string]any{"mtu": jsonNum(1306)}, func() { sh("ip", "link", "del", "t-wg") }, func() bool { return strings.Contains(wgAllowed(), pub) && mtuOf("t-wg") == "1420" }},
		{"a route vanishes", map[string]any{"mtu": jsonNum(1307)}, func() { sh("ip", "route", "del", "203.0.113.0/24", "metric", "1000") }, func() bool { return has("ip", "route", "show", "203.0.113.0/24") }},
		{"an IPv6 route vanishes", map[string]any{"mtu": jsonNum(1308)}, func() { sh("ip", "-6", "route", "del", "2001:db8:1::/48", "metric", "1000") }, func() bool { return has("ip", "-6", "route", "show", "2001:db8:1::/48") }},
		{"a route changes", map[string]any{"mtu": jsonNum(1309)}, func() { sh("ip", "route", "replace", "203.0.113.0/24", "dev", "t-wg", "metric", "1000") }, func() bool {
			out, _ := exec.Command("ip", "route", "show", "203.0.113.0/24").CombinedOutput()
			return strings.Contains(string(out), "t-lo")
		}},
		{"a blackhole becomes something else", map[string]any{"mtu": jsonNum(1310)}, func() { sh("ip", "route", "replace", "unreachable", "198.51.100.0/24", "metric", "1000") }, func() bool {
			out, _ := exec.Command("ip", "route", "show", "198.51.100.0/24").CombinedOutput()
			return strings.Contains(string(out), "blackhole")
		}},
		{"a terminal vanishes", map[string]any{"mtu": jsonNum(1311)}, func() {
			out, _ := exec.Command("ip", "-4", "-j", "route", "show", "table", "all", "type", "blackhole").CombinedOutput()
			var rows []map[string]any
			json.Unmarshal(out, &rows)
			for _, r := range rows {
				if num(r["metric"]) == 4294967295 {
					sh("ip", "-4", "route", "del", "blackhole", "default", "table", fmt.Sprint(r["table"]), "metric", "4294967295")
				}
			}
		}, func() bool { return has("sh", "-c", "ip -4 route show table all | grep 4294967295") }},
		{"an IPv6 terminal vanishes", map[string]any{"mtu": jsonNum(1313)}, func() {
			out, _ := exec.Command("ip", "-6", "-j", "route", "show", "table", "all", "type", "blackhole").CombinedOutput()
			var rows []map[string]any
			json.Unmarshal(out, &rows)
			for _, r := range rows {
				if num(r["metric"]) == 4294967295 {
					sh("ip", "-6", "route", "del", "blackhole", "default", "table", fmt.Sprint(r["table"]), "metric", "4294967295")
				}
			}
		}, func() bool { return has("sh", "-c", "ip -6 route show table all | grep 4294967295") }},
		{"a rule vanishes", map[string]any{"mtu": jsonNum(1312)}, func() { sh("ip", "rule", "del", "from", "192.0.2.128/25") }, func() bool { return has("sh", "-c", "ip rule show | grep 192.0.2.128") }},
	}
	for _, in := range injs {
		rep := apply(func(c string) error {
			_, _, err := e.Set(admin, c, "/interface/wireguard", "t-wg", in.change, false)
			return err
		}, in.hit)
		if rep.Status != commit.StatusReverted {
			t.Errorf("%s: the commit ended %s", in.name, rep.Status)
			continue
		}
		if !in.back() {
			t.Errorf("%s: it was reverted, and the kernel isn't back as it was", in.name)
		}
		t.Logf("%s: caught at %s: %s", in.name, rep.Failed.Step, rep.Failed.Error)
	}
	// And a commit with nothing injected still goes through, so nothing above was luck.
	rep = apply(func(c string) error {
		_, _, err := e.Set(admin, c, "/interface/wireguard", "t-wg", map[string]any{"mtu": jsonNum(1320)}, false)
		return err
	}, nil)
	if rep.Status != commit.StatusApplied || mtuOf("t-wg") != "1320" {
		t.Errorf("positive control at the end: %s, mtu %s", rep.Status, mtuOf("t-wg"))
	}
}

// T-APPLY-3: what a commit doesn't own survives it. Counters keep counting, a baseline holds,
// and something added by hand stays. Dynamic list entries wait for the firewall, at M5, and
// managed fields on real objects for addons, at M9: M2's tests cover both on the fake kernel.
func TestCommitLeavesCountersAndForeignStateAlone(t *testing.T) {
	tb := newTunnelBox(t)
	b := tb.b
	if !b.NS.Ping("192.0.2.6") {
		t.Fatal("no traffic to count")
	}
	rx := func() int {
		s, _ := b.NS.Try("cat", "/sys/class/net/t-wg/statistics/rx_bytes")
		n, _ := strconv.Atoi(strings.TrimSpace(s))
		return n
	}
	before := rx()
	// Foreign things, from a shell.
	b.NS.IP("addr", "add", "203.0.113.200/32", "dev", "u0")
	b.NS.IP("link", "add", "shell0", "type", "dummy")
	b.NS.IP("neigh", "add", "198.51.100.200", "lladdr", "02:00:00:00:00:c8", "dev", "u0", "nud", "permanent")
	_, foreignPeer := genKey(t)
	b.NS.Run("wg", "set", "t-wg", "peer", foreignPeer, "allowed-ips", "203.0.113.201/32")
	// A baseline, from reset-counters.
	b.Action("/rest/interface/t-wg/action/reset-counters", obj{})
	commitOf(b, func(x *Tx) {
		x.Add("/interface/loopback", obj{"name": "other0"})
		x.Set("/system/identity", "", obj{"name": "elsewhere"})
	})
	if now := rx(); now < before {
		t.Errorf("t-wg's rx counter fell from %d to %d", before, now)
	}
	if !strings.Contains(b.NS.IP("addr", "show", "dev", "u0"), "203.0.113.200") {
		t.Error("an address from a shell was removed")
	}
	if !b.NS.Has("shell0") {
		t.Error("an interface from a shell was removed")
	}
	if !strings.Contains(b.NS.IP("neigh", "show", "dev", "u0", "nud", "all"), "198.51.100.200") {
		t.Error("a neighbour from a shell was removed")
	}
	if _, there := dumpPeers(t, b.NS, "t-wg")[foreignPeer]; !there {
		t.Error("a WireGuard peer from a shell was removed")
	}
	// All of it shows in /system/drift, and none of it was touched: shown, and left alone.
	drift := fmt.Sprint(b.Rows("/rest/system/drift"))
	for _, want := range []string{"shell0", "203.0.113.200", foreignPeer[:8]} {
		if !strings.Contains(drift, want) {
			t.Errorf("/system/drift doesn't show %s:\n%s", want, drift)
		}
	}
	for _, r := range b.Rows("/rest/system/drift") {
		if strings.Contains(fmt.Sprint(r["object"]), "shell0") && r["owner"] != "external" {
			t.Errorf("shell0's owner is %v", r["owner"])
		}
	}
}

func jsonNum(n int) any { return json.Number(strconv.Itoa(n)) }

// D-73: an interface's MTU drops under 1280. The kernel removes its IPv6 addresses with no error,
// and raising the MTU doesn't bring them back. So the watcher raises an alert, and the
// reconciler restores them when the MTU recovers, with no commit. The trigger here is what
// causes it in real life: an MTU nobody committed, as a PPP session negotiates one, and
// what follows from a port's MTU on an auto bridge.
func TestIPv6AddressesComeBackAfterAnMTUDip(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	peer.IP("addr", "add", "2001:db8:5::2/64", "dev", "q0")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "q0")
	b.Start()
	x := b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "p0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "p0"})
	a6 := x.Add("/ipv6/address", obj{"address": "2001:db8:6::1/64", "interface": "p0"})
	x.Add("/ipv6/settings/interface", obj{"interface": "p0", "accept-ra": "2", "proxy-ndp": true})
	x.Commit()
	if !b.NS.Ping("2001:db8:5::2") {
		t.Fatal("no IPv6 before anything happened")
	}
	if contains(b.alarms(), "ipv6-mtu:p0") {
		t.Fatal("an alarm before anything happened")
	}

	// The drop. p0 has no row in /interface, so nothing here owns its MTU, as with a PPP
	// session's negotiated one.
	b.NS.IP("link", "set", "p0", "mtu", "1200")
	eventually(t, 10*time.Second, "the kernel to remove IPv6", func() bool {
		return !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1")
	})
	// The kernel really does this silently: IPv4 is still there.
	if !strings.Contains(b.NS.IP("-4", "addr", "show", "dev", "p0"), "192.0.2.1") {
		t.Fatal("IPv4 went too, so this isn't the case being tested")
	}
	eventually(t, 10*time.Second, "the alert", func() bool { return contains(b.alarms(), "ipv6-mtu:p0") })
	if !strings.Contains(b.Log(), "ipv6-mtu:p0") {
		t.Errorf("the alert wasn't logged:\n%s", b.Log())
	}
	st := b.Status("/ipv6/address", a6)
	if st["present"] != false || st["missing-reason"] != "mtu-below-1280" {
		t.Errorf("status: %v", st)
	}
	// The reconciler doesn't fight the kernel, or keep trying, while it's low.
	drift := fmt.Sprint(b.Rows("/rest/system/drift"))
	if !strings.Contains(drift, "mtu-below-1280") {
		t.Errorf("/system/drift doesn't say why: %s", drift)
	}

	// Raising the MTU, with no commit. The kernel doesn't bring them back, as the positive
	// control a moment later shows, so it's the reconciler that does.
	revBefore := b.revisions()
	raised := time.Now()
	b.NS.IP("link", "set", "p0", "mtu", "1500")
	eventually(t, 10*time.Second, "the addresses back", func() bool {
		s := b.NS.IP("-6", "addr", "show", "dev", "p0")
		return strings.Contains(s, "2001:db8:5::1/64") && strings.Contains(s, "2001:db8:6::1/64")
	})
	t.Logf("IPv6 restored %s after the MTU recovered", time.Since(raised).Round(10*time.Millisecond))
	eventually(t, 10*time.Second, "IPv6 traffic again", func() bool { return b.NS.Ping("2001:db8:5::2") })
	eventually(t, 5*time.Second, "the alert to clear", func() bool { return !contains(b.alarms(), "ipv6-mtu:p0") })
	if got := b.revisions(); got != revBefore {
		t.Errorf("that took a commit: %d revisions to %d", revBefore, got)
	}
	if st := b.Status("/ipv6/address", a6); st["present"] != true {
		t.Errorf("status after: %v", st)
	}
	// The per-interface settings went with the kernel's IPv6 state, and are back too.
	eventually(t, 5*time.Second, "settings back", func() bool {
		return b.NS.Sysctl("net.ipv6.conf.p0.accept_ra") == "2" && b.NS.Sysctl("net.ipv6.conf.p0.proxy_ndp") == "1"
	})

	// Exactly at 1280 is fine, and 1279 isn't: the boundary, with the kernel as judge.
	b.NS.IP("link", "set", "p0", "mtu", "1280")
	time.Sleep(500 * time.Millisecond)
	if !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1") {
		t.Error("IPv6 went at exactly 1280")
	}
	if contains(b.alarms(), "ipv6-mtu:p0") {
		t.Error("an alert at exactly 1280")
	}
	b.NS.IP("link", "set", "p0", "mtu", "1279")
	eventually(t, 10*time.Second, "the alert at 1279", func() bool { return contains(b.alarms(), "ipv6-mtu:p0") })
	b.NS.IP("link", "set", "p0", "mtu", "1500")
	eventually(t, 10*time.Second, "back again", func() bool { return strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1") })

	// The positive control: with no daemon, nothing brings them back. This is the kernel
	// behaviour the rest of the test is about, and it would pass for a wrong reason otherwise.
	b.Stop()
	b.NS.IP("link", "set", "p0", "mtu", "1200")
	b.NS.IP("link", "set", "p0", "mtu", "1500")
	time.Sleep(1500 * time.Millisecond)
	if strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1") {
		t.Error("the kernel brought them back by itself, so D-73 has no job to do")
	}
	// And a daemon starting up restores them, for the same reason.
	b.Start()
	eventually(t, 10*time.Second, "restored at start", func() bool { return strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1") })
}

// The same dip, caused by Flintwall's own config: a commit warns, the addresses go, and a
// commit brings them back. Also a bridge on auto, which follows its port.
func TestIPv6MTUDipFromConfig(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	lo := x.Add("/interface/loopback", obj{"name": "l0", "mtu": 1500})
	x.Add("/ipv6/address", obj{"address": "2001:db8:8::1/64", "interface": "l0"})
	x.Add("/interface/bridge", obj{"name": "br1"})
	x.Add("/interface/bridge/port", obj{"interface": "p0", "bridge": "br1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "br1"})
	x.Commit()

	// The commit that drops it warns first, and is held to be acknowledged.
	x = b.Begin()
	x.Set("/interface/loopback", lo, obj{"mtu": 1200})
	if r := x.CommitRaw(); r.Status != "needs-ack" {
		t.Errorf("a commit taking an interface with IPv6 under 1280: %s", r.Status)
	}
	x = b.Begin()
	x.Set("/interface/loopback", lo, obj{"mtu": 1200})
	r := x.Commit()
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	eventually(t, 10*time.Second, "the alert", func() bool { return contains(b.alarms(), "ipv6-mtu:l0") })
	if strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "l0"), "2001:db8:8::1") {
		t.Error("the address is still there under 1280")
	}
	commitOf(b, func(x *Tx) { x.Set("/interface/loopback", lo, obj{"mtu": 1500}) })
	if !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "l0"), "2001:db8:8::1") {
		t.Error("the commit that raised the MTU didn't bring the address back")
	}
	eventually(t, 5*time.Second, "the alert to clear", func() bool { return !contains(b.alarms(), "ipv6-mtu:l0") })

	// A bridge on auto follows its port, so a port's MTU can do this with no bridge config.
	b.NS.IP("link", "set", "p0", "mtu", "1200")
	eventually(t, 10*time.Second, "the bridge to follow, and the alert", func() bool {
		return b.NS.MTU("br1") == 1200 && contains(b.alarms(), "ipv6-mtu:br1")
	})
	b.NS.IP("link", "set", "p0", "mtu", "1500")
	eventually(t, 10*time.Second, "the bridge's address back", func() bool {
		return strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "br1"), "2001:db8:9::1")
	})
}

// keep-addr-on-down defaults to yes: a link going down keeps its global IPv6 addresses. The
// positive control sets it to no and sees the kernel drop them, and then the reconciler
// restores them, as spike 13 showed it must.
func TestIPv6AddressesAcrossLinkDown(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	veth(t, b.NS, "p1", peer, "q1")
	b.Start()
	x := b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "p0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:6::1/64", "interface": "p1"})
	x.Add("/ipv6/settings/interface", obj{"interface": "p1", "keep-addr-on-down": false})
	x.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.p0.keep_addr_on_down"); got != "1" {
		t.Errorf("keep_addr_on_down defaults to %s on an interface with no row", got)
	}
	if got := b.NS.Sysctl("net.ipv6.conf.default.keep_addr_on_down"); got != "1" {
		t.Errorf("conf/default holds %s, so a new interface wouldn't start with yes", got)
	}
	stopDaemon := func() { b.Stop() }
	// With no daemon to put anything back, this is the kernel's behaviour alone.
	stopDaemon()
	b.NS.IP("link", "set", "p0", "down")
	b.NS.IP("link", "set", "p1", "down")
	time.Sleep(200 * time.Millisecond)
	if !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p0"), "2001:db8:5::1") {
		t.Error("yes: the address went with the link")
	}
	if strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p1"), "2001:db8:6::1") {
		t.Error("positive control: with no, the kernel kept the address, so the check above proves nothing")
	}
	b.NS.IP("link", "set", "p0", "up")
	b.NS.IP("link", "set", "p1", "up")
	b.Start()
	eventually(t, 10*time.Second, "the address restored on p1", func() bool {
		return strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "p1"), "2001:db8:6::1")
	})
}

// Drift: something we own is changed by hand, and it's put back and logged. With no commit.
func TestDriftIsPutBackAndLogged(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	x.Add("/interface/vlan", obj{"name": "v5", "vlan-id": 5, "parent": "p0", "mtu": 1400})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "v5"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "v5"})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.9", "interface": "v5", "mac-address": "02:00:00:00:00:09"})
	x.Add("/ip/settings/interface", obj{"interface": "v5", "proxy-arp": true})
	x.Commit()
	revs := b.revisions()

	cases := []struct {
		name   string
		break_ func()
		fixed  func() bool
	}{
		{"an MTU changed by hand", func() { b.NS.IP("link", "set", "v5", "mtu", "1300") }, func() bool { return b.NS.MTU("v5") == 1400 }},
		{"an IPv4 address removed", func() { b.NS.IP("addr", "del", "192.0.2.1/24", "dev", "v5") }, func() bool { return contains(b.NS.Addrs("v5"), "192.0.2.1/24") }},
		{"an IPv6 address removed", func() { b.NS.IP("addr", "del", "2001:db8:5::1/64", "dev", "v5") }, func() bool { return contains(b.NS.Addrs("v5"), "2001:db8:5::1/64") }},
		{"an interface taken down", func() { b.NS.IP("link", "set", "v5", "down") }, func() bool {
			for _, f := range b.NS.LinkJSON("v5")["flags"].([]any) {
				if f == "UP" {
					return true
				}
			}
			return false
		}},
		{"a neighbour removed", func() { b.NS.IP("neigh", "del", "192.0.2.9", "dev", "v5") }, func() bool {
			return strings.Contains(b.NS.IP("neigh", "show", "192.0.2.9", "dev", "v5", "nud", "all"), "PERMANENT")
		}},
		{"a whole interface deleted", func() { b.NS.IP("link", "del", "v5") }, func() bool {
			return b.NS.Has("v5") && contains(b.NS.Addrs("v5"), "192.0.2.1/24") && b.NS.Sysctl("net.ipv4.conf.v5.proxy_arp") == "1"
		}},
	}
	// The interval is long enough that these are found by events, or by the short periodic
	// pass the harness doesn't set, so a change is noticed by something.
	for _, c := range cases {
		b.Action("/rest/system/drift/action/repair", obj{}) // settled, whatever came before
		c.break_()
		start := time.Now()
		eventually(t, 40*time.Second, c.name+" put back", c.fixed)
		t.Logf("%s: fixed in %s", c.name, time.Since(start).Round(10*time.Millisecond))
	}
	if !strings.Contains(b.Log(), "drift: putting it back") {
		t.Errorf("drift wasn't logged:\n%s", b.Log())
	}
	if got := b.revisions(); got != revs {
		t.Errorf("repairing drift made commits: %d to %d", revs, got)
	}
	if !b.onDisk("drift.repair") {
		t.Error("the audit log doesn't have the repairs")
	}
	// repair runs a pass when asked.
	b.NS.IP("link", "set", "v5", "mtu", "1300")
	out := b.Action("/rest/system/drift/action/repair", obj{})
	if b.NS.MTU("v5") != 1400 {
		t.Errorf("repair didn't put the MTU back: %v", out)
	}
	// A sysctl changed by hand goes back on the periodic pass, or when asked.
	b.NS.Run("sysctl", "-qw", "net.ipv4.conf.v5.proxy_arp=0")
	b.Action("/rest/system/drift/action/repair", obj{})
	if got := b.NS.Sysctl("net.ipv4.conf.v5.proxy_arp"); got != "1" {
		t.Errorf("a sysctl wasn't put back: %s", got)
	}
}

// An interface that isn't there yet: config waits, Verify says so, and the watcher finishes the
// job when it appears, with no commit. This is what PPP depends on at M7.
func TestConfigWaitsForAnInterfaceToAppear(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "late0"})
	v := x.Add("/interface/vlan", obj{"name": "v9", "vlan-id": 9, "parent": "late0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "v9"})
	a := x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "late0"})
	x.Add("/ip/settings/interface", obj{"interface": "late0", "proxy-arp": true})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.9", "interface": "late0", "mac-address": "02:00:00:00:00:09"})
	r := x.Commit()
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	st := b.Status("/ip/address", a)
	if st["present"] != false || st["missing-reason"] != "interface-missing" {
		t.Errorf("address status: %v", st)
	}
	if b.NS.Has("v9") {
		t.Fatal("a VLAN appeared with no parent")
	}
	seen := false
	for _, d := range r.Drift {
		if strings.Contains(d.Object, "v9") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("nothing said the VLAN is waiting: %s", r)
	}
	revs := b.revisions()
	// The interface appears, as a PPP session's would.
	veth(t, b.NS, "late0", peer, "q0")
	eventually(t, 10*time.Second, "everything to catch up", func() bool {
		return b.NS.Has("v9") && contains(b.NS.Addrs("v9"), "2001:db8:9::1/64") && contains(b.NS.Addrs("late0"), "192.0.2.1/24") &&
			b.NS.Sysctl("net.ipv4.conf.late0.proxy_arp") == "1" && strings.Contains(b.NS.IP("neigh", "show", "dev", "late0", "nud", "all"), "192.0.2.9")
	})
	if got := b.revisions(); got != revs {
		t.Errorf("that took a commit: %d to %d", revs, got)
	}
	// It goes, and comes back.
	b.NS.IP("link", "del", "late0")
	eventually(t, 10*time.Second, "the status to follow", func() bool {
		return b.Status("/ip/address", a)["missing-reason"] == "interface-missing"
	})
	veth(t, b.NS, "late0", peer, "q1")
	eventually(t, 10*time.Second, "everything back", func() bool {
		return b.NS.Has("v9") && contains(b.NS.Addrs("late0"), "192.0.2.1/24")
	})
	_ = v
}

// A restart with the kernel as it was: nothing is disturbed, and no ifindex moves. After a power
// cut, with the kernel empty, everything comes back.
func TestRestartAndPowerCut(t *testing.T) {
	tb := newTunnelBox(t)
	b := tb.b
	before := tb.tunnelsNow(t)
	stop := watchLinks(t, b.NS)
	b.Kill()
	b.Start()
	time.Sleep(time.Second)
	events := stop()
	for _, n := range tb.names {
		if strings.Contains(events, " "+n+":") {
			t.Errorf("a restart touched %s:\n%s", n, events)
		}
	}
	after := tb.tunnelsNow(t)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("a restart changed %s:\nbefore %s\nafter  %s", k, v, after[k])
		}
	}
	// Every interface Flintwall made goes, as after a power cut.
	b.Kill()
	for _, n := range tb.names {
		b.NS.IP("link", "del", n)
	}
	b.Start()
	for _, n := range tb.names {
		if !b.NS.Has(n) {
			t.Errorf("%s didn't come back at boot", n)
		}
	}
	if !contains(b.NS.Addrs("t-wg"), "2001:db8:9::1/64") {
		t.Errorf("t-wg's address: %v", b.NS.Addrs("t-wg"))
	}
	eventually(t, 15*time.Second, "the tunnel working again", func() bool { return b.NS.Ping("192.0.2.6") && b.NS.Ping("2001:db8:9::2") })
	// Forwarding goes on last, and the setting is what the config says.
	if got := b.NS.Sysctl("net.ipv4.ip_forward"); got != "1" {
		t.Errorf("forwarding is %s", got)
	}
}

// A paced UDP sender, as a helper process, so the rate is known and steady. It runs where it's
// told, and sends the packets per second it's told, for as long as it's told.
func TestHelperSend(t *testing.T) {
	spec := os.Getenv("FLINTWALL_SEND")
	if spec == "" {
		t.Skip("a helper, run by the rate tests")
	}
	parts := strings.Split(spec, ",")
	addr, size, pps, secs := parts[0], atoi(parts[1]), atoi(parts[2]), atoi(parts[3])
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, size)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	start := time.Now()
	sent, failed := 0, 0
	for now := range tick.C {
		if now.Sub(start) > time.Duration(secs)*time.Second {
			fmt.Fprintf(os.Stderr, "sender: %d sent, %d writes failed\n", sent, failed)
			return
		}
		want := int(now.Sub(start).Seconds() * float64(pps))
		for sent < want {
			// The far end has no listener, so it answers each packet with an ICMP error, and on a
			// connected socket the next write returns that error instead of sending. A write that
			// failed sent nothing, so it isn't counted: the rate being checked is what was sent.
			if _, err := conn.Write(payload); err != nil {
				failed++
				continue
			}
			sent++
		}
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func sendFrom(t *testing.T, n *NS, addr string, size, pps, secs int) *exec.Cmd {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperSend$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_SEND=%s,%d,%d,%d", addr, size, pps, secs))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// T-RATE-1: a known rate through each interface type. The displayed rate, packet rate and, on a
// port with a speed, utilisation agree with what was sent, within 2%, on IPv4 and IPv6.
func TestRatesMatchWhatWasSent(t *testing.T) {
	tb := newTunnelBox(t)
	b := tb.b
	far := tb.far
	// Inner addresses for each tunnel type, each with a far end, so each carries real traffic.
	type rig struct {
		name, addr string
		overhead   int // inner header bytes the interface counts
		v6         bool
	}
	far.IP("link", "add", "t-gre", "type", "gre", "local", "198.51.100.2", "remote", "198.51.100.1", "key", "5")
	far.IP("addr", "add", "192.0.2.2/30", "dev", "t-gre")
	far.IP("link", "set", "t-gre", "up")
	far.IP("link", "add", "t-ipip", "type", "ipip", "local", "198.51.100.2", "remote", "198.51.100.1")
	far.IP("addr", "add", "192.0.2.10/30", "dev", "t-ipip")
	far.IP("link", "set", "t-ipip", "up")
	far.IP("link", "add", "t-sit", "type", "sit", "local", "198.51.100.2", "remote", "198.51.100.1")
	far.IP("addr", "add", "2001:db8:a::2/64", "dev", "t-sit")
	far.IP("link", "set", "t-sit", "up")
	far.IP("link", "add", "t-vx", "type", "vxlan", "id", "900", "local", "198.51.100.2", "remote", "198.51.100.1", "dstport", "4789")
	far.IP("addr", "add", "192.0.2.14/30", "dev", "t-vx")
	far.IP("link", "set", "t-vx", "up")
	far.IP("link", "add", "fv", "link", "u1", "type", "vlan", "id", "60")
	far.IP("addr", "add", "192.0.2.18/30", "dev", "fv")
	far.IP("addr", "add", "2001:db8:60::2/64", "dev", "fv")
	far.IP("link", "set", "fv", "up")
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.9/30", "interface": "t-ipip"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a::1/64", "interface": "t-sit"})
	x.Add("/ip/address", obj{"address": "192.0.2.13/30", "interface": "t-vx"})
	x.Add("/interface/ethernet", obj{"default-name": "u0"})
	x.Add("/interface/vlan", obj{"name": "t-vl", "vlan-id": 60, "parent": "u0"})
	x.Add("/ip/address", obj{"address": "192.0.2.17/30", "interface": "t-vl"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:60::1/64", "interface": "t-vl"})
	x.Commit()
	const size, pps, secs = 1000, 2000, 8
	rigs := []rig{
		{name: "t-gre", addr: "192.0.2.2:9", overhead: 28},
		{name: "t-ipip", addr: "192.0.2.10:9", overhead: 28},
		{name: "t-sit", addr: "[2001:db8:a::2]:9", overhead: 48, v6: true},
		{name: "t-vx", addr: "192.0.2.14:9", overhead: 28}, // the VXLAN device counts the inner IP packet, not the 14-byte Ethernet header inside the tunnel (measured: 1.34% under with 42)
		{name: "t-vl", addr: "192.0.2.18:9", overhead: 28 + 14},
		{name: "t-vl", addr: "[2001:db8:60::2]:9", overhead: 48 + 14, v6: true},
		{name: "t-wg", addr: "192.0.2.6:9", overhead: 28},
		{name: "t-wg", addr: "[2001:db8:9::2]:9", overhead: 48, v6: true},
		{name: "u0", addr: "198.51.100.2:9", overhead: 28 + 14},
		{name: "u0", addr: "[2001:db8:1::2]:9", overhead: 48 + 14, v6: true},
	}
	for _, r := range rigs {
		r := r
		t.Run(r.name+"-"+map[bool]string{false: "v4", true: "v6"}[r.v6], func(t *testing.T) {
			b.t, b.NS.t = t, t
			for i := 0; i < 5 && !b.NS.Ping(strings.TrimRight(strings.TrimSuffix(strings.Trim(strings.TrimSuffix(r.addr, ":9"), "[]"), ":9"), "]")); i++ {
				time.Sleep(200 * time.Millisecond)
			}
			cmd := sendFrom(t, b.NS, r.addr, size, pps, secs)
			defer cmd.Wait()
			time.Sleep(4 * time.Second) // well into the steady part
			rows := b.Rows("/rest/interface")
			var row obj
			for _, x := range rows {
				if x["name"] == r.name {
					row = x
				}
			}
			if row == nil {
				t.Fatalf("no row for %s", r.name)
			}
			// The last few samples, as one could be cut short by a timer tick.
			hist, _ := row["rate-history"].([]any)
			if len(hist) < 3 {
				t.Fatalf("history: %v", hist)
			}
			var sum float64
			for _, h := range hist[len(hist)-3:] {
				sum += h.(map[string]any)["tx"].(float64)
			}
			got := sum / 3
			wire := size + r.overhead
			if r.name == "t-wg" {
				// WireGuard counts what it sends encrypted: padded to 16, with a 16-byte header
				// and a 16-byte tag. A first run was 4% over until this was looked into.
				wire = (wire+15)/16*16 + 32
			}
			want := float64(wire * pps * 8)
			off := (got - want) / want * 100
			t.Logf("%s: %0.f bit/s displayed, %0.f sent, %+.2f%%", r.name, got, want, off)
			if off > 2 || off < -2 {
				t.Errorf("the displayed rate is %+.2f%% off", off)
			}
			pp := row["tx-packet-rate"].(float64)
			if pp < pps*0.98 || pp > pps*1.02 {
				t.Errorf("packet rate %0.f, sent %d", pp, pps)
			}
		})
		b.t, b.NS.t = t, t
	}
}

// T-RATE-2: a counter that goes backwards, as after a reconnect, and reset-counters, give no spike.
// T-RATE-3: the small graph holds 5 minutes, and sampling stays under its budget.
func TestRateCountersAndHistory(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	veth(t, b.NS, "d0", peer, "q9")
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "p0")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "q0")
	b.NS.IP("addr", "add", "198.51.100.1/24", "dev", "d0")
	peer.IP("addr", "add", "198.51.100.2/24", "dev", "q9")
	b.Start()
	row := func(name string) obj {
		for _, r := range b.Rows("/rest/interface") {
			if r["name"] == name {
				return r
			}
		}
		t.Fatalf("no row for %s", name)
		return nil
	}
	// A lot of traffic, to make any false rate obvious, then stop.
	sendFrom(t, b.NS, "192.0.2.2:9", 1000, 5000, 4).Wait()
	st := row("p0")
	txBefore := st["tx-byte"].(float64)
	if txBefore < 1e6 {
		t.Fatalf("tx-byte %v", txBefore)
	}
	kernel := func() float64 {
		s, _ := b.NS.Try("cat", "/sys/class/net/p0/statistics/tx_bytes")
		v, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return v
	}
	if got := kernel(); got < txBefore {
		t.Errorf("status %v above the kernel's %v", txBefore, got)
	}
	// reset-counters: status starts again, the kernel's own counter doesn't change, and there's
	// no spike in the rate, which is computed from the raw counter.
	raw := kernel()
	b.Action("/rest/interface/p0/action/reset-counters", obj{})
	if got := row("p0")["tx-byte"].(float64); got > 200000 {
		t.Errorf("after reset-counters, tx-byte is %v", got)
	}
	if kernel() < raw {
		t.Errorf("reset-counters changed the kernel's counter")
	}
	time.Sleep(2500 * time.Millisecond)
	peak := func(name string) float64 {
		var max float64
		for _, h := range row(name)["rate-history"].([]any) {
			m := h.(map[string]any)
			for _, k := range []string{"rx", "tx"} {
				if v := m[k].(float64); v > max {
					max = v
				}
			}
		}
		return max
	}
	// 5000 packets a second of 1042 bytes is about 42 Mbit/s. A spike would be far beyond it.
	if got := peak("p0"); got > 60e6 {
		t.Errorf("a false peak of %0.f bit/s", got)
	}
	// A reconnect: the interface goes and comes back, with its counters starting from zero.
	sendFrom(t, b.NS, "198.51.100.2:9", 1000, 5000, 3).Wait()
	b.NS.IP("link", "del", "d0")
	time.Sleep(1500 * time.Millisecond)
	veth(t, b.NS, "d0", peer, "q9")
	time.Sleep(3 * time.Second)
	if got := peak("d0"); got > 1e6 {
		t.Errorf("a false rate of %0.f bit/s after the interface came back", got)
	}

	// The graph fills, whether or not anyone's looking, to exactly 5 minutes, and sampling's cost
	// is measured from the kernel's own account of the daemon's CPU time.
	pid := daemonPid(t, b)
	cpu := func() float64 {
		data, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(data))
		u, _ := strconv.ParseFloat(f[13], 64)
		s, _ := strconv.ParseFloat(f[14], 64)
		return (u + s) / 100
	}
	// A busier box than the reference one will be: 30 interfaces.
	for i := 0; i < 30; i++ {
		b.NS.IP("link", "add", fmt.Sprintf("load%d", i), "type", "dummy")
	}
	time.Sleep(2 * time.Second)
	start, c0 := time.Now(), cpu()
	time.Sleep(60 * time.Second)
	used := (cpu() - c0) / time.Since(start).Seconds() * 100
	t.Logf("sampling 30 interfaces, with nothing else happening: %.2f%% of a core, on this VM", used)
	if used > 2 {
		t.Errorf("sampling costs %.2f%% of a core", used)
	}
	deadline := time.Now().Add(300 * time.Second)
	for time.Now().Before(deadline) {
		if n := len(row("lo")["rate-history"].([]any)); n >= 300 {
			break
		}
		time.Sleep(5 * time.Second)
	}
	if n := len(row("lo")["rate-history"].([]any)); n != 300 {
		t.Errorf("history holds %d samples, not 300", n)
	}
}

func daemonPid(t *testing.T, b *Box) string {
	t.Helper()
	out, err := exec.Command("pgrep", "-f", "flintwalld --root "+filepath.Join(b.dir, "root")).Output()
	if err != nil {
		t.Fatalf("pgrep: %v", err)
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	last := ""
	for sc.Scan() {
		last = sc.Text()
	}
	return last
}
