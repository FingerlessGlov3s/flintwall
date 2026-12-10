//go:build linux

package nettest

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/interface/pppoe-client comment":                 "kept by the control plane",
		"/interface/l2tp-client comment":                  "kept by the control plane",
		"/interface/pppoe-client name":                    "TestPPPoESessionBothFamilies",
		"/interface/pppoe-client interface":               "TestPPPoESessionBothFamilies",
		"/interface/pppoe-client user":                    "TestPPPoEReconnectsAndSaysWhy, a wrong one refused",
		"/interface/pppoe-client password":                "TestPPPoEReconnectsAndSaysWhy, a wrong one refused and the right one let in",
		"/interface/pppoe-client disabled":                "TestPPPoESettingsReachPPPD, pppd gone and a PADT on the wire",
		"/interface/pppoe-client add-default-route":       "TestPPPoESessionBothFamilies, from ip -j route",
		"/interface/pppoe-client add-default-route6":      "TestPPPoESessionBothFamilies, from ip -j route",
		"/interface/pppoe-client default-route-distance":  "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client default-route-table":     "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client default-route-pref-src":  "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client default-route6-distance": "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client default-route6-table":    "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client default-route6-pref-src": "TestPPPoERoutesFollowTheirSettings",
		"/interface/pppoe-client accept-ra":               "TestPPPoERoutesFollowTheirSettings, from the sysctl and a SLAAC address",
		"/interface/pppoe-client accept-ra-defrtr":        "TestPPPoERoutesFollowTheirSettings, from the sysctl",
		"/interface/pppoe-client ipv6-autoconf":           "TestPPPoERoutesFollowTheirSettings, from the sysctl",
		"/interface/pppoe-client use-ipv4":                "TestPPPoEWithNoIPv4",
		"/interface/pppoe-client use-ipv6":                "TestPPPoESettingsReachPPPD",
		"/interface/pppoe-client reconnect-delay":         "TestPPPoEBacksOff, from PADIs on the wire",
		"/interface/pppoe-client reconnect-max-delay":     "TestPPPoEBacksOff and TestPPPoEReconnectsAndSaysWhy",
		"/interface/pppoe-client maxfail":                 "TestPPPoEBacksOff",
		"/interface/pppoe-client reconnect-at":            "TestPPPoEReconnectsAt",
		"/interface/pppoe-client vlan-priority":           "TestPPPoEVLANPriority, PCP read from a capture",
		"/interface/pppoe-client use-peer-dns":            "TestDNSDynamicServersFromPPP: no, yes and exclusively, read from unbound's list_forwards",
	})
	for _, f := range []string{"service-name", "ac-name", "padi-timeout", "padi-attempts", "max-mtu", "max-mru", "mrru", "mp-short-seq", "mp-endpoint",
		"keepalive-timeout", "lcp-echo-interval", "lcp-echo-failure", "lcp-restart", "lcp-max-configure", "lcp-max-failure", "lcp-max-terminate",
		"ipcp-restart", "ipcp-max-configure", "ipcp-max-failure", "ipcp-max-terminate", "ipv6cp-restart", "ipv6cp-max-configure", "ipv6cp-max-failure",
		"ipv6cp-max-terminate", "pap-restart", "pap-max-authreq", "allow", "peer-address-policy", "peer-address-policy6", "ipv6-interface-id"} {
		coveredBy(map[string]string{"/interface/pppoe-client " + f: "TestPPPoESettingsReachPPPD, from pppd's own arguments"})
	}
}

// pppdArgs reads the running pppd's arguments from /proc, the kernel's view of what it was
// given, as one space-joined string.
func pppdArgs(t testing.TB, n *NS, ifname string) (string, int) {
	t.Helper()
	pids, _ := n.Try("pgrep", "-f", "ifname "+ifname+" ")
	for _, p := range strings.Fields(pids) {
		b, err := os.ReadFile("/proc/" + p + "/cmdline")
		if err == nil && strings.Contains(string(b), "pppd") {
			var pid int
			fmt.Sscan(p, &pid)
			return " " + strings.ReplaceAll(string(b), "\x00", " ") + " ", pid
		}
	}
	return "", 0
}

// T-PPP-3 and T-APPLY-4 for pppd's settings: each one reaches pppd, read from its arguments in
// /proc, with the default's argument as the control, and the MTU, MRU and multilink status
// what was negotiated.
func TestPPPoESettingsReachPPPD(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", ServiceName: "svc-a"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	base, _ := pppdArgs(t, b.NS, "ppp0")
	for _, want := range []string{" lcp-echo-interval 5 lcp-echo-failure 2 ", " lcp-restart 1 ", " lcp-max-terminate 1 ", " mtu 1500 mru 1500 ", " +ipv6 ",
		" pppoe-padi-timeout 1 pppoe-padi-attempts 3 ", " nic-wan7", " nodefaultroute ", " refuse-pap ", " refuse-mschap ", " plugin passwordfd.so passwordfd 3 ", " noccp ", " novj "} {
		if !strings.Contains(base, want) {
			t.Errorf("the defaults' pppd has no %q: %s", want, base)
		}
	}
	for _, never := range []string{"secret1", " noip ", " noipv6 ", " refuse-chap ", " refuse-mschap-v2 ", " multilink ", " ipcp-restart ", " persist "} {
		if strings.Contains(base, never) {
			t.Errorf("the defaults' pppd has %q: %s", never, base)
		}
	}
	cases := []struct {
		set  obj
		want []string
	}{
		{obj{"service-name": "svc-a", "ac-name": "test-ac"}, []string{" pppoe-service svc-a ", " pppoe-ac test-ac "}},
		{obj{"padi-timeout": 2, "padi-attempts": 4}, []string{" pppoe-padi-timeout 2 pppoe-padi-attempts 4 "}},
		{obj{"max-mtu": 1400, "max-mru": 1400}, []string{" mtu 1400 mru 1400 "}},
		{obj{"mrru": 1600, "mp-short-seq": true, "mp-endpoint": "local:0a0b"}, []string{" multilink mrru 1600 ", " mpshortseq ", " endpoint local:0a0b "}},
		{obj{"keepalive-timeout": 30}, []string{" lcp-echo-interval 5 lcp-echo-failure 5 "}},
		{obj{"keepalive-timeout": "none"}, []string{" lcp-echo-interval 0 "}},
		{obj{"lcp-echo-interval": 2, "lcp-echo-failure": 7}, []string{" lcp-echo-interval 2 lcp-echo-failure 7 "}},
		{obj{"lcp-restart": 2, "lcp-max-configure": 11, "lcp-max-failure": 12, "lcp-max-terminate": 3}, []string{" lcp-restart 2 ", " lcp-max-configure 11 ", " lcp-max-failure 12 ", " lcp-max-terminate 3 "}},
		{obj{"ipcp-restart": 2, "ipcp-max-configure": 13, "ipcp-max-failure": 14, "ipcp-max-terminate": 4}, []string{" ipcp-restart 2 ", " ipcp-max-configure 13 ", " ipcp-max-failure 14 ", " ipcp-max-terminate 4 "}},
		{obj{"ipv6cp-restart": 2, "ipv6cp-max-configure": 15, "ipv6cp-max-failure": 16, "ipv6cp-max-terminate": 5}, []string{" ipv6cp-restart 2 ", " ipv6cp-max-configure 15 ", " ipv6cp-max-failure 16 ", " ipv6cp-max-terminate 5 "}},
		{obj{"pap-restart": 4, "pap-max-authreq": 9}, []string{" pap-restart 4 ", " pap-max-authreq 9 "}},
		{obj{"allow": []any{"pap", "chap"}}, []string{" refuse-mschap-v2 ", " refuse-mschap "}},
		{obj{"peer-address-policy": "optional", "peer-address-policy6": "optional"}, []string{" noremoteip ", " ipv6cp-noremote "}},
		{obj{"ipv6-interface-id": "persistent"}, []string{" ipv6cp-use-persistent "}},
		{obj{"ipv6-interface-id": "from-ipv4"}, []string{" ipv6cp-use-ipaddr "}},
		{obj{"ipv6-interface-id": "::a:b:c:d"}, []string{" ipv6 ::a:b:c:d, "}},
		{obj{"use-ipv6": "no", "add-default-route6": false}, []string{" noipv6 "}},
		{obj{"lcp-echo-adaptive": true}, []string{" lcp-echo-adaptive "}},
		{obj{"max-session-time": "1h", "idle-timeout": "30m", "active-filter": "icmp"}, []string{" maxconnect 3600 ", " idle 1800 ", " active-filter icmp "}},
		{obj{"use-compression": true, "vj-compression": true, "field-compression": false}, []string{" noaccomp nopcomp "}},
		{obj{"local-address": "198.51.100.15"}, []string{" 198.51.100.15: ipcp-accept-local "}},
		{obj{"host-uniq": "0A0B0C0D"}, []string{" pppoe-host-uniq 0a0b0c0d "}},
	}
	reset := obj{}
	for _, c := range cases {
		for k := range c.set {
			reset[k] = nil
		}
	}
	for _, c := range cases {
		_, before := pppdArgs(t, b.NS, "ppp0")
		x := b.Begin()
		x.Set("/interface/pppoe-client", "ppp0", c.set)
		r := x.Commit()
		var args string
		t.Logf("plan for %v: %+v", c.set, r.Plan)
		eventually(t, 20*time.Second, fmt.Sprintf("pppd started again with %v", c.set), func() bool {
			a, pid := pppdArgs(t, b.NS, "ppp0")
			args = a
			return pid != 0 && pid != before
		})
		if c.set["use-compression"] == true && (strings.Contains(args, " noccp ") || strings.Contains(args, " novj ")) {
			t.Errorf("compression on, and pppd still has noccp or novj: %s", args)
		}
		for _, w := range c.want {
			if !strings.Contains(args, w) {
				t.Errorf("%v: pppd has no %q: %s\nplan %+v", c.set, w, args, r.Plan)
			}
		}
		if _, ok := c.set["max-mtu"]; ok {
			waitConnected(t, b, "ppp0", 20*time.Second)
			st := statusOf(b, "ppp0")
			if m := b.NS.MTU("ppp0"); m != 1400 || num(st["mtu"]) != 1400 || num(st["mru"]) != 1400 {
				t.Errorf("max-mtu and max-mru 1400: the kernel's MTU %d, status mtu %v mru %v", m, st["mtu"], st["mru"])
			}
		}
		if _, ok := c.set["mrru"]; ok {
			// The test ISP doesn't do multilink, so it rejects the MRRU, and status has to say so.
			eventually(t, 20*time.Second, "multilink refused by the peer", func() bool {
				return statusOf(b, "ppp0")["multilink"] == "refused by peer"
			})
		}
		x = b.Begin()
		x.Set("/interface/pppoe-client", "ppp0", reset)
		if r := x.Commit(); r.Status != "applied" {
			t.Fatalf("resetting after %v: %s", c.set, r)
		}
		waitConnected(t, b, "ppp0", 20*time.Second)
	}
	// disabled ends the session with a PADT, and pppd is gone.
	pads := captureFrames(t, isp, "isp0", "")
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"disabled": true})
	x.Commit()
	eventually(t, 15*time.Second, "pppd gone once disabled", func() bool {
		_, pid := pppdArgs(t, b.NS, "ppp0")
		return pid == 0 && !b.NS.Has("ppp0")
	})
	padt := 0
	for _, p := range pads() {
		if _, _, et, pl, ok := vlanFrame(p.Data); ok && et == 0x8863 && len(pl) > 1 && pl[1] == 0xa7 {
			padt++
		}
	}
	if padt == 0 {
		t.Error("disabling sent no PADT")
	}
	if st := statusOf(b, "ppp0"); st["status"] != "disabled" {
		t.Errorf("status %v once disabled", st["status"])
	}
}

// T-PPP-2 and T-PPP-5: a wrong password, a lost link and a far end that stops answering, each
// with its reason in status and the history, with the right password, the link back and the far
// end back as the controls.
func TestPPPoEReconnectsAndSaysWhy(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(obj{"password": "wrong", "reconnect-max-delay": "20s"}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")

	// A refused login goes straight to the longest delay.
	var st obj
	eventually(t, 15*time.Second, "the refused login in status", func() bool {
		st = statusOf(b, "ppp0")
		return strings.HasPrefix(strOf(st["last-failure-reason"]), "authentication failed") && st["status"] == "waiting"
	})
	next, err := time.Parse(time.RFC3339, strOf(st["next-retry"]))
	if err != nil {
		t.Fatalf("next-retry %v: %v", st["next-retry"], err)
	}
	if wait := time.Until(next); wait < 15*time.Second || wait > 21*time.Second {
		t.Errorf("after a refused login the next try is in %s, not about the 20 s reconnect-max-delay", wait.Round(time.Second))
	}
	if !strings.Contains(strOf(st["last-exit-status"]), "19") {
		t.Errorf("last-exit-status %v, pppd(8) says 19 for this", st["last-exit-status"])
	}
	// The control: the right password connects, and the history counts what failed first.
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"password": "secret1"})
	x.Commit()
	waitConnected(t, b, "ppp0", 20*time.Second)
	rows := b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) != 1 || num(rows[0]["attempts-before"]) < 1 || !strings.HasPrefix(strOf(rows[0]["first-failure-reason"]), "authentication failed") {
		t.Errorf("history after the refused logins: %v", rows)
	}

	// The link goes: the session ends as link down, and it's back at once when the link is.
	b.NS.IP("link", "set", "wan0", "down")
	eventually(t, 20*time.Second, "the session's end", func() bool { return statusOf(b, "ppp0")["status"] != "connected" })
	b.NS.IP("link", "set", "wan0", "up")
	back := time.Now()
	waitConnected(t, b, "ppp0", 10*time.Second)
	if d := time.Since(back); d > 5*time.Second {
		t.Errorf("the link back to a session took %s, over 5 s", d.Round(10*time.Millisecond))
	}
	rows = b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) != 2 || rows[0]["end-reason"] != "link down" {
		t.Errorf("history after the link went: %v", rows)
	}

	// T-PPP-5: the far end stops answering, with the link up. keepalive-timeout is 15.
	k.Freeze()
	frozen := time.Now()
	eventually(t, 25*time.Second, "the dead far end noticed", func() bool { return statusOf(b, "ppp0")["status"] != "connected" })
	noticed := time.Since(frozen)
	if noticed > 18*time.Second {
		t.Errorf("a silently dead far end took %s to notice, over keepalive-timeout plus 3 s", noticed.Round(100*time.Millisecond))
	}
	k.Stop()
	k.start()
	waitConnected(t, b, "ppp0", 40*time.Second)
	total := time.Since(frozen)
	t.Logf("T-PPP-5: noticed after %s, a new session %s after the far end stopped", noticed.Round(100*time.Millisecond), total.Round(100*time.Millisecond))
	rows = b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) != 3 || !strings.HasPrefix(strOf(rows[1]["end-reason"]), "LCP echo timeout") {
		t.Errorf("history after the far end died: %v", rows)
	}
	if rows[2]["down-before"] == "" {
		t.Errorf("the new session has no down-before: %v", rows[2])
	}
}

// T-PPP-4: with no concentrator, attempts are spaced by a delay that doubles to
// reconnect-max-delay, read from the PADIs on the wire. Then the concentrator comes back and a
// session follows within the longest delay. maxfail stops it, as the control on never stopping.
func TestPPPoEBacksOff(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	b.Start()
	padis := captureFrames(t, isp, "isp0", "")
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(obj{"padi-attempts": 1, "padi-timeout": 1, "reconnect-delay": "1s", "reconnect-max-delay": "6s"}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	time.Sleep(30 * time.Second)
	var at []time.Time
	for _, p := range padis() {
		if _, _, et, pl, ok := vlanFrame(p.Data); ok && et == 0x8863 && len(pl) > 1 && pl[1] == 0x09 {
			at = append(at, p.At)
		}
	}
	if len(at) < 5 {
		t.Fatalf("%d PADIs in 30 s", len(at))
	}
	var gaps []time.Duration
	for i := 1; i < len(at); i++ {
		gaps = append(gaps, at[i].Sub(at[i-1]))
	}
	t.Logf("gaps between attempts: %v", gaps)
	// Each gap is the attempt's own second of waiting for a PADO, and the delay: 1, 2, 4, then 6.
	want := []time.Duration{2 * time.Second, 3 * time.Second, 5 * time.Second, 7 * time.Second}
	for i, g := range gaps {
		w := want[min(i, len(want)-1)]
		if g < w-700*time.Millisecond || g > w+1500*time.Millisecond {
			t.Errorf("gap %d is %s, and the backoff makes it about %s", i+1, g.Round(10*time.Millisecond), w)
		}
	}
	// It never stops: the concentrator comes back and a session follows.
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	up := time.Now()
	waitConnected(t, b, "ppp0", 15*time.Second)
	if d := time.Since(up); d > 8*time.Second {
		t.Errorf("a session took %s after the concentrator came back, over the longest delay and discovery", d.Round(10*time.Millisecond))
	}
	// maxfail stops trying: asking for a concentrator that isn't there, with maxfail 2, it fails after
	// two attempts.
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"maxfail": 2, "ac-name": "nobody-is-called-this"})
	x.Commit()
	eventually(t, 30*time.Second, "failed after maxfail", func() bool { return statusOf(b, "ppp0")["status"] == "failed" })
}

// The IPv6-only edge case: a session with no IPv4. Status, routes, traffic and the history work.
func TestPPPoEWithNoIPv4(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7", IPv4: "deny"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(obj{"use-ipv4": "no", "add-default-route": false}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	st := waitConnected(t, b, "ppp0", 20*time.Second)
	if st["ipcp-state"] != "off" || (st["local-address"] != nil && st["local-address"] != "") || st["ipv6cp-state"] != "opened" {
		t.Errorf("status of an IPv6-only session: ipcp %v local %v ipv6cp %v", st["ipcp-state"], st["local-address"], st["ipv6cp-state"])
	}
	for _, a := range b.NS.Addrs("ppp0") {
		if !strings.Contains(a, ":") {
			t.Errorf("an IPv4 address on an IPv6-only session: %s", a)
		}
	}
	if args, _ := pppdArgs(t, b.NS, "ppp0"); !strings.Contains(args, " noip ") {
		t.Errorf("pppd wasn't given noip: %s", args)
	}
	eventually(t, 10*time.Second, "the IPv6 default by the peer", func() bool {
		ok, gw := defaultVia(t, b.NS, "-6", "main", "ppp0")
		return ok && gw == "fe80::1"
	})
	if ok, _ := defaultVia(t, b.NS, "-4", "main", "ppp0"); ok {
		t.Error("an IPv4 default by a session with no IPv4")
	}
	eventually(t, 15*time.Second, "a SLAAC address", func() bool { return strings.Contains(addrsOf(b.NS, "ppp0"), "2001:db8:100:") })
	if !b.NS.Ping("fe80::1%ppp0") {
		t.Error("no IPv6 to the peer")
	}
	rows := b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) != 1 || (rows[0]["local-address"] != nil && rows[0]["local-address"] != "") || rows[0]["local-ipv6-interface-id"] == nil || rows[0]["local-ipv6-interface-id"] == "" {
		t.Errorf("history: %v", rows)
	}
	if !strings.Contains(b.Log(), "session up") {
		t.Error("the log has no session up")
	}
}

// A restart of the core leaves the session alone: the same pppd, traffic through it, and the
// new core taking it over with its history, and seeing its end.
func TestPPPoESurvivesCoreRestart(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.1/32", "dev", "lo")
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	eventually(t, 10*time.Second, "the default by ppp0", func() bool {
		ok, _ := defaultVia(t, b.NS, "-4", "main", "ppp0")
		return ok
	})
	if !b.NS.Ping("203.0.113.1") {
		t.Fatal("no traffic through the session, before anything was stopped")
	}
	_, pid := pppdArgs(t, b.NS, "ppp0")
	idx := b.NS.Index("ppp0")
	b.Kill()
	if !b.NS.Ping("203.0.113.1") {
		t.Error("no traffic through the session with the core down")
	}
	b.Start()
	st := waitConnected(t, b, "ppp0", 10*time.Second)
	if _, now := pppdArgs(t, b.NS, "ppp0"); now != pid || b.NS.Index("ppp0") != idx {
		t.Errorf("pppd %d became %d, or the interface was made again", pid, now)
	}
	if st["ac-name"] != "test-ac" || st["lcp-state"] != "opened" {
		t.Errorf("status after the take-over: %v", st)
	}
	if rows := b.Rows("/rest/interface/pppoe-client/session"); len(rows) != 1 || rows[0]["ended"] != "" {
		t.Errorf("history after the take-over: %v", rows)
	}
	// Its end is still seen: an operator's reconnect, from the action.
	b.Action("/rest/interface/pppoe-client/ppp0/action/reconnect", obj{})
	eventually(t, 20*time.Second, "a second session", func() bool {
		return len(b.Rows("/rest/interface/pppoe-client/session")) == 2 && statusOf(b, "ppp0")["status"] == "connected"
	})
	rows := b.Rows("/rest/interface/pppoe-client/session")
	if rows[0]["end-reason"] != "operator" || !strings.HasPrefix(strOf(rows[0]["exit-status"]), "") {
		t.Errorf("history after the reconnect: %v", rows)
	}
	if st := statusOf(b, "ppp0"); !strings.HasPrefix(strOf(st["last-exit-status"]), "not seen") {
		t.Errorf("the taken-over pppd's exit is %v, and it can't have been seen", st["last-exit-status"])
	}
}

// A core that takes over a session whose log has been given back keeps what was
// negotiated. The log is padded past the 1 MiB it is trimmed at, as a session some hours old has it
// (echoes under debug), until the core has given the space back; the core is then killed and
// started, and the session must read as it did: LCP, IPCP and IPv6CP opened, the default routes
// of both families still by ppp0, traffic through it. The control is the same reads before the kill.
func TestPPPoETakeoverAfterTheLogIsTrimmed(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.1/32", "dev", "lo")
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	reads := func(when string) {
		t.Helper()
		st := statusOf(b, "ppp0")
		for _, k := range []string{"lcp-state", "ipcp-state", "ipv6cp-state"} {
			if st[k] != "opened" {
				t.Errorf("%s: %s is %v, want opened (status %v)", when, k, st[k], st["status"])
			}
		}
		if st["status"] != "connected" {
			t.Errorf("%s: status %v", when, st["status"])
		}
		for _, fam := range []string{"-4", "-6"} {
			if ok, _ := defaultVia(t, b.NS, fam, "main", "ppp0"); !ok {
				t.Errorf("%s: no default route %s by ppp0", when, fam)
			}
		}
	}
	eventually(t, 10*time.Second, "both defaults by ppp0", func() bool {
		a, _ := defaultVia(t, b.NS, "-4", "main", "ppp0")
		c, _ := defaultVia(t, b.NS, "-6", "main", "ppp0")
		return a && c
	})
	reads("the control, before the log is trimmed")
	// What only pppd's log says of the session: the login method, the options both ends agreed.
	attemptOnly := []string{"auth-method", "negotiated-options", "multilink", "peer-mru"}
	was := statusOf(b, "ppp0")
	if was["auth-method"] == nil || was["auth-method"] == "" || was["negotiated-options"] == nil {
		t.Fatalf("control: the status has no negotiated options before the restart: %v", was)
	}
	_, pid := pppdArgs(t, b.NS, "ppp0")
	log := filepath.Join(b.dir, "wan", "ppp", "ppp0.log")
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	line := "Mon Jan  1 00:00:00 2001 filler filler filler filler filler filler filler filler filler filler 0123456789\n"
	for written := 0; written < 1280<<10; written += len(line) {
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	eventually(t, 15*time.Second, "the log's space to be given back", func() bool {
		blocks, _ := blocksOf(log)
		return blocks >= 0 && blocks < 256<<10
	})
	// The first megabyte, with the negotiation in it, reads back as zeroes.
	head := make([]byte, 4096)
	if rf, err := os.Open(log); err == nil {
		rf.Read(head)
		rf.Close()
	}
	if strings.Contains(string(head), "IPCP") {
		t.Fatal("the head of the log still has the negotiation: nothing was trimmed")
	}
	b.Kill()
	if !b.NS.Ping("203.0.113.1") {
		t.Error("no traffic through the session with the core down")
	}
	b.Start()
	waitConnected(t, b, "ppp0", 10*time.Second)
	time.Sleep(3 * time.Second) // passes of the engine over the dynamic layer
	if _, now := pppdArgs(t, b.NS, "ppp0"); now != pid {
		t.Errorf("pppd %d became %d", pid, now)
	}
	reads("after the take-over of a session with its log trimmed")
	now := statusOf(b, "ppp0")
	for _, k := range attemptOnly {
		if fmt.Sprint(now[k]) != fmt.Sprint(was[k]) {
			t.Errorf("%s was %v and is %v after the take-over", k, was[k], now[k])
		}
	}
	if !b.NS.Ping("203.0.113.1") {
		t.Error("no traffic through the session after the take-over")
	}
	if !strings.Contains(b.Log(), "taking over a running pppd") {
		t.Error("the core didn't take the pppd over")
	}
}

// coreProcessCost reads, for the box's daemon, the CPU it has used in clock ticks and the times it
// went to sleep and was woken (voluntary context switches), over all its threads.
func coreProcessCost(t *testing.T, b *Box) (ticks, wakes int64) {
	t.Helper()
	want := filepath.Join(b.bin, "flintwalld")
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmd, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		args := strings.Split(string(cmd), "\x00")
		if len(args) < 3 || args[1] != want && args[0] != want || !strings.Contains(string(cmd), filepath.Join(b.dir, "root")) {
			continue
		}
		st, _ := os.ReadFile("/proc/" + e.Name() + "/stat")
		f := strings.Fields(string(st[strings.LastIndex(string(st), ")")+2:]))
		u, _ := strconv.ParseInt(f[11], 10, 64)
		k, _ := strconv.ParseInt(f[12], 10, 64)
		ticks = u + k
		tasks, _ := os.ReadDir("/proc/" + e.Name() + "/task")
		for _, tk := range tasks {
			b, _ := os.ReadFile("/proc/" + e.Name() + "/task/" + tk.Name() + "/status")
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "voluntary_ctxt_switches:"); ok {
					n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
					wakes += n
				}
			}
		}
		return ticks, wakes
	}
	t.Fatal("the daemon's process wasn't found")
	return
}

// What a PPP client costs the core while its session is idle, against the same core with
// no client. The supervisor watched its pppd twenty times a second; a session that is up needs the
// log and the counters about once a second, and the hooks carry the events.
func TestPPPIdleSessionCost(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", EchoEvery: 30})
	b.Start()
	sample := func(d time.Duration) (ticks, wakes float64) {
		t0, w0 := coreProcessCost(t, b)
		time.Sleep(d)
		t1, w1 := coreProcessCost(t, b)
		return float64(t1-t0) / d.Seconds(), float64(w1-w0) / d.Seconds()
	}
	time.Sleep(3 * time.Second)
	baseT, baseW := sample(20 * time.Second)
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Commit()
	time.Sleep(3 * time.Second)
	vlanT, vlanW := sample(20 * time.Second)
	x = b.Begin()
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	time.Sleep(10 * time.Second) // well past the session coming up
	upT, upW := sample(30 * time.Second)
	st := statusOf(b, "ppp0")
	t.Logf("states: lcp %v ipcp %v ipv6cp %v", st["lcp-state"], st["ipcp-state"], st["ipv6cp-state"])
	t.Logf("no client: %.2f ticks/s (%.1f%% of a core), %.1f wakeups/s", baseT, baseT, baseW)
	t.Logf("the VLAN alone: %.2f ticks/s, %.1f wakeups/s", vlanT, vlanW)
	t.Logf("one idle session: %.2f ticks/s (%.1f%% of a core), %.1f wakeups/s", upT, upT, upW)
	t.Logf("the session costs %.2f ticks/s and %.1f wakeups/s over the VLAN alone", upT-vlanT, upW-vlanW)
	// A session that is up is looked at about once a second: measured 349 wakeups a second over the VLAN alone
	// when it was followed 20 times a second, and 93 after; the rest is not the supervisor's.
	if upW-vlanW > 150 {
		t.Errorf("an idle session costs the core %.1f wakeups a second", upW-vlanW)
	}
	if st := statusOf(b, "ppp0"); st["status"] != "connected" {
		t.Errorf("status %v", st["status"])
	}
}

// vlan-priority, read as the PCP of every PPPoE frame from the box on the trunk, discovery and
// session alike, with the frames before it, at PCP 0, as the control.
func TestPPPoEVLANPriority(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	b.Start()
	boxMAC := strings.ToLower(b.NS.LinkJSON("wan0")["address"].(string))
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0", "mtu": 1508})
	x.Add("/interface/vlan", obj{"name": "wan7", "parent": "wan0", "vlan-id": 7, "mtu": 1508, "egress-qos-map": []any{"5:5"}})
	x.Add("/interface/pppoe-client", pppoeClient(obj{"vlan-priority": 5}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	// Ended and dialled again, so discovery is in the capture too.
	cap := captureFrames(t, isp, "isp0", "")
	b.Action("/rest/interface/pppoe-client/ppp0/action/reconnect", obj{})
	waitConnected(t, b, "ppp0", 20*time.Second)
	time.Sleep(6 * time.Second)
	got := map[string][]int{}
	for _, p := range cap() {
		if len(p.Data) < 14 || fmt.Sprintf("%x", p.Data[6:12]) != strings.ReplaceAll(boxMAC, ":", "") {
			continue
		}
		if _, pcp, et, _, ok := vlanFrame(p.Data); ok && (et == 0x8863 || et == 0x8864) {
			got[fmt.Sprintf("%04x", et)] = append(got[fmt.Sprintf("%04x", et)], pcp)
		}
	}
	for _, et := range []string{"8863", "8864"} {
		if len(got[et]) == 0 {
			t.Errorf("no %s frames from the box", et)
		}
		for _, pcp := range got[et] {
			if pcp != 5 {
				t.Errorf("a %s frame at PCP %d, not 5: %v", et, pcp, got[et])
				break
			}
		}
	}
	// The control: with none, they're 0.
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"vlan-priority": "none"})
	x.Commit()
	waitConnected(t, b, "ppp0", 20*time.Second)
	cap = captureFrames(t, isp, "isp0", "")
	time.Sleep(6 * time.Second)
	zero := 0
	for _, p := range cap() {
		if _, pcp, et, _, ok := vlanFrame(p.Data); ok && et == 0x8864 && fmt.Sprintf("%x", p.Data[6:12]) == strings.ReplaceAll(boxMAC, ":", "") {
			if pcp != 0 {
				t.Errorf("with vlan-priority none, a session frame at PCP %d", pcp)
			}
			zero++
		}
	}
	if zero == 0 {
		t.Error("no session frames from the box with vlan-priority none")
	}
	// A VLAN whose map doesn't carry the priority is refused at commit.
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"vlan-priority": 3})
	if r := x.CommitRaw(); r.Status == "applied" || !strings.Contains(r.raw, "E-PPP-3") {
		t.Errorf("vlan-priority 3 with no 3:3 in the map: %s", r.raw)
	}
}

// scan lists the concentrator's offer, read against its own MAC, with nothing offered once it's
// gone as the control. test-mtu finds the full 1500 through the session.
func TestPPPoEActions(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", ServiceName: "svc-a"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	res := b.Action("/rest/interface/pppoe-client/ppp0/action/test-mtu", obj{})
	if num(res["largest"]) != 1500 || res["full-size"] != true {
		t.Errorf("test-mtu: %v", res)
	}
	// While the scan listens, another client's offer comes to the box too: a PADO from a second
	// concentrator with a Host-Uniq that isn't the scan's. It isn't an answer to the scan, so it
	// mustn't be listed, with the real concentrator's offer as the control.
	boxMAC, _ := hex.DecodeString(strings.ReplaceAll(b.NS.LinkJSON("wan7")["address"].(string), ":", ""))
	pado := append(append([]byte{}, boxMAC...), 0x02, 0, 0, 0, 0, 0x99, 0x88, 0x63, 0x11, 0x07, 0, 0, 0, 0)
	tags := []byte{0x01, 0x02, 0, 8}
	tags = append(tags, "other-ac"...)
	tags = append(tags, 0x01, 0x01, 0, 0, 0x01, 0x03, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8)
	binary.BigEndian.PutUint16(pado[18:], uint16(len(tags)))
	pado = append(pado, tags...)
	sent := make(chan struct{})
	go func() { defer close(sent); sendFrames(t, isp, "isp0.7", 25, 100*time.Millisecond, pado) }()
	res = b.Action("/rest/interface/pppoe-client/ppp0/action/scan", obj{"timeout": 2})
	<-sent
	offers, _ := res["offers"].([]any)
	ispMAC := strings.ToLower(isp.LinkJSON("isp0.7")["address"].(string))
	if len(offers) != 1 {
		t.Fatalf("scan: %v", res)
	}
	o := offers[0].(map[string]any)
	if o["ac-name"] != "test-ac" || o["mac-address"] != ispMAC || o["ppp-max-payload"] != "1500" || o["cookie"] != true || !strings.Contains(fmt.Sprint(o["service"]), "svc-a") {
		t.Errorf("the offer: %v, from a concentrator at %s", o, ispMAC)
	}
	// The scan made no session: still the one session in the history, and connected.
	if rows := b.Rows("/rest/interface/pppoe-client/session"); len(rows) != 1 || statusOf(b, "ppp0")["status"] != "connected" {
		t.Errorf("after a scan: %v", rows)
	}
	k.Stop()
	res = b.Action("/rest/interface/pppoe-client/ppp0/action/scan", obj{"timeout": 2})
	if offers, _ := res["offers"].([]any); len(offers) != 0 {
		t.Errorf("an offer with the concentrator gone: %v", res)
	}
}

// TestHelperFrames sends Ethernet frames exactly as given on an interface, from a namespace.
//
//	FLINTWALL_FRAMES=iface,count,interval,hex
func TestHelperFrames(t *testing.T) {
	spec := strings.Split(envOrSkip(t, "FLINTWALL_FRAMES"), ",")
	ifi, err := net.InterfaceByName(spec[0])
	if err != nil {
		t.Fatal(err)
	}
	count, _ := strconv.Atoi(spec[1])
	gap, _ := time.ParseDuration(spec[2])
	frame, err := hex.DecodeString(spec[3])
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	sa := &syscall.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	copy(sa.Addr[:], frame[:6])
	for i := 0; i < count; i++ {
		if err := syscall.Sendto(fd, frame, 0, sa); err != nil {
			t.Fatal("sendto: ", err)
		}
		time.Sleep(gap)
	}
	fmt.Println("SENT")
}

// sendFrames sends a frame count times, gap apart, on an interface in a namespace.
func sendFrames(t testing.TB, n *NS, iface string, count int, gap time.Duration, frame []byte) {
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperFrames$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_FRAMES=%s,%d,%s,%s", iface, count, gap, hex.EncodeToString(frame)))
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SENT") {
		t.Errorf("sending frames: %v\n%s", err, out)
	}
}

// The session's routes follow their settings: table, distance and preferred source, read from
// the kernel. accept-ra and the rest are the PPP interface's sysctls, and accept-ra off leaves no
// SLAAC address, against the default as the control.
func TestPPPoERoutesFollowTheirSettings(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.9/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:9::9/128", "interface": "lo0"})
	tbl := x.Add("/routing/table", obj{"name": "wan"})
	x.Add("/interface/pppoe-client", pppoeClient(obj{"default-route-distance": 7, "default-route-table": tbl, "default-route-pref-src": "192.0.2.9",
		"default-route6-distance": 8, "default-route6-table": tbl, "default-route6-pref-src": "2001:db8:9::9", "accept-ra": false}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	check := func(fam, src string, metric int) {
		eventually(t, 10*time.Second, "the "+fam+" default in table wan", func() bool {
			for _, r := range routesJSON(t, b.NS, fam, "all") {
				if r["dst"] == "default" && r["dev"] == "ppp0" && r["prefsrc"] == src && num(r["metric"]) == metric && r["table"] != nil && r["table"] != "main" {
					return true
				}
			}
			return false
		})
	}
	check("-4", "192.0.2.9", pppMetric(7))
	check("-6", "2001:db8:9::9", pppMetric(8))
	if ok, _ := defaultVia(t, b.NS, "-4", "main", "ppp0"); ok {
		t.Error("an IPv4 default by ppp0 in main, with its table set to wan")
	}
	if v := b.NS.Sysctl("net.ipv6.conf.ppp0.accept_ra"); v != "0" {
		t.Errorf("accept-ra=no, and accept_ra is %s", v)
	}
	time.Sleep(4 * time.Second) // RAs come every 3 s
	if strings.Contains(addrsOf(b.NS, "ppp0"), "2001:db8:100:") {
		t.Error("a SLAAC address with accept-ra=no")
	}
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"accept-ra": nil, "accept-ra-defrtr": false, "ipv6-autoconf": false})
	x.Commit()
	eventually(t, 5*time.Second, "the sysctls", func() bool {
		return b.NS.Sysctl("net.ipv6.conf.ppp0.accept_ra") == "2" && b.NS.Sysctl("net.ipv6.conf.ppp0.accept_ra_defrtr") == "0" && b.NS.Sysctl("net.ipv6.conf.ppp0.autoconf") == "0"
	})
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"accept-ra-defrtr": nil, "ipv6-autoconf": nil})
	x.Commit()
	b.Action("/rest/interface/pppoe-client/ppp0/action/reconnect", obj{})
	waitConnected(t, b, "ppp0", 20*time.Second)
	eventually(t, 15*time.Second, "a SLAAC address with accept-ra on, the control", func() bool {
		return strings.Contains(addrsOf(b.NS, "ppp0"), "2001:db8:100:")
	})
}

// reconnect-at ends the session at its time of day and dials again at once, with the history's
// end-reason scheduled. It waits for a minute to come round.
func TestPPPoEReconnectsAt(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	b.Start()
	at := time.Now().Add(65 * time.Second)
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(obj{"reconnect-at": at.Format("15:04")}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	eventually(t, 100*time.Second, "a second session at "+at.Format("15:04"), func() bool {
		return len(b.Rows("/rest/interface/pppoe-client/session")) == 2 && statusOf(b, "ppp0")["status"] == "connected"
	})
	rows := b.Rows("/rest/interface/pppoe-client/session")
	ended, _ := time.Parse(time.RFC3339, strOf(rows[0]["ended"]))
	if rows[0]["end-reason"] != "scheduled" || ended.Local().Format("15:04") != at.Format("15:04") {
		t.Errorf("history: %v", rows)
	}
}
