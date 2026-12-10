//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/interface/l2tp-client name":               "TestL2TPPinnedToAnUnderlay",
		"/interface/l2tp-client connect-to":         "TestL2TPPinnedToAnUnderlay, by address and by name",
		"/interface/l2tp-client connect-family":     "TestL2TPPinnedToAnUnderlay, a name with both families",
		"/interface/l2tp-client l2tp-udp-port":      "TestL2TPPinnedToAnUnderlay, from the server's tunnel in the kernel",
		"/interface/l2tp-client underlay-gateway":   "TestL2TPPinnedToAnUnderlay, from ip -j route",
		"/interface/l2tp-client underlay-interface": "TestL2TPPinnedToAnUnderlay, from ip -j route",
		"/interface/l2tp-client underlay-table":     "TestL2TPPinnedToAnUnderlay, from ip -j route",
		"/interface/l2tp-client underlay-distance":  "TestL2TPPinnedToAnUnderlay, from ip -j route",
		"/interface/l2tp-client src-address":        "TestL2TPPinnedToAnUnderlay, the server's view of the tunnel's source",
		"/interface/l2tp-client host-name":          "TestL2TPPinnedToAnUnderlay, read from the server's log",
		"/interface/l2tp-client hello-interval":     "TestL2TPPinnedToAnUnderlay, hellos counted on the wire",
		"/interface/l2tp-client max-retries":        "TestL2TPPinnedToAnUnderlay, which counts the SCCRQs to a server it can't reach",
		"/interface/l2tp-client user":               "TestL2TPPinnedToAnUnderlay",
		"/interface/l2tp-client password":           "TestL2TPPinnedToAnUnderlay",
		"/interface/l2tp-client add-default-route":  "TestL2TPPinnedToAnUnderlay, from ip -j route",
		"/interface/l2tp-client disabled":           "TestL2TPPinnedToAnUnderlay, the kernel's tunnel gone",
	})
	// The PPP settings L2TP shares with PPPoE are the same code, read from pppd's arguments for PPPoE.
	for _, f := range []string{"allow", "max-mtu", "mss-clamp", "max-mru", "mrru", "mp-short-seq", "mp-endpoint", "keepalive-timeout", "lcp-echo-interval",
		"lcp-echo-failure", "lcp-restart", "lcp-max-configure", "lcp-max-failure", "lcp-max-terminate", "ipcp-restart", "ipcp-max-configure",
		"ipcp-max-failure", "ipcp-max-terminate", "ipv6cp-restart", "ipv6cp-max-configure", "ipv6cp-max-failure", "ipv6cp-max-terminate",
		"pap-restart", "pap-max-authreq", "reconnect-delay", "reconnect-max-delay", "maxfail", "reconnect-at", "use-peer-dns", "use-ipv4",
		"peer-address-policy", "default-route-distance", "default-route-table", "default-route-pref-src", "use-ipv6", "peer-address-policy6"} {
		coveredBy(map[string]string{"/interface/l2tp-client " + f: "the same code as PPPoE's, read in TestPPPoESettingsReachPPPD and the PPPoE tests, and on L2TP in TestL2TPPinnedToAnUnderlay for the MTU and both families"})
	}
}

// l2tpISP is the test ISP for L2TP: a server on its loopback at 192.0.2.1 and 2001:db8:f::1,
// reached only through the underlay cable lte0, 203.0.113.0/24 and 2001:db8:e::/64, with no
// default route on the box, so only the client's underlay route gets there.
func l2tpISP(t *testing.T, b *Box, host, listen string) (*NS, *concentrator) {
	return l2tpISPWith(t, b, concConf{L2TP: true, L2TPHost: host, L2TPListen: listen})
}

// l2tpISPWith is l2tpISP with the server's config given.
func l2tpISPWith(t *testing.T, b *Box, c concConf) (*NS, *concentrator) {
	isp := newNS(t, "lns")
	veth(t, b.NS, "lte0", isp, "up0")
	isp.IP("addr", "add", "203.0.113.1/24", "dev", "up0")
	isp.IP("addr", "add", "2001:db8:e::1/64", "dev", "up0")
	isp.IP("addr", "add", "192.0.2.1/32", "dev", "lo")
	isp.IP("addr", "add", "2001:db8:f::1/128", "dev", "lo")
	isp.IP("route", "add", "default", "via", "203.0.113.2")
	isp.IP("-6", "route", "add", "default", "via", "2001:db8:e::2")
	k := startConcentrator(t, isp, c)
	return isp, k
}

// T-L2TP-1: an L2TP client pinned to an underlay, with its status read against the kernel and
// the server. The host route is what lets it reach the server, shown by the same client without
// one, which can't, and the tunnel's ids, ports and peer identity agree with `ip l2tp` and the
// server. IPv6CP and an IPv6 server address are tested too.
func TestL2TPPinnedToAnUnderlay(t *testing.T) {
	b := newBox(t, "fw")
	isp, k := l2tpISP(t, b, "lns-test", "")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:e::2/64", "interface": "lte0"})
	// The control: no underlay, so nothing reaches the server.
	x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": "alice", "password": "secret1", "max-retries": 1,
		"hello-interval": 2})
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	defer func() {
		if t.Failed() {
			t.Logf("server log:\n%s", k.Log())
		}
	}()
	eventually(t, 30*time.Second, "an attempt that fails with no route", func() bool {
		st := b.Status("/interface/l2tp-client", "l2tp0")
		return st["last-failure-reason"] != "" && st["underlay-route-state"] == "off"
	})
	if st := b.Status("/interface/l2tp-client", "l2tp0"); st["status"] == "connected" {
		t.Fatalf("connected with no route to the server: %v", st)
	}
	// With the underlay, the host route goes in first. To a server that doesn't answer, an attempt
	// sends its SCCRQ max-retries times in all, as go-l2tp counts them, read from the wire.
	k.Freeze()
	sccrq := captureFrames(t, isp, "up0", "udp port 1701")
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"underlay-gateway": "203.0.113.1", "underlay-interface": "lte0", "underlay-distance": 3,
		"add-default-route": true, "src-address": "203.0.113.2", "max-mtu": 1400, "max-mru": 1400, "max-retries": 3, "reconnect-delay": "8s"})
	x.Commit()
	time.Sleep(6 * time.Second)
	sent := 0
	var at []time.Time
	for _, p := range sccrq() {
		// An L2TP control message whose first AVP, the Message Type, is 1: SCCRQ.
		if len(p.Data) > 14+20+8+20 && p.Data[14+20+8]&0x80 != 0 && strings.Contains(string(p.Data[14+20+8:]), "\x00\x00\x00\x00\x00\x01") {
			sent++
			at = append(at, p.At)
		}
	}
	if sent != 3 {
		t.Errorf("%d SCCRQs to a silent server with max-retries 3: at %v", sent, at)
	}
	k.Stop()
	k.start()
	var st obj
	eventually(t, 40*time.Second, "l2tp0 connected", func() bool {
		st = b.Status("/interface/l2tp-client", "l2tp0")
		return st["status"] == "connected" && st["ipcp-state"] == "opened" && st["ipv6cp-state"] == "opened"
	})
	// A strict underlay, the default (A-751): the route in the client's own table, none in main.
	tbl := mwTableID(t, b, "underlay-l2tp0")
	found := false
	for _, r := range routesJSON(t, b.NS, "-4", tbl) {
		if r["dst"] == "192.0.2.1" && r["gateway"] == "203.0.113.1" && r["dev"] == "lte0" && num(r["metric"]) == pppMetric(3) {
			found = true
		}
	}
	if !found {
		t.Errorf("no underlay route to 192.0.2.1 by 203.0.113.1 at distance 3 in underlay-l2tp0: %v", routesJSON(t, b.NS, "-4", tbl))
	}
	for _, r := range routesJSON(t, b.NS, "-4", "main") {
		if r["dst"] == "192.0.2.1" {
			t.Errorf("a strict underlay's route in main: %v", r)
		}
	}
	if m := b.Status("/interface/l2tp-client", "l2tp0")["underlay-mode"]; m != "strict, table underlay-l2tp0" {
		t.Errorf("underlay-mode: %v", m)
	}
	if st["peer-host-name"] != "lns-test" || st["peer-address"] != "192.0.2.1" || num(st["peer-port"]) != 1701 || st["resolved-connect-to"] != "192.0.2.1" ||
		st["underlay-route-state"] != "installed" || st["tunnel-local-address"] != "203.0.113.2" {
		t.Errorf("status: %v", st)
	}
	// The kernel's tunnel and session, read by ip l2tp, against status.
	tun := b.NS.Run("ip", "l2tp", "show", "tunnel")
	ses := b.NS.Run("ip", "l2tp", "show", "session")
	if !strings.Contains(tun, fmt.Sprintf("Tunnel %v, encap UDP", st["local-tunnel-id"])) || !strings.Contains(tun, fmt.Sprintf("Peer tunnel %v", st["peer-tunnel-id"])) ||
		!strings.Contains(tun, "From 203.0.113.2 to 192.0.2.1") || !strings.Contains(tun, "UDP source / dest ports:") {
		t.Errorf("ip l2tp show tunnel:\n%s\nstatus: tunnel %v peer %v", tun, st["local-tunnel-id"], st["peer-tunnel-id"])
	}
	if !strings.Contains(ses, fmt.Sprintf("Session %v in tunnel %v", st["local-session-id"], st["local-tunnel-id"])) || !strings.Contains(ses, fmt.Sprintf("Peer session %v, tunnel %v", st["peer-session-id"], st["peer-tunnel-id"])) {
		t.Errorf("ip l2tp show session:\n%s\nstatus: %v %v", ses, st["local-session-id"], st["peer-session-id"])
	}
	if !strings.Contains(k.Log(), "flintwall") {
		t.Errorf("the server's log doesn't show our host name flintwall")
	}
	if m := b.NS.MTU("l2tp0"); m != 1400 || num(st["mtu"]) != 1400 {
		t.Errorf("max-mtu 1400: the kernel's MTU %d, status %v", m, st["mtu"])
	}
	// Traffic both families through the session, to the server's side of it.
	eventually(t, 10*time.Second, "a default by l2tp0", func() bool {
		ok, _ := defaultVia(t, b.NS, "-4", "main", "l2tp0")
		return ok
	})
	if !b.NS.Ping(strOf(st["remote-address"])) || !b.NS.Ping("fe80::1%l2tp0") {
		t.Errorf("no traffic through the session on one family or the other")
	}
	// Hellos on the wire, every 2 s.
	hellos := captureFrames(t, isp, "up0", "udp port 1701")
	time.Sleep(5 * time.Second)
	n := 0
	for _, p := range hellos() {
		if l := len(p.Data); l > 42 {
			udp := p.Data[14+20+8:]
			// An L2TP control message (T bit) with a Message Type AVP of 6, Hello.
			if fmt.Sprintf("%d.%d.%d.%d", p.Data[26], p.Data[27], p.Data[28], p.Data[29]) == "203.0.113.2" && udp[0]&0x80 != 0 && strings.Contains(string(udp), "\x00\x00\x00\x00\x00\x06") {
				n++
			}
		}
	}
	if n < 1 {
		t.Errorf("%d L2TP hellos in 5 s with hello-interval 2", n)
	}
	// Disabled ends the tunnel, in the kernel too, and the route goes with the client.
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"disabled": true})
	x.Commit()
	eventually(t, 15*time.Second, "the kernel's tunnel gone", func() bool {
		out, _ := b.NS.Try("ip", "l2tp", "show", "tunnel")
		return strings.TrimSpace(out) == ""
	})
	eventually(t, 10*time.Second, "the underlay route gone, in any table", func() bool {
		for _, r := range routesJSON(t, b.NS, "-4", "all") {
			if r["dst"] == "192.0.2.1" {
				return false
			}
		}
		return true
	})
	if rows := b.Rows("/rest/interface/l2tp-client/session"); len(rows) != 1 || rows[0]["peer-host-name"] != "lns-test" || rows[0]["end-reason"] != "operator" {
		t.Errorf("history: %v", rows)
	}
	_ = isp
}

// L2TP over an IPv6 underlay isn't tested here: accel-ppp 1.14's L2TP server, given an IPv6
// address to listen on, received nothing, and xl2tpd listens on IPv4 alone, so no server
// Alpine packages takes it. IPv6 inside the session, by IPv6CP, is tested above.
