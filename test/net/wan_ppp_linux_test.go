//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// T-PPP-1: a session at a full 1500 on a 1508 parent, on both families, with status read
// against what the concentrator and the kernel say, and the session's default routes as
// dynamic rows of /ip/route and /ipv6/route, read from the kernel.
func TestPPPoESessionBothFamilies(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.1/32", "dev", "lo")
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", ServiceName: "test-svc"})
	icmp6 := captureFrames(t, isp, "any", "icmp6")
	defer func() {
		if t.Failed() {
			for _, p := range icmp6() {
				t.Logf("icmp6 at %s: % x", p.At.Format("15:04:05.000"), p.Data[:min(len(p.Data), 80)])
			}
		}
	}()
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	st := waitConnected(t, b, "ppp0", 20*time.Second)

	// The kernel's view: an MTU of 1500, the session's addresses and its id.
	if mtu := b.NS.MTU("ppp0"); mtu != 1500 {
		t.Errorf("ppp0's MTU is %d, not 1500", mtu)
	}
	if num(st["mtu"]) != 1500 || st["ppp-max-payload"] != "1500" || st["ppp-max-payload-honoured"] != true {
		t.Errorf("status of the MTU: mtu %v max-payload %v honoured %v", st["mtu"], st["ppp-max-payload"], st["ppp-max-payload-honoured"])
	}
	ispMAC := strings.ToLower(isp.LinkJSON("isp0.7")["address"].(string))
	if st["ac-name"] != "test-ac" || st["ac-mac"] != ispMAC {
		t.Errorf("ac-name %v ac-mac %v, the concentrator is test-ac at %s", st["ac-name"], st["ac-mac"], ispMAC)
	}
	sessions := sessionsOf(t, b.NS)
	if id, ok := sessions[ispMAC]; !ok || num(st["session-id"]) != id {
		t.Errorf("session-id %v, /proc/net/pppoe has %v", st["session-id"], sessions)
	}
	addrs := strings.Join(b.NS.Addrs("ppp0"), " ")
	if !strings.Contains(addrs, strOf(st["local-address"])) || !strings.HasPrefix(strOf(st["local-address"]), "198.51.100.") {
		t.Errorf("local-address %v, the kernel has %s", st["local-address"], addrs)
	}
	if st["remote-address"] != "198.51.100.1" || !strongAuth(st["auth-method"]) || st["lcp-state"] != "opened" || st["ipcp-state"] != "opened" || st["ipv6cp-state"] != "opened" {
		t.Errorf("status: %v", st)
	}
	if st["remote-ipv6-interface-id"] != "::1" || st["service-name"] != "test-svc" {
		t.Errorf("remote-ipv6-interface-id %v service-name %v", st["remote-ipv6-interface-id"], st["service-name"])
	}
	// The kernel owns RAs on the session, as forwarding is on: accept_ra is 2 on it.
	if v := b.NS.Sysctl("net.ipv6.conf.ppp0.accept_ra"); v != "2" {
		t.Errorf("accept_ra on ppp0 is %s", v)
	}

	// Default routes of both families, by the session, in the kernel, and as dynamic rows.
	eventually(t, 10*time.Second, "an IPv4 default by ppp0", func() bool {
		ok, _ := defaultVia(t, b.NS, "-4", "main", "ppp0")
		return ok
	})
	eventually(t, 10*time.Second, "an IPv6 default by the peer's link-local address", func() bool {
		for _, r := range routesJSON(t, b.NS, "-6", "main") {
			if r["dst"] == "default" && r["dev"] == "ppp0" && r["gateway"] == "fe80::1" && r["protocol"] != "ra" {
				return true
			}
		}
		return false
	})
	owners := 0
	var seenRows []obj
	for _, table := range []string{ipfam.Route4, ipfam.Route6} {
		for _, r := range b.Rows("/rest" + table + "?view=effective") {
			seenRows = append(seenRows, r)
			if r["owner"] == "pppoe-client:ppp0" {
				owners++
			}
		}
	}
	if owners != 2 {
		out, _ := json.Marshal(seenRows)
		t.Errorf("%d routes in /ip/route and /ipv6/route are named for ppp0, not 2: %s", owners, out)
	}
	// Traffic, both families, at the full size with do-not-fragment: 1472 + 28 is 1500.
	if _, err := b.NS.Try("ping", "-c", "3", "-i", "0.2", "-W", "2", "-M", "do", "-s", "1472", "203.0.113.1"); err != nil {
		t.Errorf("a 1500-byte DF ping across the session failed")
	}
	if _, err := b.NS.Try("ping", "-c", "3", "-i", "0.2", "-W", "2", "-M", "do", "-s", "1473", "203.0.113.1"); err == nil {
		t.Errorf("a 1501-byte DF ping crossed, so the 1500 check could pass with anything")
	}
	eventually(t, 15*time.Second, "an address from the ISP's router advertisement on ppp0", func() bool {
		return strings.Contains(addrsOf(b.NS, "ppp0"), "2001:db8:100:")
	})
	if !b.NS.Ping("fe80::1%ppp0") {
		t.Error("the peer's link-local address doesn't answer")
	}
	// The round trips LCP echoes measure.
	eventually(t, 15*time.Second, "lcp-rtt in status", func() bool {
		return strings.HasPrefix(strOf(statusOf(b, "ppp0")["lcp-rtt"]), "last ")
	})

	// The history: one open session, with what it was.
	rows := b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) != 1 || rows[0]["ended"] != "" || rows[0]["ac-name"] != "test-ac" || !strongAuth(rows[0]["auth-method"]) || rows[0]["local-ipv6-interface-id"] == "" || rows[0]["session-id"] == nil {
		t.Errorf("history: %v", rows)
	}
	_ = k
}

// T-PPP-1's other half: a concentrator that can't take 1500 gives 1492, and status says the
// payload wasn't honoured. The control is the test above.
func TestPPPoEFallsBackTo1492(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	// The concentrator's side can only take 1500 on the wire, so it can't give 1500 inside.
	isp.IP("link", "set", "isp0.7", "mtu", "1500")
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "small"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	st := waitConnected(t, b, "ppp0", 20*time.Second)
	mtu := b.NS.MTU("ppp0")
	if mtu > 1492 {
		t.Errorf("ppp0's MTU is %d, and the concentrator can't carry more than 1492", mtu)
	}
	if st["ppp-max-payload-honoured"] != false {
		t.Errorf("ppp-max-payload-honoured %v with an MTU of %d", st["ppp-max-payload-honoured"], mtu)
	}
	t.Logf("the concentrator offered %v, and the session's MTU is %d", st["ppp-max-payload"], mtu)
}

// strongAuth: a default client allows only mschap2 and chap, so a login by PAP or MS-CHAPv1
// would mean the default had weakened. The concentrator offers PAP first and the client refuses it.
func strongAuth(m any) bool { return m == "chap" || m == "mschap2" }
