//go:build linux

package nettest

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-REAL-L2TP-1: the L2TP client against the real service, a real ISP's L2TP server reached over
// the internet, as spike 08 was. Nothing here can see the far side, so the test asserts only what
// the box can: the session, a public address, IPv6 and a delegation, the MTU against what was
// negotiated, the servers offered being used, traffic on both families to public targets, status
// spelled as the kernel's addresses are (D-76), a commit that restarts the client, a reconnect and
// a clean teardown.
//
// The client's connection is configured with the server, the user and the password only, the
// way the service is sold, so the defaults are what's tested. The rest of the row is the box's
// own routing: the defaults through the session, pinned to the underlay, and the servers used.
//
// It runs only with FW_REAL_L2TP_SERVER and its login, and the NIC with an address and gateway
// on a network that reaches the internet. The service, its operator, its server's name and every
// real address stay out of the repo and out of what this prints: addresses outside the
// documentation ranges are masked in its logs.
func TestRealL2TP(t *testing.T) {
	server := os.Getenv("FW_REAL_L2TP_SERVER")
	if server == "" {
		t.Skip("no real L2TP service here: FW_REAL_L2TP_SERVER is unset (test/net/README.md, The real service)")
	}
	need := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("FW_REAL_L2TP_SERVER is set and %s isn't", k)
		}
		return v
	}
	p := &peerLab{nic: need("FW_REAL_L2TP_NIC"), user: need("FW_REAL_L2TP_USER"), password: need("FW_REAL_L2TP_PASS"),
		target4: os.Getenv("FW_REAL_L2TP_PING4"), target6: os.Getenv("FW_REAL_L2TP_PING6"),
		target4b: os.Getenv("FW_REAL_L2TP_PING4B"), target6b: os.Getenv("FW_REAL_L2TP_PING6B"), pdLen: 48, settle: 5 * time.Second}
	if v := os.Getenv("FW_REAL_L2TP_PD_LENGTH"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("FW_REAL_L2TP_PD_LENGTH=%q", v)
		}
		p.pdLen = n
	}
	addr, gw := need("FW_REAL_L2TP_ADDR"), need("FW_REAL_L2TP_GW")
	if _, err := try("ip", "link", "show", "dev", p.nic); err != nil {
		t.Fatalf("FW_REAL_L2TP_NIC=%s isn't an interface here", p.nic)
	}
	// The VM's own management path: the box runs in a namespace of its own on the second NIC, so its
	// routes can't touch the VM's. Checked anyway, before and after, as losing it loses the tester.
	mgmt, _ := try("ip", "route", "show", "default")
	mgmtSame := func(t *testing.T) {
		t.Helper()
		if now, _ := try("ip", "route", "show", "default"); now != mgmt {
			t.Fatalf("the VM's own default route changed: the management path isn't the box's to touch")
		}
	}
	t.Cleanup(func() { mgmtSame(t) })
	r := newISPRig(t, p, "l2tp")
	r.quiet, r.noLLEcho = true, true
	// Any delegation: the service's prefix isn't known here, only its length.
	r.pd = netip.MustParsePrefix("::/0")
	r.commit(func(x *Tx) {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/ip/address", obj{"address": addr, "interface": "wan0"})
		// The underlay's own default, for the server's name and the tunnel, behind the session's.
		x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{gw}, "distance": 20})
	}, obj{"name": "l2tp0", "connect-to": server, "underlay-gateway": gw, "underlay-interface": "wan0"})
	defer r.debug()

	if !t.Run("session", func(t *testing.T) {
		// The underlay is NATed. A tunnel up with PPP getting no answer is how NAT on the path showed
		// in spike 08, so say so if that's how it fails.
		if !poll(60*time.Second, func() bool { return r.status()["status"] == "connected" }) {
			st := r.status()
			if st["tunnel-state"] == "up" || st["local-tunnel-id"] != nil && strOf(st["local-tunnel-id"]) != "" && st["lcp-state"] != "opened" {
				r.logf(t, "the tunnel came up and PPP didn't (lcp %v): the NAT on the underlay may be keeping the server's PPP from the box, as in spike 08", st["lcp-state"])
			}
		}
		st := r.waitUp(t, 5*time.Second, 0)
		mgmtSame(t)
		used, err := netip.ParseAddr(strOf(st["resolved-connect-to"]))
		if err != nil {
			t.Fatalf("resolved-connect-to %q isn't an address", st["resolved-connect-to"])
		}
		r.server = used.String()
		fam := "IPv4"
		if used.Is6() {
			fam = "IPv6"
		}
		r.logf(t, "the server's name resolved, and the dial used %s", fam)
		r.session(t)
	}) {
		t.Run("teardown", r.teardown)
		return
	}
	t.Run("public-address", func(t *testing.T) {
		a, err := netip.ParseAddr(strOf(r.status()["local-address"]))
		if err != nil {
			t.Fatalf("local-address %q", r.status()["local-address"])
		}
		for _, pr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
			"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "0.0.0.0/8", "240.0.0.0/4"} {
			if netip.MustParsePrefix(pr).Contains(a) {
				t.Errorf("the session's IPv4 address is in %s, not public", pr)
			}
		}
	})
	t.Run("mtu", func(t *testing.T) {
		st := r.status()
		k := r.b.NS.MTU(r.name)
		if k != num(st["mtu"]) || k < 1280 || k > 1450 {
			t.Errorf("the kernel's MTU %d, status %v, and the client asks for at most 1450", k, st["mtu"])
		}
		// pppd's own word on the MRU the server asked for bounds it too.
		r.logf(t, "MTU %d, MRU %v, multilink %v", k, st["mru"], st["multilink"])
		if mru := num(st["mru"]); mru > 0 && k > mru {
			t.Errorf("MTU %d over the negotiated MRU %d", k, mru)
		}
	})
	t.Run("dns", func(t *testing.T) {
		for _, d := range strings.Fields(strings.Trim(strOf(r.status()["dns-offered"]), "[]")) {
			r.p.dns = append(r.p.dns, d)
		}
		if len(r.p.dns) == 0 {
			t.Skip("the service offered no DNS servers in IPCP")
		}
		r.dns(t)
	})
	t.Run("ipv4-beyond", r.ipv4Beyond)
	t.Run("ipv6-link-local", r.ipv6LinkLocal)
	t.Run("ipv6-ra", r.ipv6RA)
	t.Run("ipv6-pd", r.ipv6PD)
	t.Run("ipv6-beyond", r.ipv6Beyond)
	t.Run("spelling", func(t *testing.T) {
		st := r.status()
		for _, f := range []string{"local-ipv6-address", "remote-ipv6-address", "peer-address", "resolved-connect-to", "local-address", "remote-address"} {
			v := strOf(st[f])
			if a, err := netip.ParseAddr(v); err != nil || a.String() != v {
				t.Errorf("%s isn't one address in RFC 5952's spelling: %q", f, maskReal(v))
			}
		}
		if r.dhcp != "" {
			if v := strOf(r.b.Status("/ipv6/dhcp-client", r.dhcp)["prefix"]); v != "" {
				if p, err := netip.ParsePrefix(v); err != nil || p.String() != v {
					t.Errorf("the delegation isn't in one spelling: %q", maskReal(v))
				}
			}
		}
	})
	// The commit that broke against the peer: a setting that restarts the client. It has to apply,
	// with the session's default back, not be undone because the route went with the interface.
	t.Run("restart-by-commit", func(t *testing.T) {
		n := len(r.history())
		x := r.b.Begin()
		x.Set(r.path, r.name, obj{"max-mtu": 1400, "max-mru": 1400})
		x.Commit()
		r.waitUp(t, 60*time.Second, n)
		if k := r.b.NS.MTU(r.name); k != 1400 {
			t.Errorf("max-mtu 1400, and the kernel's MTU is %d", k)
		}
		r.back(t)
	})
	t.Run("reconnect", r.reconnect)
	t.Run("teardown", r.teardown)
}
