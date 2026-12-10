//go:build linux

package nettest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Interop with an independent PPPoE and L2TP server, the peer: an implementation that isn't the
// test ISP the other WAN tests run, on its own machine, reached through a real NIC of the test VM
// on a segment of its own. It stands for an ISP's equipment, so these tests cover what ISPs
// deliver: PPPoE untagged, on a VLAN, on a VLAN over a bond and over a bridge, and L2TP, each read
// from the kernel, the wire and pppd's own log, on both families.
//
// The peer isn't part of the normal suite. These tests run only when FW_PEER_NIC names the VM's
// NIC on the peer's segment, and skip otherwise, so the suite stays green without it. With
// FW_PEER_NIC set, a missing account is a failure, not a skip. What the peer can't do is a skip
// with its reason, decided from what the wire shows, never a pass: a solicitation the peer never
// answered is the peer's, and one the box never sent is the box's. test/net/README.md, The peer,
// lists the variables and what the peer has to be set up with.
//
// The peer holds one session per host, so each test ends its session, checks the peer
// acknowledged the end, and waits FW_PEER_SETTLE before the next.

// peerLab is the peer, as the environment describes it.
type peerLab struct {
	nic, user, password, service string
	vlan                         int
	pppoeMTU, l2tpMTU            int
	addr                         string // the peer's end of each session
	pool4                        [2]netip.Addr
	dns                          []string
	pd, l2tpPD                   netip.Prefix
	pdLen                        int
	target4, target6             string
	target4b, target6b           string // second targets, for the real service's burst
	l2tpServer, l2tpLocal        string
	l2tpServer6, l2tpLocal6      string
	dropCmd                      string
	settle                       time.Duration
}

func peerLabOf(t *testing.T) *peerLab {
	t.Helper()
	p := &peerLab{nic: os.Getenv("FW_PEER_NIC")}
	if p.nic == "" {
		t.Skip("no independent PPPoE/L2TP server here: FW_PEER_NIC names no NIC on its segment (test/net/README.md, The peer)")
	}
	need := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("FW_PEER_NIC is set, so the peer is here, and %s isn't", k)
		}
		return v
	}
	atoi := func(k string, def int) int {
		v := os.Getenv(k)
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("%s=%q isn't a number", k, v)
		}
		return n
	}
	prefix := func(k string) netip.Prefix {
		v := os.Getenv(k)
		if v == "" {
			return netip.Prefix{}
		}
		pr, err := netip.ParsePrefix(v)
		if err != nil {
			t.Fatalf("%s=%q isn't a prefix", k, v)
		}
		return pr.Masked()
	}
	p.user, p.password = need("FW_PEER_USER"), need("FW_PEER_PASSWORD")
	p.service = os.Getenv("FW_PEER_SERVICE")
	p.vlan = atoi("FW_PEER_VLAN", 0)
	p.pppoeMTU = atoi("FW_PEER_PPPOE_MTU", 1492)
	p.l2tpMTU = atoi("FW_PEER_L2TP_MTU", 1450)
	p.addr = os.Getenv("FW_PEER_ADDRESS")
	if v := os.Getenv("FW_PEER_POOL4"); v != "" {
		a, z, ok := strings.Cut(v, "-")
		lo, err1 := netip.ParseAddr(a)
		hi, err2 := netip.ParseAddr(z)
		if !ok || err1 != nil || err2 != nil {
			t.Fatalf("FW_PEER_POOL4=%q isn't first-last", v)
		}
		p.pool4 = [2]netip.Addr{lo, hi}
	}
	p.dns = strings.Fields(strings.ReplaceAll(os.Getenv("FW_PEER_DNS"), ",", " "))
	p.pd, p.l2tpPD = prefix("FW_PEER_PD"), prefix("FW_PEER_L2TP_PD")
	p.pdLen = atoi("FW_PEER_PD_LENGTH", 64)
	p.target4, p.target6 = os.Getenv("FW_PEER_TARGET4"), os.Getenv("FW_PEER_TARGET6")
	p.l2tpServer, p.l2tpLocal = os.Getenv("FW_PEER_L2TP_SERVER"), os.Getenv("FW_PEER_L2TP_LOCAL")
	p.l2tpServer6, p.l2tpLocal6 = os.Getenv("FW_PEER_L2TP_SERVER6"), os.Getenv("FW_PEER_L2TP_LOCAL6")
	p.dropCmd = os.Getenv("FW_PEER_DROP_CMD")
	p.settle = time.Duration(atoi("FW_PEER_SETTLE", 5)) * time.Second
	if _, err := try("ip", "link", "show", "dev", p.nic); err != nil {
		t.Fatalf("FW_PEER_NIC=%s isn't an interface here", p.nic)
	}
	return p
}

// ispRig is one case: a box with the peer's NIC as wan0, a LAN host behind it on lan0, and one
// client of the peer.
type ispRig struct {
	t         *testing.T
	p         *peerLab
	b         *Box
	dnsDir    string
	lan       *NS
	kind      string // pppoe or l2tp
	name      string // the client's interface
	path      string
	parentMTU int    // what PPPoE's parent has, for the MTU asked for
	vlan      int    // the tag PPPoE's frames carry on wan0, or 0
	parent    string // PPPoE's parent
	master    string // wan0's bond or bridge, or none
	server    string
	pd        netip.Prefix
	dhcp      string // the /ipv6/dhcp-client row
	icmp6     func() []byte
	dhcp6     func() []byte
	down      bool
	committed bool
	quiet     bool       // a real service: addresses outside the documentation ranges are masked in logs
	noLLEcho  bool       // a real service may drop echoes to its link-local address: see llReachable
	maxMTU    int        // the client's max-mtu, when it's set below what the peer offers
	raRS      int        // the box's router solicitations, once read
	raSeen    []raPacket // the peer's advertisements, once read
	raRead    bool
	slaac     netip.Addr   // the session's SLAAC address, once seen
	delegated netip.Prefix // the delegation, once seen
	lanAddr   netip.Addr   // the LAN host's address in it
	ndRow     string       // the LAN's /ipv6/nd row
}

func newISPRig(t *testing.T, p *peerLab, kind string, env ...string) *ispRig {
	t.Helper()
	b := newBox(t, "fw")
	b.Env = append(b.Env, env...)
	r := &ispRig{t: t, p: p, b: b, kind: kind, name: "ppp0", path: "/interface/pppoe-client", parentMTU: 1500}
	if kind == "l2tp" {
		r.name, r.path = "l2tp0", "/interface/l2tp-client"
	}
	r.dnsDir = withDNS(t, b)
	b.moveNIC(p.nic, "wan0")
	r.lan = newNS(t, "lan")
	veth(t, b.NS, "lan0", r.lan, "e0")
	b.Start()
	// From before the session, so the first solicitation and the first answer are in them. "any"
	// sees the session's interface from the moment it appears.
	r.icmp6 = capturePcap(t, b.NS, "any", "icmp6 and (ip6[40] == 133 or ip6[40] == 134)")
	r.dhcp6 = capturePcap(t, b.NS, "any", "udp and (port 546 or port 547)")
	t.Cleanup(r.release)
	return r
}

// commit makes the client, with what the case puts under it, the LAN's pool and its
// advertisement, and the DHCPv6 client where the peer delegates.
func (r *ispRig) commit(under func(x *Tx), client obj) {
	r.t.Helper()
	client["user"], client["password"] = r.p.user, r.p.password
	client["add-default-route"], client["add-default-route6"], client["use-peer-dns"] = true, true, "yes"
	x := r.b.Begin()
	under(x)
	x.Add(r.path, client)
	x.Add("/ipv6/pool", obj{"name": "isp"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "0", "no-dad": true})
	r.ndRow = x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always"})
	if r.pd.IsValid() {
		r.dhcp = x.Add("/ipv6/dhcp-client", obj{"interface": r.name, "pool-name": "isp", "prefix-length": r.p.pdLen, "request": []string{"prefix"}})
	}
	x.Commit()
	r.committed = true
}

// raEvidence reads the ICMPv6 capture once: the box's router solicitations and the peer's
// advertisements, since before the session.
func (r *ispRig) raEvidence(t *testing.T) (int, []raPacket) {
	t.Helper()
	if r.raRead {
		return r.raRS, r.raSeen
	}
	r.raRead = true
	data := r.icmp6()
	own := r.ownV6()
	for _, p := range capturedIP6s(t, data) {
		if p.Next == 58 && len(p.Payload) > 0 && p.Payload[0] == 133 && own[p.Src] {
			r.raRS++
		}
	}
	for _, ra := range parseRAs(t, data) {
		if a, err := netip.ParseAddr(ra.Src); err == nil && !own[a] {
			r.raSeen = append(r.raSeen, ra)
		}
	}
	return r.raRS, r.raSeen
}

// v6DefaultOrSkip waits for the session's IPv6 default by the peer. Missing, it's a skip only when
// the capture shows the box solicited and the peer never advertised, the peer's limit; with an RA
// from the peer, or no solicitation from the box, it's a failure.
func (r *ispRig) v6DefaultOrSkip(t *testing.T, within time.Duration, remote string) {
	t.Helper()
	if poll(within, func() bool { gw, ok := v6Default(t, r.b.NS, r.name, "static"); return ok && sameIP(gw, remote) }) {
		return
	}
	rs, ras := r.raEvidence(t)
	if rs > 0 && len(ras) == 0 {
		t.Skipf("no IPv6 default by %s within %s, and the peer sent no router advertisement to the box's %d solicitations: "+
			"treated as the peer's limit (its sessions get no IPv6 default from it). Note the default is add-default-route6's own, not the RA's, so a rerun against a peer that advertises must show it", remote, within, rs)
	}
	t.Fatalf("no IPv6 default by %s within %s: %d solicitations from the box, %d advertisements from the peer\n%s", remote, within, rs, len(ras), r.b.NS.IP("-6", "route"))
}

// realAddr finds addresses outside the documentation ranges, for logs a real service's addresses
// mustn't reach.
var realAddr = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){2,7})(/\d+)?`)

// logf logs, with every address outside the documentation ranges masked when the rig is quiet.
func (r *ispRig) logf(t *testing.T, format string, a ...any) {
	t.Helper()
	s := fmt.Sprintf(format, a...)
	if r.quiet {
		s = maskReal(s)
	}
	t.Log(s)
}

// mask is maskReal when the rig is quiet, for text the harness logs itself, such as what an
// eventually waits for.
func (r *ispRig) mask(s string) string {
	if r.quiet {
		return maskReal(s)
	}
	return s
}

// llReachable says the far end's link-local address is alive on the session. Against the peer,
// which is lab kit, that's an echo reply. A real ISP may well drop echoes to its link-local
// address, and the real service does, so there it's what doesn't depend on echo: the far end's
// RAs come from that address, and the kernel has a default it learned by it.
func (r *ispRig) llReachable(t *testing.T, remote string) bool {
	t.Helper()
	if r.b.NS.Ping(remote + "%" + r.name) {
		return true
	}
	if !r.noLLEcho {
		return false
	}
	return poll(15*time.Second, func() bool {
		gw, ok := v6Default(t, r.b.NS, r.name, "ra")
		return ok && sameIP(gw, remote)
	})
}

func maskReal(s string) string {
	return realAddr.ReplaceAllStringFunc(s, func(m string) string {
		a, err := netip.ParseAddr(strings.Split(m, "/")[0])
		if err != nil {
			return m
		}
		for _, doc := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "fe80::/10", "0.0.0.0/8", "127.0.0.0/8", "::/127"} {
			if netip.MustParsePrefix(doc).Contains(a) {
				return m
			}
		}
		if a.Is4() {
			return "<v4>"
		}
		return "<v6>"
	})
}

func (r *ispRig) status() obj { return r.b.Status(r.path, r.name) }

// history is this client's sessions, oldest first, the open one last.
func (r *ispRig) history() []obj {
	var out []obj
	for _, row := range r.b.Rows("/rest" + r.path + "/session") {
		if row["client"] == r.name {
			out = append(out, row)
		}
	}
	return out
}

// waitUp waits for a session newer than the history's first n rows, with LCP and IPCP open and
// IPv6CP past negotiating.
func (r *ispRig) waitUp(t *testing.T, within time.Duration, n int) obj {
	t.Helper()
	var st obj
	until(t, within, r.name+" connected with a new session", func() (bool, string) {
		st = r.status()
		h := r.history()
		v6 := strOf(st["ipv6cp-state"])
		ok := st["status"] == "connected" && st["lcp-state"] == "opened" && st["ipcp-state"] == "opened" &&
			v6 != "initial" && v6 != "req-sent" && v6 != "ack-sent" && v6 != "ack-rcvd" && len(h) > n && h[len(h)-1]["ended"] == ""
		return ok, fmt.Sprintf("status %v, lcp %v, ipcp %v, ipv6cp %v, %d sessions, last failure %q\n%s", st["status"], st["lcp-state"], st["ipcp-state"],
			v6, len(h), st["last-failure-reason"], scrub(tail(r.pppLog(), 15)))
	})
	return st
}

func (r *ispRig) pppLog() string {
	data, _ := os.ReadFile(filepath.Join(r.b.dir, "wan", "ppp", r.name+".log"))
	return string(data)
}

// debug shows pppd's log, dhcpcd's and the daemon's once a case failed.
func (r *ispRig) debug() {
	if !r.t.Failed() {
		return
	}
	r.logf(r.t, "pppd's log of %s:\n%s", r.name, scrub(r.pppLog()))
	if data, err := os.ReadFile(filepath.Join(r.b.dir, "wan", "dhcpcd", "dhcpcd-"+r.name+"-6.log")); err == nil {
		r.logf(r.t, "dhcpcd's log on %s:\n%s", r.name, tail(string(data), 40))
	}
	r.logf(r.t, "routes:\n%s\n%s", r.b.NS.IP("route"), r.b.NS.IP("-6", "route"))
	r.logf(r.t, "daemon log:\n%s", scrub(tail(r.b.Log(), 60)))
}

// ownV6 is every IPv6 address the box has, the unspecified one among them, as a solicitation can
// be sent from it.
func (r *ispRig) ownV6() map[netip.Addr]bool {
	own := map[netip.Addr]bool{netip.IPv6Unspecified(): true}
	var links []struct {
		AddrInfo []kaddr `json:"addr_info"`
	}
	if out, err := r.b.NS.Try("ip", "-6", "-j", "addr", "show"); err == nil && json.Unmarshal([]byte(out), &links) == nil {
		for _, l := range links {
			for _, a := range l.AddrInfo {
				if ad, err := netip.ParseAddr(a.Local); err == nil {
					own[ad] = true
				}
			}
		}
	}
	return own
}

// capturedIP6 is one IPv6 packet from a capture.
type capturedIP6 struct {
	At       time.Time
	Src, Dst netip.Addr
	Next     byte
	Payload  []byte
}

func capturedIP6s(t testing.TB, data []byte) []capturedIP6 {
	t.Helper()
	lt, frames := readPcap(t, data)
	var out []capturedIP6
	for _, f := range frames {
		ip := ipOf(lt, f.Data)
		if len(ip) < 40 || ip[0]>>4 != 6 {
			continue
		}
		out = append(out, capturedIP6{At: f.At, Src: netip.AddrFrom16([16]byte(ip[8:24])), Dst: netip.AddrFrom16([16]byte(ip[24:40])), Next: ip[6], Payload: ip[40:]})
	}
	return out
}

// globalOn is a global IPv6 address the kernel has on an interface, within a prefix if one is given.
func globalOn(n *NS, dev string, in netip.Prefix) (netip.Addr, bool) {
	for _, a := range n.addrsJSON(dev) {
		ad, err := netip.ParseAddr(a.Local)
		if err != nil || a.Scope != "global" || !ad.Is6() || lifeSecs(a.Preferred) == 0 {
			continue
		}
		if !in.IsValid() || in.Contains(ad) {
			return ad, true
		}
	}
	return netip.Addr{}, false
}

// poll is eventually without the failure: it says whether the condition came true in time.
func poll(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return f()
}

// v6Default finds an IPv6 default by dev in main, of a protocol or of any but "ra" when proto is
// "static", and gives its gateway.
func v6Default(t testing.TB, n *NS, dev, proto string) (string, bool) {
	for _, rt := range routesJSON(t, n, "-6", "main") {
		if rt["dst"] != "default" || rt["dev"] != dev {
			continue
		}
		p := strOf(rt["protocol"])
		if (proto == "ra") == (p == "ra") {
			return strOf(rt["gateway"]), true
		}
	}
	return "", false
}

// sameIP says whether two spellings are one address, a zone left out.
func sameIP(a, b string) bool {
	x, err1 := netip.ParseAddr(strings.Split(a, "%")[0])
	y, err2 := netip.ParseAddr(strings.Split(b, "%")[0])
	return err1 == nil && err2 == nil && x == y
}

// pingDF sends do-not-fragment pings of a payload size, and says whether all came back.
func pingDF(n *NS, addr string, size int) bool {
	args := []string{"-c", "3", "-i", "0.2", "-W", "2", "-q", "-M", "do", "-s", strconv.Itoa(size), addr}
	if strings.Contains(addr, ":") {
		args = append([]string{"-6"}, args...)
	}
	_, err := n.Try("ping", args...)
	return err == nil
}

// pppoeFrame reads a PPPoE frame, tagged or not: its VLAN, 0 for none, its ethertype and its code.
func pppoeFrame(f []byte) (vid int, ether uint16, code byte, ok bool) {
	if v, _, et, pl, tagged := vlanFrame(f); tagged {
		if (et == 0x8863 || et == 0x8864) && len(pl) > 2 {
			return v, et, pl[1], true
		}
		return 0, 0, 0, false
	}
	if len(f) < 16 {
		return 0, 0, 0, false
	}
	et := binary.BigEndian.Uint16(f[12:])
	if et != 0x8863 && et != 0x8864 {
		return 0, 0, 0, false
	}
	return 0, et, f[15], true
}

// l2tpControl reads an L2TP control message in an Ethernet frame: who sent it, and its message
// type, 0 for a ZLB acknowledgement. ok is false for anything else, data messages among them.
func l2tpControl(f []byte) (src netip.Addr, msg int, ok bool) {
	ip := ipOf(linkEthernet, f)
	var udp []byte
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4 && ip[9] == 17:
		ihl := int(ip[0]&0xf) * 4
		if len(ip) < ihl+8 {
			return
		}
		src, udp = netip.AddrFrom4([4]byte(ip[12:16])), ip[ihl:]
	case len(ip) >= 48 && ip[0]>>4 == 6 && ip[6] == 17:
		src, udp = netip.AddrFrom16([16]byte(ip[8:24])), ip[40:]
	default:
		return
	}
	if binary.BigEndian.Uint16(udp) != 1701 && binary.BigEndian.Uint16(udp[2:]) != 1701 {
		return
	}
	// The UDP length, not the frame's: a ZLB is short enough to be padded.
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if n < 8+12 || n > len(udp) {
		return
	}
	l := udp[8:n]
	if l[0]&0x80 == 0 {
		return
	}
	if len(l) == 12 {
		return src, 0, true
	}
	// The first AVP is the Message Type: attribute 0 of vendor 0, a 2-byte value.
	if len(l) >= 12+8 && binary.BigEndian.Uint16(l[14:]) == 0 && binary.BigEndian.Uint16(l[16:]) == 0 {
		return src, int(binary.BigEndian.Uint16(l[18:])), true
	}
	return src, -1, true
}

// session is the first case: a session, its status against the kernel and the wire, and its
// default routes. It fails the whole case when there's no session, as nothing after can run.
func (r *ispRig) session(t *testing.T) {
	st := r.waitUp(t, 60*time.Second, 0)
	local, remote := strOf(st["local-address"]), strOf(st["remote-address"])
	if !contains(r.b.NS.Addrs(r.name), local+"/32") {
		t.Errorf("local-address %s, and the kernel's %s has %v", local, r.name, r.b.NS.Addrs(r.name))
	}
	if r.p.addr != "" && remote != r.p.addr {
		t.Errorf("remote-address %s, and the peer's end is %s", remote, r.p.addr)
	}
	if r.p.pool4[0].IsValid() {
		a, err := netip.ParseAddr(local)
		if err != nil || a.Less(r.p.pool4[0]) || r.p.pool4[1].Less(a) {
			t.Errorf("local-address %s is outside the peer's pool %s-%s", local, r.p.pool4[0], r.p.pool4[1])
		}
	}
	switch auth := strOf(st["auth-method"]); auth {
	case "chap", "mschap2":
		r.logf(t, "logged in with %s, the strongest the peer offered that a default client allows", auth)
	case "pap", "mschap1":
		t.Errorf("auth-method %q: a default client allows only chap and mschap2", auth)
	default:
		t.Errorf("auth-method %q", auth)
	}
	if h := r.history(); len(h) != 1 || h[0]["ended"] != "" || h[0]["local-address"] != local {
		t.Errorf("history: %v", h)
	}
	if r.kind == "pppoe" {
		r.pppoeSession(t, st)
	} else {
		r.l2tpSession(t, st)
	}
	eventually(t, 10*time.Second, "an IPv4 default by "+r.name, func() bool { ok, _ := defaultVia(t, r.b.NS, "-4", "main", r.name); return ok })
	if out := r.b.NS.Run("ip", "route", "get", remote); !strings.Contains(out, "dev "+r.name) {
		t.Errorf("the peer's end isn't reached by %s: %s", r.name, out)
	}
	r.logf(t, "session: %s to %s, mtu %v, ipv6cp %v, dns offered %v", local, remote, st["mtu"], st["ipv6cp-state"], st["dns-offered"])
}

func (r *ispRig) pppoeSession(t *testing.T, st obj) {
	sessions := sessionsOf(t, r.b.NS)
	mac := strOf(st["ac-mac"])
	if id, ok := sessions[mac]; !ok || num(st["session-id"]) != id {
		t.Errorf("ac-mac %s session-id %v, and /proc/net/pppoe has %v", mac, st["session-id"], sessions)
	}
	if st["ac-name"] == "" {
		t.Errorf("no ac-name, and a PADO has to carry one")
	}
	if r.p.service != "" && st["service-name"] != r.p.service {
		t.Errorf("service-name %v, asked for %s", st["service-name"], r.p.service)
	}
	r.logf(t, "the peer's concentrator answered, service %q, session %v", st["service-name"], st["session-id"])
	// The stack, as the kernel has it: the NIC in its bond or bridge, and the VLAN on that.
	if m := strOf(r.b.NS.LinkJSON("wan0")["master"]); m != r.master {
		t.Errorf("wan0's master is %q, not %q", m, r.master)
	}
	if r.vlan != 0 {
		l := r.b.NS.LinkJSON(r.parent)
		info, _ := l["linkinfo"].(map[string]any)
		data, _ := info["info_data"].(map[string]any)
		below := r.master
		if below == "" {
			below = "wan0"
		}
		if l["link"] != below || num(data["id"]) != r.vlan {
			t.Errorf("%s is on %v with id %v, not on %s with %d", r.parent, l["link"], data["id"], below, r.vlan)
		}
	}
	// The wire: PPPoE's frames on wan0 carry the case's tag, or none. LCP echoes go every 5 s.
	frames := captureFrames(t, r.b.NS, "wan0", "")
	time.Sleep(12 * time.Second)
	right, wrong := 0, 0
	for _, f := range frames() {
		if vid, _, _, ok := pppoeFrame(f.Data); ok {
			if vid == r.vlan {
				right++
			} else {
				wrong++
			}
		}
	}
	if right == 0 || wrong != 0 {
		t.Errorf("on wan0 in 12 s: %d PPPoE frames with VLAN %d (0 is untagged), %d with another", right, r.vlan, wrong)
	}
}

func (r *ispRig) l2tpSession(t *testing.T, st obj) {
	if st["peer-address"] != r.server || st["resolved-connect-to"] != r.server || st["underlay-route-state"] != "installed" {
		t.Errorf("peer-address %v, resolved-connect-to %v, underlay-route-state %v, and the server is %s", st["peer-address"], st["resolved-connect-to"], st["underlay-route-state"], r.server)
	}
	if st["peer-host-name"] == "" {
		t.Errorf("no peer-host-name, and an SCCRP has to carry one")
	}
	tun := r.b.NS.Run("ip", "l2tp", "show", "tunnel")
	if !strings.Contains(tun, " to "+r.server) || !strings.Contains(tun, fmt.Sprintf("Tunnel %v,", st["local-tunnel-id"])) {
		t.Errorf("ip l2tp show tunnel:\n%s\nstatus: tunnel %v to %s", tun, st["local-tunnel-id"], r.server)
	}
	r.logf(t, "the peer's L2TP server answered (host name, vendor and firmware given: %v %v %v), protocol %v, sequencing send %v recv %v",
		st["peer-host-name"] != "", st["peer-vendor-name"] != "", st["peer-firmware-revision"] != "", st["peer-protocol-version"], st["send-sequencing"], st["recv-sequencing"])
}

// mtu: the kernel's and status's MTU are what the peer negotiates, and a do-not-fragment ping of
// that size crosses on both families, with one byte more refused as the control.
func (r *ispRig) mtu(t *testing.T) {
	st := r.status()
	want := r.p.l2tpMTU
	if r.maxMTU > 0 {
		want = min(want, r.maxMTU)
	}
	if r.kind == "pppoe" {
		want = r.p.pppoeMTU
		asked := min(r.parentMTU-8, 1500)
		honoured := !(asked > 1492 && want < asked)
		if st["ppp-max-payload-honoured"] != honoured {
			t.Errorf("asked for %d on a %d parent, got %d: ppp-max-payload-honoured %v, not %v (max-payload %v)", asked, r.parentMTU, want,
				st["ppp-max-payload-honoured"], honoured, st["ppp-max-payload"])
		}
		r.logf(t, "asked for %d, the peer offered max-payload %v", asked, st["ppp-max-payload"])
	}
	if k := r.b.NS.MTU(r.name); k != want || num(st["mtu"]) != want {
		t.Errorf("the kernel's MTU on %s is %d and status says %v, and the peer negotiates %d", r.name, k, st["mtu"], want)
	}
	remote := strOf(st["remote-address"])
	if !pingDF(r.b.NS, remote, want-28) {
		t.Errorf("a %d-byte DF ping to %s didn't cross", want, remote)
	}
	if pingDF(r.b.NS, remote, want-27) {
		t.Errorf("a %d-byte DF ping crossed, so the size check could pass with anything", want+1)
	}
	if st["ipv6cp-state"] != "opened" {
		t.Skipf("IPv6CP is %v, so there's no IPv6 to send the full size on; IPv4 only", st["ipv6cp-state"])
	}
	rll := strOf(st["remote-ipv6-address"]) + "%" + r.name
	if !pingDF(r.b.NS, rll, want-48) {
		t.Errorf("a %d-byte IPv6 ping to %s didn't cross", want, rll)
	}
	if pingDF(r.b.NS, rll, want-47) {
		t.Errorf("a %d-byte IPv6 ping crossed", want+1)
	}
}

// peerNames are pppd's log lines that carry the peer's own name for itself: the PADO's AC name,
// the CHAP challenger's name and the peer's messages. The peer is never named in what the tests
// print, as nothing in this repo names it.
var peerNames = regexp.MustCompile(`(?m)(Access-Concentrator:|AC-Name|ac-name|ACNAME|name = "|Remote message:|Vendor|vendor|Host Name|host-name|firmware|Firmware|msg = ")[^\n]*`)

func scrub(log string) string { return peerNames.ReplaceAllString(log, "$1 <the peer>") }

var pppdDNS = regexp.MustCompile(`(primary|secondary)\s+DNS address (\S+)`)

// dns: the servers IPCP offered, by status, by pppd's own log, as the resolver's dynamic servers
// and in unbound's own forwards. IPCP carries IPv4 servers only.
func (r *ispRig) dns(t *testing.T) {
	if len(r.p.dns) == 0 {
		t.Skip("FW_PEER_DNS unset: what the peer offers in IPCP isn't known, so there's nothing to check it against")
	}
	st := r.status()
	var logged []string
	for _, m := range pppdDNS.FindAllStringSubmatch(r.pppLog(), -1) {
		logged = append(logged, m[2])
	}
	offered := fmt.Sprint(st["dns-offered"])
	for _, d := range r.p.dns {
		if !strings.Contains(offered, d) || !contains(logged, d) {
			t.Errorf("%s: dns-offered %s, pppd's log %v", d, offered, logged)
		}
	}
	owner := r.kind + "-client:" + r.name
	until(t, 20*time.Second, "the offered servers in unbound's forwards", func() (bool, string) {
		f := rootForwards(t, r.b, r.dnsDir)
		for _, d := range r.p.dns {
			if !contains(strings.Fields(f), d) {
				return false, "forwards: " + f
			}
		}
		return true, ""
	})
	rows := dynRows(r.b)
	for _, d := range r.p.dns {
		found := false
		for _, row := range rows {
			if row["owner"] == owner && strings.Contains(fmt.Sprint(row), d) {
				found = true
			}
		}
		if !found {
			t.Errorf("no /ip/dns/dynamic-server row for %s owned by %s: %v", d, owner, rows)
		}
	}
}

func (r *ispRig) ipv4Traffic(t *testing.T) {
	remote := strOf(r.status()["remote-address"])
	if !r.b.NS.Ping(remote) {
		t.Errorf("no IPv4 traffic to the peer's end, %s", remote)
	}
}

func (r *ispRig) ipv4Beyond(t *testing.T) {
	if r.p.target4 == "" {
		t.Skip("FW_PEER_TARGET4 unset: no address behind the peer to reach through the session; the peer's own end is pinged in ipv4-traffic")
	}
	if out := r.b.NS.Run("ip", "route", "get", r.p.target4); !strings.Contains(out, "dev "+r.name) {
		t.Fatalf("%s isn't routed by %s: %s", r.mask(r.p.target4), r.name, r.mask(out))
	}
	if r.quiet {
		r.burst(t, r.b.NS, nil, r.p.target4, r.p.target4b)
		return
	}
	if !r.b.NS.Ping(r.p.target4) {
		t.Errorf("no IPv4 traffic through the session to %s", r.p.target4)
	}
}

// burst is the real service's traffic check: across a real ISP's link one lost or rate-limited
// echo proves nothing, so five go to each target over a few seconds, and any reply passes. The
// peer's checks stay strict, every echo answered.
func (r *ispRig) burst(t *testing.T, n *NS, args []string, targets ...string) {
	t.Helper()
	got, sent := 0, 0
	for _, to := range targets {
		if to == "" {
			continue
		}
		a := append(append([]string{}, args...), "-c", "5", "-i", "0.8", "-W", "3", to)
		if strings.Contains(to, ":") {
			a = append([]string{"-6"}, a...)
		}
		out, _ := n.Try("ping", a...)
		k := 0
		if m := regexp.MustCompile(`(\d+) (packets )?received`).FindStringSubmatch(out); m != nil {
			k, _ = strconv.Atoi(m[1])
		}
		sent += 5
		got += k
		r.logf(t, "%d of 5 echoes to %s came back", k, to)
	}
	if got == 0 {
		t.Errorf("none of %d echoes to %d targets came back through the session", sent, sent/5)
	}
}

// ipv6LinkLocal: IPv6CP open, each side's link-local address against the kernel and status, the
// session's static IPv6 default by the peer's, and traffic to it.
func (r *ispRig) ipv6LinkLocal(t *testing.T) {
	st := r.status()
	if st["ipv6cp-state"] != "opened" {
		t.Fatalf("IPv6CP is %v: the peer offers IPv6 on its sessions, so it has to open", st["ipv6cp-state"])
	}
	local, remote := strOf(st["local-ipv6-address"]), strOf(st["remote-ipv6-address"])
	ll, err1 := netip.ParseAddr(local)
	rl, err2 := netip.ParseAddr(remote)
	if err1 != nil || err2 != nil || !ll.IsLinkLocalUnicast() || !rl.IsLinkLocalUnicast() {
		t.Fatalf("local-ipv6-address %q, remote-ipv6-address %q", local, remote)
	}
	found := false
	for _, a := range r.b.NS.addrsJSON(r.name) {
		if sameIP(a.Local, local) && a.Scope == "link" {
			found = true
		}
	}
	if !found {
		t.Errorf("the kernel's %s hasn't %s: %v", r.name, local, r.b.NS.addrsJSON(r.name))
	}
	low := func(a netip.Addr) string {
		var id [16]byte
		b := a.As16()
		copy(id[8:], b[8:])
		return netip.AddrFrom16(id).String()
	}
	if st["local-ipv6-interface-id"] != low(ll) || st["remote-ipv6-interface-id"] != low(rl) {
		t.Errorf("interface ids %v and %v, from %s and %s", st["local-ipv6-interface-id"], st["remote-ipv6-interface-id"], local, remote)
	}
	if !r.llReachable(t, remote) {
		t.Errorf("the peer's link-local address %s doesn't answer", remote)
	}
	r.v6DefaultOrSkip(t, 10*time.Second, remote)
}

// ipv6RA: router advertisements on the session, read from a capture since before it came up.
// One the box never solicited is the box's failure, one the peer never sent is the peer's limit,
// and what an RA does advertise has to reach the kernel: its default, and a SLAAC address in each
// autonomous /64.
func (r *ispRig) ipv6RA(t *testing.T) {
	st := r.status()
	if st["ipv6cp-state"] != "opened" {
		t.Fatalf("IPv6CP is %v", st["ipv6cp-state"])
	}
	// The kernel solicits three times, 4 s apart, once the session's link-local address is up.
	poll(20*time.Second, func() bool { _, ok := globalOn(r.b.NS, r.name, netip.Prefix{}); return ok })
	rs, ras := r.raEvidence(t)
	if rs == 0 {
		t.Fatalf("the box sent no router solicitation, so the peer had nothing to answer (accept_ra %s)", r.b.NS.Sysctl("net.ipv6.conf."+r.name+".accept_ra"))
	}
	if len(ras) == 0 {
		t.Skipf("the peer sent no router advertisement on the session, to %d solicitations: it doesn't advertise on its PPP links, so no RA default or SLAAC to test", rs)
	}
	last := ras[len(ras)-1]
	for _, ra := range ras {
		r.logf(t, "RA from %s: lifetime %d, M %v O %v, MTU %d, prefixes %+v, DNS %+v", ra.Src, ra.Lifetime, ra.Managed, ra.Other, ra.MTU, ra.Prefixes, ra.DNS)
	}
	if last.Lifetime > 0 {
		eventually(t, 10*time.Second, "the RA's default in the kernel", func() bool {
			gw, ok := v6Default(t, r.b.NS, r.name, "ra")
			return ok && sameIP(gw, last.Src)
		})
	}
	var auto []netip.Prefix
	for _, pio := range last.Prefixes {
		if pr, err := netip.ParsePrefix(pio.Prefix); err == nil && pio.Auto && pio.Valid > 0 && pr.Bits() == 64 {
			auto = append(auto, pr)
		}
	}
	if len(auto) == 0 {
		t.Skipf("the peer's RA carries no autonomous /64, so there's no SLAAC address to make: %+v", last.Prefixes)
	}
	for _, pr := range auto {
		eventually(t, 15*time.Second, r.mask("a SLAAC address in "+pr.String()+" on "+r.name), func() bool {
			a, ok := globalOn(r.b.NS, r.name, pr)
			if ok {
				r.slaac = a
			}
			return ok
		})
	}
	r.logf(t, "SLAAC: %s", r.slaac)
}

// ipv6PD: a prefix delegated over DHCPv6 on the session, from the peer's range at its length, in
// the pool, as the LAN's /64 in the kernel, advertised to the LAN host, which makes an address in
// it, and in the open session's history row. No answer at all to the box's solicits is the
// peer's limit; an answer the client didn't take is a failure.
func (r *ispRig) ipv6PD(t *testing.T) {
	if !r.pd.IsValid() {
		t.Skipf("the peer delegates no prefix to %s sessions (FW_PEER_PD or FW_PEER_L2TP_PD unset)", r.kind)
	}
	var got netip.Prefix
	ok := poll(60*time.Second, func() bool {
		p, err := netip.ParsePrefix(strOf(r.b.Status("/ipv6/dhcp-client", r.dhcp)["prefix"]))
		got = p
		return err == nil
	})
	data := r.dhcp6()
	if !ok {
		own := r.ownV6()
		mine, theirs := map[byte]int{}, map[byte]int{}
		for _, p := range capturedIP6s(t, data) {
			if p.Next != 17 || len(p.Payload) < 9 {
				continue
			}
			if own[p.Src] {
				mine[p.Payload[8]]++
			} else {
				theirs[p.Payload[8]]++
			}
		}
		st := r.b.Status("/ipv6/dhcp-client", r.dhcp)
		switch {
		case len(mine) == 0:
			t.Fatalf("the box sent no DHCPv6 message on %s in 60 s: client %v", r.name, st)
		case len(theirs) == 0:
			t.Skipf("the peer answered none of the box's DHCPv6 messages on the session in 60 s (sent, by type: %v): it delegates nothing here", mine)
		default:
			t.Fatalf("the peer answered (by type: %v, the box's: %v), and the client has no prefix: %v", theirs, mine, st)
		}
	}
	if !r.pd.Contains(got.Addr()) || got.Bits() != r.p.pdLen {
		t.Errorf("delegated %s, and the peer delegates /%d from %s", got, r.p.pdLen, r.pd)
	}
	r.delegated = got
	if a := strOf(r.b.Status("/ipv6/pool", "isp")["actual-prefix"]); a != got.String() {
		t.Errorf("the pool's actual-prefix is %s, the delegation %s", a, got)
	}
	gw := got.Addr().As16()
	gw[15] = 1
	want := netip.AddrFrom16(gw).String() + "/64"
	eventually(t, 20*time.Second, r.mask("the LAN's "+want+" in the kernel"), func() bool { return contains(r.b.NS.Addrs("lan0"), want) })
	eventually(t, 30*time.Second, r.mask("the LAN host's SLAAC address in "+got.String()), func() bool {
		a, ok := globalOn(r.lan, "e0", got)
		r.lanAddr = a
		return ok
	})
	until(t, 15*time.Second, "the open session's prefix in the history", func() (bool, string) {
		h := r.history()
		return len(h) > 0 && h[len(h)-1]["prefix"] == got.String(), fmt.Sprint(h)
	})
	r.logf(t, "delegated %s, the LAN host has %s", got, r.lanAddr)
}

func (r *ispRig) ipv6Beyond(t *testing.T) {
	if r.p.target6 == "" {
		t.Skip("FW_PEER_TARGET6 unset: no global address behind the peer to reach; IPv6 traffic is the link-local ping in ipv6-link-local")
	}
	if out := r.b.NS.Run("ip", "-6", "route", "get", r.p.target6); !strings.Contains(out, "dev "+r.name) {
		t.Fatalf("%s isn't routed by %s: %s", r.mask(r.p.target6), r.name, r.mask(out))
	}
	switch {
	case r.quiet && r.lanAddr.IsValid():
		r.burst(t, r.lan, nil, r.p.target6, r.p.target6b)
	case r.quiet && r.slaac.IsValid():
		r.burst(t, r.b.NS, []string{"-I", r.slaac.String()}, r.p.target6, r.p.target6b)
	case r.lanAddr.IsValid():
		// Forwarded from the delegated /64, so the peer's route to the delegation is used too.
		if _, err := r.lan.Try("ping", "-6", "-c", "3", "-i", "0.2", "-W", "2", "-q", r.p.target6); err != nil {
			t.Errorf("the LAN host at %s can't reach %s through the session", r.lanAddr, r.p.target6)
		}
	case r.slaac.IsValid():
		if _, err := r.b.NS.Try("ping", "-6", "-c", "3", "-i", "0.2", "-W", "2", "-q", "-I", r.slaac.String(), r.p.target6); err != nil {
			t.Errorf("no IPv6 traffic from %s to %s through the session", r.slaac, r.p.target6)
		}
	default:
		t.Skip("no global IPv6 source: the peer gave neither a SLAAC prefix nor a delegation")
	}
}

// auth: each method the peer offers, on its own, logs in, and status says which it was.
func (r *ispRig) auth(t *testing.T) {
	for _, m := range []string{"pap", "chap", "mschap2"} {
		n := len(r.history())
		x := r.b.Begin()
		x.Set(r.path, r.name, obj{"allow": []string{m}})
		x.Commit()
		st := r.waitUp(t, 60*time.Second, n)
		if st["auth-method"] != m {
			t.Errorf("allow %s, and auth-method is %v", m, st["auth-method"])
		}
		if m == "chap" || m == "mschap2" {
			r.logf(t, "%s: the peer gave a CHAP name: %v", m, st["ppp-peer-name"] != "")
		}
	}
	n := len(r.history())
	x := r.b.Begin()
	x.Set(r.path, r.name, obj{"allow": nil})
	x.Commit()
	r.waitUp(t, 60*time.Second, n)
}

// back checks a new session has what the first had: both defaults, traffic on both families, the
// SLAAC address and the delegation.
func (r *ispRig) back(t *testing.T) {
	st := r.status()
	eventually(t, 15*time.Second, "an IPv4 default by "+r.name, func() bool { ok, _ := defaultVia(t, r.b.NS, "-4", "main", r.name); return ok })
	if !r.b.NS.Ping(strOf(st["remote-address"])) {
		t.Errorf("no IPv4 traffic to the peer's end after the new session")
	}
	if st["ipv6cp-state"] != "opened" {
		t.Errorf("IPv6CP is %v in the new session", st["ipv6cp-state"])
		return
	}
	remote := strOf(st["remote-ipv6-address"])
	if !r.llReachable(t, remote) {
		t.Errorf("the peer's link-local address doesn't answer after the new session")
	}
	if r.slaac.IsValid() {
		pr := netip.PrefixFrom(r.slaac, 64).Masked()
		eventually(t, 30*time.Second, r.mask("a SLAAC address in "+pr.String()+" again"), func() bool { _, ok := globalOn(r.b.NS, r.name, pr); return ok })
	}
	if r.delegated.IsValid() {
		var got string
		until(t, 60*time.Second, "a delegation again", func() (bool, string) {
			got = strOf(r.b.Status("/ipv6/dhcp-client", r.dhcp)["prefix"])
			return got != "", got
		})
		r.logf(t, "delegated %s, before %s", got, r.delegated)
		if p, err := netip.ParsePrefix(got); err == nil {
			eventually(t, 30*time.Second, r.mask("the LAN host's address in "+got), func() bool { _, ok := globalOn(r.lan, "e0", p); return ok })
		}
	}
	r.v6DefaultOrSkip(t, 15*time.Second, remote)
}

// reconnect: the box ends the session and dials again, and the history keeps the old one's end.
func (r *ispRig) reconnect(t *testing.T) {
	n := len(r.history())
	r.b.Action("/rest"+r.path+"/"+r.name+"/action/reconnect", obj{})
	r.waitUp(t, 60*time.Second, n)
	h := r.history()
	old := h[len(h)-2]
	if old["end-reason"] != "operator" {
		t.Errorf("the reconnected session's end-reason is %v", old["end-reason"])
	}
	if r.delegated.IsValid() && old["prefix"] != r.delegated.String() {
		t.Errorf("the ended session's prefix is %v, and %s was delegated in it", old["prefix"], r.delegated)
	}
	r.back(t)
}

// peerDrop: the peer ends the session, by FW_PEER_DROP_CMD, and the box notices, says why and
// dials again.
func (r *ispRig) peerDrop(t *testing.T) {
	if r.p.dropCmd == "" {
		t.Skip("FW_PEER_DROP_CMD unset: nothing here can tell the peer to end a session")
	}
	n := len(r.history())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "sh", "-c", r.p.dropCmd).CombinedOutput(); err != nil {
		t.Fatalf("FW_PEER_DROP_CMD: %v\n%s", err, out)
	}
	dropped := time.Now()
	until(t, 30*time.Second, "the dropped session ended", func() (bool, string) {
		h := r.history()
		return len(h) > n || (len(h) == n && h[n-1]["ended"] != ""), fmt.Sprint(r.status()["status"])
	})
	noticed := time.Since(dropped)
	r.waitUp(t, 90*time.Second, n)
	h := r.history()
	why := strOf(h[n-1]["end-reason"])
	if why == "" || why == "operator" {
		t.Errorf("the session the peer ended has end-reason %q", why)
	}
	r.logf(t, "the peer's drop: noticed in %s as %q, a new session %s after it", noticed.Round(100*time.Millisecond), why, time.Since(dropped).Round(100*time.Millisecond))
	r.back(t)
}

// teardown: disabled ends the session cleanly, the peer acknowledges it, and the session's
// interface, routes and servers go. Then the peer's given time to forget it.
func (r *ispRig) teardown(t *testing.T) {
	st := r.status()
	var wire func() []pcapPacket
	if r.kind == "pppoe" {
		wire = captureFrames(t, r.b.NS, "wan0", "")
	} else {
		wire = captureFrames(t, r.b.NS, "wan0", "udp port 1701")
	}
	x := r.b.Begin()
	x.Set(r.path, r.name, obj{"disabled": true})
	x.Commit()
	eventually(t, 20*time.Second, r.name+" gone", func() bool { return !r.b.NS.Has(r.name) })
	frames := wire()
	log := r.pppLog()
	if !strings.Contains(log, "sent [LCP TermReq") || !strings.Contains(log, "rcvd [LCP TermAck") {
		t.Errorf("no LCP Terminate-Request sent and acknowledged by the peer in pppd's log:\n%s", scrub(tail(log, 20)))
	}
	if r.kind == "pppoe" {
		peer, padt := strOf(st["ac-mac"]), 0
		for _, f := range frames {
			if _, et, code, ok := pppoeFrame(f.Data); ok && et == 0x8863 && code == 0xa7 && len(f.Data) > 12 && !strings.EqualFold(fmt.Sprintf("%x", f.Data[6:12]), strings.ReplaceAll(peer, ":", "")) {
				padt++
			}
		}
		if padt == 0 {
			t.Errorf("the box sent no PADT")
		}
	} else {
		server := netip.MustParseAddr(r.server)
		var stop time.Time
		acked := false
		for _, f := range frames {
			src, msg, ok := l2tpControl(f.Data)
			switch {
			case !ok:
			case src != server && (msg == 4 || msg == 14) && stop.IsZero():
				stop = f.At
			case src == server && !stop.IsZero() && !f.At.Before(stop):
				acked = true
			}
		}
		if stop.IsZero() || !acked {
			t.Errorf("the box's CDN or StopCCN sent at %v, acknowledged by the server: %v", stop, acked)
		}
		eventually(t, 10*time.Second, "the kernel's tunnel gone", func() bool {
			out, _ := r.b.NS.Try("ip", "l2tp", "show", "tunnel")
			return strings.TrimSpace(out) == ""
		})
	}
	eventually(t, 10*time.Second, "the session's defaults gone", func() bool {
		ok4, _ := defaultVia(t, r.b.NS, "-4", "main", r.name)
		_, ok6 := v6Default(t, r.b.NS, r.name, "static")
		return !ok4 && !ok6
	})
	if len(r.p.dns) > 0 {
		until(t, 20*time.Second, "the session's servers gone", func() (bool, string) {
			f := rootForwards(t, r.b, r.dnsDir)
			for _, row := range dynRows(r.b) {
				if row["owner"] == r.kind+"-client:"+r.name {
					return false, fmt.Sprint(row)
				}
			}
			for _, d := range r.p.dns {
				if contains(strings.Fields(f), d) {
					return false, "forwards: " + f
				}
			}
			return true, ""
		})
	}
	if h := r.history(); len(h) == 0 || h[len(h)-1]["ended"] == "" || h[len(h)-1]["end-reason"] != "operator" {
		t.Errorf("the history once disabled: %v", h)
	}
	if s := r.status()["status"]; s != "disabled" {
		t.Errorf("status %v once disabled", s)
	}
	time.Sleep(r.p.settle)
	r.down = true
}

// ndLimits: with the session up and the LAN advertising, values past Flintwall's own router
// advertisement limits (E-ND-2, E-ND-3), which the daemon itself doesn't enforce, are refused
// through the API and never reach the daemon or the LAN, and the in-limit twins do. The LAN host's
// link flaps to ask for an advertisement. The peer has no part in this; it runs here so the limits
// are shown on a box that is holding a live WAN session, and that session is read to be untouched.
func (r *ispRig) ndLimits(t *testing.T) {
	if r.ndRow == "" {
		t.Skip("the case has no LAN advertisement row")
	}
	before := r.status()["status"]
	rig := &ndLimitsRig{b: r.b, row: r.ndRow, host: r.lan, dev: "e0", fresh: freshOn(r.lan, "e0")}
	rig.checkLimits(t)
	if now := r.status()["status"]; before != "connected" || now != "connected" {
		t.Errorf("the session was %v before the limits and is %v after", before, now)
	}
}

// release ends the session however the case ended, so the peer's one session per host is free for
// the next, and gives the NIC back free of any bond or bridge.
func (r *ispRig) release() {
	if !r.down && r.committed && r.b.cmd != nil {
		x := r.b.Begin()
		x.Set(r.path, r.name, obj{"disabled": true})
		x.commitAcked()
		poll(20*time.Second, func() bool { return !r.b.NS.Has(r.name) })
		time.Sleep(r.p.settle)
	}
	// The daemon first, so it doesn't put the NIC back in its bond or bridge.
	r.b.Stop()
	r.b.NS.Try("ip", "link", "set", "wan0", "nomaster")
}

// run runs a case's checks in order, each a subtest, so what the peer can't do shows as a skip
// with its reason. Without a session nothing else can run, and it goes straight to the teardown.
func (r *ispRig) run(t *testing.T, withAuth bool) {
	defer r.debug()
	if !t.Run("session", r.session) {
		t.Run("teardown", r.teardown)
		return
	}
	t.Run("mtu", r.mtu)
	t.Run("dns", r.dns)
	t.Run("ipv4-traffic", r.ipv4Traffic)
	t.Run("ipv4-beyond-peer", r.ipv4Beyond)
	t.Run("ipv6-link-local", r.ipv6LinkLocal)
	t.Run("ipv6-ra", r.ipv6RA)
	t.Run("ipv6-pd", r.ipv6PD)
	t.Run("ipv6-beyond-peer", r.ipv6Beyond)
	t.Run("nd-limits", r.ndLimits)
	// The PPP client and session status, read with the session up and addresses of both families on it (A-3462).
	t.Run("status-types", func(t *testing.T) { assertStatusTypes(t, r.b) })
	if withAuth {
		t.Run("auth", r.auth)
	}
	t.Run("reconnect", r.reconnect)
	t.Run("peer-drop", r.peerDrop)
	t.Run("teardown", r.teardown)
}

// pppoePeerCase runs a PPPoE case: under puts the parent's rows in and names the parent.
func pppoePeerCase(t *testing.T, needVLAN bool, master string, parentMTU int, withAuth bool, under func(x *Tx, p *peerLab) string) {
	p := peerLabOf(t)
	if needVLAN && p.vlan == 0 {
		t.Skip("FW_PEER_VLAN unset: the peer serves PPPoE on no VLAN")
	}
	r := newISPRig(t, p, "pppoe")
	r.parentMTU, r.pd, r.master = parentMTU, p.pd, master
	if needVLAN {
		r.vlan = p.vlan
	}
	client := obj{"name": "ppp0"}
	if p.service != "" {
		client["service-name"] = p.service
	}
	r.commit(func(x *Tx) { r.parent = under(x, p); client["interface"] = r.parent }, client)
	r.run(t, withAuth)
}

// T-PEER-1: PPPoE on the NIC itself, the way most ISPs deliver it on fibre or cable. The parent is
// 1508, so the box asks for 1500 (RFC 4638), and a peer that doesn't do it gives its own MTU with
// ppp-max-payload-honoured saying no. Each login method the peer offers is tried alone.
func TestPeerPPPoEUntagged(t *testing.T) {
	pppoePeerCase(t, false, "", 1508, true, func(x *Tx, p *peerLab) string {
		x.Add("/interface/ethernet", obj{"default-name": "wan0", "mtu": 1508})
		return "wan0"
	})
}

// T-PEER-2: PPPoE on a VLAN of the NIC, the way many ISPs deliver it on a VDSL or fibre line.
func TestPeerPPPoEOnVLAN(t *testing.T) {
	pppoePeerCase(t, true, "", 1500, false, func(x *Tx, p *peerLab) string {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/interface/vlan", obj{"name": "wanv", "parent": "wan0", "vlan-id": p.vlan})
		return "wanv"
	})
}

// T-PEER-3: PPPoE on a VLAN whose parent is a bond, with the NIC its member.
func TestPeerPPPoEOnVLANOnBond(t *testing.T) {
	pppoePeerCase(t, true, "bond0", 1500, false, func(x *Tx, p *peerLab) string {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/interface/bond", obj{"name": "bond0", "mode": "active-backup", "slaves": []string{"wan0"}})
		x.Add("/interface/vlan", obj{"name": "wanv", "parent": "bond0", "vlan-id": p.vlan})
		return "wanv"
	})
}

// T-PEER-3: PPPoE on a VLAN whose parent is a bridge, with the NIC its port.
func TestPeerPPPoEOnVLANOnBridge(t *testing.T) {
	pppoePeerCase(t, true, "br0", 1500, false, func(x *Tx, p *peerLab) string {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/interface/bridge", obj{"name": "br0"})
		x.Add("/interface/bridge/port", obj{"interface": "wan0", "bridge": "br0"})
		x.Add("/interface/vlan", obj{"name": "wanv", "parent": "br0", "vlan-id": p.vlan})
		return "wanv"
	})
}

// T-PEER-4: L2TP to the peer over IPv4, the server on the NIC's own subnet, pinned to wan0. Each
// login method the peer offers is tried alone.
func TestPeerL2TP(t *testing.T) {
	p := peerLabOf(t)
	if p.l2tpServer == "" || p.l2tpLocal == "" {
		t.Skip("FW_PEER_L2TP_SERVER or FW_PEER_L2TP_LOCAL unset: the peer has no L2TP address here")
	}
	r := newISPRig(t, p, "l2tp")
	r.server, r.pd = p.l2tpServer, p.l2tpPD
	r.commit(func(x *Tx) {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/ip/address", obj{"address": p.l2tpLocal, "interface": "wan0"})
	}, obj{"name": "l2tp0", "connect-to": p.l2tpServer, "underlay-interface": "wan0"})
	r.run(t, true)
}

// T-PEER-5: L2TP to the peer over IPv6, which the test ISP can't do (A-229). A peer that answers
// none of the box's SCCRQs doesn't take L2TP over IPv6, and that's a skip with its reason; an
// answer and no session is a failure.
func TestPeerL2TPOverIPv6(t *testing.T) {
	p := peerLabOf(t)
	if p.l2tpServer6 == "" || p.l2tpLocal6 == "" {
		t.Skip("FW_PEER_L2TP_SERVER6 or FW_PEER_L2TP_LOCAL6 unset: the peer has no IPv6 L2TP address here")
	}
	r := newISPRig(t, p, "l2tp")
	r.server = netip.MustParseAddr(p.l2tpServer6).String()
	// IPv6, UDP, L2TP and PPP take about 60 bytes of a 1500 path, so 1440 fits and the default 1450
	// doesn't (W-L2TP-5).
	r.maxMTU = 1440
	// tcpdump won't start on a NIC that's down, and nothing has brought wan0 up yet.
	r.b.NS.IP("link", "set", "wan0", "up")
	wire := captureFrames(t, r.b.NS, "wan0", "udp port 1701")
	r.commit(func(x *Tx) {
		x.Add("/interface/ethernet", obj{"default-name": "wan0"})
		x.Add("/ipv6/address", obj{"address": p.l2tpLocal6, "interface": "wan0", "no-dad": true})
	}, obj{"name": "l2tp0", "connect-to": r.server, "underlay-interface": "wan0", "max-mtu": 1440, "max-mru": 1440})
	defer r.debug()
	server := netip.MustParseAddr(r.server)
	ok := poll(45*time.Second, func() bool {
		st := r.status()
		return st["status"] == "connected" && st["ipcp-state"] == "opened"
	})
	frames := wire()
	if !ok {
		sccrq, answers := 0, 0
		for _, f := range frames {
			src, msg, ok := l2tpControl(f.Data)
			switch {
			case !ok:
			case src == server:
				answers++
			case msg == 1:
				sccrq++
			}
		}
		switch {
		case sccrq == 0:
			t.Fatalf("the box sent no SCCRQ to %s over IPv6: %v", r.server, r.status())
		case answers == 0:
			t.Skipf("the peer answered none of %d SCCRQs over IPv6: it doesn't take L2TP over IPv6", sccrq)
		default:
			t.Fatalf("the peer answered over IPv6 (%d packets), and there's no session: %v", answers, r.status())
		}
	}
	if !t.Run("session", r.session) {
		t.Run("teardown", r.teardown)
		return
	}
	t.Run("mtu", r.mtu)
	t.Run("ipv4-traffic", r.ipv4Traffic)
	t.Run("ipv6-link-local", r.ipv6LinkLocal)
	t.Run("teardown", r.teardown)
}
