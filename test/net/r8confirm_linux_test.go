//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// R8-DATA-1: the routing show actions answer a token that holds only read on /routing, on both families, and
// the same token cannot write. The actions are declared `Needs: read` and read-only; this drives them over the network
// listener with a bearer token, which the earlier lab tests (the harness's admin socket) did not. Controls: a token
// scoped to another object is refused the same action (so a 200 is the scope's answer and not an open door), and the
// read token's own attempt to stage a row is refused (so the token really is read-only).

// readTokens adds a group, a user and two tokens to a candidate: one that reads /routing, one that reads /ip.
func readTokens(x *Tx, from []string) (routing, other apiToken, cert string) {
	x.Add("/system/user/group", obj{"name": "viewers", "path-rules": []string{"/routing:read", "/ip:read"}, "login-channels": []string{"api"}})
	x.Add("/system/user", obj{"name": "viewer", "group": "viewers", "allowed-address": from})
	routing = addToken(x, obj{"name": "routing-read", "user": "viewer", "scope": []string{"/routing:read"}, "allowed-from": from})
	other = addToken(x, obj{"name": "ip-read", "user": "viewer", "scope": []string{"/ip:read"}, "allowed-from": from})
	cert = x.Add("/system/certificate", obj{"name": "apicert", "source": "self-signed", "subject-alt-name": []string{"192.0.2.66", "2001:db8:41::1", "203.0.113.2", "2001:db8:a::2", "fw.example.test"}})
	return
}

// startAPI serves the API with the certificate once it is made (a row first and the switch after it has a certificate).
func startAPI(t *testing.T, b *Box, cert string) {
	t.Helper()
	eventually(t, 60*time.Second, "the certificate is made", func() bool { return strings.Contains(b.certPEM(cert), "BEGIN CERTIFICATE") })
	x := b.Begin()
	// No zone names a management service on these boxes, so the Host check knows no address of the box: it is told.
	x.Set("/system/service/web", "", obj{"certificate": cert, "allowed-hosts": []string{"192.0.2.66", "2001:db8:41::1", "203.0.113.2", "2001:db8:a::2"}})
	x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort, "certificate": cert})
	x.Commit()
	waitAPI(t, b)
}

// withAPIService gives a box the web process the API service runs in (as newWebRig does), before it starts.
func withAPIService(t *testing.T, b *Box) {
	t.Helper()
	os.Chmod(b.dir, 0o711)
	prog, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-web"))
	if err != nil {
		t.Fatalf("this needs flintwall-web in FLINTWALL_BIN, as test/lab/run-net-tests.sh builds it: %v", err)
	}
	progPath := filepath.Join(b.dir, "flintwall-web")
	if err := os.WriteFile(progPath, prog, 0o755); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--web-sock", filepath.Join(b.dir, "web.sock"), "--web-dir", filepath.Join(b.dir, "web"), "--web-binary", progPath,
		"--web-user", "988:988", "--reconcile-interval", "2s")
}

func waitAPI(t *testing.T, b *Box) {
	t.Helper()
	if !poll(60*time.Second, func() bool { return b.Status("/system/service/api", "")["state"] == "running" }) {
		t.Fatalf("the API service is not running: %v | log: %s", b.Status("/system/service/api", ""), b.Log())
	}
}

// tokenCall is curl from a namespace to the box's API listener: the status code and body.
func tokenCall(t *testing.T, ns *NS, addr, method, path, token, cand string, body any) (string, string) {
	t.Helper()
	args := []string{"-sk", "--max-time", "10", "-o", "/dev/stdout", "-w", "\n%{http_code}", "-X", method, "-H", "Authorization: Bearer " + token}
	if cand != "" {
		args = append(args, "-H", "X-Flintwall-Candidate: "+cand)
	}
	if body != nil {
		raw, _ := json.Marshal(body)
		args = append(args, "-H", "Content-Type: application/json", "-d", string(raw))
	}
	out, _ := ns.Try("curl", append(args, "https://"+net.JoinHostPort(addr, strconv.Itoa(apiPort))+path)...)
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return "000", ""
	}
	return strings.TrimSpace(out[i+1:]), out[:i]
}

// refusedWrite stages a row with the token: the open of a candidate may itself be refused, and either way no row is staged.
func refusedWrite(t *testing.T, ns *NS, addr, token, path string, row obj) (string, bool) {
	t.Helper()
	c, b := tokenCall(t, ns, addr, "POST", "/rest/candidate", token, "", nil)
	if c != "201" {
		return "candidate " + c, true
	}
	var cand struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(b), &cand)
	c, _ = tokenCall(t, ns, addr, "POST", "/rest"+path, token, cand.ID, row)
	return "stage " + c, c == "403"
}

func TestR8ConfirmReadTokenDrivesBFDShowSessions(t *testing.T) {
	l := newBFDLab(t, func(b *Box) { withAPIService(t, b) })
	x := l.b.Begin()
	x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/bfd", obj{"name": "n4", "scope": "neighbor", "neighbor-address": bfdFar4, "neighbor-interface": "wan0"})
	x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": bfdFar6, "neighbor-interface": "wan0"})
	rt, other, cert := readTokens(x, []string{"203.0.113.0/24", "2001:db8:a::/64"})
	x.Commit()
	l.neighbour("interface \"isp0\" { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; };\nneighbor " + bfdBox4 + " dev \"isp0\";\nneighbor " + bfdBox6 + " dev \"isp0\";")
	for _, far := range []string{bfdFar4, bfdFar6} {
		if !poll(40*time.Second, func() bool { return l.boxSession(far) == "Up" }) {
			t.Fatalf("no session up to %s: %s", far, l.birdc("show bfd sessions all"))
		}
	}
	startAPI(t, l.b, cert)
	for _, f := range []struct{ name, addr, far string }{{"IPv4", bfdBox4, bfdFar4}, {"IPv6", bfdBox6, bfdFar6}} {
		path := "/rest/routing/bfd/session/action/show-sessions"
		c, b := tokenCall(t, l.isp, f.addr, "POST", path, rt.value, "", obj{})
		if c != "200" || !strings.Contains(b, f.far) {
			t.Errorf("%s: the routing read token's show-sessions: %s, want 200 naming %s: %s", f.name, c, f.far, b)
		}
		if c, _ := tokenCall(t, l.isp, f.addr, "POST", path, other.value, "", obj{}); c != "403" {
			t.Errorf("%s: a token scoped to /ip ran show-sessions: %s", f.name, c)
		}
		if how, ok := refusedWrite(t, l.isp, f.addr, rt.value, "/routing/bfd", obj{"name": "x" + f.name, "scope": "interface", "interfaces": []string{"wan0"}}); !ok {
			t.Errorf("%s: the read token staged a BFD row (%s)", f.name, how)
		}
	}
	if n := len(l.b.Rows("/rest/routing/bfd")); n != 3 {
		t.Errorf("the BFD rows are %d after the read token's attempts, want the 3 committed", n)
	}
}

func TestR8ConfirmReadTokenDrivesOSPFShowActions(t *testing.T) {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	withAPIService(t, b)
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "2001:db8:41::2/64", "dev", "n0")
	startFRR(t, nb, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n",
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n",
	})
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	insts := map[string]string{}
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0"}})
		insts[v] = inst
	}
	rt, other, cert := readTokens(x, []string{"192.0.2.0/24", "2001:db8:41::/64"})
	x.Commit()
	eventually(t, 90*time.Second, "OSPF neighbours full on v2 and v3", func() bool {
		full := 0
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				full++
			}
		}
		return full >= 2
	})
	startAPI(t, b, cert)
	for _, f := range []struct{ name, addr string }{{"IPv4", "192.0.2.66"}, {"IPv6", "2001:db8:41::1"}} {
		for v, inst := range insts {
			path := "/rest/routing/ospf/instance/" + inst + "/action/show-lsdb"
			c, body := tokenCall(t, nb, f.addr, "POST", path, rt.value, "", obj{"area": "0", "router": "192.0.2.65"})
			if c != "200" || !strings.Contains(body, "192.0.2.65") {
				t.Errorf("%s v%s: the routing read token's show-lsdb: %s, want 200 holding the neighbour's router LSA: %s", f.name, v, c, body)
			}
			if c, _ := tokenCall(t, nb, f.addr, "POST", path, other.value, "", obj{"area": "0"}); c != "403" {
				t.Errorf("%s v%s: a token scoped to /ip ran show-lsdb: %s", f.name, v, c)
			}
		}
		if how, ok := refusedWrite(t, nb, f.addr, rt.value, "/routing/ospf/instance", obj{"name": "x" + f.name, "version": "2", "router-id": "192.0.2.99"}); !ok {
			t.Errorf("%s: the read token staged an OSPF instance (%s)", f.name, how)
		}
	}
	if n := len(b.Rows("/rest/routing/ospf/instance")); n != 2 {
		t.Errorf("the OSPF instances are %d after the read token's attempts, want 2", n)
	}
}

// Use-peer-mtu on a VLAN that sits on another VLAN, the outer an 802.1ad service tag and the inner an 802.1Q
// tag. The lease's option 26 (1400) is written to the inner VLAN only: the outer keeps its row's 1500, the inner's
// IPv6 address is kept, and traffic crosses both tags in each family (a ping with the do-not-fragment bit set, of the
// largest size the new MTU carries, and one a byte over that is refused by the box itself, the control that the MTU
// read from the kernel is the one in force). The control for the option is the same server on a lease with
// use-peer-mtu off: the inner VLAN stays 1500.
func TestR8ConfirmPeerMTUOnAnInnerVLANUnderAnOuterServiceTag(t *testing.T) {
	for _, usePeer := range []bool{true, false} {
		name := "use-peer-mtu on"
		if !usePeer {
			name = "use-peer-mtu off (control)"
		}
		t.Run(name, func(t *testing.T) {
			l := newDHCPLab(t, false)
			l.isp.IP("link", "add", "link", "isp0", "name", "isp0.100", "type", "vlan", "id", "100", "protocol", "802.1ad")
			l.isp.IP("link", "add", "link", "isp0.100", "name", "isp0.100.7", "type", "vlan", "id", "7")
			l.isp.IP("addr", "add", "198.51.100.1/24", "dev", "isp0.100.7")
			l.isp.IP("-6", "addr", "add", "2001:db8:7::1/64", "dev", "isp0.100.7", "nodad")
			l.isp.IP("link", "set", "isp0.100", "up")
			l.isp.IP("link", "set", "isp0.100.7", "up")
			l.b.Start()
			x := l.b.Begin()
			x.Add("/interface/ethernet", obj{"default-name": "wan0"})
			x.Add("/interface/vlan", obj{"name": "wan0.100", "parent": "wan0", "vlan-id": 100, "protocol": "802.1ad", "mtu": 1500})
			x.Add("/interface/vlan", obj{"name": "wan0.100.7", "parent": "wan0.100", "vlan-id": 7, "mtu": 1500})
			x.Add("/ipv6/address", obj{"interface": "wan0.100.7", "address": "2001:db8:7::2/64"})
			x.Commit()
			until(t, 15*time.Second, "both VLANs", func() (bool, string) { return l.b.NS.Has("wan0.100.7"), "" })
			if got, _ := l.b.NS.Try("ip", "-d", "link", "show", "wan0.100"); !strings.Contains(got, "802.1ad") {
				t.Fatalf("the outer VLAN is not an 802.1ad tag in the kernel:\n%s", got)
			}
			stop := l.dnsmasqOn(t, "isp0.100.7", "198.51.100.100", "198.51.100.110", "--dhcp-option=26,1400")
			defer stop()
			x = l.b.Begin()
			x.Add("/ip/dhcp-client", obj{"interface": "wan0.100.7", "use-peer-mtu": usePeer})
			x.Commit()
			until(t, 30*time.Second, "the lease on the inner VLAN", func() (bool, string) {
				_, bound := l.b.NS.addrStarting("wan0.100.7", "198.51.100.1")
				return bound, ""
			})
			want := 1500
			if usePeer {
				want = 1400
				until(t, 30*time.Second, "option 26's MTU on the inner VLAN", func() (bool, string) { return l.b.NS.MTU("wan0.100.7") == 1400, "" })
			}
			// An unrelated commit with the lease held still applies.
			x = l.b.Begin()
			x.Add("/ip/address", obj{"interface": "wan0", "address": "192.0.2.77/24"})
			x.Commit()
			if got := l.b.NS.MTU("wan0.100.7"); got != want {
				t.Errorf("the inner VLAN's MTU is %d, want %d", got, want)
			}
			if got := l.b.NS.MTU("wan0.100"); got != 1500 {
				t.Errorf("the outer 802.1ad VLAN's MTU is %d: option 26 must reach the inner VLAN only", got)
			}
			if _, ok := l.b.NS.addrStarting("wan0.100.7", "2001:db8:7::2"); !ok {
				t.Errorf("the inner VLAN lost its IPv6 address")
			}
			// Traffic over both tags, both families, at the largest size the MTU carries (IPv4 header 20 + ICMP 8, IPv6 40 + 8).
			for _, p := range []struct {
				fam, dst string
				hdr      int
			}{{"-4", "198.51.100.1", 28}, {"-6", "2001:db8:7::1", 48}} {
				size := strconv.Itoa(want - p.hdr)
				if out, err := l.b.NS.Try("ping", p.fam, "-c", "2", "-W", "3", "-M", "do", "-s", size, p.dst); err != nil {
					t.Errorf("a %s byte do-not-fragment ping to %s over both tags: %v\n%s", size, p.dst, err, out)
				}
				if usePeer {
					over := strconv.Itoa(want - p.hdr + 1)
					if out, err := l.b.NS.Try("ping", p.fam, "-c", "1", "-W", "2", "-M", "do", "-s", over, p.dst); err == nil {
						t.Errorf("a %s byte do-not-fragment ping to %s crossed an MTU of %d:\n%s", over, p.dst, want, out)
					}
				}
			}
		})
	}
}

// R8-NETDEV-LLDP-TAG-1: LLDP frames are sent untagged (802.1AB), so an LLDP frame inside an 802.1Q tag that reaches a
// port is not a neighbour of that port. The sender writes the same frame twice from a peer, bytes made here and not by
// our encoder: untagged (the control: it is a neighbour) and inside a tag of VLAN 7 (priority 5, and again with the
// VLAN id 0 priority tag) from a second system whose chassis differs, so a neighbour of the second system would show.
// The counters of the port are read as well: the tagged frames are not counted as received frames of a neighbour. The
// kernel's own tag handling is the thing under test: the veth carries the tag in the frame's bytes as a switch port would.
func TestR8ConfirmLLDPInsideAnVLANTagIsNotANeighbour(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 isn't installed on this machine")
	}
	b := newBox(t, "fw")
	peer := newNS(t, "sw")
	veth(t, b.NS, "t0", peer, "p0")
	peer.IP("link", "set", "p0", "up")
	b.Start()
	x := b.Begin()
	x.Add("/system/lldp", obj{"interface": "t0", "mode": "rx-only"})
	x.Commit()
	send := func(tag, chassisLast, name string) {
		body := "0207" + "04" + "02000000" + "00" + chassisLast + "0404" + "05" + "676531" + "0602" + "0078" +
			fmt.Sprintf("%04x", 5<<9|len(name)/2) + name + "0000"
		script := fmt.Sprintf(`import socket,binascii
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)
s.bind(("p0",0))
s.send(binascii.unhexlify("0180c200000e")+binascii.unhexlify("0200000000aa")+binascii.unhexlify(%q)+binascii.unhexlify("88cc")+binascii.unhexlify(%q))
`, tag, body)
		peer.Run("python3", "-c", script)
	}
	neighbours := func() []obj { return b.Rows("/rest/system/lldp/neighbor") }
	// The tag is TPID 8100, then priority, DEI and VLAN id.
	send("8100a007", "31", "737731")
	send("81000000", "32", "737732")
	send("88a8a007", "34", "737734")
	time.Sleep(2 * time.Second)
	if n := neighbours(); len(n) != 0 {
		t.Errorf("a frame inside an 802.1Q tag became a neighbour: %v", n)
	}
	send("", "33", "737733")
	eventually(t, 5*time.Second, "the control: an untagged frame is a neighbour", func() bool { return len(neighbours()) == 1 })
	if n := neighbours(); len(n) == 1 && n[0]["system-name"] != "sw3" {
		t.Errorf("the one neighbour is %v, want the untagged sender sw3", n[0])
	}
}

// A DHCPv4 lease whose mask is a /1 (option 1 of 128.0.0.0), on a box whose LAN (192.0.2.254/24) lies
// inside that subnet. The policy (LeaseAddressFault) refuses a subnet that is equal to or inside what the box has, and a
// subnet that holds the LAN is neither: the lease is installed as sent, a /1, with its default route and no alarm, and
// the LAN's own longer route keeps what is on the LAN. Read from the kernel with `ip route get` for a LAN host: by the LAN
// port before, by the WAN (the /1) with the LAN port down, and by the LAN port again once it is up. The control is a /24
// lease beside an unrelated LAN, read the same way (its host falls to the default route while its LAN is down), and a /24
// lease equal to the LAN keeps its length with no route to its subnet (A-3339), the alarm and the on-link default, and is read the same way.
func TestR8ConfirmLeaseOfAOneBitMaskAndALANFlap(t *testing.T) {
	for _, c := range []struct {
		name, lan, mask, host string
		wantLen               int
		cut                   bool
	}{
		{"a /1 mask over the LAN", "192.0.2.254/24", "128.0.0.0", "192.0.2.50", 1, false},
		{"a /24 mask equal to the LAN's subnet, kept at its length with no route to its subnet", "192.0.2.254/24", "255.255.255.0", "192.0.2.50", 24, true},
		{"a /24 mask beside an unrelated LAN (control)", "10.9.0.1/24", "255.255.255.0", "10.9.0.50", 24, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newDHCPLab(t, false)
			lan := newNS(t, "lan")
			veth(t, l.b.NS, "lan0", lan, "e0")
			stop := l.dnsmasqOn(t, "isp0", "192.0.2.100", "192.0.2.100", "--dhcp-option=1,"+c.mask)
			defer stop()
			l.b.Start()
			x := l.b.Begin()
			x.Add("/ip/address", obj{"address": c.lan, "interface": "lan0"})
			x.Add("/ip/dhcp-client", obj{"interface": "wan0", "add-default-route": "yes"})
			x.Commit()
			until(t, 40*time.Second, "the lease's address as sent", func() (bool, string) {
				for _, a := range l.b.NS.addrsJSON("wan0") {
					if a.Local == "192.0.2.100" && a.Prefixlen == c.wantLen {
						return true, ""
					}
				}
				return false, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
			})
			until(t, 20*time.Second, "the default route by the lease's router", func() (bool, string) {
				d := defaultsOf(l.b.NS, "-4")
				return strings.Contains(d, "via 192.0.2.1 dev wan0"), d
			})
			// The lease subnet's connected route on wan0 is what a cut lease gives up: the /1 and the control keep theirs.
			if got := strings.Contains(l.b.NS.IP("-4", "route", "show", "dev", "wan0", "scope", "link"), "proto kernel"); got == c.cut {
				t.Errorf("a connected route of the lease's subnet on wan0: %v, want %v", got, !c.cut)
			}
			if got := strings.Contains(defaultsOf(l.b.NS, "-4"), "onlink"); got != c.cut {
				t.Errorf("the default's on-link mark is %v, want %v: %s", got, c.cut, defaultsOf(l.b.NS, "-4"))
			}
			via := func() string {
				out, _ := l.b.NS.Try("ip", "-4", "route", "get", c.host)
				return out
			}
			if !strings.Contains(via(), "dev lan0") {
				t.Fatalf("before the flap, a LAN host %s is not reached by lan0: %s", c.host, via())
			}
			l.b.NS.IP("link", "set", "lan0", "down")
			if got := via(); strings.Contains(got, "dev lan0") || !strings.Contains(got, "dev wan0") {
				t.Errorf("with lan0 down, %s is not reached by wan0 alone: %s", c.host, got)
			}
			l.b.NS.IP("link", "set", "lan0", "up")
			until(t, 20*time.Second, "the LAN host routed by lan0 again", func() (bool, string) { return strings.Contains(via(), "dev lan0"), via() })
			if d := defaultsOf(l.b.NS, "-4"); !strings.Contains(d, "via 192.0.2.1 dev wan0") {
				t.Errorf("after the flap the lease's default is gone: %q", d)
			}
			if c.cut {
				until(t, 20*time.Second, "alarm wan-overlap:wan0", func() (bool, string) { return hasAlarm(l.b, "wan-overlap:wan0"), fmt.Sprint(l.b.alarms()) })
			} else {
				time.Sleep(3 * time.Second)
				if hasAlarm(l.b, "wan-overlap:wan0") {
					t.Errorf("an alarm for a lease that is not equal to or inside what the box has: %v", l.b.alarms())
				}
			}
		})
	}
}
