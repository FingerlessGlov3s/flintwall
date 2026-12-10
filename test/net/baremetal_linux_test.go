//go:build linux

package nettest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// Network checks that need a physical box (A-2540): real NICs, a real cable and a real far end. The
// far end is a lab host with a VLAN-aware bridge whose one port is cabled to the box's NIC
// FW_BM_NIC, driven by test/lab/baremetal/peer.sh over ssh. Everything else on the segment is a
// network namespace on that host: a peer per VLAN, with FRR and a DHCP client where a test needs
// them. The box's side is the product's own daemon in a namespace, as everywhere in this suite;
// the expected values are read from the kernel, ethtool and the far end's own tools.
//
// Without FW_BM_NIC these tests skip, with the one reason skipcheck.sh expects. With it, a missing
// FW_BM_PEER_* value or an unreachable far end is a failure. test/lab/baremetal/README.md has the
// setup and the variables.

// bmLab is the physical box's cable, and the far end of it.
type bmLab struct {
	t    *testing.T
	nic  string // the box's NIC on the cable
	ssh  *ssh.Client
	host string
}

func bmOf(t *testing.T) *bmLab {
	t.Helper()
	l := &bmLab{t: t, nic: os.Getenv("FW_BM_NIC")}
	if l.nic == "" {
		t.Skip("no physical box here: FW_BM_NIC names no NIC on the far end's segment (test/lab/baremetal/README.md)")
	}
	requireLab(t)
	if _, err := try("ip", "link", "show", "dev", l.nic); err != nil {
		t.Fatalf("FW_BM_NIC=%s isn't an interface here", l.nic)
	}
	l.host = os.Getenv("FW_BM_PEER_HOST")
	keyFile := os.Getenv("FW_BM_PEER_KEY")
	if l.host == "" || keyFile == "" {
		t.Fatal("FW_BM_NIC is set, so the far end is here, and FW_BM_PEER_HOST and FW_BM_PEER_KEY aren't")
	}
	pem, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	// Lab only: the key is a throwaway for this run, and the far end is named by the environment.
	conf := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}
	c, err := ssh.Dial("tcp", net.JoinHostPort(l.host, "22"), conf)
	if err != nil {
		t.Fatalf("the far end %s: %v", l.host, err)
	}
	l.ssh = c
	t.Cleanup(func() {
		l.peerTry("clear")
		c.Close()
	})
	// A clean start: whatever an earlier run left on the far end goes first.
	l.peerTry("clear")
	return l
}

// peerStdin runs one peer.sh line on the far end, with text on its standard input.
func (l *bmLab) peerStdin(stdin string, args ...string) (string, error) {
	l.t.Helper()
	s, err := l.ssh.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	// CombinedOutput, not a buffer given to both Stdout and Stderr: the two copying goroutines race on a
	// plain buffer and a short command's output is lost about four times in five (TestBMPeerChannel).
	s.Stdin = strings.NewReader(stdin)
	b, err := s.CombinedOutput(strings.Join(args, " "))
	var out bytes.Buffer
	out.Write(b)
	if os.Getenv("FW_BM_TRACE") != "" {
		l.t.Logf("peer %s: err=%v out=%q", strings.Join(args, " "), err, out.String())
	}
	return out.String(), err
}

// peerTry runs one peer.sh line, and hands back what happened.
func (l *bmLab) peerTry(args ...string) (string, error) {
	l.t.Helper()
	return l.peerStdin("", args...)
}

// peer runs one peer.sh line and fails the test if it fails.
func (l *bmLab) peer(args ...string) string {
	l.t.Helper()
	out, err := l.peerTry(args...)
	if err != nil {
		l.t.Fatalf("peer.sh %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// portName is the far end's port on the cable, by default pci.
func (l *bmLab) portName() string {
	if p := os.Getenv("FW_BM_PEER_PORT"); p != "" {
		return p
	}
	return "pci"
}

// dhcp runs one DHCP client in a far-end namespace and returns what it was given, or "no lease" and its log.
func (l *bmLab) dhcp(name, fam string) string {
	l.t.Helper()
	l.peer("dhcp", name, fam)
	return l.peer("dhcpout", name, fam)
}

// exec runs a shell line in a far-end namespace.
func (l *bmLab) exec(name, line string) string {
	l.t.Helper()
	return l.peer("exec", name, line)
}

// execTry is exec, with the outcome handed back.
func (l *bmLab) execTry(name, line string) (string, error) {
	l.t.Helper()
	return l.peerTry("exec", name, line)
}

// ping asks from a far-end namespace, and says whether every reply came back (pingAll's rule).
func (l *bmLab) ping(name, addr string) bool {
	l.t.Helper()
	v6 := ""
	if strings.Contains(addr, ":") {
		v6 = "-6 "
	}
	out, err := l.execTry(name, "ping "+v6+"-c 3 -i 0.2 -W 1 -q "+addr)
	return pingAll(out, err)
}

// lab is a box on the cable: the NIC moved into the daemon's namespace as wan0.
func (l *bmLab) box(t *testing.T, firewall bool) *Box {
	t.Helper()
	var b *Box
	if firewall {
		b = newFWBox(t, "fw")
	} else {
		b = newBox(t, "fw")
	}
	b.moveNIC(l.nic, "wan0")
	b.NS.IP("link", "set", "wan0", "up")
	b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	// A NIC with a cable takes a few seconds to negotiate a link after it's set up, and nothing
	// that follows is a result until it has one.
	eventually(t, 20*time.Second, l.nic+" to negotiate a link", func() bool { return bmCarrier(b, "wan0") })
	return b
}

// bmStatus reads the port's own state: carrier from the kernel and ethtool, in the box's namespace.
func bmCarrier(b *Box, dev string) bool {
	out, _ := b.NS.Try("cat", "/sys/class/net/"+dev+"/carrier")
	return strings.TrimSpace(out) == "1"
}

// ethtoolField reads one "key: value" line of ethtool's listing in the box's namespace.
func ethtoolField(b *Box, dev, key string) string {
	out, _ := b.NS.Try("ethtool", dev)
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// bmAddr4 and bmAddr6 build a documentation address for a test's segment n: 198.51.100.0/24 split
// into /28s, and 2001:db8:bm00::/64.
func bmAddr4(n, host int) string { return fmt.Sprintf("198.51.100.%d", n*16+host) }
func bmPrefix6(n int) string     { return netip.MustParsePrefix(bmAddr6(n, 1) + "/64").Masked().String() }
func bmAddr6(n, host int) string { return fmt.Sprintf("2001:db8:b0%x::%x", n, host) }

var _ = exec.Command

// peerAddrs gives a far-end namespace its addresses on a segment: the v4 /28 and v6 /64 of segment n.
func (l *bmLab) peerAddrs(name string, n, host int) {
	l.t.Helper()
	l.exec(name, fmt.Sprintf("ip addr add %s/28 dev p0 && ip addr add %s/64 dev p0 nodad", bmAddr4(n, host), bmAddr6(n, host)))
}

// both families of a segment's far-end address from the box, and the box's from the far end.
func (l *bmLab) bothWays(t *testing.T, b *Box, name string, n, boxHost, peerHost int) {
	t.Helper()
	for _, f := range both {
		peerAddr := f.pick(bmAddr4(n, peerHost), bmAddr6(n, peerHost))
		boxAddr := f.pick(bmAddr4(n, boxHost), bmAddr6(n, boxHost))
		if !b.NS.Ping(peerAddr) {
			t.Errorf("%s: the box can't reach %s", f.name, peerAddr)
		}
		if !l.ping(name, boxAddr) {
			t.Errorf("%s: %s can't reach the box's %s", f.name, name, boxAddr)
		}
	}
}

// T-BM-2: VLAN tagging on a real port. Two VLAN interfaces on the NIC, a far end that tags its own
// frames (a trunk with sub-interfaces it made itself), pings both ways on both families, and the tag
// seen on the box's wire with the NIC's own capture. Controls: a host on the other VLAN with an
// address in this VLAN's subnet reaches nothing, and a host untagged-in-VLAN (an access port on the
// same VLAN) does. The box answers ARP only on the interface that owns the address, so the
// cross-VLAN case has no weak-host path.
func TestBMVLAN(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, false)
	b.NS.Run("sysctl", "-qw", "net.ipv4.conf.all.arp_ignore=1")
	b.Start()
	vids := []int{3101, 3102}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	for i, v := range vids {
		n := fmt.Sprintf("v%d", v)
		x.Add("/interface/vlan", obj{"name": n, "vlan-id": v, "parent": "wan0"})
		x.Add("/ip/address", obj{"address": bmAddr4(i, 1) + "/28", "interface": n})
		x.Add("/ipv6/address", obj{"address": bmAddr6(i, 1) + "/64", "interface": n, "no-dad": true})
	}
	x.apply()
	l.peer("add", "tr", "trunk:3101,3102")
	for i, v := range vids {
		l.exec("tr", fmt.Sprintf("ip link add link p0 name p0.%d type vlan id %d && ip link set p0.%d up", v, v, v))
		l.exec("tr", fmt.Sprintf("ip addr add %s/28 dev p0.%d && ip addr add %s/64 dev p0.%d nodad", bmAddr4(i, 2), v, bmAddr6(i, 2), v))
	}
	for i, v := range vids {
		// The tag is on the wire: tcpdump on the NIC, with a filter that only a tagged frame passes.
		for _, f := range both {
			stop := capText(t, b.NS, "wan0", fmt.Sprintf("vlan %d and %s", v, f.pick("icmp", "icmp6")))
			peerAddr := f.pick(bmAddr4(i, 2), bmAddr6(i, 2))
			if !b.NS.Ping(peerAddr) {
				t.Errorf("VLAN %d %s: the box can't reach %s", v, f.name, peerAddr)
			}
			if !l.ping("tr", f.pick(bmAddr4(i, 1), bmAddr6(i, 1))) {
				t.Errorf("VLAN %d %s: the far end can't reach the box", v, f.name)
			}
			if txt := stop(); !strings.Contains(strings.ToUpper(txt), "ICMP") {
				t.Errorf("VLAN %d %s: no tagged ICMP on the NIC:\n%s", v, f.name, txt)
			}
		}
		// What the kernel holds: the VLAN interface reads as 802.1Q with the id.
		if out := b.NS.IP("-d", "link", "show", fmt.Sprintf("v%d", v)); !strings.Contains(out, fmt.Sprintf("vlan protocol 802.1Q id %d", v)) {
			t.Errorf("v%d in the kernel: %s", v, out)
		}
	}
	// The controls. A host on VLAN 3102, in VLAN 3101's subnet: nothing of 3101 is reachable...
	l.peer("add", "wr", "pvid:3102", bmAddr4(0, 3)+"/28", bmAddr6(0, 3)+"/64")
	for _, f := range both {
		if l.ping("wr", f.pick(bmAddr4(0, 1), bmAddr6(0, 1))) {
			t.Errorf("%s: a host on VLAN 3102 reached VLAN 3101's address", f.name)
		}
	}
	// ...and the same address on VLAN 3101 itself is, so the miss above is the VLAN's.
	l.peer("add", "ok", "pvid:3101", bmAddr4(0, 4)+"/28", bmAddr6(0, 4)+"/64")
	for _, f := range both {
		if !l.ping("ok", f.pick(bmAddr4(0, 1), bmAddr6(0, 1))) {
			t.Errorf("%s: an access host on VLAN 3101 can't reach the box\nits neighbours: %s\nits addresses: %s\nthe box's: %s", f.name,
				l.exec("ok", "ip -6 neigh; ip -4 neigh"), l.exec("ok", "ip addr show dev p0"), b.NS.IP("addr", "show", "dev", "v3101"))
		}
	}
}

// T-BM-3: a bridge on the real port, with VLAN filtering. The port carries VLAN 3201 tagged, a
// local host on the box joins it untagged, and a far-end host on the same VLAN is an access port
// there. Both ways on both families; the tag is on the NIC; the bridge's table and the forwarding
// database read from the kernel. Controls: a far-end host on VLAN 3202 is not reached, and the
// same host moved to 3201 is.
func TestBMBridge(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, false)
	h := newNS(t, "h")
	veth(t, b.NS, "ph", h, "h0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "br0", "vlan-filtering": true, "pvid": 1})
	x.Add("/interface/bridge/port", obj{"interface": "wan0", "bridge": "br0", "frame-types": "admit-only-vlan-tagged"})
	x.Add("/interface/bridge/port", obj{"interface": "ph", "bridge": "br0", "pvid": 3201})
	x.Add("/interface/bridge/vlan", obj{"bridge": "br0", "vlan-ids": []string{"3201"}, "tagged": []string{"wan0"}, "untagged": []string{"ph"}})
	x.apply()
	h.IP("link", "set", "h0", "up")
	h.IP("addr", "add", bmAddr4(2, 1)+"/28", "dev", "h0")
	h.IP("addr", "add", bmAddr6(2, 1)+"/64", "dev", "h0", "nodad")
	l.peer("add", "q", "pvid:3201", bmAddr4(2, 2)+"/28", bmAddr6(2, 2)+"/64")
	l.peer("add", "w", "pvid:3202", bmAddr4(2, 3)+"/28", bmAddr6(2, 3)+"/64")
	wan := strings.Join(bridgeVLANs(t, b.NS, "wan0"), "\n")
	if !strings.Contains(wan, "3201") || strings.Contains(wan, "3201 PVID") || strings.Contains(wan, "3201 Egress Untagged") {
		t.Errorf("wan0 should carry 3201 tagged, no PVID, in the kernel:\n%s", wan)
	}
	if ph := strings.Join(bridgeVLANs(t, b.NS, "ph"), "\n"); !strings.Contains(ph, "3201 PVID Egress Untagged") {
		t.Errorf("the local port should have 3201 as its PVID, untagged:\n%s", ph)
	}
	for _, f := range both {
		stop := capText(t, b.NS, "wan0", fmt.Sprintf("vlan 3201 and %s", f.pick("icmp", "icmp6")))
		if !h.Ping(f.pick(bmAddr4(2, 2), bmAddr6(2, 2))) {
			t.Errorf("%s: the local host can't reach the far-end access host over the bridge", f.name)
		}
		if !l.ping("q", f.pick(bmAddr4(2, 1), bmAddr6(2, 1))) {
			t.Errorf("%s: the far-end host can't reach the local host", f.name)
		}
		if txt := stop(); !strings.Contains(strings.ToUpper(txt), "ICMP") {
			t.Errorf("%s: no tagged frame on the NIC:\n%s", f.name, txt)
		}
		// Control: the host on 3202 is in the same subnet and not reachable.
		if h.Ping(f.pick(bmAddr4(2, 3), bmAddr6(2, 3))) {
			t.Errorf("%s: the local host reached a far-end host on VLAN 3202", f.name)
		}
	}
	// The far end's MAC is learned on wan0, in VLAN 3201: the kernel's forwarding table, against the
	// far end's own reading of its address.
	mac := strings.Fields(l.exec("q", "cat /sys/class/net/p0/address"))[0]
	fdb := strings.Join(bridgeFDB(t, b.NS, 3201), "\n")
	if !strings.Contains(fdb, mac+" dev wan0") {
		t.Errorf("the far end's %s should be learned on wan0 in VLAN 3201:\n%s", mac, fdb)
	}
	// Moved to 3201, the second host is reached: the miss above was the VLAN.
	l.peer("del", "w")
	l.peer("add", "w", "pvid:3201", bmAddr4(2, 3)+"/28", bmAddr6(2, 3)+"/64")
	for _, f := range both {
		if !h.Ping(f.pick(bmAddr4(2, 3), bmAddr6(2, 3))) {
			t.Errorf("%s: the host moved onto VLAN 3201 isn't reached", f.name)
		}
	}
}

// ethRow gives the NIC an /interface/ethernet row, which is how the product reports and sets it.
func ethRow(b *Box, dev string) string {
	b.t.Helper()
	x := b.Begin()
	id := x.Add("/interface/ethernet", obj{"default-name": dev})
	x.apply()
	return id
}

// ethtoolPeer reads the far end's port with its own ethtool: the independent reading of the link.
func (l *bmLab) ethtoolPeer(key string) string {
	l.t.Helper()
	for _, ln := range strings.Split(l.peer("host", "ethtool", l.portName()), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// T-BM-4: carrier loss and return on a real cable. The far end's port goes down and up, as the far
// end of a pulled cable does. The kernel, ethtool, the product's port status and the connected
// route (which the kernel marks linkdown) all follow, in both directions, and traffic stops and
// returns on both families. Positive control: the same checks read the link before it is taken, and
// a flap too short to poll is still seen in the carrier counter.
func TestBMCarrier(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, false)
	b.Start()
	id := ethRow(b, "wan0")
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bmAddr4(3, 1) + "/28", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": bmAddr6(3, 1) + "/64", "interface": "wan0", "no-dad": true})
	x.apply()
	l.peer("add", "c", "native", bmAddr4(3, 2)+"/28", bmAddr6(3, 2)+"/64")
	status := func() string { return show(b.Status("/interface/ethernet", id)["status"]) }
	linkdown := func(f family) bool {
		for _, r := range b.NS.routes(f, "main") {
			if show(r["dev"]) == "wan0" && strings.Contains(fmt.Sprint(r["flags"]), "linkdown") {
				return true
			}
		}
		return false
	}
	eventually(t, 15*time.Second, "carrier up and the product reading link-ok", func() bool { return bmCarrier(b, "wan0") && status() == "link-ok" })
	l.bothWays(t, b, "c", 3, 1, 2)
	if got := ethtoolField(b, "wan0", "Link detected"); got != "yes" {
		t.Errorf("control: ethtool says Link detected: %q before the cable is taken", got)
	}
	for _, f := range both {
		if linkdown(f) {
			t.Errorf("control: %s has a linkdown route before the cable is taken", f.name)
		}
	}
	// The far end's port goes down.
	l.peer("link", "down")
	start := time.Now()
	eventually(t, 10*time.Second, "carrier lost", func() bool { return !bmCarrier(b, "wan0") })
	t.Logf("carrier loss seen by the kernel after %s", time.Since(start).Round(10*time.Millisecond))
	eventually(t, 10*time.Second, "the product's status no-link", func() bool { return status() == "no-link" })
	t.Logf("the product's status said no-link after %s", time.Since(start).Round(10*time.Millisecond))
	if got := ethtoolField(b, "wan0", "Link detected"); got != "no" {
		t.Errorf("ethtool says Link detected: %q with the far port down", got)
	}
	for _, f := range both {
		f := f
		eventually(t, 10*time.Second, f.name+" connected route marked linkdown", func() bool { return linkdown(f) })
		if b.NS.Ping(f.pick(bmAddr4(3, 2), bmAddr6(3, 2))) {
			t.Errorf("%s: the box reached the far end with the cable down", f.name)
		}
	}
	// And back.
	l.peer("link", "up")
	start = time.Now()
	eventually(t, 20*time.Second, "carrier back", func() bool { return bmCarrier(b, "wan0") })
	t.Logf("carrier back after %s", time.Since(start).Round(10*time.Millisecond))
	eventually(t, 10*time.Second, "the product's status link-ok again", func() bool { return status() == "link-ok" })
	for _, f := range both {
		f := f
		eventually(t, 10*time.Second, f.name+" linkdown mark gone", func() bool { return !linkdown(f) })
	}
	eventually(t, 20*time.Second, "pings both ways again", func() bool {
		return b.NS.Ping(bmAddr4(3, 2)) && b.NS.Ping(bmAddr6(3, 2)) && l.ping("c", bmAddr4(3, 1)) && l.ping("c", bmAddr6(3, 1))
	})
	// A flap too quick to poll: the carrier counter moves by two, and the end state is link-ok.
	before := carrierChanges(b, "wan0")
	l.peer("link", "flap", "1")
	eventually(t, 20*time.Second, "two carrier changes from a one-second flap", func() bool { return carrierChanges(b, "wan0") >= before+2 && bmCarrier(b, "wan0") })
	eventually(t, 10*time.Second, "link-ok after the flap", func() bool { return status() == "link-ok" })
}

// envMap reads "key=value" lines.
func envMap(text string) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok {
			m[k] = strings.Trim(v, "'")
		}
	}
	return m
}

// T-BM-5: DHCPv4, DHCPv6 and router advertisements served on a real port, to ISC's client in a
// far-end namespace. The client's own record of what it was given is the reading (its script writes
// every variable), the kernel's addresses and routes there are the second. Controls: with the server
// off (and the advertisements off) the same clients get nothing, so what they got was the box's.
func TestBMDHCPAndRA(t *testing.T) {
	l := bmOf(t)
	requireKea(t)
	b := l.box(t, false)
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bmAddr4(4, 1) + "/28", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": bmAddr6(4, 1) + "/64", "interface": "wan0", "no-dad": true})
	x.Add("/ip/pool", obj{"name": "bmpool", "ranges": []any{bmAddr4(4, 6) + "-" + bmAddr4(4, 9)}})
	x.Add("/ip/dhcp-server/network", obj{"address": bmAddr4(4, 0) + "/28", "dns-server": []any{"198.51.100.53"}, "routes": []any{"0.0.0.0/0," + bmAddr4(4, 1)}, "domain": "bm.example.net"})
	srv4 := x.Add("/ip/dhcp-server", obj{"name": "bm4", "interface": "wan0", "address-pool": "bmpool", "lease-time": "10m"})
	srv6 := x.Add("/ipv6/dhcp-server", obj{"name": "bm6", "interface": "wan0", "addresses": true, "address-prefixes": "global"})
	nd := x.Add("/ipv6/nd", obj{"interface": "wan0", "advertise": true, "ra-interval": "3-4"})
	x.apply()
	eventually(t, 10*time.Second, "wan0 to have no tentative address", func() bool {
		return !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "wan0"), "tentative")
	})
	l.peer("add", "cl", "native")
	// DHCPv4.
	raw4 := l.dhcp("cl", "4")
	got4 := envMap(raw4)
	if got4["new_ip_address"] == "" {
		log := b.Log()
		if len(log) > 3000 {
			log = log[len(log)-3000:]
		}
		t.Logf("the box's log:\n%s\nthe server's status: %v", log, b.Status("/ip/dhcp-server", srv4))
	}
	lo, hi := netip.MustParseAddr(bmAddr4(4, 6)), netip.MustParseAddr(bmAddr4(4, 9))
	if a, err := netip.ParseAddr(got4["new_ip_address"]); err != nil || a.Compare(lo) < 0 || a.Compare(hi) > 0 {
		t.Errorf("DHCPv4: the client was given %q, not an address of %s-%s:\n%s", got4["new_ip_address"], lo, hi, raw4)
	}
	if got4["new_routers"] != bmAddr4(4, 1) || got4["new_domain_name_servers"] != "198.51.100.53" {
		t.Errorf("DHCPv4 options: routers %q, dns %q", got4["new_routers"], got4["new_domain_name_servers"])
	}
	if got4["new_subnet_mask"] != "255.255.255.240" {
		t.Errorf("DHCPv4: subnet mask %q, want 255.255.255.240", got4["new_subnet_mask"])
	}
	if out := l.exec("cl", "ip -4 -o addr show dev p0"); !strings.Contains(out, got4["new_ip_address"]) {
		t.Errorf("DHCPv4: the client's kernel doesn't hold the leased address:\n%s", out)
	}
	// DHCPv6: an address from the interface's /64.
	raw6 := l.dhcp("cl", "6")
	got6 := envMap(raw6)
	if a, err := netip.ParseAddr(got6["new_ip6_address"]); err != nil || !netip.MustParsePrefix(bmAddr6(4, 0)+"/64").Contains(a) {
		t.Errorf("DHCPv6: the client was given %q, not an address of %s/64:\n%s", got6["new_ip6_address"], bmAddr6(4, 0), raw6)
	}
	// Router advertisements: SLAAC address and default route on a client that listens.
	// The advertisements on the wire first, from the far end's own capture: what the box sends.
	l.peer("bg", "cl", "racap", "tcpdump -nn -l -v -i p0 icmp6 and ip6[40]==134")
	time.Sleep(700 * time.Millisecond)
	l.exec("cl", "sysctl -qw net.ipv6.conf.p0.accept_ra=2 net.ipv6.conf.p0.autoconf=1 && ip link set p0 down && ip link set p0 up")
	time.Sleep(6 * time.Second)
	ras := l.peer("stop", "racap")
	t.Logf("the advertisements at the far end:%s%s", string(rune(10)), ras)
	if !strings.Contains(ras, "router advertisement") || !strings.Contains(ras, "2001:db8:b04::/64") {
		t.Errorf("no router advertisement for 2001:db8:b04::/64 reached the far end in 6 s:\n%s", ras)
	}
	eventually(t, 20*time.Second, "a SLAAC address from the advertised prefix", func() bool {
		return strings.Contains(l.exec("cl", "ip -6 -o addr show dev p0 scope global dynamic"), "2001:db8:b04:")
	})
	// The box has no IPv6 default route, so it says it isn't a default router (router lifetime 0, above):
	// the client has none. The control: with one, the advertisements make the box the client's router.
	if out := l.exec("cl", "ip -6 route show default dev p0"); strings.Contains(out, "default") {
		t.Errorf("the box has no IPv6 default route but the client got one from it:%s%s", string(rune(10)), out)
	}
	rt := b.Begin()
	l.peer("add", "gw", "native", bmAddr6(4, 5)+"/64")
	rt.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{bmAddr6(4, 5)}})
	rt.apply()
	eventually(t, 30*time.Second, "a default route via the box's link-local address once the box has a default", func() bool {
		return strings.Contains(l.exec("cl", "ip -6 route show default dev p0"), "via fe80::")
	})
	// Controls: servers and advertisements off, a fresh client gets nothing.
	y := b.Begin()
	y.Set("/ip/dhcp-server", srv4, obj{"disabled": true})
	y.Set("/ipv6/dhcp-server", srv6, obj{"disabled": true})
	y.Set("/ipv6/nd", nd, obj{"disabled": true})
	y.apply()
	l.peer("del", "cl")
	l.peer("add", "cl", "native")
	if out := l.dhcp("cl", "4"); !strings.Contains(out, "no lease") {
		t.Errorf("control: with the DHCPv4 server off a client got a lease:\n%s", out)
	}
	if out := l.dhcp("cl", "6"); !strings.Contains(out, "no lease") {
		t.Errorf("control: with the DHCPv6 server off a client got a lease:\n%s", out)
	}
	l.exec("cl", "sysctl -qw net.ipv6.conf.p0.accept_ra=2 net.ipv6.conf.p0.autoconf=1 && ip link set p0 down && ip link set p0 up")
	time.Sleep(8 * time.Second)
	// The product deprecates a prefix it stops advertising (the advertisements go on for a while with
	// a preferred lifetime of 0), so what counts is an address a host would use: not deprecated.
	out := l.exec("cl", "ip -6 -o addr show dev p0 scope global; ip -6 route show default")
	for _, ln := range strings.Split(out, "\n") {
		if strings.Contains(ln, "2001:db8:b04:") && !strings.Contains(ln, "deprecated") || strings.Contains(ln, "default via") {
			t.Errorf("control: with advertisements off the client configured itself: %s", ln)
		}
	}
}

// T-BM-6: static and connected routes on a real port. A host behind a far-end router (addresses on
// its loopback) is reached by a static route through the far end on both families, the connected
// route is the kernel's, and with the static route disabled the host is not reachable (the control).
func TestBMStaticRoutes(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, false)
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bmAddr4(5, 1) + "/28", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": bmAddr6(5, 1) + "/64", "interface": "wan0", "no-dad": true})
	x.apply()
	const behind4, behind6 = "203.0.113.9", "2001:db8:dead::9"
	l.peer("add", "rt", "native", bmAddr4(5, 2)+"/28", bmAddr6(5, 2)+"/64")
	l.exec("rt", "ip addr add "+behind4+"/32 dev lo && ip addr add "+behind6+"/128 dev lo")
	// Connected: the kernel's own routes for the two subnets.
	for _, f := range both {
		pfx := f.pick(bmAddr4(5, 0)+"/28", bmPrefix6(5))
		found := false
		for _, r := range b.NS.routes(f, "main") {
			if r["dst"] == pfx && show(r["dev"]) == "wan0" && r["protocol"] == "kernel" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no connected route for %s in the kernel", f.name, pfx)
		}
	}
	for _, f := range both {
		if b.NS.Ping(f.pick(behind4, behind6)) {
			t.Errorf("control: %s: the host behind the far end is reached with no route", f.name)
		}
	}
	y := b.Begin()
	r4 := y.Add("/ip/route", obj{"dst-address": behind4 + "/32", "gateway": []string{bmAddr4(5, 2)}})
	r6 := y.Add("/ipv6/route", obj{"dst-address": behind6 + "/128", "gateway": []string{bmAddr6(5, 2)}})
	y.apply()
	for _, f := range both {
		dst := f.pick(behind4, behind6)
		gw := f.pick(bmAddr4(5, 2), bmAddr6(5, 2))
		if out := b.NS.IP(f.flag, "route", "get", dst); !strings.Contains(out, "via "+gw) || !strings.Contains(out, "dev wan0") {
			t.Errorf("%s: the kernel's route to %s: %s", f.name, dst, out)
		}
		if !b.NS.Ping(dst) {
			t.Errorf("%s: the host behind the far end isn't reached through the static route", f.name)
		}
	}
	z := b.Begin()
	z.Set("/ip/route", r4, obj{"disabled": true})
	z.Set("/ipv6/route", r6, obj{"disabled": true})
	z.apply()
	for _, f := range both {
		dst := f.pick(behind4, behind6)
		if b.NS.Ping(dst) {
			t.Errorf("control: %s: still reached with the route disabled", f.name)
		}
	}
}

// T-BM-7: forwarding and NAT between two VLANs through the box, on the real port. The client is on
// VLAN 3601 and the server on 3602, both far-end hosts, so every packet crosses the cable twice. With
// masquerade on the server's side the server sees the box's address, and needs no route back; the
// box's conntrack holds the translation. Controls: with the NAT off and no route at the server the
// ping fails (so the NAT is what made it work), and with the NAT off and a route the server sees the
// client's own address (routed, not translated). Both families.
func TestBMNAT(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, true)
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	for i, v := range []int{3601, 3602} {
		n := fmt.Sprintf("v%d", v)
		x.Add("/interface/vlan", obj{"name": n, "vlan-id": v, "parent": "wan0"})
		x.Add("/ip/address", obj{"address": bmAddr4(6+i, 1) + "/28", "interface": n})
		x.Add("/ipv6/address", obj{"address": bmAddr6(6+i, 1) + "/64", "interface": n, "no-dad": true})
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"v3601"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"v3602"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	nat := x.Add("/firewall/nat", obj{"name": "out", "action": "masquerade", "family": "both", "out-interface": "v3602"})
	x.apply()
	l.peer("add", "cl", "pvid:3601", bmAddr4(6, 2)+"/28", bmAddr6(6, 2)+"/64")
	l.peer("add", "sv", "pvid:3602", bmAddr4(7, 2)+"/28", bmAddr6(7, 2)+"/64")
	l.exec("cl", fmt.Sprintf("ip route add default via %s && ip -6 route add default via %s", bmAddr4(6, 1), bmAddr6(6, 1)))
	// The server's view of who is pinging it.
	seenOnce := func(f family, client string) string {
		l.peer("bg", "sv", "cap", "tcpdump -nn -l -i p0 "+f.pick("icmp", "icmp6 and ip6[40] == 128"))
		time.Sleep(700 * time.Millisecond)
		ok := l.ping("cl", f.pick(bmAddr4(7, 2), bmAddr6(7, 2)))
		time.Sleep(500 * time.Millisecond)
		out := l.peer("stop", "cap")
		if !ok && os.Getenv("FW_BM_TRACE") != "" {
			ct, _ := b.NS.Try("conntrack", "-L")
			rs, _ := b.NS.Try("nft", "list", "ruleset")
			t.Logf("conntrack:%s%s%sruleset:%s%s", string(rune(10)), ct, string(rune(10)), string(rune(10)), rs)
		}
		if !ok {
			if os.Getenv("FW_BM_TRACE") != "" {
				nl := string(rune(10))
				t.Logf("no reply, %s:%sbox routes: %s%sbox neighbours: %s%sclient: %s%sserver capture: %s%sbox v3601: %s", f.name, nl, b.NS.IP(f.flag, "route"), nl, b.NS.IP(f.flag, "neigh"), nl,
					l.exec("cl", "ip "+f.flag+" route; ip "+f.flag+" neigh"), nl, out, nl, b.NS.IP("-s", "link", "show", "v3601"))
			}
			return "no reply"
		}
		if !strings.Contains(out, "echo request") && !strings.Contains(out, "ICMP6, echo request") {
			return "no capture:\n" + out
		}
		if strings.Contains(out, client+" >") {
			return client
		}
		if strings.Contains(out, f.pick(bmAddr4(7, 1), bmAddr6(7, 1))+" >") {
			return f.pick(bmAddr4(7, 1), bmAddr6(7, 1))
		}
		return "unknown source:\n" + out
	}
	// A path that has just been configured can lose its first packets to neighbour discovery and the
	// firewall's first look, so a case that expects replies gets three tries; one that expects none
	// gets one, and is the control.
	seen := func(f family, client string) string {
		got := seenOnce(f, client)
		for i := 0; i < 2 && got == "no reply"; i++ {
			got = seenOnce(f, client)
		}
		return got
	}
	for _, f := range both {
		client, boxWAN := f.pick(bmAddr4(6, 2), bmAddr6(6, 2)), f.pick(bmAddr4(7, 1), bmAddr6(7, 1))
		if got := seen(f, client); got != boxWAN {
			t.Errorf("%s with NAT: the server saw %q, want the box's %s", f.name, got, boxWAN)
		}
		// The box's own table: the connection with the box's address as the reply destination.
		found := false
		for _, e := range ctEntries(b.NS, f, "icmp") {
			if strings.Contains(e, "dst="+boxWAN) && strings.Contains(e, "src="+client) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no conntrack entry from %s translated to %s:\n%s", f.name, client, boxWAN, b.NS.Run("conntrack", "-L"))
		}
	}
	// Controls: NAT off. The server has no route back to the client's subnet: nothing works.
	y := b.Begin()
	y.Set("/firewall/nat", nat, obj{"disabled": true})
	y.apply()
	b.NS.Run("conntrack", "-F")
	for _, f := range both {
		if got := seenOnce(f, f.pick(bmAddr4(6, 2), bmAddr6(6, 2))); got != "no reply" {
			t.Errorf("control: %s with NAT off and no route at the server: %q", f.name, got)
		}
	}
	// NAT off, routes at the server: routed, the client's own address.
	l.exec("sv", fmt.Sprintf("ip route add %s/28 via %s && ip -6 route add %s/64 via %s", bmAddr4(6, 0), bmAddr4(7, 1), bmAddr6(6, 0), bmAddr6(7, 1)))
	for _, f := range both {
		client := f.pick(bmAddr4(6, 2), bmAddr6(6, 2))
		if got := seen(f, client); got != client {
			t.Errorf("control: %s routed without NAT: the server saw %q, want the client's own %s", f.name, got, client)
		}
	}
}

// frrStart starts FRR in a far-end namespace with one configuration per daemon.
func (l *bmLab) frrStart(name string, confs map[string]string) {
	l.t.Helper()
	var sb strings.Builder
	for _, d := range []string{"zebra", "staticd", "bgpd", "ospfd", "ospf6d", "bfdd"} {
		if c, ok := confs[d]; ok {
			sb.WriteString("### " + d + "\n" + c + "\n")
		}
	}
	if out, err := l.peerStdin(sb.String(), "frr", name, "start"); err != nil {
		l.t.Fatalf("starting FRR at the far end: %v\n%s", err, out)
	}
	l.t.Cleanup(func() { l.peerTry("frr", name, "stop") })
}

// vty asks one of the far end's FRR daemons.
func (l *bmLab) vty(name, cmd string) string {
	l.t.Helper()
	out, _ := l.peerTry("frr", name, "vty", cmd)
	return out
}

func bgpEstablished(b *Box) map[string]bool {
	up := map[string]bool{}
	for _, r := range b.Rows("/rest/routing/bgp/session") {
		if r["state"] == "Established" {
			up[fmt.Sprint(r["name"])] = true
		}
	}
	return up
}

// kernelRoute is the route for a prefix in the main table as the kernel holds it, or nil.
func kernelRoute(n *NS, f family, pfx string) kroute {
	// ip -j prints a host route with no prefix length.
	bare := strings.TrimSuffix(strings.TrimSuffix(pfx, "/32"), "/128")
	for _, r := range n.routes(f, "main") {
		if r["dst"] == pfx || r["dst"] == bare {
			return r
		}
	}
	return nil
}

// T-BM-8: BGP over the real port against FRR at the far end, on both families, with BFD.
// Sessions reach Established; the far end's prefixes are in the box's kernel table as BIRD's routes
// via the far end, and the box's loopbacks are in FRR's table; BFD is up on both ends. Then the
// negative cases, each with its control: the documentation prefix is dropped by the guard and comes
// back with the guard off; a silent black hole at the far end drops the sessions within seconds with
// BFD and not without it; a short carrier loss is ridden out with check-link off and ends the
// session at once with it on.
func TestBMBGP(t *testing.T) {
	l := bmOf(t)
	requireBIRDOnly(t)
	b := l.box(t, false)
	b.Start()
	box4, box6, fr4, fr6 := bmAddr4(8, 1), bmAddr6(8, 1), bmAddr4(8, 2), bmAddr6(8, 2)
	l.peer("add", "fr", "native", fr4+"/28", fr6+"/64")
	l.exec("fr", "sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.p0.keep_addr_on_down=1")
	l.frrStart("fr", map[string]string{
		"zebra": "",
		"bfdd":  "bfd\n",
		"bgpd": fmt.Sprintf(`hostname fr
router bgp 64513
 bgp router-id %s
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor %s remote-as 64512
 neighbor %s remote-as 64512
 neighbor %s timers 10 30
 neighbor %s timers 10 30
 neighbor %s bfd
 neighbor %s bfd
 address-family ipv4 unicast
  network 203.0.113.0/24
  neighbor %s activate
  no neighbor %s activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:dead::/48
  neighbor %s activate
 exit-address-family
`, fr4, box4, box6, box4, box6, box4, box6, box4, box6, box6),
	})
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/128", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": box4 + "/28", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": box6 + "/64", "interface": "wan0", "no-dad": true})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	x.Add("/routing/filter", obj{"chain": "from-far", "default-action": "accept", "action": "accept"})
	peers := map[string]string{}
	for _, p := range []struct{ name, addr, net string }{{"p4", fr4, "192.0.2.1/32"}, {"p6", fr6, "2001:db8:1::1/128"}} {
		peers[p.name] = x.Add("/routing/bgp/peer", obj{"name": p.name, "instance": inst, "remote-address": p.addr, "remote-as": 64513,
			"source-interface": "wan0", "hold-time": 30, "keepalive-time": 10, "use-bfd": "yes", "guard-special-purpose": false, "guard-private-as": "no",
			"network": []string{p.net}, "in-filter": "from-far"})
	}
	x.Commit()
	t.Cleanup(func() {
		if t.Failed() {
			nl := string(rune(10))
			t.Logf("far end:%s%s%s%sbox sessions: %v%sbox routes: %s%s", nl, l.vty("fr", "show bgp summary"), nl, l.vty("fr", "show bgp ipv4 unicast"), b.Rows("/rest/routing/bgp/session"), nl, b.NS.IP("route"), nl)
		}
	})
	started := time.Now()
	eventually(t, 90*time.Second, "both sessions Established", func() bool { u := bgpEstablished(b); return u["p4"] && u["p6"] })
	t.Logf("Established after %s", time.Since(started).Round(time.Second))
	// Routes both ways, read from the kernel and from the far end's own table.
	for _, c := range []struct {
		f        family
		pfx, gw  string
		boxRoute string
	}{{ipv4, "203.0.113.0/24", fr4, "192.0.2.1/32"}, {ipv6, "2001:db8:dead::/48", fr6, "2001:db8:1::1/128"}} {
		c := c
		eventually(t, 30*time.Second, c.f.name+" the far end's prefix in the kernel via the far end", func() bool {
			r := kernelRoute(b.NS, c.f, c.pfx)
			return r != nil && r["protocol"] == "bird" && show(r["gateway"]) == c.gw
		})
		eventually(t, 30*time.Second, c.f.name+" the box's loopback in the far end's table", func() bool {
			cmd := "show bgp ipv4 unicast " + c.boxRoute
			if c.f == ipv6 {
				cmd = "show bgp ipv6 unicast " + c.boxRoute
			}
			return strings.Contains(l.vty("fr", cmd), "from "+c.f.pick(box4, box6))
		})
	}
	// BFD: up in the product, and in the far end's own view.
	eventually(t, 30*time.Second, "BFD up for both neighbours at the box", func() bool {
		up := map[string]bool{}
		for _, r := range b.Rows("/rest/routing/bfd/session") {
			if r["state"] == "Up" {
				up[fmt.Sprint(r["address"])] = true
			}
		}
		return up[fr4] && up[fr6]
	})
	brief := l.vty("fr", "show bfd peers brief")
	for _, a := range []string{box4, box6} {
		if !regexp.MustCompile(regexp.QuoteMeta(a) + `.*\bup\b`).MatchString(brief) {
			t.Errorf("the far end's BFD doesn't show %s up:\n%s", a, brief)
		}
	}
	// The guard: documentation space is special-purpose and dropped by default; off, it's kept (above).
	y := b.Begin()
	y.Set("/routing/bgp/peer", peers["p4"], obj{"guard-special-purpose": true})
	y.apply()
	eventually(t, 30*time.Second, "the documentation prefix gone from the kernel with the guard on", func() bool { return kernelRoute(b.NS, ipv4, "203.0.113.0/24") == nil })
	if kernelRoute(b.NS, ipv6, "2001:db8:dead::/48") == nil {
		t.Errorf("control: the IPv6 prefix on the peer whose guard is off was dropped too")
	}
	y = b.Begin()
	y.Set("/routing/bgp/peer", peers["p4"], obj{"guard-special-purpose": false})
	y.apply()
	eventually(t, 30*time.Second, "the prefix back with the guard off", func() bool { return kernelRoute(b.NS, ipv4, "203.0.113.0/24") != nil })
	reestablish := func(what string) {
		t.Helper()
		start := time.Now()
		eventually(t, 150*time.Second, "sessions Established again after "+what, func() bool { u := bgpEstablished(b); return u["p4"] && u["p6"] })
		t.Logf("re-established %s after %s", what, time.Since(start).Round(time.Second))
	}
	// A silent black hole at the far end (its port down, the cable fine): with BFD the sessions are
	// dropped in seconds, hold time 30 s.
	l.exec("fr", "ip link set p0 down")
	start := time.Now()
	eventually(t, 10*time.Second, "sessions dropped by BFD within 10 s of a black hole", func() bool { u := bgpEstablished(b); return !u["p4"] && !u["p6"] })
	t.Logf("BFD dropped the sessions after %s", time.Since(start).Round(100*time.Millisecond))
	l.exec("fr", "ip link set p0 up")
	reestablish("the BFD black hole")
	// The control: without BFD the same black hole leaves the sessions Established for longer than that.
	y = b.Begin()
	for _, n := range []string{"p4", "p6"} {
		y.Set("/routing/bgp/peer", peers[n], obj{"use-bfd": "no"})
	}
	y.apply()
	reestablish("BFD off")
	l.exec("fr", "ip link set p0 down")
	time.Sleep(10 * time.Second)
	if u := bgpEstablished(b); !u["p4"] || !u["p6"] {
		t.Errorf("control: without BFD the sessions were dropped within 10 s of a black hole (hold time is 30 s): %v", u)
	}
	l.exec("fr", "ip link set p0 up")
	time.Sleep(3 * time.Second)
	if u := bgpEstablished(b); !u["p4"] || !u["p6"] {
		t.Logf("sessions after the 13 s black hole ended: %v (hold time not reached)", u)
	}
	reestablish("the BFD-less black hole")
	// Carrier loss. check-link off: a 5 s outage is ridden out.
	y = b.Begin()
	for _, n := range []string{"p4", "p6"} {
		y.Set("/routing/bgp/peer", peers[n], obj{"check-link": "no"})
	}
	y.apply()
	reestablish("check-link off")
	l.peer("link", "down")
	eventually(t, 10*time.Second, "carrier lost", func() bool { return !bmCarrier(b, "wan0") })
	time.Sleep(4 * time.Second)
	if u := bgpEstablished(b); !u["p4"] || !u["p6"] {
		t.Errorf("control: with check-link off the sessions went with the carrier: %v", u)
	}
	l.peer("link", "up")
	eventually(t, 20*time.Second, "carrier back", func() bool { return bmCarrier(b, "wan0") })
	time.Sleep(3 * time.Second)
	// check-link on: the same loss ends the sessions at once.
	y = b.Begin()
	for _, n := range []string{"p4", "p6"} {
		y.Set("/routing/bgp/peer", peers[n], obj{"check-link": "yes"})
	}
	y.apply()
	reestablish("check-link on")
	l.peer("link", "down")
	start = time.Now()
	eventually(t, 10*time.Second, "sessions dropped by check-link", func() bool { u := bgpEstablished(b); return !u["p4"] && !u["p6"] })
	t.Logf("check-link dropped the sessions %s after the far port went down", time.Since(start).Round(100*time.Millisecond))
	l.peer("link", "up")
	reestablish("carrier loss")
}

// T-BM-9: OSPFv2 and OSPFv3 over VLAN interfaces on the real port against FRR at the far end. One VLAN
// is active and one is passive. Adjacencies are Full (the box's rows, the far end's own view), the far
// end's redistributed loopbacks arrive in the kernel table via the far end, and the box's loopbacks
// reach the far end. Control: the passive VLAN has no adjacency and the box sends no OSPF there, while
// the active VLAN's capture shows the box's hellos.
func TestBMOSPF(t *testing.T) {
	l := bmOf(t)
	requireBIRDOnly(t)
	b := l.box(t, false)
	b.Start()
	l.peer("add", "ot", "trunk:3801,3802")
	for i, v := range []int{3801, 3802} {
		l.exec("ot", fmt.Sprintf("ip link add link p0 name p0.%d type vlan id %d && ip link set p0.%d up", v, v, v))
		l.exec("ot", fmt.Sprintf("ip addr add %s/28 dev p0.%d && ip addr add %s/64 dev p0.%d nodad", bmAddr4(9+i, 2), v, bmAddr6(9+i, 2), v))
	}
	l.exec("ot", "ip addr add 203.0.113.33/32 dev lo && ip addr add 2001:db8:3800:33::1/128 dev lo")
	l.frrStart("ot", map[string]string{
		"zebra": "",
		"ospfd": fmt.Sprintf(`router ospf
 ospf router-id %s
 network %s/28 area 0
 network %s/28 area 0
 redistribute connected
`, bmAddr4(9, 2), bmAddr4(9, 0), bmAddr4(10, 0)),
		"ospf6d": fmt.Sprintf(`interface p0.3801
 ipv6 ospf6 area 0
interface p0.3802
 ipv6 ospf6 area 0
router ospf6
 ospf6 router-id %s
 redistribute connected
`, bmAddr4(9, 2)),
	})
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.66/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:66::1/128", "interface": "lo0"})
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	for i, v := range []int{3801, 3802} {
		n := fmt.Sprintf("v%d", v)
		x.Add("/interface/vlan", obj{"name": n, "vlan-id": v, "parent": "wan0"})
		x.Add("/ip/address", obj{"address": bmAddr4(9+i, 1) + "/28", "interface": n})
		x.Add("/ipv6/address", obj{"address": bmAddr6(9+i, 1) + "/64", "interface": n, "no-dad": true})
	}
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"v3801"}})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"v3802"}, "passive": "yes"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lo0"}, "passive": "yes"})
	}
	// The hellos the box sends are counted per VLAN, from before the first one.
	mac := strings.TrimSpace(b.NS.Run("cat", "/sys/class/net/wan0/address"))
	hello := func(vid int) func() int {
		return pcapCount(t, b.NS, "wan0", fmt.Sprintf("ether src %s and vlan %d and (ip proto 89 or ip6 proto 89)", mac, vid))
	}
	act, pas := hello(3801), hello(3802)
	x.Commit()
	eventually(t, 120*time.Second, "OSPF neighbours Full on v2 and v3", func() bool {
		full := 0
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				full++
			}
		}
		return full >= 2
	})
	for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
		if show(n["interface"]) != "v3801" {
			t.Errorf("a neighbour on %v: only v3801 is active", n["interface"])
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			nl := string(rune(10))
			t.Logf("far end:%s%s%s%s%s%s%s%sbox kernel:%s%s%s%s", nl, l.vty("ot", "show ip ospf route"), nl, l.vty("ot", "show ip ospf database external"), nl,
				l.vty("ot", "show ipv6 ospf6 database"), nl, l.vty("ot", "show ip route"), nl, b.NS.IP("route"), nl, b.NS.IP("-6", "route"))
		}
	})
	for _, c := range []struct {
		f   family
		pfx string
	}{{ipv4, "203.0.113.33/32"}, {ipv6, "2001:db8:3800:33::1/128"}} {
		c := c
		eventually(t, 60*time.Second, c.f.name+" the far end's loopback in the kernel", func() bool {
			r := kernelRoute(b.NS, c.f, c.pfx)
			return r != nil && r["protocol"] == "bird" && show(r["dev"]) == "v3801"
		})
	}
	eventually(t, 60*time.Second, "the box's loopbacks in the far end's OSPF tables", func() bool {
		return strings.Contains(l.vty("ot", "show ip ospf route"), "192.0.2.66/32") && strings.Contains(l.vty("ot", "show ipv6 ospf6 route"), "2001:db8:66::1/128")
	})
	if nb := l.vty("ot", "show ip ospf neighbor"); !strings.Contains(nb, "Full") {
		t.Errorf("the far end doesn't show a Full neighbour:\n%s", nb)
	}
	if n := act(); n < 2 {
		t.Errorf("control: only %d OSPF packets from the box on the active VLAN", n)
	}
	if n := pas(); n != 0 {
		t.Errorf("the box sent %d OSPF packets on the passive VLAN", n)
	}
}

// nsHandle is a netlink handle into a namespace: the physical box's image has no bridge(8), so the
// bridge's tables are read from the kernel over netlink here, not through the product's own code.
func nsHandle(t testing.TB, n *NS) *netlink.Handle {
	t.Helper()
	h, err := netns.GetFromName(n.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	nh, err := netlink.NewHandleAt(h, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nh.Close)
	return nh
}

// bridgeVLANs lists a port's VLAN table the way "bridge vlan show dev" does: "3201 PVID Egress Untagged".
func bridgeVLANs(t testing.TB, n *NS, dev string) []string {
	t.Helper()
	h := nsHandle(t, n)
	link, err := h.LinkByName(dev)
	if err != nil {
		t.Fatal(err)
	}
	all, err := h.BridgeVlanList()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range all[int32(link.Attrs().Index)] {
		l := strconv.Itoa(int(v.Vid))
		if v.PortVID() {
			l += " PVID"
		}
		if v.EngressUntag() {
			l += " Egress Untagged"
		}
		out = append(out, l)
	}
	return out
}

// bridgeFDB lists a bridge's forwarding table in one VLAN as "mac dev port".
func bridgeFDB(t testing.TB, n *NS, vid int) []string {
	t.Helper()
	h := nsHandle(t, n)
	ns, err := h.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ns {
		if e.Vlan != vid {
			continue
		}
		name := strconv.Itoa(e.LinkIndex)
		if l, err := h.LinkByIndex(e.LinkIndex); err == nil {
			name = l.Attrs().Name
		}
		out = append(out, e.HardwareAddr.String()+" dev "+name)
	}
	return out
}

// requireBIRDOnly is requireBIRD without the FRR it also needs: the far end's FRR is not on this box.
func requireBIRDOnly(t *testing.T) {
	t.Helper()
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird")
	}
	if _, err := exec.Command("id", "bird").CombinedOutput(); err != nil {
		prereq(t, "GAP: no bird user")
	}
}

// cpuStat reads the box's /proc/stat total line as busy and softirq tick counts and the total.
func cpuStat(b *Box) (busy, soft, total float64) {
	data, _ := os.ReadFile("/proc/stat")
	for _, ln := range strings.Split(string(data), "\n") {
		f := strings.Fields(ln)
		if len(f) < 9 || f[0] != "cpu" {
			continue
		}
		var v [8]float64
		for i := range v {
			v[i], _ = strconv.ParseFloat(f[i+1], 64)
		}
		// user nice system idle iowait irq softirq steal
		for _, x := range v {
			total += x
		}
		return total - v[3] - v[4], v[6], total
	}
	return 0, 0, 0
}

// iperfSide says which end of an iperf3 run lacked the program, from what each printed ("not found"
// is the shell's word), or that neither did and the fault is something else (BM-FAREND-IPERF-1).
func iperfSide(client, server string) string {
	switch c, s := strings.Contains(client, "not found"), strings.Contains(server, "not found"); {
	case c && s:
		return "iperf3 is missing for the client and the server, both on the far-end host"
	case c:
		return "iperf3 is missing for the client, on the far-end host"
	case s:
		return "iperf3 is missing for the server, on the far-end host"
	}
	return "iperf3 is on the far-end host, and the run failed for another reason"
}

// needIperf stops the test, as a missing prerequisite, when the far-end host has no iperf3: both
// endpoints of the run are namespaces on it, and the box only routes between them. setup.sh
// installs it, so a run after setup.sh that lands here means the install was refused.
func (l *bmLab) needIperf(t *testing.T) {
	t.Helper()
	if out, err := l.peerTry("host", "command -v iperf3"); err != nil || strings.TrimSpace(out) == "" {
		prereq(t, "GAP: no iperf3 on the far-end host (test/lab/baremetal/setup.sh installs it): %v %s", err, out)
	}
}

// perfRun runs iperf3 from the client namespace to the server namespace through the box and returns
// the receiver's rate in Mbit/s, the box's CPU busy and softirq percentages over the run (all four cores,
// from /proc/stat) and the conntrack entries held at the end.
func (l *bmLab) perfRun(t *testing.T, b *Box, f family, secs, streams int, reverse bool) (mbps, busy, soft float64, ct int) {
	t.Helper()
	srv := f.pick(bmAddr4(7, 2), bmAddr6(7, 2))
	l.needIperf(t)
	l.peerTry("stop", "iperfsrv")
	l.peer("bg", "sv", "iperfsrv", "iperf3 -s -1")
	time.Sleep(800 * time.Millisecond)
	args := fmt.Sprintf("iperf3 -c %s -t %d -P %d -J %s", srv, secs, streams, map[bool]string{true: "-R", false: ""}[reverse])
	b0, s0, t0 := cpuStat(b)
	out, err := l.execTry("cl", args)
	b1, s1, t1 := cpuStat(b)
	if err != nil {
		// Which side lacked it: the server's own log says, as the client's output does for the client.
		srvLog, _ := l.peerTry("stop", "iperfsrv")
		t.Fatalf("iperf3 failed (%s): %v\nclient: %s\nserver: %s", iperfSide(out, srvLog), err, out, srvLog)
	}
	var doc struct {
		End struct {
			Received struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
	}
	if i := strings.Index(out, "{"); i >= 0 {
		out = out[i:]
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("iperf3's JSON: %v\n%s", err, out)
	}
	l.peerTry("stop", "iperfsrv")
	n, _ := b.NS.Try("conntrack", "-C")
	ct, _ = strconv.Atoi(strings.TrimSpace(n))
	return doc.End.Received.BitsPerSecond / 1e6, 100 * (b1 - b0) / (t1 - t0), 100 * (s1 - s0) / (t1 - t0), ct
}

// T-BM-10 (a measurement, FW_BM_PERF=1): throughput through the box at 1 Gb/s, as the box routes between
// two VLANs on the one cabled port, so every frame crosses the cable twice, once each way on the full-duplex
// link. Both families; the box forwarding with the firewall and no NAT, with NAT, and with a shaped class
// (HTB 200 Mbit/s on the server-side VLAN) whose control is the same traffic with no shaper. The numbers are
// logged as a table, with the box's CPU use, and the checks are the shaper's: the shaped rate lands within
// 15 % of the class's, and the unshaped path is well above it.
func TestBMThroughput(t *testing.T) {
	if os.Getenv("FW_BM_PERF") == "" {
		t.Skip("a measurement: set FW_BM_PERF=1")
	}
	l := bmOf(t)
	b := l.box(t, true)
	b.Start()
	secs, _ := strconv.Atoi(os.Getenv("FW_BM_PERF_SECS"))
	if secs == 0 {
		secs = 10
	}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	for i, v := range []int{3901, 3902} {
		n := fmt.Sprintf("v%d", v)
		x.Add("/interface/vlan", obj{"name": n, "vlan-id": v, "parent": "wan0"})
		x.Add("/ip/address", obj{"address": bmAddr4(6+i, 1) + "/28", "interface": n})
		x.Add("/ipv6/address", obj{"address": bmAddr6(6+i, 1) + "/64", "interface": n, "no-dad": true})
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"v3901"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"v3902"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	nat := x.Add("/firewall/nat", obj{"name": "out", "action": "masquerade", "family": "both", "out-interface": "v3902", "disabled": true})
	x.apply()
	l.peer("add", "cl", "pvid:3901", bmAddr4(6, 2)+"/28", bmAddr6(6, 2)+"/64")
	l.peer("add", "sv", "pvid:3902", bmAddr4(7, 2)+"/28", bmAddr6(7, 2)+"/64")
	l.exec("cl", fmt.Sprintf("ip route add default via %s && ip -6 route add default via %s", bmAddr4(6, 1), bmAddr6(6, 1)))
	l.exec("sv", fmt.Sprintf("ip route add %s/28 via %s && ip -6 route add %s via %s", bmAddr4(6, 0), bmAddr4(7, 1), bmPrefix6(6), bmAddr6(7, 1)))
	for _, f := range both {
		if !l.ping("cl", f.pick(bmAddr4(7, 2), bmAddr6(7, 2))) {
			t.Fatalf("%s: the client can't reach the server through the box before the measurement", f.name)
		}
	}
	type row struct {
		name       string
		f          family
		mbps       float64
		busy, soft float64
		ct         int
	}
	var rows []row
	measure := func(name string, streams int, reverse bool) map[string]float64 {
		got := map[string]float64{}
		for _, f := range both {
			m, busy, soft, ct := l.perfRun(t, b, f, secs, streams, reverse)
			rows = append(rows, row{name, f, m, busy, soft, ct})
			t.Logf("%s %s: %.0f Mbit/s, box CPU busy %.0f%%, softirq %.0f%%, %d conntrack entries", name, f.name, m, busy, soft, ct)
			got[f.name] = m
		}
		return got
	}
	plain := measure("routed, no NAT, 4 streams", 4, false)
	measure("routed, no NAT, 4 streams, reverse", 4, true)
	y := b.Begin()
	y.Set("/firewall/nat", nat, obj{"disabled": false})
	y.apply()
	natted := measure("NAT, 4 streams", 4, false)
	measure("NAT, 4 streams, reverse", 4, true)
	measure("NAT, 64 streams", 64, false)
	z := b.Begin()
	z.Add("/queue/htb", obj{"kind": "root", "name": "wan-root", "interface": "v3902", "default-class": "cap"})
	z.Add("/queue/htb", obj{"kind": "class", "name": "cap", "parent": "wan-root", "rate": "200M", "ceil": "200M"})
	z.apply()
	if r := rootQdisc(t, b.NS, "v3902"); r == nil || r["kind"] != "htb" {
		t.Fatalf("v3902's root qdisc: %v", r)
	}
	shaped := measure("NAT, shaped to 200 Mbit/s", 4, false)
	var tbl strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&tbl, "| %s | %s | %.0f | %.0f | %.0f | %d |\n", r.name, r.f.name, r.mbps, r.busy, r.soft, r.ct)
	}
	t.Logf("T-BM-10 throughput, %d s runs:\n| case | family | Mbit/s | box CPU busy %% | softirq %% | conntrack |\n%s", secs, tbl.String())
	for _, f := range both {
		if plain[f.name] < 500 || natted[f.name] < 500 {
			t.Errorf("%s: unshaped throughput %.0f (no NAT) and %.0f (NAT) Mbit/s, want above 500 on a 1 Gb/s link", f.name, plain[f.name], natted[f.name])
		}
		if shaped[f.name] < 170 || shaped[f.name] > 215 {
			t.Errorf("%s: the 200 Mbit/s class gave %.0f Mbit/s", f.name, shaped[f.name])
		}
		if shaped[f.name] > natted[f.name]/2 {
			t.Errorf("control: %s shaped %.0f is not well under the same path unshaped, %.0f", f.name, shaped[f.name], natted[f.name])
		}
	}
}

// linkModeName turns ethtool's "1000baseT/Full" into the product's "1G-baseT-full".
func linkModeName(m string) string {
	i := strings.Index(m, "base")
	if i <= 0 {
		return strings.ToLower(m)
	}
	speed, rest := m[:i], m[i:]
	n, _ := strconv.Atoi(speed)
	unit := strconv.Itoa(n) + "M"
	if n >= 1000 && n%1000 == 0 {
		unit = strconv.Itoa(n/1000) + "G"
	}
	kind, duplex, _ := strings.Cut(rest, "/")
	return unit + "-" + kind + "-" + strings.ToLower(duplex)
}

// ethtoolModes reads a heading's list of link modes ("Advertised link modes:" and the lines under it) from
// ethtool's listing, as product names, sorted.
func ethtoolModes(listing, heading string) []string {
	var out []string
	in := false
	for _, ln := range strings.Split(listing, "\n") {
		t := strings.TrimSpace(ln)
		if v, ok := strings.CutPrefix(t, heading+":"); ok {
			in = true
			t = strings.TrimSpace(v)
		} else if in && (strings.Contains(t, ":") || t == "") {
			in = false
		}
		if in {
			for _, m := range strings.Fields(t) {
				if strings.Contains(m, "base") {
					out = append(out, linkModeName(m))
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// T-BM-1: the port's own readbacks and its link settings, on a real cable. The product's status is read
// against ethtool on the box and against the far end's own ethtool on its different NIC: speed, duplex,
// auto-negotiation, what each side advertises and what the partner advertises. Then the box advertises
// only 100M full: both ends fall to 100 Mb/s, the product says so, and with the advertisement given back
// both return to 1 Gb/s (the control). Last the box forces 100M full duplex with auto-negotiation off while
// the far end negotiates: the far end's reading is reported (a forced end against a negotiating one is a
// duplex mismatch, which is the lab's to show, not the product's to prevent), and the port is given back.
// A port with no cable (the box's eth1) reads no-link and an unknown rate, with the control that eth5 reads link-ok.
func TestBMLinkStatus(t *testing.T) {
	l := bmOf(t)
	b := l.box(t, false)
	b.Start()
	id := ethRow(b, "wan0")
	cleanup := func() {
		// Whatever the test left on the NIC goes back before it is returned to the box.
		b.NS.Try("ethtool", "-s", "wan0", "autoneg", "on", "advertise", "0x02f")
	}
	t.Cleanup(cleanup)
	compare := func(label, wantSpeed string) {
		t.Helper()
		st := b.Status("/interface/ethernet", id)
		listing, _ := b.NS.Try("ethtool", "wan0")
		far, _ := l.peerTry("host", "ethtool", l.portName())
		if show(st["status"]) != "link-ok" {
			t.Errorf("%s: status %v", label, st["status"])
		}
		for _, c := range []struct{ field, product, kernel string }{
			{"rate", show(st["rate"]), ethtoolField(b, "wan0", "Speed")},
			{"auto-negotiation", show(st["auto-negotiation"]), ethtoolField(b, "wan0", "Auto-negotiation")},
			{"driver", show(st["driver"]), "igb"},
		} {
			p := c.product
			if c.field == "auto-negotiation" {
				p = map[string]string{"true": "on", "false": "off", "yes": "on", "no": "off"}[p]
			}
			if p != c.kernel {
				t.Errorf("%s: the product's %s is %q, ethtool says %q", label, c.field, c.product, c.kernel)
			}
		}
		if d := strings.ToLower(ethtoolField(b, "wan0", "Duplex")); (show(st["full-duplex"]) == "true") != (d == "full") {
			t.Errorf("%s: the product's full-duplex is %v, ethtool says %s", label, st["full-duplex"], d)
		}
		if got := ethtoolField(b, "wan0", "Speed"); got != wantSpeed {
			t.Errorf("%s: the box's own ethtool reads %s, want %s", label, got, wantSpeed)
		}
		// The far end's own reading of the same cable, from a different driver.
		farSpeed := ""
		for _, ln := range strings.Split(far, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "Speed:"); ok {
				farSpeed = strings.TrimSpace(v)
			}
		}
		if farSpeed != wantSpeed {
			t.Errorf("%s: the far end's ethtool reads %s, want %s", label, farSpeed, wantSpeed)
		}
		if want, got := ethtoolModes(listing, "Advertised link modes"), strings.Fields(strings.ReplaceAll(show(st["advertising"]), ",", " ")); strings.Join(want, " ") != strings.Join(sortedCopy(got), " ") {
			t.Errorf("%s: the product advertises %v, ethtool %v", label, got, want)
		}
		if want, got := ethtoolModes(listing, "Link partner advertised link modes"), strings.Fields(strings.ReplaceAll(show(st["link-partner-advertising"]), ",", " ")); strings.Join(want, " ") != strings.Join(sortedCopy(got), " ") {
			t.Errorf("%s: the product reads the partner advertising %v, ethtool %v", label, got, want)
		}
		t.Logf("%s: status %v rate %v full-duplex %v advertising %v partner %v", label, st["status"], st["rate"], st["full-duplex"], st["advertising"], st["link-partner-advertising"])
	}
	eventually(t, 15*time.Second, "link-ok", func() bool { return show(b.Status("/interface/ethernet", id)["status"]) == "link-ok" })
	compare("negotiated", "1000Mb/s")
	// 100M only.
	x := b.Begin()
	x.Set("/interface/ethernet", id, obj{"advertise": []string{"100M-baseT-full"}})
	x.apply()
	eventually(t, 30*time.Second, "the link renegotiated at 100M", func() bool { return bmCarrier(b, "wan0") && ethtoolField(b, "wan0", "Speed") == "100Mb/s" })
	compare("advertising 100M full only", "100Mb/s")
	if got := ethtoolModes(func() string { o, _ := b.NS.Try("ethtool", "wan0"); return o }(), "Advertised link modes"); strings.Join(got, ",") != "100M-baseT-full" {
		t.Errorf("the box advertises %v, want only 100M-baseT-full", got)
	}
	// Given back.
	y := b.Begin()
	y.Set("/interface/ethernet", id, obj{"advertise": nil})
	y.apply()
	// Unset leaves what the driver has, which is the 100M just written: the full set is asked for by name.
	if ethtoolField(b, "wan0", "Speed") == "100Mb/s" {
		z := b.Begin()
		z.Set("/interface/ethernet", id, obj{"advertise": []string{"10M-baseT-half", "10M-baseT-full", "100M-baseT-half", "100M-baseT-full", "1G-baseT-full"}})
		z.apply()
	}
	eventually(t, 30*time.Second, "the link back at 1G", func() bool { return bmCarrier(b, "wan0") && ethtoolField(b, "wan0", "Speed") == "1000Mb/s" })
	compare("advertising everything again", "1000Mb/s")
	// Forced 100M full with auto-negotiation off, the far end negotiating.
	f := b.Begin()
	f.Set("/interface/ethernet", id, obj{"auto-negotiation": false, "speed": "100M", "duplex": "full", "advertise": nil})
	f.apply()
	eventually(t, 30*time.Second, "the forced link up at 100M", func() bool { return bmCarrier(b, "wan0") && ethtoolField(b, "wan0", "Speed") == "100Mb/s" })
	if got := ethtoolField(b, "wan0", "Auto-negotiation"); got != "off" {
		t.Errorf("auto-negotiation should be off on the forced port: %q", got)
	}
	st := b.Status("/interface/ethernet", id)
	if show(st["rate"]) != "100Mb/s" || show(st["auto-negotiation"]) == "true" {
		t.Errorf("the product reads %v, auto-negotiation %v on the forced port", st["rate"], st["auto-negotiation"])
	}
	far, _ := l.peerTry("host", "ethtool", l.portName())
	var farSpeed, farDuplex string
	for _, ln := range strings.Split(far, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "Speed:"); ok {
			farSpeed = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "Duplex:"); ok {
			farDuplex = strings.TrimSpace(v)
		}
	}
	t.Logf("box forced 100M full with auto-negotiation off: the negotiating far end reads %s, %s duplex (parallel detection)", farSpeed, farDuplex)
	if farSpeed != "100Mb/s" {
		t.Errorf("the far end should detect 100 Mb/s against a forced 100 Mb/s end, it reads %s", farSpeed)
	}
	// Given back.
	g := b.Begin()
	g.Set("/interface/ethernet", id, obj{"auto-negotiation": true, "speed": nil, "duplex": nil})
	g.apply()
	eventually(t, 30*time.Second, "negotiating again at 1G", func() bool { return bmCarrier(b, "wan0") && ethtoolField(b, "wan0", "Speed") == "1000Mb/s" })
	compare("negotiating again", "1000Mb/s")
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// T-BM-1's unplugged half: eth1 has no cable. The product says no-link and reads no rate, ethtool agrees,
// and the status isn't a default: the control is eth5, above, which reads link-ok.
func TestBMUnpluggedPort(t *testing.T) {
	l := bmOf(t)
	_ = l
	nic := os.Getenv("FW_BM_UNPLUGGED")
	if nic == "" {
		nic = "eth1"
	}
	if _, err := try("ip", "link", "show", "dev", nic); err != nil {
		t.Fatalf("FW_BM_UNPLUGGED=%s isn't an interface here", nic)
	}
	b := newBox(t, "fw")
	b.moveNIC(nic, "tpe")
	b.NS.IP("link", "set", "tpe", "up")
	b.Start()
	id := ethRow(b, "tpe")
	time.Sleep(6 * time.Second)
	st := b.Status("/interface/ethernet", id)
	t.Logf("%s unplugged: status %v rate %v", nic, st["status"], st["rate"])
	if show(st["status"]) != "no-link" {
		t.Errorf("%s has no cable and the product reads %v", nic, st["status"])
	}
	if got := ethtoolField(b, "tpe", "Link detected"); got != "no" {
		t.Errorf("ethtool says Link detected: %q on a port with no cable", got)
	}
	if bmCarrier(b, "tpe") {
		t.Errorf("the kernel has carrier on %s with no cable", nic)
	}
	if r := show(st["rate"]); r != "" && r != "unknown" && !strings.HasPrefix(r, "0") {
		t.Errorf("an unplugged port reads a rate of %q", r)
	}
}

// TestBMPeerChannel is the harness's own check: a hundred quick commands at the far end, each of which
// has to bring back exactly what it printed. A channel that loses a short command's output makes every
// test that reads one fail for a reason that isn't the product's.
func TestBMPeerChannel(t *testing.T) {
	l := bmOf(t)
	lost := 0
	for i := 0; i < 100; i++ {
		want := fmt.Sprintf("probe-%d", i)
		if got := strings.TrimSpace(l.peer("host", "echo "+want)); got != want {
			lost++
			t.Logf("call %d: got %q, want %q", i, got, want)
		}
	}
	if lost > 0 {
		t.Errorf("%d of 100 calls lost their output", lost)
	}
}

// iperfSide names the side that lacked iperf3 from what each end printed, and does not blame the
// program when both ran (BM-FAREND-IPERF-1). It needs no far end.
func TestIperfSide(t *testing.T) {
	const nf = "sh: 1: iperf3: not found"
	for _, c := range []struct{ client, server, want string }{
		{nf, "", "for the client, on"},
		{"", nf, "for the server, on"},
		{nf, nf, "for the client and the server"},
		{"iperf3: error - unable to connect", "", "for another reason"},
	} {
		if got := iperfSide(c.client, c.server); !strings.Contains(got, c.want) {
			t.Errorf("client %q server %q: %q, want it to say %q", c.client, c.server, got, c.want)
		}
	}
}
