//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// concentrator is accel-ppp, an open source PPPoE and L2TP server packaged in Alpine, run in
// a namespace of its own with its own config, as the test ISP.
type concentrator struct {
	t   testing.TB
	ns  *NS
	dir string
	pid int
}

// concConf is what the test ISP offers.
type concConf struct {
	Iface       string // PPPoE: the interface it listens on
	L2TP        bool   // an L2TP server, rather than PPPoE
	L2TPHost    string // its Host Name AVP
	L2TPListen  string // the address it listens on, 0.0.0.0 unless set
	DataSeq     string // L2TP data sequencing: deny, allow, prefer or require, accel-ppp's default unless set
	ACName      string
	ServiceName string
	MTU         int // ppp mtu and mru, 1500 unless set
	Users       map[string]string
	Pool4       string // first-last
	Gateway4    string
	IPv4        string // require (default), deny
	IPv6        string // allow (default), deny
	Pool6       string // a prefix advertised to each session, as prefix,length
	Delegate    string // a delegation, as prefix,length
	EchoEvery   int
	DNS1, DNS2  string // offered in IPCP, if set
}

func startConcentrator(t testing.TB, ns *NS, c concConf) *concentrator {
	t.Helper()
	dir, err := os.MkdirTemp("", "fwisp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.IPv4 == "" {
		c.IPv4 = "require"
	}
	if c.IPv6 == "" {
		c.IPv6 = "allow"
	}
	if c.Pool4 == "" {
		c.Pool4 = "198.51.100.10-20"
	}
	if c.Gateway4 == "" {
		c.Gateway4 = "198.51.100.1"
	}
	if c.Pool6 == "" {
		c.Pool6 = "2001:db8:100::/48,64"
	}
	if c.EchoEvery == 0 {
		c.EchoEvery = 5
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("[modules]\nlog_file")
	if c.L2TP {
		w("l2tp")
	} else {
		w("pppoe")
	}
	w("auth_pap\nauth_chap_md5\nauth_mschap_v1\nauth_mschap_v2\nchap-secrets\nippool\nipv6pool\nipv6_nd\nipv6_dhcp")
	w("[core]\nlog-error=%s/core.log\nthread-count=2", dir)
	w("[ppp]\nverbose=1\nmin-mtu=1280\nmtu=%d\nmru=%d\nipv4=%s\nipv6=%s", c.MTU, c.MTU, c.IPv4, c.IPv6)
	w("ipv6-intf-id=0:0:0:1\nipv6-peer-intf-id=0:0:0:2\nipv6-accept-peer-intf-id=1\nlcp-echo-interval=%d\nlcp-echo-failure=3\nunit-preallocate=0", c.EchoEvery)
	if c.L2TP {
		listen := c.L2TPListen
		if listen == "" {
			listen = "0.0.0.0"
		}
		w("[l2tp]\nverbose=1\nbind=%s", listen)
		if c.L2TPHost != "" {
			w("host-name=%s", c.L2TPHost)
		}
		if c.DataSeq != "" {
			w("dataseq=%s", c.DataSeq)
		}
	} else {
		w("[pppoe]\nverbose=1\ninterface=%s\naccept-any-service=1", c.Iface)
		if c.ACName != "" {
			w("ac-name=%s", c.ACName)
		}
		if c.ServiceName != "" {
			w("service-name=%s", c.ServiceName)
		}
	}
	// L2TP takes tunnels only from client addresses it lists.
	w("[client-ip-range]\n0.0.0.0/0\n::/0")
	w("[chap-secrets]\ngw-ip-address=%s\nchap-secrets=%s/chap-secrets", c.Gateway4, dir)
	w("[ip-pool]\ngw-ip-address=%s\n%s", c.Gateway4, c.Pool4)
	w("[ipv6-pool]\n%s", c.Pool6)
	if c.Delegate != "" {
		w("delegate=%s", c.Delegate)
	}
	if c.DNS1 != "" {
		w("[dns]\ndns1=%s", c.DNS1)
		if c.DNS2 != "" {
			w("dns2=%s", c.DNS2)
		}
	}
	w("[ipv6-nd]\nAdvManagedFlag=0\nAdvOtherConfigFlag=1\nAdvAutonomousFlag=1\nAdvOnLinkFlag=1")
	w("[ipv6-dhcp]\nverbose=1\npref-lifetime=3600\nvalid-lifetime=7200\nroute-via-gw=1")
	w("[log]\nlog-file=%s/accel.log\nlevel=5", dir)
	if err := os.WriteFile(filepath.Join(dir, "accel.conf"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.Users == nil {
		c.Users = map[string]string{"alice": "secret1"}
	}
	var sec strings.Builder
	for u, p := range c.Users {
		fmt.Fprintf(&sec, "%s * %s *\n", u, p)
	}
	os.WriteFile(filepath.Join(dir, "chap-secrets"), []byte(sec.String()), 0o600)
	k := &concentrator{t: t, ns: ns, dir: dir}
	k.start()
	t.Cleanup(k.Stop)
	return k
}

func (k *concentrator) start() {
	k.t.Helper()
	pidf := filepath.Join(k.dir, "accel.pid")
	os.Remove(pidf)
	k.ns.Run("accel-pppd", "-c", filepath.Join(k.dir, "accel.conf"), "-p", pidf, "-d")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidf); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
				k.pid = n
				time.Sleep(300 * time.Millisecond)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	k.t.Fatalf("accel-pppd didn't start:\n%s", k.Log())
}

// Stop ends the server, and every session with it.
func (k *concentrator) Stop() {
	if k.pid != 0 {
		syscall.Kill(k.pid, syscall.SIGCONT)
		syscall.Kill(k.pid, syscall.SIGTERM)
		for i := 0; i < 100 && syscall.Kill(k.pid, 0) == nil; i++ {
			time.Sleep(50 * time.Millisecond)
		}
		syscall.Kill(k.pid, syscall.SIGKILL)
		k.pid = 0
	}
}

// Freeze stops the server answering anything, LCP echoes among them, with its sessions still in
// the kernel and the link up: a far end that silently died.
func (k *concentrator) Freeze() { syscall.Kill(k.pid, syscall.SIGSTOP) }

// Log is the server's log.
func (k *concentrator) Log() string {
	b, _ := os.ReadFile(filepath.Join(k.dir, "accel.log"))
	return string(b)
}

// trunk makes the WAN cable: wan0 in the box, isp0 in the ISP, both 1508, with VLAN 7 on the
// ISP's side as isp0.7. The box's VLAN on wan0 is the client's parent, in its config.
func trunk(t testing.TB, b *Box, isp *NS, mtu int) {
	t.Helper()
	veth(t, b.NS, "wan0", isp, "isp0")
	b.NS.IP("link", "set", "wan0", "mtu", strconv.Itoa(mtu))
	isp.IP("link", "set", "isp0", "mtu", strconv.Itoa(mtu))
	isp.IP("link", "add", "link", "isp0", "name", "isp0.7", "mtu", strconv.Itoa(mtu), "type", "vlan", "id", "7")
	isp.IP("link", "set", "isp0.7", "up")
}

// pppoeClient is the config of a client on the box's VLAN 7, as most tests want it.
func pppoeClient(extra obj) obj {
	o := obj{"name": "ppp0", "interface": "wan7", "user": "alice", "password": "secret1", "add-default-route": true, "add-default-route6": true}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func wanVLAN(x *Tx, mtu int) {
	// The port's own MTU is the trunk's: a VLAN may not be larger than its parent (E-VLAN-MTU), and a
	// row for the port with the default 1500 would put the 1508 VLAN above it.
	x.Add("/interface/ethernet", obj{"default-name": "wan0", "mtu": mtu})
	x.Add("/interface/vlan", obj{"name": "wan7", "parent": "wan0", "vlan-id": 7, "mtu": mtu})
}

// statusOf reads a client's status.
func statusOf(b *Box, name string) obj { return b.Status("/interface/pppoe-client", name) }

// pppMetric is a PPP client's route at a distance, as the shared model in settings/routing.md has
// it since M11: distance times 1000 plus PPP's rank, 1, written as protocol 240.
func pppMetric(distance int) int { return distance*1000 + 1 }

func waitConnected(t testing.TB, b *Box, name string, d time.Duration) obj {
	t.Helper()
	var st obj
	eventually(t, d, name+" connected", func() bool {
		st = b.Status("/interface/pppoe-client", name)
		return st["status"] == "connected" && st["lcp-state"] == "opened" && st["ipcp-state"] != "initial" && st["ipcp-state"] != "req-sent" && st["ipv6cp-state"] != "initial" && st["ipv6cp-state"] != "req-sent"
	})
	return st
}

// linkJSON reads `ip -d -j link` of one interface, or nil.
func linkJSON(n *NS, name string) map[string]any {
	out, err := n.Try("ip", "-d", "-j", "link", "show", "dev", name)
	if err != nil {
		return nil
	}
	var l []map[string]any
	if json.Unmarshal([]byte(out), &l) != nil || len(l) != 1 {
		return nil
	}
	return l[0]
}

// routesJSON reads one family's routes in a table, from `ip -j route`.
func routesJSON(t testing.TB, n *NS, fam string, table string) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal([]byte(n.Run("ip", "-j", fam, "route", "show", "table", table)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// defaultVia says whether a table has a default route out of dev, and its gateway.
func defaultVia(t testing.TB, n *NS, fam, table, dev string) (bool, string) {
	for _, r := range routesJSON(t, n, fam, table) {
		if r["dst"] == "default" && r["dev"] == dev {
			gw, _ := r["gateway"].(string)
			return true, gw
		}
	}
	return false, ""
}

// pcapPacket is one captured frame.
type pcapPacket struct {
	At   time.Time
	Data []byte
}

// captureFrames runs tcpdump to a pcap, known running first, and reads its frames when stopped.
func captureFrames(t testing.TB, n *NS, dev, filter string) (stop func() []pcapPacket) {
	t.Helper()
	raw := capturePcap(t, n, dev, filter)
	return func() []pcapPacket {
		t.Helper()
		_, out := readPcap(t, raw())
		return out
	}
}

// capturePcap runs tcpdump to a pcap, known running first, and hands back the file when stopped.
func capturePcap(t testing.TB, n *NS, dev, filter string) (stop func() []byte) {
	t.Helper()
	file := filepath.Join(os.TempDir(), fmt.Sprintf("fwppp%s%d.pcap", runTag, nsCounter.Add(1)))
	t.Cleanup(func() { os.Remove(file) })
	args := []string{"netns", "exec", n.Name, "tcpdump", "-n", "--immediate-mode", "-U", "-Z", "root", "-w", file, "-i", dev}
	if filter != "" {
		args = append(args, filter)
	}
	cmd := exec.Command("ip", args...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "listening on") {
				close(started)
				break
			}
		}
		io.Copy(io.Discard, stderr)
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("tcpdump on %s didn't start", dev)
	}
	return func() []byte {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGINT)
		cmd.Wait()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
}

// readPcap reads a pcap's link type and its frames.
func readPcap(t testing.TB, data []byte) (linkType uint32, frames []pcapPacket) {
	t.Helper()
	if len(data) < 24 {
		t.Fatalf("a pcap of %d bytes has no header", len(data))
	}
	var order binary.ByteOrder = binary.LittleEndian
	if binary.LittleEndian.Uint32(data) != 0xa1b2c3d4 {
		order = binary.BigEndian
	}
	linkType = order.Uint32(data[20:]) & 0x0fffffff
	for at := 24; at+16 <= len(data); {
		sec, usec := order.Uint32(data[at:]), order.Uint32(data[at+4:])
		incl := int(order.Uint32(data[at+8:]))
		if at+16+incl > len(data) {
			break
		}
		frames = append(frames, pcapPacket{At: time.Unix(int64(sec), int64(usec)*1000), Data: data[at+16 : at+16+incl]})
		at += 16 + incl
	}
	return linkType, frames
}

// Link types a capture can have: Ethernet, a PPP interface's or the "any" device's cooked
// headers, and raw IP.
const (
	linkEthernet = 1
	linkPPP      = 9
	linkRaw      = 101
	linkSLL      = 113
	linkSLL2     = 276
	linkIPv4     = 228
	linkIPv6     = 229
)

// ipOf is the IP packet a frame carries, by its capture's link type, or nil for anything else.
// A VLAN-tagged Ethernet frame isn't unwrapped: a capture on a VLAN's parent sees it tagged, and
// one on the VLAN itself doesn't.
func ipOf(linkType uint32, f []byte) []byte {
	isIP := func(proto uint16) bool { return proto == 0x0800 || proto == 0x86dd }
	switch linkType {
	case linkEthernet:
		if len(f) > 14 && isIP(binary.BigEndian.Uint16(f[12:])) {
			return f[14:]
		}
	case linkSLL:
		if len(f) > 16 && isIP(binary.BigEndian.Uint16(f[14:])) {
			return f[16:]
		}
	case linkSLL2:
		if len(f) > 20 && isIP(binary.BigEndian.Uint16(f[0:])) {
			return f[20:]
		}
	case linkPPP:
		if len(f) > 2 && f[0] == 0xff && f[1] == 0x03 {
			f = f[2:]
		}
		if len(f) > 2 && (binary.BigEndian.Uint16(f) == 0x0021 || binary.BigEndian.Uint16(f) == 0x0057) {
			return f[2:]
		}
	case linkRaw, linkIPv4, linkIPv6, 12, 14:
		if len(f) > 0 && (f[0]>>4 == 4 || f[0]>>4 == 6) {
			return f
		}
	}
	return nil
}

// vlanFrame reads an 802.1Q frame: its VLAN, its PCP and its inner ethertype. ok is false for an
// untagged frame.
func vlanFrame(f []byte) (vid, pcp int, ether uint16, payload []byte, ok bool) {
	if len(f) < 18 || binary.BigEndian.Uint16(f[12:]) != 0x8100 {
		return 0, 0, 0, nil, false
	}
	tci := binary.BigEndian.Uint16(f[14:])
	return int(tci & 0xfff), int(tci >> 13), binary.BigEndian.Uint16(f[16:]), f[18:], true
}

// sessionsOf reads /proc/net/pppoe in a namespace: the session ids, swapped from the
// network order the kernel prints raw, by peer MAC.
func sessionsOf(t testing.TB, n *NS) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, l := range strings.Split(n.Run("cat", "/proc/net/pppoe"), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] == "Id" {
			continue
		}
		raw, err := strconv.ParseUint(f[0], 16, 32)
		if err != nil {
			continue
		}
		// %08X of a big-endian 16-bit id, read on a little-endian machine.
		out[strings.ToLower(f[1])] = int(raw&0xff)<<8 | int(raw>>8&0xff)
	}
	return out
}

func strOf(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// pppDebug shows the client's pppd log and the daemon's, when a test failed.
func pppDebug(t testing.TB, b *Box, name string) {
	t.Helper()
	if !t.Failed() {
		return
	}
	data, err := os.ReadFile(filepath.Join(b.dir, "wan", "ppp", name+".log"))
	t.Logf("pppd log of %s (%v):\n%s", name, err, data)
	if out, err := b.NS.Try("sh", "-c", "sysctl -a 2>/dev/null | grep -E 'conf.("+name+"|all|default).(accept_ra|forwarding|autoconf|router_sol|disable_ipv6)'"); err == nil {
		t.Logf("sysctls:\n%s", out)
	}
	t.Logf("daemon log:\n%s", b.Log())
}

// addrsOf is an interface's addresses, or none while it isn't there.
func addrsOf(n *NS, name string) string {
	out, err := n.Try("ip", "-o", "addr", "show", "dev", name)
	if err != nil {
		return ""
	}
	return out
}
