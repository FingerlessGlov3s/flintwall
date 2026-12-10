//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// T-MDNS-1 and the audit's three holes (A-109), on IPv4 and IPv6, with avahi as the real
// responder and browser on each side: what a client sees is what avahi-browse resolves, and what
// went on the wire is read from tcpdump's own decoding of a capture. Packets the relay can't be
// made to see by avahi, such as a query carrying known answers, are written by hand here, byte by
// byte, with nothing from the product's own codec.

// avahiHost is avahi-daemon with its own dbus, in a namespace, with its own /run, services and
// host name, so several can run on one machine.
type avahiHost struct {
	t    testing.TB
	ns   *NS
	dir  string
	cmd  *exec.Cmd
	host string
}

func startAvahi(t testing.TB, ns *NS, host string, ifaces ...string) *avahiHost {
	t.Helper()
	if len(ifaces) == 0 {
		ifaces = []string{"e0"}
	}
	dir := t.TempDir()
	a := &avahiHost{t: t, ns: ns, dir: dir, host: host}
	if err := os.MkdirAll(filepath.Join(dir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf("[server]\nhost-name=%s\nuse-ipv4=yes\nuse-ipv6=yes\nallow-interfaces=%s\nenable-dbus=yes\nratelimit-interval-usec=1000000\nratelimit-burst=1000\n[publish]\npublish-workstation=no\npublish-hinfo=no\n[reflector]\nenable-reflector=no\n", host, strings.Join(ifaces, ","))
	if err := os.WriteFile(filepath.Join(dir, "avahi.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("mount -t tmpfs t /run && mkdir -p /run/dbus /run/avahi-daemon && mount --bind %s/services /etc/avahi/services && hostname %s && dbus-daemon --system --fork && exec avahi-daemon --no-chroot --no-drop-root -f %s/avahi.conf", dir, host, dir)
	log, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	a.cmd = exec.Command("ip", "netns", "exec", ns.Name, "unshare", "-m", "-u", "--propagation", "private", "sh", "-c", script)
	a.cmd.Stdout, a.cmd.Stderr = log, log
	if err := a.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.cmd.Process.Kill(); a.cmd.Wait() })
	eventually(t, 15*time.Second, "avahi in "+ns.Name+" to start", func() bool {
		return strings.Contains(a.log(), "Server startup complete")
	})
	return a
}

func (a *avahiHost) log() string {
	data, _ := os.ReadFile(filepath.Join(a.dir, "log"))
	return string(data)
}

// hostName is the name avahi holds now: the one it started with, or the last it renamed itself to.
func (a *avahiHost) hostName() string {
	name := ""
	for _, l := range strings.Split(a.log(), "\n") {
		if _, v, ok := strings.Cut(l, "Host name is "); ok {
			// "Host name is printer.local. Local service cookie is ..."
			name = strings.TrimSuffix(strings.Fields(v)[0], ".")
		}
	}
	return name
}

func (a *avahiHost) publish(file, name, typ string, port int, txt ...string) {
	a.t.Helper()
	var recs string
	for _, x := range txt {
		recs += "<txt-record>" + x + "</txt-record>"
	}
	body := fmt.Sprintf("<?xml version=\"1.0\" standalone='no'?>\n<service-group><name>%s</name><service><type>%s</type><port>%d</port>%s</service></service-group>\n", name, typ, port, recs)
	if err := os.WriteFile(filepath.Join(a.dir, "services", file+".service"), []byte(body), 0o644); err != nil {
		a.t.Fatal(err)
	}
}

func (a *avahiHost) unpublish(file string) {
	os.Remove(filepath.Join(a.dir, "services", file+".service"))
}

// avahiSeen is one resolved line of avahi-browse -p.
type avahiSeen struct {
	iface, family, name, typ, host, addr, port, txt string
}

// browse runs avahi-browse in avahi's own namespaces for d, and returns what it resolved.
func (a *avahiHost) browse(typ string, d time.Duration) []avahiSeen {
	a.t.Helper()
	out, _ := exec.Command("nsenter", "-t", fmt.Sprint(a.cmd.Process.Pid), "-m", "-u", "-n",
		"timeout", fmt.Sprint(int(d.Seconds())), "avahi-browse", "-rp", typ).CombinedOutput()
	var seen []avahiSeen
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, ";")
		if len(f) >= 10 && f[0] == "=" {
			seen = append(seen, avahiSeen{iface: f[1], family: f[2], name: unescapeAvahi(f[3]), typ: f[4], host: f[6], addr: f[7], port: f[8], txt: f[9]})
		}
	}
	return seen
}

var avahiEscape = regexp.MustCompile(`\\(\d{3})`)

func unescapeAvahi(s string) string {
	return avahiEscape.ReplaceAllStringFunc(s, func(m string) string {
		var n int
		fmt.Sscanf(m[1:], "%d", &n)
		return string(rune(n))
	})
}

func seenNamed(list []avahiSeen, name string) []avahiSeen {
	var out []avahiSeen
	for _, s := range list {
		if s.name == name {
			out = append(out, s)
		}
	}
	return out
}

// mdnsSide is a namespace cabled to the box, with subnet n on each family.
func mdnsSide(t *testing.T, b *Box, x *Tx, name string, n int) *fwHost {
	t.Helper()
	h := addHost(t, b, name, n)
	h.addrRows(x)
	return h
}

// capMDNS captures mDNS on a namespace's interface, and reads it back with tcpdump -vv, which
// decodes every section.
func capMDNS(t testing.TB, n *NS, dev string) (stop func() []mdnsPacket) {
	t.Helper()
	dir := t.TempDir()
	file := dir + "/c.pcap"
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "--immediate-mode", "-U", "-nn", "-i", dev, "-w", file, "udp port 5353")
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		once := sync.Once{}
		for sc.Scan() {
			if strings.Contains(sc.Text(), "listening on") {
				once.Do(func() { close(ready) })
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("tcpdump didn't start")
	}
	return func() []mdnsPacket {
		time.Sleep(200 * time.Millisecond)
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		out, _ := exec.Command("tcpdump", "-nn", "-vv", "-r", file).CombinedOutput()
		return splitPackets(string(out))
	}
}

// mdnsPacket is one packet as tcpdump printed it: the IP header's line, and the rest.
type mdnsPacket struct {
	header, body string
	src          string
}

var stamp = regexp.MustCompile(`^\d\d:\d\d:\d\d\.\d+ IP6? `)

// srcRE is the addresses part of a line, "src.5353 > dst.5353: ", with the DNS after it.
var srcRE = regexp.MustCompile(`([0-9a-f.:]+)\.5353 > [0-9a-f.:]+\.5353: (.*)$`)

// splitPackets reads tcpdump's text into packets, each body holding only the DNS message's part,
// so an address of the box's own in the IP header can't be mistaken for one in a record.
func splitPackets(text string) []mdnsPacket {
	var out []mdnsPacket
	for _, l := range strings.Split(text, "\n") {
		if stamp.MatchString(l) {
			p := mdnsPacket{header: l}
			// IPv6 has its addresses on the header's own line, after the header in brackets.
			if i := strings.Index(l, ") "); i > 0 && strings.Contains(l, " IP6 ") {
				if m := srcRE.FindStringSubmatch(l[i+2:]); m != nil {
					p.src, p.body = m[1], m[2]+"\n"
				}
			}
			out = append(out, p)
			continue
		}
		if len(out) == 0 {
			continue
		}
		p := &out[len(out)-1]
		if m := srcRE.FindStringSubmatch(l); m != nil && p.src == "" {
			p.src, p.body = m[1], p.body+m[2]+"\n"
			continue
		}
		p.body += l + "\n"
	}
	return out
}

func (p mdnsPacket) hop() string {
	if m := regexp.MustCompile(`(?:ttl|hlim) (\d+)`).FindStringSubmatch(p.header); m != nil {
		return m[1]
	}
	return ""
}

// fromBox picks the packets the box sent on that link.
func fromBox(ps []mdnsPacket, boxAddrs ...string) []mdnsPacket {
	var out []mdnsPacket
	for _, p := range ps {
		for _, a := range boxAddrs {
			if p.src == a {
				out = append(out, p)
			}
		}
	}
	return out
}

func linkLocalOf(t testing.TB, n *NS, dev string) string {
	t.Helper()
	for _, a := range n.Addrs(dev) {
		if strings.HasPrefix(a, "fe80:") {
			return strings.Split(a, "/")[0]
		}
	}
	t.Fatalf("%s has no link-local address", dev)
	return ""
}

func relayRule(fields obj) obj {
	r := obj{"name": "cast", "services": []string{"_googlecast._tcp"}}
	for k, v := range fields {
		r[k] = v
	}
	return r
}

// TestMDNSRelayOneWay: a device on the IoT network announcing _googlecast._tcp and _ssh._tcp is
// seen from the LAN with a rule for _googlecast._tcp only, on both families, with services=any as
// the control. A LAN host's service never reaches the IoT network, with a rule the other way as the
// control. What the box sent has a hop limit of 255 and no link-local address in it.
func TestMDNSRelayOneWay(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 31)
	lan := mdnsSide(t, b, x, "lan", 32)
	x.Commit()
	tv := startAvahi(t, iot.ns, "hall-tv")
	tv.publish("cast", "Hall TV", "_googlecast._tcp", 8009, "fn=Hall")
	client := startAvahi(t, lan.ns, "desk")
	client.publish("cast", "Lounge", "_googlecast._tcp", 8009)

	// Nothing crosses with no rule: the control for everything below.
	if got := client.browse("_googlecast._tcp", 3*time.Second); len(seenNamed(got, "Hall TV")) > 0 {
		t.Fatalf("Hall TV was seen from the LAN with no rule: %+v", got)
	}
	capLAN := capMDNS(t, lan.ns, "e0")
	capIoT := capMDNS(t, iot.ns, "e0")
	id, _ := b.One("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	// Published with the rule in place, so its announcements reach the relay, to be taken out.
	tv.publish("ssh", "Hall SSH", "_ssh._tcp", 22)
	var hall []avahiSeen
	eventually(t, 20*time.Second, "Hall TV to be resolved from the LAN on both families", func() bool {
		hall = seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "Hall TV")
		v4, v6 := false, false
		for _, s := range hall {
			v4 = v4 || s.family == "IPv4" && s.addr == iot.addr4
			v6 = v6 || s.family == "IPv6" && s.addr == iot.addr6
		}
		return v4 && v6
	})
	for _, s := range hall {
		if strings.HasPrefix(s.addr, "fe80") || strings.HasPrefix(s.addr, "169.254") {
			t.Errorf("a link-local address reached the LAN: %+v", s)
		}
		if s.port != "8009" || !strings.Contains(s.txt, "fn=Hall") {
			t.Errorf("SRV or TXT wrong: %+v", s)
		}
	}
	if got := client.browse("_ssh._tcp", 4*time.Second); len(seenNamed(got, "Hall SSH")) > 0 {
		t.Errorf("_ssh._tcp was relayed with only _googlecast._tcp listed: %+v", got)
	}
	// The LAN's own receiver never reaches the IoT side.
	if got := seenNamed(tv.browse("_googlecast._tcp", 4*time.Second), "Lounge"); len(got) > 0 {
		t.Errorf("the LAN's Lounge was seen on the IoT network: %+v", got)
	}
	lanPkts, iotPkts := capLAN(), capIoT()
	boxLAN := fromBox(lanPkts, lan.gw4, linkLocalOf(t, b.NS, "lan"))
	if len(boxLAN) == 0 {
		t.Fatal("no packet from the box was captured on the LAN, so nothing below is checked")
	}
	byFam := map[string]int{}
	for _, p := range boxLAN {
		if p.hop() != "255" {
			t.Errorf("a relayed packet went out with hop limit %q:\n%s%s", p.hop(), p.header, p.body)
		}
		if strings.Contains(p.body, "AAAA fe80") || strings.Contains(p.body, "A 169.254") {
			t.Errorf("a relayed answer has a link-local address:\n%s", p.body)
		}
		if strings.Contains(p.body, "_ssh") || strings.Contains(p.body, "Lounge") {
			t.Errorf("relayed into the LAN: %s", p.body)
		}
		if strings.Contains(p.header, " IP6 ") {
			byFam["ipv6"]++
		} else {
			byFam["ipv4"]++
		}
	}
	if byFam["ipv4"] == 0 || byFam["ipv6"] == 0 {
		t.Errorf("relayed into the LAN by family: %v", byFam)
	}
	// The device's own answers did carry what was taken out, so the check above could fail.
	sawSSH := false
	for _, p := range iotPkts {
		sawSSH = sawSSH || strings.Contains(p.body, "_ssh._tcp")
	}
	if !sawSSH {
		t.Error("the device's own packets had no _ssh: the control above saw nothing to take out")
	}
	// avahi here publishes no link-local address, so one is written by hand: attic has a usable
	// address beside its link-local ones, and cellar has only link-local ones.
	srv := func(inst, host string) []dnsRR {
		return []dnsRR{
			{name: "_googlecast._tcp.local", typ: 12, ttl: 4500, data: dnsName(inst + "._googlecast._tcp.local")},
			{name: inst + "._googlecast._tcp.local", typ: 33, ttl: 120, flush: true, data: append([]byte{0, 0, 0, 0, 0x1f, 0x49}, dnsName(host+".local")...)},
		}
	}
	ann := dnsMsg(0, 0x8400, nil, append(srv("Attic", "attic"), srv("Cellar", "cellar")...), nil, []dnsRR{
		{name: "attic.local", typ: 1, ttl: 120, flush: true, data: []byte{169, 254, 9, 9}},
		{name: "attic.local", typ: 28, ttl: 120, flush: true, data: []byte{0xfe, 0x80, 15: 9}},
		{name: "attic.local", typ: 1, ttl: 120, flush: true, data: []byte{10, 31, 0, 9}},
		{name: "cellar.local", typ: 1, ttl: 120, flush: true, data: []byte{169, 254, 9, 10}},
		{name: "cellar.local", typ: 28, ttl: 120, flush: true, data: []byte{0xfe, 0x80, 15: 10}},
	})
	for _, f := range fams {
		capLAN := capMDNS(t, lan.ns, "e0")
		capIoT := capMDNS(t, iot.ns, "e0")
		mdnsSend(t, iot.ns, f, ann)
		time.Sleep(time.Second)
		lanPkts, iotPkts := capLAN(), capIoT()
		sent := false
		for _, p := range iotPkts {
			sent = sent || strings.Contains(p.body, "AAAA fe80::9") && strings.Contains(p.body, "A 169.254.9.9")
		}
		if !sent {
			t.Fatalf("%s: the link-local addresses weren't in what was sent, so nothing here can fail", f.name)
		}
		got := false
		for _, p := range fromBox(lanPkts, lan.gw4, linkLocalOf(t, b.NS, "lan")) {
			// The answer, not the question the relay asks the LAN about its names first.
			if !strings.Contains(p.body, "Attic") || !strings.Contains(p.body, "SRV") {
				continue
			}
			got = true
			if strings.Contains(p.body, "fe80::9") || strings.Contains(p.body, "fe80::a") || strings.Contains(p.body, "169.254") {
				t.Errorf("%s: a link-local address was relayed:\n%s", f.name, p.body)
			}
			if !strings.Contains(p.body, "A 10.31.0.9") {
				t.Errorf("%s: attic's usable address wasn't relayed:\n%s", f.name, p.body)
			}
		}
		if !got {
			t.Errorf("%s: attic's announcement wasn't relayed at all", f.name)
		}
	}
	st := b.Status("/ip/mdns-relay", id)
	if st["state"] != "running" {
		t.Errorf("state %v", st["state"])
	}
	ans, _ := st["answers-relayed"].(obj)
	drop, _ := st["dropped"].(obj)
	if num(ans["ipv4"]) == 0 || num(ans["ipv6"]) == 0 || num(drop["not-listed"]) == 0 || num(drop["link-local-only"]) == 0 {
		t.Errorf("status: %v", st)
	}
	if !strings.Contains(fmt.Sprint(st["seen"]), "Hall TV") {
		t.Errorf("seen: %v", st["seen"])
	}

	// The controls: services=any lets _ssh across, and a rule the other way takes Lounge to the IoT side.
	x = b.Begin()
	x.Set("/ip/mdns-relay", id, obj{"services": []string{"any"}})
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "back", "from": []string{"lan"}, "to": []string{"iot"}}))
	x.Commit()
	eventually(t, 20*time.Second, "_ssh._tcp with services=any", func() bool {
		return len(seenNamed(client.browse("_ssh._tcp", 3*time.Second), "Hall SSH")) > 0
	})
	eventually(t, 20*time.Second, "Lounge on the IoT side with a rule that way", func() bool {
		return len(seenNamed(tv.browse("_googlecast._tcp", 3*time.Second), "Lounge")) > 0
	})
}

// TestMDNSRelayQueriesSayNothingOfTheLAN: a query from the LAN carrying known answers, an
// authority section and the unicast-response bit reaches the IoT side with its question only, on
// both families. The same packet, captured where it was sent, holds what was taken out.
func TestMDNSRelayQueriesSayNothingOfTheLAN(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 33)
	lan := mdnsSide(t, b, x, "lan", 34)
	x.Add("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	x.Commit()
	q := dnsMsg(0, 0,
		[]dnsQ{{name: "_googlecast._tcp.local", typ: 12, qu: true}},
		[]dnsRR{{name: "_googlecast._tcp.local", typ: 12, ttl: 4500, data: dnsName("Kitchen._googlecast._tcp.local")}},
		[]dnsRR{{name: "desk.local", typ: 1, ttl: 120, data: []byte{10, 34, 0, 2}}},
		nil)
	for _, f := range fams {
		capIoT := capMDNS(t, iot.ns, "e0")
		capLAN := capMDNS(t, lan.ns, "e0")
		mdnsSend(t, lan.ns, f, q)
		time.Sleep(time.Second)
		iotPkts, lanPkts := capIoT(), capLAN()
		sent := false
		for _, p := range lanPkts {
			sent = sent || strings.Contains(p.body, "Kitchen") && strings.Contains(p.body, "(QU)")
		}
		if !sent {
			t.Fatalf("%s: the query wasn't seen where it was sent, with its known answer and QU bit", f.name)
		}
		relayed := fromBox(iotPkts, iot.gw4, linkLocalOf(t, b.NS, "iot"))
		got := false
		for _, p := range relayed {
			if !strings.Contains(p.body, "_googlecast._tcp.local") {
				continue
			}
			got = true
			for _, bad := range []string{"Kitchen", "desk", "(QU)", "[1a]", "[1n]"} {
				if strings.Contains(p.body, bad) {
					t.Errorf("%s: the relayed query has %q:\n%s", f.name, bad, p.body)
				}
			}
			if !strings.Contains(p.body, "(QM)") {
				t.Errorf("%s: the relayed query isn't QM:\n%s", f.name, p.body)
			}
		}
		if !got {
			t.Errorf("%s: the question wasn't relayed to the IoT side", f.name)
		}
	}
}

// TestMDNSRelayIgnoresPacketsThatAreNotOnLink: a query with a TTL or hop limit other than 255 is
// not relayed (RFC 6762 section 11), on both families. The control is the same query sent
// with 255, which is.
func TestMDNSRelayIgnoresPacketsThatAreNotOnLink(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 33)
	lan := mdnsSide(t, b, x, "lan", 34)
	x.Add("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	x.Commit()
	q := dnsMsg(0, 0, []dnsQ{{name: "_googlecast._tcp.local", typ: 12}}, nil, nil, nil)
	for _, f := range fams {
		relayed := func(ttl int) bool {
			capIoT := capMDNS(t, iot.ns, "e0")
			mdnsSendTTL(t, lan.ns, f, q, ttl)
			time.Sleep(time.Second)
			for _, p := range fromBox(capIoT(), iot.gw4, linkLocalOf(t, b.NS, "iot")) {
				if strings.Contains(p.body, "_googlecast._tcp.local") {
					return true
				}
			}
			return false
		}
		if !relayed(255) {
			t.Errorf("%s: control: the query with TTL 255 wasn't relayed", f.name)
		}
		for _, ttl := range []int{64, 1} {
			if relayed(ttl) {
				t.Errorf("%s: a query with TTL/hop limit %d was relayed", f.name, ttl)
			}
		}
	}
}

// TestMDNSRelayNameClash: a LAN host called printer isn't renamed by an IoT device also called
// printer, which isn't relayed and is listed in name-conflicts. The control: the two on one link,
// where avahi renames one, so the check could see a rename.
func TestMDNSRelayNameClash(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 35)
	lan := mdnsSide(t, b, x, "lan", 36)
	x.Commit()
	printer := startAvahi(t, lan.ns, "printer")
	dev := startAvahi(t, iot.ns, "printer")
	dev.publish("cast", "Hall TV", "_googlecast._tcp", 8009)
	other := startAvahi(t, mdnsExtra(t, b, x, "iot2", 37), "kitchen")
	other.publish("cast", "Kitchen", "_googlecast._tcp", 8009)
	id, _ := b.One("/ip/mdns-relay", relayRule(obj{"from": []string{"iot", "iot2"}, "to": []string{"lan"}}))
	// The control first: Kitchen, whose host nobody on the LAN claims, is seen.
	eventually(t, 20*time.Second, "Kitchen from the LAN", func() bool {
		return len(seenNamed(printer.browse("_googlecast._tcp", 3*time.Second), "Kitchen")) > 0
	})
	for i := 0; i < 3; i++ {
		if got := seenNamed(printer.browse("_googlecast._tcp", 3*time.Second), "Hall TV"); len(got) > 0 {
			t.Errorf("Hall TV, on a host the LAN's printer claims, was relayed: %+v", got)
		}
	}
	if n := printer.hostName(); n != "printer.local" || strings.Contains(printer.log(), "conflict") {
		t.Errorf("the LAN's printer is now %q:\n%s", n, printer.log())
	}
	st := b.Status("/ip/mdns-relay", id)
	drop, _ := st["dropped"].(obj)
	cf := fmt.Sprint(st["name-conflicts"])
	if num(drop["name-conflict"]) == 0 || !strings.Contains(cf, "printer.local") || !strings.Contains(cf, lan.addr4) && !strings.Contains(cf, lan.addr6) && !strings.Contains(cf, "fe80") {
		t.Errorf("status: dropped %v, conflicts %v", drop, cf)
	}
	// The control: two printers on one link, where avahi does what the relay kept from happening.
	sw := newNS(t, "sw")
	sw.IP("link", "add", "br0", "type", "bridge")
	sw.IP("link", "set", "br0", "up")
	h1, h2 := newNS(t, "p1"), newNS(t, "p2")
	for i, h := range []*NS{h1, h2} {
		veth(t, sw, fmt.Sprintf("p%d", i), h, "e0")
		sw.IP("link", "set", fmt.Sprintf("p%d", i), "master", "br0")
		h.IP("addr", "add", fmt.Sprintf("10.38.0.%d/24", i+2), "dev", "e0")
	}
	a1 := startAvahi(t, h1, "printer")
	a2 := startAvahi(t, h2, "printer")
	eventually(t, 20*time.Second, "one of two printers on a link to rename itself", func() bool {
		return a1.hostName() != "printer.local" || a2.hostName() != "printer.local"
	})
}

// mdnsExtra is another side, cabled to the box, in the same commit.
func mdnsExtra(t *testing.T, b *Box, x *Tx, name string, n int) *NS {
	t.Helper()
	h := addHost(t, b, name, n)
	y := b.Begin()
	h.addrRows(y)
	y.Commit()
	return h.ns
}

// TestMDNSRelayFollowUpsAndGoodbyes: a client's later question for the SRV target's address is
// relayed while the SRV lives, and not before anything named it. A goodbye is relayed, and the LAN
// forgets the receiver.
func TestMDNSRelayFollowUpsAndGoodbyes(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 39)
	lan := mdnsSide(t, b, x, "lan", 40)
	x.Commit()
	id, _ := b.One("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	tv := startAvahi(t, iot.ns, "den-tv")
	aQ := dnsMsg(0, 0, []dnsQ{{name: "den-tv.local", typ: 1}}, nil, nil, nil)
	for _, f := range fams {
		capIoT := capMDNS(t, iot.ns, "e0")
		mdnsSend(t, lan.ns, f, aQ)
		time.Sleep(time.Second)
		for _, p := range fromBox(capIoT(), iot.gw4, linkLocalOf(t, b.NS, "iot")) {
			if strings.Contains(p.body, "den-tv.local") {
				t.Errorf("%s: an address question for a host nothing named was relayed:\n%s", f.name, p.body)
			}
		}
	}
	tv.publish("cast", "Den", "_googlecast._tcp", 8009)
	client := startAvahi(t, lan.ns, "desk")
	eventually(t, 20*time.Second, "Den from the LAN", func() bool {
		return len(seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "Den")) > 0
	})
	for _, f := range fams {
		capIoT := capMDNS(t, iot.ns, "e0")
		mdnsSend(t, lan.ns, f, aQ)
		time.Sleep(time.Second)
		got := false
		for _, p := range fromBox(capIoT(), iot.gw4, linkLocalOf(t, b.NS, "iot")) {
			got = got || strings.Contains(p.body, "den-tv.local")
		}
		if !got {
			t.Errorf("%s: the follow-up address question wasn't relayed while the SRV lives", f.name)
		}
	}
	// A goodbye: avahi sends TTL 0 for what it stops publishing.
	before := num(b.Status("/ip/mdns-relay", id)["goodbyes-relayed"].(obj)["ipv4"])
	tv.unpublish("cast")
	eventually(t, 15*time.Second, "the goodbye to be relayed", func() bool {
		g := b.Status("/ip/mdns-relay", id)["goodbyes-relayed"].(obj)
		return num(g["ipv4"]) > before && num(g["ipv6"]) > 0
	})
	eventually(t, 15*time.Second, "the LAN to forget Den", func() bool {
		return len(seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "Den")) == 0
	})
}

// TestMDNSRelaySetsStayApart: LAN1 with LAN2 and LAN3 with LAN4, each direction=both, see each
// other's services and never the other set's, even with a third rule from LAN2 to LAN3, which
// carries only LAN2's own. Then one network to three: each sees its devices, and none sees another
// of the three's through it.
func TestMDNSRelaySetsStayApart(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	var hosts []*fwHost
	for i := 1; i <= 4; i++ {
		hosts = append(hosts, mdnsSide(t, b, x, fmt.Sprintf("lan%d", i), 40+i))
	}
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "one-two", "from": []string{"lan1"}, "to": []string{"lan2"}, "direction": "both"}))
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "three-four", "from": []string{"lan3"}, "to": []string{"lan4"}, "direction": "both"}))
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "two-three", "from": []string{"lan2"}, "to": []string{"lan3"}}))
	x.Commit()
	var av []*avahiHost
	for i, h := range hosts {
		a := startAvahi(t, h.ns, fmt.Sprintf("host%d", i+1))
		a.publish("cast", fmt.Sprintf("S%d", i+1), "_googlecast._tcp", 8009)
		av = append(av, a)
	}
	want := map[int][]string{0: {"S2"}, 1: {"S1"}, 2: {"S2", "S4"}, 3: {"S3"}}
	for i, a := range av {
		var names []string
		eventually(t, 20*time.Second, fmt.Sprintf("LAN%d to see %v", i+1, want[i]), func() bool {
			names = nil
			for _, s := range a.browse("_googlecast._tcp", 3*time.Second) {
				if !contains(names, s.name) {
					names = append(names, s.name)
				}
			}
			for _, w := range want[i] {
				if !contains(names, w) {
					return false
				}
			}
			return true
		})
		for j := 1; j <= 4; j++ {
			n := fmt.Sprintf("S%d", j)
			if j != i+1 && contains(names, n) && !contains(want[i], n) {
				t.Errorf("LAN%d saw %s: %v", i+1, n, names)
			}
		}
	}

	// One to three.
	b2 := newBox(t, "fw2")
	b2.Start()
	x = b2.Begin()
	iot := mdnsSide(t, b2, x, "iot", 51)
	var lans []*fwHost
	for i := 1; i <= 3; i++ {
		lans = append(lans, mdnsSide(t, b2, x, fmt.Sprintf("l%d", i), 51+i))
	}
	x.Add("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"l1", "l2", "l3"}, "direction": "both"}))
	x.Commit()
	dev := startAvahi(t, iot.ns, "tv")
	dev.publish("cast", "TV", "_googlecast._tcp", 8009)
	var lav []*avahiHost
	for i, l := range lans {
		a := startAvahi(t, l.ns, fmt.Sprintf("l%d", i+1))
		a.publish("cast", fmt.Sprintf("L%d", i+1), "_googlecast._tcp", 8009)
		lav = append(lav, a)
	}
	for i, a := range lav {
		var names []string
		eventually(t, 20*time.Second, fmt.Sprintf("l%d to see the IoT TV", i+1), func() bool {
			names = nil
			for _, s := range a.browse("_googlecast._tcp", 3*time.Second) {
				names = append(names, s.name)
			}
			return contains(names, "TV")
		})
		for j := 1; j <= 3; j++ {
			if j != i+1 && contains(names, fmt.Sprintf("L%d", j)) {
				t.Errorf("l%d saw l%d's L%d through a rule that has them both on one side: %v", i+1, j, j, names)
			}
		}
	}
	// And the other way, with direction=both, all three reach the IoT side: the control.
	eventually(t, 20*time.Second, "the IoT side to see L1, L2 and L3", func() bool {
		var names []string
		for _, s := range dev.browse("_googlecast._tcp", 3*time.Second) {
			names = append(names, s.name)
		}
		return contains(names, "L1") && contains(names, "L2") && contains(names, "L3")
	})
}

// TestMDNSRelayDoesntLoop: two rules in opposite directions, counted for 30 seconds. What the box
// sends comes back to it from its own address and stops, counted as own-packet, which shows the
// check that stops the loop is what's working.
func TestMDNSRelayDoesntLoop(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 56)
	lan := mdnsSide(t, b, x, "lan", 57)
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "there", "from": []string{"iot"}, "to": []string{"lan"}}))
	x.Add("/ip/mdns-relay", relayRule(obj{"name": "back", "from": []string{"lan"}, "to": []string{"iot"}}))
	x.Commit()
	tv := startAvahi(t, iot.ns, "tv")
	tv.publish("cast", "TV", "_googlecast._tcp", 8009)
	client := startAvahi(t, lan.ns, "desk")
	eventually(t, 20*time.Second, "TV from the LAN", func() bool {
		return len(seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "TV")) > 0
	})
	c := capMDNS(t, lan.ns, "e0")
	time.Sleep(30 * time.Second)
	n := len(fromBox(c(), lan.gw4, linkLocalOf(t, b.NS, "lan")))
	if n > 40 {
		t.Errorf("%d packets from the box on the LAN in 30 s: a loop", n)
	}
	own := 0
	for _, r := range b.Rows("/rest/ip/mdns-relay") {
		st := b.Status("/ip/mdns-relay", strv(r, "id"))
		own += num(st["dropped"].(obj)["own-packet"])
	}
	if own == 0 {
		t.Error("nothing was counted as own-packet, so the box's own packets never came back, and the loop check wasn't what held")
	}
	t.Logf("%d packets from the box on the LAN in 30 s, %d own packets dropped", n, own)
}

// TestMDNSRelayWaitsForItsInterfaces: a rule naming a missing interface waits, says which, and
// starts on it when it appears, with no commit.
func TestMDNSRelayWaitsForItsInterfaces(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 58)
	x.Commit()
	id, _ := b.One("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"later"}}))
	st := b.Status("/ip/mdns-relay", id)
	if st["state"] != "waiting" || !strings.Contains(fmt.Sprint(st["waiting"]), "later") {
		t.Fatalf("status: %v", st)
	}
	revs := b.revisions()
	lan := addHost(t, b, "later", 59)
	b.NS.IP("addr", "add", lan.gw4+"/24", "dev", "later")
	b.NS.IP("-6", "addr", "add", lan.gw6+"/64", "dev", "later", "nodad")
	tv := startAvahi(t, iot.ns, "tv")
	tv.publish("cast", "TV", "_googlecast._tcp", 8009)
	client := startAvahi(t, lan.ns, "desk")
	eventually(t, 20*time.Second, "TV on the interface that came later", func() bool {
		return len(seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "TV")) > 0
	})
	if st := b.Status("/ip/mdns-relay", id); st["state"] != "running" {
		t.Errorf("status: %v", st)
	}
	if b.revisions() != revs {
		t.Error("starting on the new interface took a commit")
	}
}

// TestMDNSRelayBrowse: browse lists what's on from, and relays nothing while it does.
func TestMDNSRelayBrowse(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 60)
	lan := mdnsSide(t, b, x, "lan", 61)
	x.Commit()
	tv := startAvahi(t, iot.ns, "tv")
	tv.publish("cast", "Hall TV", "_googlecast._tcp", 8009, "fn=Hall")
	id, _ := b.One("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	// avahi repeats its first announcements for a few seconds: browse is measured once it's quiet.
	var before obj
	eventually(t, 30*time.Second, "avahi's announcements to stop", func() bool {
		a := b.Status("/ip/mdns-relay", id)["answers-relayed"].(obj)
		time.Sleep(3 * time.Second)
		before = b.Status("/ip/mdns-relay", id)["answers-relayed"].(obj)
		return num(a["ipv4"]) == num(before["ipv4"]) && num(a["ipv6"]) == num(before["ipv6"])
	})
	c := capMDNS(t, lan.ns, "e0")
	got := b.Action("/rest/ip/mdns-relay/"+id+"/action/browse", obj{"wait": "2s"})
	pk := fromBox(c(), lan.gw4, linkLocalOf(t, b.NS, "lan"))
	list := fmt.Sprint(got["instances"])
	if !strings.Contains(list, "Hall TV") || !strings.Contains(list, iot.addr4) || !strings.Contains(list, iot.addr6) || !strings.Contains(list, "fn=Hall") {
		t.Errorf("browse: %v", got)
	}
	after := b.Status("/ip/mdns-relay", id)["answers-relayed"].(obj)
	if num(after["ipv4"]) != num(before["ipv4"]) || num(after["ipv6"]) != num(before["ipv6"]) || len(pk) > 0 {
		t.Errorf("browse relayed: answers %v to %v, %d packets on the LAN", before, after, len(pk))
	}
}

// TestMDNSRelayAndCasting: through the firewall, a W-MDNS-1 warning until both zones allow mdns
// to the box, then discovery works, casting connects with a googlecast rule and not without one,
// and the IoT network still can't open anything towards the LAN.
func TestMDNSRelayAndCasting(t *testing.T) {
	b := newFWBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot := mdnsSide(t, b, x, "iot", 62)
	lan := mdnsSide(t, b, x, "lan", 63)
	x.Add("/firewall/zone", obj{"name": "IOT", "interfaces": []string{"iot"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "IOT", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "IOT", "to": "LAN", "default-action": "drop"})
	x.Commit()
	x = b.Begin()
	id := x.Add("/ip/mdns-relay", relayRule(obj{"from": []string{"iot"}, "to": []string{"lan"}}))
	r := x.CommitRaw()
	if !strings.Contains(r.raw, "W-MDNS-1") {
		t.Errorf("no W-MDNS-1 with no zone allowing mdns to the box: %s", r.raw)
	}
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		x.CommitRaw(ack...)
	}
	tv := startAvahi(t, iot.ns, "tv")
	tv.publish("cast", "Hall TV", "_googlecast._tcp", 8009)
	client := startAvahi(t, lan.ns, "desk")
	if got := seenNamed(client.browse("_googlecast._tcp", 4*time.Second), "Hall TV"); len(got) > 0 {
		t.Errorf("seen with the firewall dropping mDNS to the box: %+v", got)
	}
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "IOT", "to": "self", "dst-service": []string{"mdns"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "dst-service": []string{"mdns"}})
	r = x.Commit()
	if strings.Contains(r.raw, "W-MDNS-1") {
		t.Errorf("W-MDNS-1 with both zones allowing mdns: %s", r.raw)
	}
	eventually(t, 20*time.Second, "Hall TV through the firewall on both families", func() bool {
		v4, v6 := false, false
		for _, s := range seenNamed(client.browse("_googlecast._tcp", 3*time.Second), "Hall TV") {
			v4 = v4 || s.addr == iot.addr4
			v6 = v6 || s.addr == iot.addr6
		}
		return v4 && v6
	})
	_ = id
	serveMany(t, iot.ns, "tv", []string{iot.addr4, iot.addr6}, []int{8009}, nil)
	serveMany(t, lan.ns, "desk", []string{lan.addr4, lan.addr6}, []int{8009}, nil)
	for _, f := range fams {
		wantNoAnswer(t, lan.ns, "tcp", joinPort(iot.addr(f), 8009), "casting with no googlecast rule, "+f.name)
	}
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "IOT", "dst-service": []string{"googlecast"}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(iot.addr(f), 8009), "tv", "casting with a googlecast rule, "+f.name)
		wantNoAnswer(t, iot.ns, "tcp", joinPort(lan.addr(f), 8009), "the IoT side towards the LAN, "+f.name)
	}
}

// dnsQ and dnsRR build packets by hand, from RFC 1035's layout, with nothing of the product's.
type dnsQ struct {
	name string
	typ  uint16
	qu   bool
}

type dnsRR struct {
	name  string
	typ   uint16
	ttl   uint32
	flush bool
	data  []byte
}

func dnsName(s string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func dnsMsg(id, flags uint16, qs []dnsQ, an, ns, ar []dnsRR) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	for _, n := range []int{len(qs), len(an), len(ns), len(ar)} {
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	}
	for _, q := range qs {
		b = append(b, dnsName(q.name)...)
		b = binary.BigEndian.AppendUint16(b, q.typ)
		cl := uint16(1)
		if q.qu {
			cl |= 0x8000
		}
		b = binary.BigEndian.AppendUint16(b, cl)
	}
	for _, sec := range [][]dnsRR{an, ns, ar} {
		for _, r := range sec {
			b = append(b, dnsName(r.name)...)
			b = binary.BigEndian.AppendUint16(b, r.typ)
			cl := uint16(1)
			if r.flush {
				cl |= 0x8000
			}
			b = binary.BigEndian.AppendUint16(b, cl)
			b = binary.BigEndian.AppendUint32(b, r.ttl)
			b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)))
			b = append(b, r.data...)
		}
	}
	return b
}

// mdnsSend sends one packet to the group from port 5353 in a namespace, on e0.
func mdnsSend(t testing.TB, n *NS, f family, pkt []byte) {
	t.Helper()
	mdnsSendTTL(t, n, f, pkt, 255)
}

// mdnsSendTTL is mdnsSend with the TTL or hop limit given: 255 is a faithful sender (RFC 6762
// section 11), anything else is what a routed or forged packet looks like.
func mdnsSendTTL(t testing.TB, n *NS, f family, pkt []byte, ttl int) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperMDNSSend$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_MDNS_SEND=%d,%s", f.v, hex.EncodeToString(pkt)), fmt.Sprintf("FLINTWALL_MDNS_TTL=%d", ttl))
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SENT") {
		t.Fatalf("sending a packet by hand from %s: %v\n%s", n.Name, err, out)
	}
}

// TestHelperMDNSSend sends FLINTWALL_MDNS_SEND, family,hex, to the group on e0 from port 5353,
// sharing the port with avahi as mDNS responders do.
func TestHelperMDNSSend(t *testing.T) {
	spec := os.Getenv("FLINTWALL_MDNS_SEND")
	if spec == "" {
		t.Skip("a helper, run by the mDNS relay's tests")
	}
	ttl := 255
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_MDNS_TTL")); err == nil {
		ttl = v
	}
	famS, hx, _ := strings.Cut(spec, ",")
	pkt, err := hex.DecodeString(hx)
	if err != nil {
		t.Fatal(err)
	}
	ifc, err := net.InterfaceByName("e0")
	if err != nil {
		t.Fatal(err)
	}
	domain, group := syscall.AF_INET, "224.0.0.251"
	if famS == "6" {
		domain, group = syscall.AF_INET6, "ff02::fb"
	}
	fd, err := syscall.Socket(domain, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 0xf /* SO_REUSEPORT */, 1)
	if domain == syscall.AF_INET {
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl)
		addrs, _ := ifc.Addrs()
		var src [4]byte
		for _, a := range addrs {
			if ip, _, _ := net.ParseCIDR(a.String()); ip.To4() != nil {
				copy(src[:], ip.To4())
			}
		}
		if err := syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, src); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 5353}); err != nil {
			t.Fatal(err)
		}
		var g [4]byte
		copy(g[:], net.ParseIP(group).To4())
		err = syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet4{Port: 5353, Addr: g})
	} else {
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, ttl)
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifc.Index); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet6{Port: 5353}); err != nil {
			t.Fatal(err)
		}
		var g [16]byte
		copy(g[:], net.ParseIP(group))
		err = syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet6{Port: 5353, Addr: g, ZoneId: uint32(ifc.Index)})
	}
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("SENT")
}
