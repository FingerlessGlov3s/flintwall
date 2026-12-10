//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The BFD fields the BGP lab could not read (BFD-PASSIVE-1, BFD-MULTIHOP-1, BFD-AUTH-1): passive and bfd-passive,
// neighbor-multihop and neighbor-local-address, password and password-id. The neighbour here is a second BIRD in its own
// namespace, because FRR's BFD has no authentication, and sends what a BIRD session sends or does not. Each field is
// read from what the box puts on the cable (a capture on the neighbour's side: which packets, from which address,
// to which port, with what TTL and authentication section) and from the state of the box's own session, against the
// same setting at its default.

const (
	bfdFar4, bfdFar6   = "203.0.113.1", "2001:db8:a::1"
	bfdBox4, bfdBox6   = "203.0.113.2", "2001:db8:a::2"
	bfdBox4b, bfdBox6b = "203.0.113.3", "2001:db8:a::3"
	// The neighbour's loopbacks, which a multihop session is to.
	bfdLo4, bfdLo6 = "198.51.100.77", "2001:db8:77::77"
)

type bfdLab struct {
	t   *testing.T
	b   *Box
	isp *NS
	dir string
	nb  *exec.Cmd
	// blk, nb4 and nb6 are the product rows: the interface block, and the neighbour rows of each family.
	blk, tmpl, inst string
	peers           map[string]string
}

func bfdBirdc(ns *NS, sock, cmd string) string {
	out, _ := ns.Try("sh", "-c", fmt.Sprintf("printf '%%s\\n' %q | nc -U -w 3 %s", cmd, sock))
	return out
}

func newBFDLab(t *testing.T, before ...func(*Box)) *bfdLab {
	requireBIRD(t)
	if _, err := exec.LookPath("tcpdump"); err != nil {
		prereq(t, "GAP: no tcpdump")
	}
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", bfdFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", bfdFar6+"/64", "dev", "isp0", "nodad")
	isp.IP("addr", "add", bfdLo4+"/32", "dev", "lo")
	isp.IP("-6", "addr", "add", bfdLo6+"/128", "dev", "lo", "nodad")
	for _, f := range before {
		f(b)
	}
	b.Start()
	l := &bfdLab{t: t, b: b, isp: isp, dir: t.TempDir(), peers: map[string]string{}}
	os.Chmod(l.dir, 0o777)
	t.Cleanup(l.stopNeighbour)
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bfdBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bfdBox4b + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bfdBox6 + "/64", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bfdBox6b + "/64", "interface": "wan0"})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	l.inst = x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	l.tmpl = x.Add("/routing/bgp/template", obj{"name": "base", "instance": l.inst, "in-filter": "all", "guard-special-purpose": false, "network-require-route": false})
	for _, p := range []struct{ name, fam, addr string }{{"a4", "ipv4", bfdFar4}, {"a6", "ipv6", bfdFar6}} {
		l.peers[p.fam] = x.Add("/routing/bgp/peer", obj{"name": p.name, "template": l.tmpl, "remote-address": p.addr, "remote-as": 64500})
	}
	x.Commit()
	// The routes to the neighbour's loopbacks, by hand: the product leaves a route it did not make alone.
	b.NS.IP("route", "add", bfdLo4+"/32", "via", bfdFar4)
	b.NS.IP("-6", "route", "add", bfdLo6+"/128", "via", bfdFar6)
	isp.IP("route", "add", bfdBox4+"/32", "dev", "isp0")
	isp.IP("route", "add", bfdBox4b+"/32", "dev", "isp0")
	return l
}

func (l *bfdLab) birdc(cmd string) string {
	return bfdBirdc(l.b.NS, filepath.Join(l.b.dir, "bird-run", "bird.ctl"), cmd)
}

func (l *bfdLab) stopNeighbour() {
	if l.nb != nil && l.nb.Process != nil {
		l.nb.Process.Kill()
		l.nb.Wait()
		l.nb = nil
	}
}

// neighbour (re)starts the second BIRD, in the neighbour's namespace, with the BFD protocol body it is given.
func (l *bfdLab) neighbour(body string) {
	l.t.Helper()
	l.stopNeighbour()
	conf := filepath.Join(l.dir, "nb.conf")
	text := "router id 192.0.2.254;\nlog \"" + filepath.Join(l.dir, "nb.log") + "\" all;\nprotocol device {}\nprotocol bfd {\n" + body + "\n}\n"
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		l.t.Fatal(err)
	}
	log, _ := os.Create(filepath.Join(l.dir, "nb.out"))
	cmd := exec.Command("ip", "netns", "exec", l.isp.Name, "/usr/sbin/bird", "-f", "-c", conf, "-s", filepath.Join(l.dir, "nb.ctl"), "-P", filepath.Join(l.dir, "nb.pid"))
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.nb = cmd
	if !poll(10*time.Second, func() bool {
		return strings.Contains(bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), "show status"), "Router ID")
	}) {
		out, _ := os.ReadFile(filepath.Join(l.dir, "nb.out"))
		lg, _ := os.ReadFile(filepath.Join(l.dir, "nb.log"))
		l.t.Fatalf("the neighbour's BIRD did not start: %s %s", out, lg)
	}
}

func (l *bfdLab) nbc(cmd string) string {
	return bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), cmd)
}

// session is the state the box's BIRD shows for a BFD session to an address ("none" when there is no session).
func (l *bfdLab) session(sock func(string) string, addr string) string {
	for _, ln := range strings.Split(sock("show bfd sessions"), "\n") {
		fl := strings.Fields(birdCode.ReplaceAllString(ln, ""))
		if len(fl) >= 3 && fl[0] == addr {
			return fl[2]
		}
	}
	return "none"
}

func (l *bfdLab) boxSession(addr string) string { return l.session(l.birdc, addr) }
func (l *bfdLab) nbSession(addr string) string  { return l.session(l.nbc, addr) }

// wire is what the box sends to a destination address and UDP port in secs seconds, from tcpdump -vv -X on the
// neighbour's side of the cable.
func (l *bfdLab) wire(dst string, port, secs int) string {
	filter := fmt.Sprintf("udp dst port %d and dst host %s", port, dst)
	out, _ := l.isp.Try("timeout", strconv.Itoa(secs), "tcpdump", "-nn", "-l", "-vv", "-X", "-c", "3", "-i", "isp0", filter)
	return out
}

var (
	wireSrc = regexp.MustCompile(`(?m)(?:^\s*|\) )([0-9a-f:.]+)\.\d+ > `)
	wireTTL = regexp.MustCompile(`(?:ttl|hlim) (\d+)`)
)

// sent says whether any packet was seen, and from which source address and with which TTL.
func sent(out string) string {
	if !strings.Contains(out, "BFD") {
		return "none"
	}
	src, ttl := "?", "?"
	if m := wireSrc.FindStringSubmatch(out); m != nil {
		src = m[1]
	}
	if m := wireTTL.FindStringSubmatch(out); m != nil {
		ttl = m[1]
	}
	return "from " + src + " ttl " + ttl
}

func (l *bfdLab) setBlock(o obj) {
	l.t.Helper()
	x := l.b.Begin()
	x.Set("/routing/bfd", l.blk, o)
	x.Commit()
}

func TestEveryBFD2Passive(t *testing.T) {
	l := newBFDLab(t)
	x := l.b.Begin()
	l.blk = x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	n4 := x.Add("/routing/bfd", obj{"name": "n4", "scope": "neighbor", "neighbor-address": bfdFar4, "neighbor-interface": "wan0"})
	n6 := x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": bfdFar6, "neighbor-interface": "wan0"})
	_, _ = n4, n6
	x.Commit()
	time.Sleep(2 * time.Second)
	fams := []struct{ name, far string }{{"IPv4", bfdFar4}, {"IPv6", bfdFar6}}
	// The default: nothing is listening on the cable, and the box asks first.
	for _, f := range fams {
		if got := sent(l.wire(f.far, 3784, 6)); !strings.HasPrefix(got, "from") {
			wide, _ := l.isp.Try("timeout", "4", "tcpdump", "-nn", "-l", "-c", "5", "-i", "isp0")
			boxside, _ := l.b.NS.Try("timeout", "4", "tcpdump", "-nn", "-l", "-c", "5", "-i", "wan0")
			socks, _ := l.b.NS.Try("ss", "-uanp")
			cfg, _ := exec.Command("sh", "-c", "cat $(find "+l.b.dir+" -name bird.conf)").CombinedOutput()
			ps, _ := l.b.NS.Try("sh", "-c", "ps -eLo pid,tid,stat,wchan,comm,args | grep -i bird; nstat -az | grep -i -E 'udp|icmp'; ip -s link show wan0")
			wide += boxside + socks + ps + string(cfg)
			t.Fatalf("%s default: the box sent %q to a silent neighbour; the control for passive cannot read\n%s\n%s\n%s\n%s", f.name, got, l.birdc("show protocols"), l.birdc("show bfd sessions all"), wide, l.b.Log())
		}
	}
	l.setBlock(obj{"passive": true})
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		if got := sent(l.wire(f.far, 3784, 6)); got != "none" {
			t.Errorf("%s passive on the interface block: the box sent %q first", f.name, got)
		}
	}
	// Both ends passive, from a fresh start: nobody sends first, so no session (a passive end that has heard from the
	// neighbour keeps sending, so this comes before the neighbour ever asks).
	nbBody := "interface \"isp0\" { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; PASSIVE };\nneighbor " + bfdBox4 + " dev \"isp0\";\nneighbor " + bfdBox6 + " dev \"isp0\";"
	l.neighbour(strings.Replace(nbBody, "PASSIVE", "passive yes;", 1))
	time.Sleep(8 * time.Second)
	for _, f := range fams {
		if got := l.boxSession(f.far); got == "Up" {
			t.Errorf("%s: two passive ends came up", f.name)
		}
	}
	// A passive box answers: with a neighbour that asks, the session comes up (the control for the silence above).
	l.neighbour(strings.Replace(nbBody, "PASSIVE", "", 1))
	for _, f := range fams {
		if !poll(30*time.Second, func() bool { return l.boxSession(f.far) == "Up" }) {
			t.Errorf("%s: a passive box did not come up with a neighbour that asks: %q\n%s", f.name, l.boxSession(f.far), l.birdc("show bfd sessions all"))
		}
	}
	l.stopNeighbour()
}

// TestEveryBFD2Multihop reads neighbor-multihop and neighbor-local-address: a session to the neighbour's loopback, two
// router hops away as far as BFD is concerned, is sent to UDP port 4784 (RFC 5883) from the local address the row names,
// and with neighbor-multihop off is not.
func TestEveryBFD2Multihop(t *testing.T) {
	l := newBFDLab(t)
	x := l.b.Begin()
	l.blk = x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/bfd", obj{"name": "mh", "scope": "multihop"})
	x.Commit()
	for _, f := range []struct{ name, lo, local, local2 string }{{"IPv4", bfdLo4, bfdBox4, bfdBox4b}, {"IPv6", bfdLo6, bfdBox6, bfdBox6b}} {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l.t = t
			row := func(o obj) obj {
				r := obj{"name": "far", "scope": "neighbor", "neighbor-address": f.lo}
				for k, v := range o {
					r[k] = v
				}
				return r
			}
			x := l.b.Begin()
			id := x.Add("/routing/bfd", row(obj{"neighbor-multihop": true, "neighbor-local-address": f.local}))
			x.Commit()
			if got := l.waitSent(f.lo, 4784, "from "+f.local+" "); !strings.HasPrefix(got, "from "+f.local+" ") {
				t.Errorf("multihop with local %s: the box sent %q to port 4784, want a packet from the local address\n%s", f.local, got, l.boxBFD())
			}
			t.Logf("multihop on, local %s: %s", f.local, l.waitSent(f.lo, 4784, ""))
			// A second local address of the box: the source of the packets follows the row.
			x = l.b.Begin()
			x.Set("/routing/bfd", id, obj{"neighbor-local-address": f.local2})
			x.Commit()
			if got := l.waitSent(f.lo, 4784, "from "+f.local2+" "); !strings.HasPrefix(got, "from "+f.local2+" ") {
				t.Errorf("multihop with local %s: the box sent %q, want a packet from it\n%s", f.local2, got, l.boxBFD())
			}
			// The same neighbour, not multihop: nothing goes to the multihop port (the control for neighbor-multihop).
			x = l.b.Begin()
			x.Set("/routing/bfd", id, obj{"neighbor-multihop": nil, "neighbor-local-address": nil, "neighbor-interface": "wan0"})
			x.Commit()
			time.Sleep(6 * time.Second)
			if got := sent(l.wire(f.lo, 4784, 6)); got != "none" {
				t.Errorf("multihop off: the box sent %q to the multihop port", got)
			}
			// With a neighbour that answers, the multihop session comes up on the box's account and the neighbour's.
			x = l.b.Begin()
			x.Set("/routing/bfd", id, obj{"neighbor-multihop": true, "neighbor-local-address": f.local, "neighbor-interface": nil})
			x.Commit()
			l.neighbour("multihop { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; };\nneighbor " + f.local + " local " + f.lo + " multihop yes;")
			if !poll(40*time.Second, func() bool { return l.boxSession(f.lo) == "Up" && l.nbSession(f.local) == "Up" }) {
				t.Errorf("the multihop session did not come up: box %q, neighbour %q\n%s\n%s", l.boxSession(f.lo), l.nbSession(f.local), l.boxBFD(), l.nbc("show bfd sessions all"))
			}
			l.stopNeighbour()
			x = l.b.Begin()
			x.Del("/routing/bfd", id)
			x.Commit()
		})
	}
}

// waitSent captures the box's packets to an address and port again and again for up to 40 seconds, until one is from
// the wanted source (any packet, with an empty want), and returns the last reading: a change reaches the daemon a little
// after the commit.
func (l *bfdLab) waitSent(dst string, port int, want string) string {
	got := "none"
	poll(40*time.Second, func() bool {
		got = sent(l.wire(dst, port, 4))
		return got != "none" && strings.HasPrefix(got, "from "+strings.TrimPrefix(want, "from "))
	})
	return got
}

func (l *bfdLab) boxBFD() string { return l.birdc("show bfd sessions all") }

// TestEveryBFD2PeerPassive reads bfd-passive of a peer and of the template it inherits from: the session a BGP peer asks
// BIRD for sends nothing until the neighbour does, and without it (the control) sends first.
func TestEveryBFD2PeerPassive(t *testing.T) {
	l := newBFDLab(t)
	fams := []struct{ name, far, fam string }{{"IPv4", bfdFar4, "ipv4"}, {"IPv6", bfdFar6, "ipv6"}}
	set := func(onTemplate bool, o obj) {
		x := l.b.Begin()
		if onTemplate {
			x.Set("/routing/bgp/template", l.tmpl, o)
		} else {
			for _, f := range fams {
				x.Set("/routing/bgp/peer", l.peers[f.fam], o)
			}
		}
		x.Commit()
		time.Sleep(3 * time.Second)
	}
	for _, where := range []struct {
		name string
		tmpl bool
	}{{"peer", false}, {"template", true}} {
		where := where
		t.Run(where.name, func(t *testing.T) {
			l.t = t
			set(where.tmpl, obj{"use-bfd": "yes"})
			for _, f := range fams {
				if got := sent(l.wire(f.far, 3784, 6)); !strings.HasPrefix(got, "from") {
					t.Fatalf("%s: with use-bfd and no passive the box sent %q to a silent neighbour; there is no control to read the setting against\n%s", f.name, got, l.birdc("show bfd sessions all"))
				}
			}
			set(where.tmpl, obj{"bfd-passive": true})
			for _, f := range fams {
				if got := sent(l.wire(f.far, 3784, 6)); got != "none" {
					t.Errorf("%s: bfd-passive on the %s: the box sent %q first", f.name, where.name, got)
				}
			}
			// A passive peer answers a neighbour that asks.
			l.neighbour("interface \"isp0\" { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; };\nneighbor " + bfdBox4 + " dev \"isp0\";\nneighbor " + bfdBox6 + " dev \"isp0\";")
			for _, f := range fams {
				if !poll(30*time.Second, func() bool { return l.boxSession(f.far) == "Up" }) {
					t.Errorf("%s: the passive peer did not come up with a neighbour that asks: %q", f.name, l.boxSession(f.far))
				}
			}
			l.stopNeighbour()
			set(where.tmpl, obj{"bfd-passive": nil, "use-bfd": nil})
		})
	}
}

var authRe = regexp.MustCompile(`(?s)Authentication: ([A-Za-z ]+) \(\d+\).*?Auth Key ID: (\d+)(?:, Password: (\S+))?`)

// authOf reads the authentication section of the first BFD packet in a capture, as tcpdump decodes it: the type, the
// key id and the password, which a simple password carries in the clear ("none" when the packet has no authentication).
func authOf(out string) string {
	if !strings.Contains(out, "BFD") {
		return "nopacket"
	}
	m := authRe.FindStringSubmatch(out)
	if m == nil {
		return "none"
	}
	return m[1] + " key " + m[2] + " password " + m[3]
}

// TestEveryBFD2Auth reads password and password-id of a BFD block from the box's packets (a simple password is sent in
// the clear with its key id) and against a neighbour that checks them: the right key comes up, a wrong password or a
// wrong key id does not.
func TestEveryBFD2Auth(t *testing.T) {
	l := newBFDLab(t)
	x := l.b.Begin()
	l.blk = x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/bfd", obj{"name": "n4", "scope": "neighbor", "neighbor-address": bfdFar4, "neighbor-interface": "wan0"})
	x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": bfdFar6, "neighbor-interface": "wan0"})
	x.Commit()
	time.Sleep(2 * time.Second)
	const pw, wrong = "lab-bfd-key", "lab-bfd-bad"
	nb := func(password string, id int) string {
		return fmt.Sprintf("interface \"isp0\" { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; authentication simple; password \"%s\" { id %d; }; };\nneighbor %s dev \"isp0\";\nneighbor %s dev \"isp0\";", password, id, bfdBox4, bfdBox6)
	}
	fams := []struct{ name, far string }{{"IPv4", bfdFar4}, {"IPv6", bfdFar6}}
	// The default: no authentication in the packets.
	for _, f := range fams {
		if got := authOf(l.wire(f.far, 3784, 6)); got != "none" {
			t.Fatalf("%s default: the box's packets say %q, want none", f.name, got)
		}
	}
	l.setBlock(obj{"authentication": "simple", "password": pw, "password-id": 3})
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		out := l.wire(f.far, 3784, 6)
		t.Logf("%s: the box's packet with authentication on:\n%s", f.name, out)
		if got := authOf(out); got != "Simple Password key 3 password "+pw {
			t.Errorf("%s: password-id 3 and the password: the packets say %q", f.name, got)
		}
	}
	// The key id follows the setting (and the password is the other one's, the control for the read).
	l.setBlock(obj{"password-id": 7, "password": wrong})
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		if got := authOf(l.wire(f.far, 3784, 6)); got != "Simple Password key 7 password "+wrong {
			t.Errorf("%s: password-id 7 and the other password: the packets say %q", f.name, got)
		}
	}
	// A neighbour that checks: the right key and id come up, a wrong password or a wrong id do not.
	for _, c := range []struct {
		name   string
		boxPW  string
		boxID  int
		nbPW   string
		nbID   int
		wantUp bool
	}{
		{"matching key", pw, 3, pw, 3, true},
		{"wrong password", wrong, 3, pw, 3, false},
		{"wrong key id", pw, 7, pw, 3, false},
		{"matching again", pw, 3, pw, 3, true},
	} {
		l.setBlock(obj{"password": c.boxPW, "password-id": c.boxID})
		l.neighbour(nb(c.nbPW, c.nbID))
		for _, f := range fams {
			up := poll(25*time.Second, func() bool { return l.boxSession(f.far) == "Up" })
			if up != c.wantUp {
				t.Errorf("%s, %s: the session up is %v, want %v\n%s", f.name, c.name, up, c.wantUp, l.birdc("show bfd sessions all"))
			}
		}
	}
	l.stopNeighbour()
}
