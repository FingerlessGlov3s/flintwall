//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A-821: a pair's per-source connection limit, source-connection-limit. The expected results come
// from the settings, not from the compiled lines: a source holds at most its limit of new connections,
// another source (or prefix) is counted on its own, what a source already has keeps working, and a
// source whose connections closed can open again at once, as closed ones aren't counted.

// connLimitLab is a box with clients on wan0 and a server on lan0, port 6100, which streams to every
// connection. The clients have three sources a family: two in one IPv4 /24 and one IPv6 /64, a
// third in another /64 (and a third IPv4 address).
type connLimitLab struct {
	b        *Box
	wan, lan *fwHost
	zoneWAN  string
	inRule   string
}

func newConnLimitLab(t *testing.T, role string) *connLimitLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	wan.ns.IP("addr", "add", "10.2.0.3/24", "dev", "e0")
	wan.ns.IP("addr", "add", "10.2.0.4/24", "dev", "e0")
	wan.ns.IP("-6", "addr", "add", "2001:db8:1002::3/64", "dev", "e0", "nodad")
	wan.ns.IP("-6", "addr", "add", "2001:db8:2002::2/64", "dev", "e0", "nodad")
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/ipv6/address", obj{"address": "2001:db8:2002::1/64", "interface": "wan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	zone := obj{"name": "WAN", "interfaces": []string{"wan0"}}
	if role != "" {
		zone["role"] = role
	}
	z := x.Add("/firewall/zone", zone)
	in := x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"6100"}, "name": "in"})
	x.apply()
	serveStream(t, lan.ns, ":6100")
	return &connLimitLab{b, wan, lan, z, in}
}

// sources are the lab's client addresses a family: a, then b in a's /24 or /64, then c in another
// /64 (and another IPv4 address).
func (l *connLimitLab) sources(f family) (a, b, c string) {
	return f.pick("10.2.0.2", "2001:db8:1002::2"), f.pick("10.2.0.3", "2001:db8:1002::3"), f.pick("10.2.0.4", "2001:db8:2002::2")
}

func (l *connLimitLab) server(f family) string { return joinPort(l.lan.addr(f), 6100) }

// connHolder holds connections open from one source, in a process in the client's namespace, and says
// how many it got, and how many are alive: each still getting the server's stream.
type connHolder struct {
	cmd   *exec.Cmd
	mu    sync.Mutex
	held  int
	alive int
	round int
	got   chan bool
}

// holdMany opens n connections from src to addr at once, each with 3 s to connect.
func holdMany(t *testing.T, ns *NS, src, addr string, n int) *connHolder {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestHelperHoldMany$", "-test.v", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_HOLDMANY=%s,%s,%d", src, addr, n))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &connHolder{cmd: cmd, held: -1, got: make(chan bool, 1)}
	t.Cleanup(h.stop)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) != 2 {
				continue
			}
			v, err := strconv.Atoi(f[1])
			if err != nil {
				continue
			}
			h.mu.Lock()
			switch f[0] {
			case "HELD":
				h.held = v
				select {
				case h.got <- true:
				default:
				}
			case "ALIVE":
				h.alive, h.round = v, h.round+1
			}
			h.mu.Unlock()
		}
	}()
	select {
	case <-h.got:
	case <-time.After(60 * time.Second):
		t.Fatalf("%s: the holder didn't say how many it held", src)
	}
	return h
}

func (h *connHolder) heldCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.held
}

// aliveNow waits for two fresh rounds of checks and gives the last.
func (h *connHolder) aliveNow() int {
	h.mu.Lock()
	start := h.round
	h.mu.Unlock()
	for i := 0; i < 100; i++ {
		time.Sleep(100 * time.Millisecond)
		h.mu.Lock()
		r, a := h.round, h.alive
		h.mu.Unlock()
		if r >= start+2 {
			return a
		}
	}
	return -1
}

func (h *connHolder) stop() {
	if h.cmd.Process != nil && h.cmd.ProcessState == nil {
		h.cmd.Process.Kill()
		h.cmd.Wait()
	}
}

// TestHelperHoldMany opens connections from an address, says how many it got, and then every
// second how many are still getting the server's stream.
func TestHelperHoldMany(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_HOLDMANY")
	parts := strings.Split(spec, ",")
	n, _ := strconv.Atoi(parts[2])
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(parts[0])}}
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	sem := make(chan bool, 64)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- true
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := d.Dial("tcp", parts[1])
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}()
	}
	wg.Wait()
	fmt.Println("HELD", len(conns))
	buf := make([]byte, 4096)
	for {
		alive := 0
		for _, c := range conns {
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := c.Read(buf); err == nil {
				alive++
			}
		}
		fmt.Println("ALIVE", alive)
		time.Sleep(200 * time.Millisecond)
	}
}

// setPair writes the WAN to LAN row's fields, adding the row the first time.
func (l *connLimitLab) setPair(t *testing.T, id *string, fields obj) {
	t.Helper()
	x := l.b.Begin()
	if *id == "" {
		all := obj{"from": l.zoneWAN, "to": "LAN"}
		for k, v := range fields {
			all[k] = v
		}
		*id = x.Add("/firewall/policy", all)
	} else {
		x.Set("/firewall/policy", *id, fields)
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%v: %s", fields, r)
	}
}

// A source over its limit is refused new connections, on each family, while its open ones keep
// working, another source isn't held by it (the positive control), and once its connections close it
// opens new ones at once. Status says who's over, what was refused, and how many sources it counts.
// The prefix grouping on IPv6: two addresses in one /64 share a count; one in another /64 doesn't.
func TestSourceConnectionLimit(t *testing.T) {
	l := newConnLimitLab(t, "")
	var pol string
	l.setPair(t, &pol, obj{"source-connection-limit": "3", "source-connection-limit-ipv4-prefix": 32, "source-connection-limit-ipv6-prefix": 64})
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			l.b.NS.Try("conntrack", "-F")
			a, b, c := l.sources(f)
			ha := holdMany(t, l.wan.ns, a, l.server(f), 5)
			if n := ha.heldCount(); n != 3 {
				t.Errorf("%s: %d of 5 held at a limit of 3", a, n)
			}
			// The control: another source has its own count. On IPv4 b is another address; on IPv6 c is
			// in another /64.
			other := b
			if f == ipv6 {
				other = c
			}
			ho := holdMany(t, l.wan.ns, other, l.server(f), 3)
			if n := ho.heldCount(); n != 3 {
				t.Errorf("%s, another source: %d of 3 held", other, n)
			}
			// What the first source has carries on after its refusals.
			if n := ha.aliveNow(); n != 3 {
				t.Errorf("%s: %d of its 3 connections still getting the stream after the refusals", a, n)
			}
			// More from the first is still refused.
			if n := holdMany(t, l.wan.ns, a, l.server(f), 2).heldCount(); n != 0 {
				t.Errorf("%s: %d more held while at its limit", a, n)
			}
			if f == ipv6 {
				// b shares a's /64, so it has no room either.
				if n := holdMany(t, l.wan.ns, b, l.server(f), 2).heldCount(); n != 0 {
					t.Errorf("%s, in %s's /64: %d held, where the /64 is at its limit", b, a, n)
				}
			}
			st := l.b.Status("/firewall/policy", pol)
			t.Logf("status: %v", st)
			key := a
			if f == ipv6 {
				key = "2001:db8:1002::/64"
			}
			over := fmt.Sprint(st["source-connection-limit-over"])
			if !strings.Contains(over, key+": ") || strings.Contains(over, other+": ") {
				t.Errorf("who's over: %s, wanted %s and not %s", over, key, other)
			}
			if v, _ := st["source-connection-limit-refused"].(float64); v == 0 {
				t.Error("source-connection-limit-refused is 0")
			}
			if v, _ := st["source-connection-limit-sources"].(float64); v < 2 {
				t.Errorf("source-connection-limit-sources %v, wanted 2 or more", st["source-connection-limit-sources"])
			}
			// Closed, its connections no longer count, though their entries wait in TIME_WAIT.
			ha.stop()
			time.Sleep(time.Second)
			if n := holdMany(t, l.wan.ns, a, l.server(f), 3).heldCount(); n != 3 {
				t.Errorf("%s: %d of 3 held after its connections closed", a, n)
			}
			ho.stop()
		})
	}
	if n := nftCounter(t, l.b.NS, "p_WAN.LAN.source-connection-limit"); n == 0 {
		t.Error("the refusal counter is 0")
	}
}

// The default (A-821): on a pair from a zone with role=wan, with the count at auto, a source holds 1,024
// connections and no more, on each family, while another source still connects; with
// source-connection-limit=none on the pair it opens more, and what it held stays up. The control for
// the default is TestWANDefaultSourceLimitUntagged, where the same source holds more than 1,024.
func TestWANDefaultSourceLimit(t *testing.T) {
	const over = 1030
	l := newConnLimitLab(t, "wan")
	if text := chainText(t, l.b.NS, "pair_WAN.LAN"); !strings.Contains(text, "ct count over 1024") {
		t.Fatalf("no default limit in the pair: %s", text)
	}
	// The rate's default (A-835) can refuse some of 1,030 opened at once from one source, past its burst, so
	// it's off here: this is the count's default, on its own. The pair's row has only that.
	var pol string
	l.setPair(t, &pol, obj{"source-connection-rate": "none"})
	for i, f := range fams {
		if i > 0 {
			l.setPair(t, &pol, obj{"source-connection-limit": "auto"})
		}
		a, _, c := l.sources(f)
		ha := holdMany(t, l.wan.ns, a, l.server(f), over)
		hc := holdMany(t, l.wan.ns, c, l.server(f), 10)
		t.Logf("%s: %d of %d held from one source, %d of 10 from another", f.name, ha.heldCount(), over, hc.heldCount())
		if ha.heldCount() != 1024 || hc.heldCount() != 10 {
			t.Errorf("%s: %d of %d held, and %d of 10 from another source, wanted 1024 and 10", f.name, ha.heldCount(), over, hc.heldCount())
		}
		l.setPair(t, &pol, obj{"source-connection-limit": "none"})
		if strings.Contains(chainText(t, l.b.NS, "pair_WAN.LAN"), "ct count") {
			t.Errorf("%s: a limit in the pair with it off", f.name)
		}
		more := holdMany(t, l.wan.ns, a, l.server(f), 20)
		if n := more.heldCount(); n != 20 {
			t.Errorf("%s: with the limit off, %d of 20 more held", f.name, n)
		}
		if n := ha.aliveNow(); n != 1024 {
			t.Errorf("%s: %d of the 1024 alive after the commit", f.name, n)
		}
		ha.stop()
		hc.stop()
		more.stop()
		l.b.NS.Try("conntrack", "-F")
	}
}

// The control for TestWANDefaultSourceLimit: WAN without role=wan has no limit, and one source holds
// all it opens.
func TestWANDefaultSourceLimitUntagged(t *testing.T) {
	const over = 1030
	l := newConnLimitLab(t, "")
	if strings.Contains(chainText(t, l.b.NS, "pair_WAN.LAN"), "ct count") {
		t.Error("a limit on a pair from a zone without role=wan")
	}
	for _, f := range fams {
		a, _, _ := l.sources(f)
		h := holdMany(t, l.wan.ns, a, l.server(f), over)
		if n := h.heldCount(); n != over {
			t.Errorf("%s untagged: %d of %d held", f.name, n, over)
		}
		h.stop()
		l.b.NS.Try("conntrack", "-F")
	}
}

// A new limit takes effect at once, on a pair's limit and on a rule's connection-limit, each family:
// a source at a count of 2 that the limit is raised to 4 for opens 4 more, as the count starts again
// with the new limit (an element keeps the limit it was made with, so the same set would have held it
// at 2). The control is the refusal at 2 before the change.
func TestANewConnectionLimitTakesEffect(t *testing.T) {
	l := newConnLimitLab(t, "")
	var pol string
	rule := ""
	for _, where := range []string{"pair", "rule"} {
		for _, f := range fams {
			l.b.NS.Try("conntrack", "-F")
			a, _, _ := l.sources(f)
			set := func(n string) {
				if where == "pair" {
					l.setPair(t, &pol, obj{"source-connection-limit": n})
					return
				}
				x := l.b.Begin()
				if rule == "" {
					l.setPair(t, &pol, obj{"source-connection-limit": "none"})
					rule = x.AddBefore("/firewall/rule", l.inRule, obj{"from": l.zoneWAN, "to": "LAN", "protocol": []string{"tcp"}, "connection-limit": n, "action": "drop", "name": "too-many"})
				} else {
					x.Set("/firewall/rule", rule, obj{"connection-limit": n})
				}
				if r := x.commitAcked(); r.Status != "applied" {
					t.Fatalf("%s: %s", n, r)
				}
			}
			set("2")
			first := holdMany(t, l.wan.ns, a, l.server(f), 3)
			set("4")
			more := holdMany(t, l.wan.ns, a, l.server(f), 5)
			t.Logf("%s, %s: %d of 3 held at 2, then %d of 5 more at 4", where, f.name, first.heldCount(), more.heldCount())
			if first.heldCount() != 2 || more.heldCount() != 4 {
				t.Errorf("%s, %s: %d of 3 held at 2, then %d of 5 more at 4: wanted 2, then 4", where, f.name, first.heldCount(), more.heldCount())
			}
			first.stop()
			more.stop()
		}
	}
}
