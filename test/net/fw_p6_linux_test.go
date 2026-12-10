//go:build linux

package nettest

import (
	"context"
	"math/rand"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/trial"
	"fmt"
	"testing"
	"time"
)

// the kernel's side, on both families. Each deny has a control
// that is refused, so a pass means the limit works and the new line takes nothing it should not.

// dialOnce makes one short connection from src to the far host's port: true if it was accepted.
func dialOnce(l *aliasLab, f family, port int) bool {
	_, err := l.lan.ns.Try("socat", "-u", "/dev/null", fmt.Sprintf("TCP:%s,connect-timeout=1", joinPort(l.wan.addr(f), port)))
	return err == nil
}

// A drop rule with a connection limit and a gate. One host that opens one connection at a
// time is never over the limit, so none of its connections is refused, on either family: before the
// fix half of the first packets failed the gate, never reached the set, and were dropped by the line
// for a full set. The controls: the same rule with the host over its limit refuses the ones past it,
// and the rule with a rate set ahead of the count set is the same.
func TestAGatedLimitRuleRefusesNothingUnderItsLimit(t *testing.T) {
	l := newMatchLab(t)
	stop := serveStream(t, l.wan.ns, ":6200")
	defer stop()
	for _, c := range []struct {
		name  string
		limit obj
	}{
		{"random and a count", obj{"random": 50, "connection-limit": "5"}},
		{"nth and a count", obj{"nth": "2:1", "connection-limit": "5"}},
		{"a generous rate and a count", obj{"dst-limit": "1000/second:1000,src-address,1m", "connection-limit": "5"}},
	} {
		x := l.b.Begin()
		cap := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "dst-port": []string{"6200"}, "action": "drop", "name": "cap"}
		for k, v := range c.limit {
			cap[k] = v
		}
		capID := x.Add("/firewall/rule", cap)
		okID := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
		x.commitAcked()
		for _, f := range fams {
			l.b.NS.Try("conntrack", "-F")
			refused := 0
			for i := 0; i < 60; i++ {
				if !dialOnce(l, f, 6200) {
					refused++
				}
			}
			if refused != 0 {
				t.Errorf("%s %s: %d of 60 single connections were refused, none is over the limit\n%s", c.name, f.name, refused, chainText(t, l.b.NS, "pair_LAN.WAN"))
			}
			// A hundred new sources, each with its first packet: none has an entry in the set, and the
			// gate must not make the line for a full set take it.
			var pkts []rawPkt
			for i := 0; i < 100; i++ {
				src := fmt.Sprintf("10.1.0.%d", 100+i)
				if f.name == "ipv6" {
					src = fmt.Sprintf("2001:db8:1001:%x::5", 0x100+i)
				}
				p := newPkt(src, f.pick(l.wan.addr4, l.wan.addr6))
				p.dport, p.sport = 6200, uint16(41000+i)
				pkts = append(pkts, p)
			}
			if n := l.arrives(t, f, pkts...); n != 100 {
				t.Errorf("%s %s: %d of 100 new sources got through, none is over the limit\n%s", c.name, f.name, n, chainText(t, l.b.NS, "pair_LAN.WAN"))
			}
		}
		l.dropRule(capID)
		l.dropRule(okID)
	}

	// The controls: a host that holds more connections than the count has the rest refused, on each
	// family, with no gate and with a gate that takes 99 in 100 of what is over (so the rule still
	// refuses: one in a hundred may slip by).
	for _, c := range []struct {
		name  string
		limit obj
		max   int
	}{{"a count alone", obj{"connection-limit": "5"}, 5}, {"a gate of 99 percent and a count", obj{"random": 99, "connection-limit": "5"}, 6}} {
		cap := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6200"}, "action": "drop", "name": "cap"}
		for k, v := range c.limit {
			cap[k] = v
		}
		x := l.b.Begin()
		capID := x.Add("/firewall/rule", cap)
		okID := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
		x.commitAcked()
		for _, f := range fams {
			l.b.NS.Try("conntrack", "-F")
			var stops []func()
			for i := 0; i < 8; i++ {
				stops = append(stops, connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6200)))
				time.Sleep(150 * time.Millisecond)
			}
			time.Sleep(time.Second)
			held := len(ctEntries(l.b.NS, f, "src="+l.lan.addr(f)+" dst="+l.wan.addr(f)+" sport="))
			if held < 5 || held > c.max {
				t.Errorf("%s %s: a host opening eight connections against a count of 5 holds %d, want 5 to %d", c.name, f.name, held, c.max)
			}
			for _, s := range stops {
				s()
			}
		}
		l.dropRule(capID)
		l.dropRule(okID)
	}
}

// The listener view on a box with 200 interfaces in one zone, and the update's own read of
// it (the update script's reads time out at 5 s). Ten wildcard sockets no rule opens, which never end
// a search early, and one a rule opens, which is the control that the view still finds a way in. The
// trial's listener check, taken with the set read before, passes. Both families: the interfaces carry
// IPv4, IPv6 and link-local addresses, and the sockets are dual-stack and IPv4-only.
func TestListenerViewAtTwoHundredInterfacesAndTheTrial(t *testing.T) {
	b := newFWBox(t, "fw")
	lan := addHost(t, b, "lan0", 1)
	b.Start()
	var names []string
	for i := 0; i < 200; i++ {
		n := fmt.Sprintf("vl%d", i)
		names = append(names, n)
		b.NS.Run("ip", "link", "add", n, "type", "dummy")
		b.NS.Run("ip", "link", "set", n, "up")
		b.NS.Run("ip", "addr", "add", fmt.Sprintf("10.%d.%d.1/24", 100+i/250, i%250), "dev", n)
		b.NS.Run("ip", "addr", "add", fmt.Sprintf("2001:db8:%x::1/64", 0x100+i), "dev", n, "nodad")
	}
	x := b.Begin()
	lan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "BIG", "interfaces": names})
	x.Add("/firewall/rule", obj{"from": "BIG", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "name": "big-8080"})
	x.apply()
	var socks []string
	for i := 0; i < 5; i++ {
		socks = append(socks, fmt.Sprintf("tcp4|0.0.0.0:%d", 9000+i), fmt.Sprintf("tcp|[::]:%d", 9100+i))
	}
	socks = append(socks, "tcp|[::]:8080")
	stop := listen(t, b.NS, socks...)
	defer stop()

	core := box.SocketCore{Socket: b.socket}
	ctx := context.Background()
	start := time.Now()
	ids, exposed, err := box.ReadListeners(ctx, core)
	took := time.Since(start)
	t.Logf("200 interfaces, %d wildcard sockets: the update's read of /firewall/listener took %v", len(socks), took)
	if err != nil {
		t.Fatalf("the update's read: %v (after %v)", err, took)
	}
	if took > 4*time.Second {
		t.Errorf("the update's read took %v, and its limit is 5 s", took)
	}
	if !slices.Contains(exposed, "tcp [::]:8080 -> BIG") {
		t.Errorf("the socket a rule opens is not exposed to BIG: %v", exposed)
	}
	for _, e := range exposed {
		if strings.Contains(e, ":90") || strings.Contains(e, ":91") {
			t.Errorf("a socket no rule opens is exposed: %s", e)
		}
	}
	// The trial's check, with the set read before.
	before := trial.Before{ListenersRead: true, Listeners: exposed}
	for id := range ids {
		before.ListenerIDs = append(before.ListenerIDs, id)
	}
	sort.Strings(before.ListenerIDs)
	ids2, exposed2, err := box.ReadListeners(ctx, core)
	if err != nil {
		t.Fatal(err)
	}
	r := trial.Readings{ListenersRead: true, Listeners: exposed2, ListenerIDs: ids2}
	found := false
	for _, res := range trial.Evaluate(before, r) {
		if res.Name == "listeners" {
			found = true
			if res.Status != trial.Pass {
				t.Errorf("the trial's listener check: %s", res)
			}
		}
	}
	if !found {
		t.Error("no listeners check")
	}
}

// (the owner's answer, A-3160): a rule that drops keeps dropping the sources its full limit set
// has no room for, and raises an alarm while it does. 70,000 sources, each in a prefix of its own,
// fill the 65,536 places of a rule's connection-limit set; a real new source is then refused where it
// was let through before (the control), and the alarm names the rule. The time the real source stays
// refused after the flood is the conntrack timeout of the flood's entries, which is what is measured
// and logged. The UDP timeout is set to 120 s for the box's namespace so the flood (about a minute)
// is held together.
func TestAFullLimitSetRefusesNewSourcesAndRaisesAnAlarm(t *testing.T) {
	if testing.Short() {
		t.Skip("a flood of 70,000 sources")
	}
	l := newMatchLab(t)
	if out, err := l.b.NS.Try("sysctl", "-w", "net.netfilter.nf_conntrack_udp_timeout=120"); err != nil {
		t.Logf("the UDP timeout could not be set in this namespace (%v: %s): the flood is held for the kernel's own 30 s", err, out)
	}
	id := l.withRule(t, obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}, "connection-limit": "100000", "action": "drop"})
	l.withRule(t, obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}})
	for _, f := range fams {
		dst := f.pick(l.wan.addr4, l.wan.addr6)
		// Each probe is a source never seen before: one that is already in the set is not new.
		next := 0
		probe := func() int {
			next++
			src := fmt.Sprintf("10.1.0.%d", 200+next%50)
			if f.name == "ipv6" {
				src = fmt.Sprintf("2001:db8:1001:%x::5", 0x500+next)
			}
			p := newPkt(src, dst)
			p.dport, p.sport = 6000, uint16(30000+rand.Intn(20000))
			return l.arrives(t, f, p)
		}
		l.b.NS.Try("conntrack", "-F")
		if n := probe(); n != 1 {
			t.Fatalf("%s: before the flood the real source's datagram arrived %d times, want 1 (the control)", f.name, n)
		}
		start := time.Now()
		l.b.NS.Run("ip", f.pick("-4", "-6"), "route", "replace", f.pick("10.64.0.0/10", "2001:db8:2000::/35"), "dev", "lan0")
		floodSources(t, l.lan.ns, f, dst, 6000, 70000)
		out, _ := l.b.NS.Try("conntrack", "-C")
		if n, _ := strconv.Atoi(strings.TrimSpace(out)); n < 65536 {
			t.Fatalf("%s: the flood left %d connections in the box, too few to fill a set of 65,536\n%s", f.name, n, chainText(t, l.b.NS, "pair_LAN.WAN"))
		}
		flood := time.Since(start)
		floodEnd := time.Now()
		// The set is full: the real source, new, is refused. The set was filled by the flood's own
		// entries, which last 120 s.
		refused := false
		for i := 0; i < 5 && !refused; i++ {
			refused = probe() == 0
		}
		if !refused {
			t.Errorf("%s: with the set full a new source's datagram still arrived", f.name)
		}
		raised := false
		for end := time.Now().Add(90 * time.Second); time.Now().Before(end) && !raised; time.Sleep(2 * time.Second) {
			raised = slices.ContainsFunc(l.b.alarms(), func(k string) bool { return strings.HasPrefix(k, "rule-limit-set-full:") })
		}
		if !raised {
			t.Errorf("%s: no alarm while the rule refuses new sources: %v", f.name, l.b.alarms())
		}
		// How long it stays refused once the flood stops, counted from the end of the flood.
		since := floodEnd
		var back time.Duration
		for end := since.Add(6 * time.Minute); time.Now().Before(end); time.Sleep(5 * time.Second) {
			if probe() == 1 {
				back = time.Since(since)
				break
			}
		}
		t.Logf("%s: the flood of 70,000 sources took %v; a real source was refused for %v after it stopped (0 means it never came back)", f.name, flood.Round(time.Second), back.Round(time.Second))
		if back == 0 {
			t.Errorf("%s: the real source was never let through again", f.name)
		}
	}
	l.dropRule(id)
}

// floodSources sends n UDP packets to dst, each from a source of its own (a prefix of its own on IPv6),
// from a helper that runs in the namespace and sends them as fast as the kernel takes them.
func floodSources(t *testing.T, ns *NS, f family, dst string, dport, n int) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestHelperFlood$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_FLOOD=%s,%s,%d,%d", f.name, dst, dport, n))
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SENT") {
		t.Fatalf("flood: %v\n%s", err, out)
	}
}

func TestHelperFlood(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_FLOOD")
	p := strings.Split(spec, ",")
	fam, dst := p[0], p[1]
	dport, _ := strconv.Atoi(p[2])
	n, _ := strconv.Atoi(p[3])
	domain := syscall.AF_INET
	if fam == "ipv6" {
		domain = syscall.AF_INET6
	}
	fd, err := syscall.Socket(domain, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if domain == syscall.AF_INET {
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)
	}
	for i := 0; i < n; i++ {
		src := fmt.Sprintf("10.%d.%d.%d", 64+i/65536, (i/256)%256, i%256)
		if fam == "ipv6" {
			src = fmt.Sprintf("2001:db8:%x:%x::7", 0x2000+i>>16, i&0xffff)
		}
		pk := newPkt(src, dst)
		pk.dport = uint16(dport)
		raw := pk.bytes()
		var err error
		if domain == syscall.AF_INET {
			var a syscall.SockaddrInet4
			copy(a.Addr[:], raw[16:20])
			err = syscall.Sendto(fd, raw, 0, &a)
		} else {
			var a syscall.SockaddrInet6
			copy(a.Addr[:], raw[24:40])
			err = syscall.Sendto(fd, raw, 0, &a)
		}
		if err != nil {
			t.Fatal("sendto: ", err)
		}
	}
	fmt.Println("SENT")
}
