//go:build linux

package nettest

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/trial"
)

// TestHelperListen opens listening sockets as asked, and answers on them with its word.
//
//	FLINTWALL_LISTEN=word;network|addr;network|addr...   (tcp4, tcp6, tcp, udp4, udp6, udp)
func TestHelperListen(t *testing.T) {
	spec := os.Getenv("FLINTWALL_LISTEN")
	if spec == "" {
		t.Skip("a helper, run by the listener test")
	}
	parts := strings.Split(spec, ";")
	word := parts[0]
	for _, p := range parts[1:] {
		network, addr, _ := strings.Cut(p, "|")
		if strings.HasPrefix(network, "tcp") {
			l, err := net.Listen(network, addr)
			if err != nil {
				t.Fatal(p, err)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					fmt.Fprintln(c, word)
					c.Close()
				}
			}()
			continue
		}
		c, err := net.ListenPacket(network, addr)
		if err != nil {
			t.Fatal(p, err)
		}
		go func() {
			buf := make([]byte, 1500)
			for {
				_, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				c.WriteTo([]byte(word+"\n"), from)
			}
		}()
	}
	fmt.Println("READY")
	select {}
}

// listen runs listeners in a namespace until stop. Each is "network|addr".
func listen(t testing.TB, n *NS, socks ...string) (stop func()) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperListen$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_LISTEN=box;"+strings.Join(socks, ";"))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cmd.Process.Kill()
			cmd.Wait()
		}
	}
	t.Cleanup(stop)
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "READY") {
				ready <- true
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		stop()
		t.Fatalf("the listeners %v in %s didn't come up", socks, n.Name)
	}
	return stop
}

// coreRows is fw-update's view of the core: the same REST read, from the test.
type coreRows struct{ b *Box }

func (c coreRows) Status(context.Context) (box.CoreStatus, error) { return box.CoreStatus{}, nil }
func (c coreRows) Rows(_ context.Context, path string) ([]map[string]any, error) {
	var out []map[string]any
	for _, r := range c.b.Rows("/rest" + path) {
		out = append(out, r)
	}
	return out, nil
}
func (c coreRows) RowStatus(context.Context, string, string) (map[string]any, error) { return nil, nil }

// ssListeners reads the box's listening sockets with ss, the kernel's table through iproute2, as
// "proto addr:port" in the form the core names them.
func ssListeners(t testing.TB, n *NS) []string {
	t.Helper()
	var out []string
	for _, p := range []struct{ flag, name string }{{"-tlnH", "tcp"}, {"-ulnH", "udp"}} {
		for _, l := range strings.Split(n.Run("ss", p.flag), "\n") {
			f := strings.Fields(l)
			if len(f) < 4 {
				continue
			}
			local := f[3]
			if p.name == "udp" && f[4] != "0.0.0.0:*" && f[4] != "[::]:*" && f[4] != "*:*" {
				continue
			}
			// ss writes a dual-stack wildcard as *:port.
			if strings.HasPrefix(local, "*:") {
				local = "[::]" + local[1:]
			}
			out = append(out, p.name+" "+local)
		}
	}
	sort.Strings(out)
	return out
}

// T-UPD-4b, UPD-LISTEN-1: /firewall/listener names each listening socket and the zones whose input policy
// reach it, and the update trial fails on a new listener exposed to a non-management zone. The
// zones are read from real traffic: a client in each zone connects to every listener, over each
// family the socket takes, and what answered is compared with what the core said and with what
// the policy below says by hand. Then the trial's check, on IPv4 and IPv6 listeners: a new exposed
// one fails it, the same set passes, and a new one only management reaches, one nothing reaches
// and a loopback one pass.
func TestListenersAndTheTrial(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, mgmt, wan := addHost(t, b, "lan0", 1), addHost(t, b, "mgmt0", 2), addHost(t, b, "wan0", 3)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	mgmt.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mgmt0"}, "role": "management"})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080-8089", "8100-8109"}, "name": "lan-tcp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8090-8091"}, "family": "ipv4", "name": "lan-tcp-v4"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"5300"}, "name": "lan-udp"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"7000-7001"}, "name": "wan-tcp"})
	x.apply()

	type want struct {
		sock    string // as the core names it
		network string // what the helper opens
		addr    string
		zones   []string
		why     string
	}
	boxLAN4, boxLAN6, boxMgmt4 := lan.gw4, lan.gw6, mgmt.gw4
	base := []want{
		{"tcp 0.0.0.0:8080", "tcp4", "0.0.0.0:8080", []string{"LAN"}, "IPv4 wildcard on a port LAN's rule has"},
		{"tcp [::]:8082", "tcp", "[::]:8082", []string{"LAN"}, "dual-stack wildcard, a rule on both families"},
		{"tcp [::]:8083", "tcp6", "[::]:8083", []string{"LAN"}, "IPv6-only wildcard, a rule on both families"},
		{"tcp 0.0.0.0:8090", "tcp4", "0.0.0.0:8090", []string{"LAN"}, "IPv4 wildcard, a rule on IPv4 only"},
		{"tcp [::]:8090", "tcp6", "[::]:8090", nil, "IPv6-only wildcard, a rule on IPv4 only: the control, nothing reaches it"},
		{"tcp [::]:8091", "tcp", "[::]:8091", []string{"LAN"}, "dual-stack wildcard, a rule on IPv4 only: reached as v4-mapped"},
		{"tcp 127.0.0.1:8084", "tcp4", "127.0.0.1:8084", nil, "loopback, on a port LAN's rule has"},
		{"tcp [::1]:8084", "tcp6", "[::1]:8084", nil, "IPv6 loopback, on a port LAN's rule has"},
		{"tcp " + boxLAN4 + ":8085", "tcp4", boxLAN4 + ":8085", []string{"LAN"}, "one IPv4 address of LAN's port"},
		{"tcp [" + boxLAN6 + "]:8086", "tcp6", "[" + boxLAN6 + "]:8086", []string{"LAN"}, "one IPv6 address of LAN's port"},
		{"tcp " + boxMgmt4 + ":8087", "tcp4", boxMgmt4 + ":8087", []string{"LAN"}, "the management port's address, reached from LAN through another interface"},
		{"tcp 0.0.0.0:22", "tcp4", "0.0.0.0:22", []string{"MGMT"}, "ssh, by the management zone's role"},
		{"tcp [::]:22", "tcp6", "[::]:22", []string{"MGMT"}, "ssh over IPv6"},
		{"udp 0.0.0.0:5300", "udp4", "0.0.0.0:5300", []string{"LAN"}, "UDP on IPv4"},
		{"udp [::]:5300", "udp6", "[::]:5300", []string{"LAN"}, "UDP on IPv6"},
		{"udp 0.0.0.0:5301", "udp4", "0.0.0.0:5301", nil, "UDP on a port nothing allows"},
		{"tcp 0.0.0.0:7000", "tcp4", "0.0.0.0:7000", []string{"WAN"}, "a WAN rule, IPv4"},
		{"tcp [::]:7000", "tcp6", "[::]:7000", []string{"WAN"}, "a WAN rule, IPv6"},
		{"tcp 0.0.0.0:9999", "tcp4", "0.0.0.0:9999", nil, "a port nothing allows"},
	}
	var socks []string
	for _, w := range base {
		socks = append(socks, w.network+"|"+w.addr)
	}
	listen(t, b.NS, socks...)

	rows := map[string]obj{}
	read := func() []obj {
		t.Helper()
		got := b.Rows("/rest/firewall/listener")
		rows = map[string]obj{}
		for _, r := range got {
			rows[r["name"].(string)] = r
		}
		return got
	}
	got := read()

	// The table is the kernel's: every socket ss shows is a row, and every row is a socket ss shows.
	var names []string
	for _, r := range got {
		names = append(names, r["name"].(string))
	}
	sort.Strings(names)
	if ss := ssListeners(t, b.NS); !slices.Equal(ss, names) {
		t.Errorf("ss shows\n  %v\nand /firewall/listener\n  %v", ss, names)
	}

	zonesOf := func(r obj) []string {
		var z []string
		for _, k := range []string{"exposed-to", "management-to"} {
			for _, v := range r[k].([]any) {
				z = append(z, v.(string))
			}
		}
		sort.Strings(z)
		return z
	}
	clients := map[string]*fwHost{"LAN": lan, "MGMT": mgmt, "WAN": wan}
	for _, w := range base {
		r, ok := rows[w.sock]
		if !ok {
			t.Errorf("%s (%s): not in /firewall/listener, which has %v", w.sock, w.why, names)
			continue
		}
		if g := zonesOf(r); !slices.Equal(g, w.zones) {
			t.Errorf("%s (%s): the core says %v, the policy says %v; %v", w.sock, w.why, g, w.zones, r["detail"])
		}
		// Real traffic: a client in each zone, to each family the socket takes.
		proto, ap, _ := strings.Cut(w.sock, " ")
		host, port, _ := net.SplitHostPort(ap)
		var reached []string
		for _, zone := range []string{"LAN", "MGMT", "WAN"} {
			c := clients[zone]
			var targets []string
			switch {
			case host == "0.0.0.0":
				targets = []string{c.gw4}
			case host == "::" && r["family"] == "both":
				targets = []string{c.gw4, c.gw6}
			case host == "::":
				targets = []string{c.gw6}
			case host == "127.0.0.1" || host == "::1":
				continue // no host can reach the box's loopback
			default:
				targets = []string{host}
			}
			for _, tgt := range targets {
				if ask(t, c.ns, proto, net.JoinHostPort(tgt, port), "", 0) == "box" {
					reached = append(reached, zone)
					break
				}
			}
		}
		sort.Strings(reached)
		if !slices.Equal(reached, w.zones) {
			t.Errorf("%s (%s): traffic got through from %v, the policy says %v", w.sock, w.why, reached, w.zones)
		}
	}
	if r := rows["tcp [::]:8082"]; r["family"] != "both" || r["scope"] != "wildcard" {
		t.Errorf("a dual-stack wildcard reads family %v scope %v", r["family"], r["scope"])
	}
	if r := rows["tcp [::]:8083"]; r["family"] != "ipv6" {
		t.Errorf("an IPv6-only wildcard reads family %v", r["family"])
	}
	if r := rows["tcp 127.0.0.1:8084"]; r["scope"] != "loopback" || r["exposure"] != "none" {
		t.Errorf("loopback reads %v", r)
	}
	if r := rows["tcp 0.0.0.0:22"]; r["exposure"] != "management" {
		t.Errorf("ssh reads %v", r)
	}
	if r := rows["tcp 0.0.0.0:8080"]; r["exposure"] != "exposed" || r["process"] == "" || r["process"] == nil {
		t.Errorf("a listener reads no process, or isn't exposed: %v", r)
	}

	// The trial's check, with the box's own set as before.
	ctx := context.Background()
	core := coreRows{b}
	ids, exposed, err := box.ReadListeners(ctx, core)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"tcp 0.0.0.0:8080 -> LAN", "tcp [::]:8083 -> LAN", "tcp [::]:7000 -> WAN"} {
		if !slices.Contains(exposed, e) {
			t.Errorf("the exposed set lacks %q: %v", e, exposed)
		}
	}
	for _, e := range exposed {
		if strings.Contains(e, ":22 ") || strings.Contains(e, "8084") || strings.Contains(e, "9999") {
			t.Errorf("the exposed set has %q, which no non-management zone reaches", e)
		}
	}
	before := trial.Before{ListenersRead: true, Listeners: exposed}
	for id := range ids {
		before.ListenerIDs = append(before.ListenerIDs, id)
	}
	sort.Strings(before.ListenerIDs)
	check := func(extra ...string) trial.Result {
		t.Helper()
		if len(extra) > 0 {
			stop := listen(t, b.NS, extra...)
			defer stop()
		}
		ids, exposed, err := box.ReadListeners(ctx, core)
		r := trial.Readings{}
		if err != nil {
			r.ListenersErr = err.Error()
		} else {
			r.ListenersRead, r.Listeners, r.ListenerIDs = true, exposed, ids
		}
		for _, res := range trial.Evaluate(before, r) {
			if res.Name == "listeners" {
				return res
			}
		}
		t.Fatal("no listeners check")
		return trial.Result{}
	}
	if r := check(); r.Status != trial.Pass {
		t.Errorf("the same set: %s", r)
	}
	deny := []struct{ name, sock, flagged string }{
		{"a new exposed IPv4 listener", "tcp4|0.0.0.0:8100", "tcp 0.0.0.0:8100 -> LAN"},
		{"a new exposed IPv6 listener", "tcp6|[::]:8101", "tcp [::]:8101 -> LAN"},
		{"a new exposed dual-stack listener", "tcp|[::]:8102", "tcp [::]:8102 -> LAN"},
		{"a new listener on a WAN-exposed port, IPv4", "tcp4|" + wan.gw4 + ":7001", "tcp " + wan.gw4 + ":7001 -> WAN"},
		{"a new listener on a WAN-exposed port, IPv6", "tcp6|[" + wan.gw6 + "]:7001", "tcp [" + wan.gw6 + "]:7001 -> WAN"},
	}
	for _, d := range deny {
		r := check(d.sock)
		if r.Status != trial.Fail || !strings.Contains(r.Value, d.flagged) {
			t.Errorf("%s: %s", d.name, r)
		}
		// The positive control: it really is reachable, so failing the trial was right.
		proto, addr, _ := strings.Cut(d.flagged, " ")
		ap, _, _ := strings.Cut(addr, " ")
		zone := lan
		if strings.HasSuffix(d.flagged, "WAN") {
			zone = wan
		}
		tgt := ap
		if h, p, err := net.SplitHostPort(ap); err == nil && (h == "0.0.0.0" || h == "::") {
			tgt = net.JoinHostPort(zone.gw(map[bool]family{true: ipv6, false: ipv4}[h == "::"]), p)
		}
		stop := listen(t, b.NS, d.sock)
		if got := ask(t, zone.ns, proto, tgt, "", 0); got != "box" {
			t.Errorf("%s: %s did not answer from its zone: the failure above was wrong", d.name, tgt)
		}
		stop()
	}
	// Controls: each of these passes, and the report shows it.
	pass := []struct{ name, sock, shown string }{
		{"new, only the management zone reaches it, IPv4", "tcp4|0.0.0.0:443", "tcp 0.0.0.0:443 (management)"},
		{"new, only the management zone reaches it, IPv6", "tcp6|[::]:443", "tcp [::]:443 (management)"},
		{"new, nothing reaches it, IPv4", "tcp4|0.0.0.0:9998", "tcp 0.0.0.0:9998 (none)"},
		{"new, nothing reaches it, IPv6", "tcp6|[::]:9998", "tcp [::]:9998 (none)"},
		{"new, on loopback, IPv4", "tcp4|127.0.0.1:8104", "tcp 127.0.0.1:8104 (none)"},
		{"new, on loopback, IPv6", "tcp6|[::1]:8104", "tcp [::1]:8104 (none)"},
	}
	for _, p := range pass {
		if r := check(p.sock); r.Status != trial.Pass || !strings.Contains(r.Value, p.shown) {
			t.Errorf("%s: %s", p.name, r)
		}
	}
}
