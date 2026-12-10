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

// More of T-TOOL-4 to T-TOOL-6: the traffic tool beside a software flowtable and over a WireGuard tunnel, the
// capture stopped by the capture dataset's quota, and dns-lookup by routing table and to a link-local
// server. Each has the control that makes a pass mean something.

var trafficRateRE = regexp.MustCompile(`rx ([0-9.]+) (k|M|G)?bps`)

// trafficRx is the receive rate of a traffic result's total, in Mbit/s. A total with no rate fails the test.
func trafficRx(t *testing.T, got obj) float64 {
	t.Helper()
	total := fmt.Sprint(got["total"])
	m := trafficRateRE.FindStringSubmatch(total)
	if m == nil {
		t.Fatalf("no rx rate in %q: %v", total, got)
	}
	r, _ := strconv.ParseFloat(m[1], 64)
	switch m[2] {
	case "k":
		r /= 1000
	case "":
		r /= 1e6
	case "G":
		r *= 1000
	}
	return r
}

// fwdLab is a box that forwards between two peers, for traffic that crosses it:
//
//	a (a0) --- (t0) box (t1) --- (c0) c
type fwdLab struct {
	b    *Box
	a, c *NS
}

func newFwdLab(t *testing.T) *fwdLab {
	args, _ := captureArgs(t, "")
	b := newBox(t, "fw")
	b.Args = append(b.Args, args...)
	a, c := newNS(t, "ca"), newNS(t, "cb")
	veth(t, b.NS, "t0", a, "a0")
	veth(t, b.NS, "t1", c, "c0")
	a.IP("addr", "add", "192.0.2.9/24", "dev", "a0")
	a.IP("-6", "addr", "add", "2001:db8:50::9/64", "dev", "a0", "nodad")
	c.IP("addr", "add", "198.51.100.9/24", "dev", "c0")
	c.IP("-6", "addr", "add", "2001:db8:51::9/64", "dev", "c0", "nodad")
	a.IP("route", "add", "198.51.100.0/24", "via", "192.0.2.1")
	a.IP("-6", "route", "add", "2001:db8:51::/64", "via", "2001:db8:50::1")
	c.IP("route", "add", "192.0.2.0/24", "via", "198.51.100.1")
	c.IP("-6", "route", "add", "2001:db8:50::/64", "via", "2001:db8:51::1")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "t0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:50::1/64", "interface": "t0", "no-dad": true})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "t1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:51::1/64", "interface": "t1", "no-dad": true})
	x.Commit()
	b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	return &fwdLab{b: b, a: a, c: c}
}

// offloaded counts the box's conntrack entries for a port that the kernel says are offloaded (the
// lab kernel has no /proc/net/nf_conntrack, so conntrack asks over netlink).
func (l *fwdLab) offloaded(port int) int {
	out, _ := l.b.NS.Try("conntrack", "-L")
	n := 0
	for _, ln := range strings.Split(out, "\n") {
		if strings.Contains(ln, fmt.Sprintf("dport=%d ", port)) && strings.Contains(ln, "[OFFLOAD]") {
			n++
		}
	}
	return n
}

// T-TOOL-5, forwarded traffic: a TCP stream of 8 Mbit/s crosses the box. The traffic tool reads its rate on the
// way in (t0, rx) and on the way out (t1, tx). It does so with the box forwarding in software, and
// with a software flowtable that the kernel reports as carrying the flow (conntrack's OFFLOAD flag),
// which is the case the design marked as unverified.
func TestToolTrafficFlowtable(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 isn't installed on this machine")
	}
	l := newFwdLab(t)
	ruleset := writeTemp(t, "table inet tfwd {\n flowtable ft { hook ingress priority 0; devices = { t0, t1 }; }\n chain fwdc { type filter hook forward priority 0; policy accept; meta l4proto tcp ct state established flow add @ft; }\n}\n")
	for fi, f := range toolFams {
		for mi, mode := range []string{"software", "flowtable"} {
			t.Run(f.name+"/"+mode, func(t *testing.T) {
				l.b.t, l.b.NS.t, l.a.t, l.c.t = t, t, t, t
				port := 5310 + fi*2 + mi
				dst := f.pick("198.51.100.9", "2001:db8:51::9")
				if mode == "flowtable" {
					l.b.NS.Run("nft", "-f", ruleset)
					t.Cleanup(func() { l.b.NS.Try("nft", "delete", "table", "inet", "tfwd") })
				}
				bg(t, l.c, "iperf3", "-s", "-1", "-B", dst, "-p", strconv.Itoa(port))
				time.Sleep(500 * time.Millisecond)
				client := make(chan string, 1)
				go func() {
					out, _ := l.a.Try("iperf3", "-"+f.pick("4", "6"), "-c", dst, "-p", strconv.Itoa(port), "-b", "8M", "-t", "9")
					client <- out
				}()
				time.Sleep(1500 * time.Millisecond)
				read := func(iface, dir string) float64 {
					got := l.b.Action("/rest/tool/traffic/action/run", obj{"interface": iface, "duration": "3s", "family": f.pick("ipv4", "ipv6"), "ip-protocol": "tcp", "port": port, "direction": dir})
					if got["stopped-by"] != "duration" {
						t.Errorf("%s %s: %v", iface, dir, got)
					}
					return trafficRx(t, got)
				}
				// rx on the way in; for tx on the way out the same traffic tool reads the tx field.
				in := read("t0", "rx")
				off := l.offloaded(port)
				txGot := l.b.Action("/rest/tool/traffic/action/run", obj{"interface": "t1", "duration": "3s", "family": f.pick("ipv4", "ipv6"), "ip-protocol": "tcp", "port": port, "direction": "tx"})
				txm := regexp.MustCompile(`tx ([0-9.]+) (k|M|G)?bps`).FindStringSubmatch(fmt.Sprint(txGot["total"]))
				if txm == nil {
					t.Fatalf("no tx rate in %v", txGot["total"])
				}
				out, _ := strconv.ParseFloat(txm[1], 64)
				switch txm[2] {
				case "k":
					out /= 1000
				case "":
					out /= 1e6
				case "G":
					out *= 1000
				}
				<-client
				if mode == "flowtable" && off == 0 {
					t.Fatalf("the kernel does not report the flow as offloaded, so this says nothing about a flowtable:\n%s", l.b.NS.Run("sh", "-c", "conntrack -L; nft list ruleset"))
				}
				if mode == "software" && off != 0 {
					t.Fatalf("the control: %d flows are offloaded with no flowtable", off)
				}
				for what, r := range map[string]float64{"in (t0, rx)": in, "out (t1, tx)": out} {
					if r < 7.2 || r > 9.4 {
						t.Errorf("%s %s: the traffic tool read %.2f Mbit/s of an 8 Mbit/s stream (offloaded flows: %d)", mode, what, r, off)
					}
				}
				if st := l.b.Status("/tool/traffic", ""); fmt.Sprint(st["dropped-by-kernel"]) != "0" {
					t.Errorf("the traffic tool dropped packets at 8 Mbit/s: %v", st["dropped-by-kernel"])
				}
			})
		}
	}
}

// T-TOOL-5, over WireGuard: the traffic tool on the tunnel interface reads the inner packets, with the
// tunnel's own addresses and ports, at the stream's rate; on the underlay it sees only the encrypted
// UDP of the tunnel's port, and the stream's port not at all.
func TestToolTrafficWireGuard(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 isn't installed on this machine")
	}
	args, _ := captureArgs(t, "")
	b := newBox(t, "fw")
	b.Args = append(b.Args, args...)
	far := newNS(t, "far")
	veth(t, b.NS, "wgu1", far, "wgu2")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "wgu2")
	b.Start()
	farPriv, farPub := genKey(t)
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "wgu1"})
	tun := x.Add("/interface/wireguard", obj{"name": "twt", "listen-port": 51900})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "twt"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": "twt", "no-dad": true})
	x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": farPub, "allowed-address": []string{"192.0.2.2/32", "2001:db8:77::2/128"}})
	x.Commit()
	boxPub := strings.TrimSpace(b.NS.Run("wg", "show", "twt", "public-key"))
	far.IP("link", "add", "wg0", "type", "wireguard")
	far.Run("wg", "set", "wg0", "private-key", writeTemp(t, farPriv), "listen-port", "51901", "peer", boxPub, "endpoint", "198.51.100.1:51900", "allowed-ips", "0.0.0.0/0,::/0", "persistent-keepalive", "1")
	far.IP("addr", "add", "192.0.2.2/24", "dev", "wg0")
	far.IP("-6", "addr", "add", "2001:db8:77::2/64", "dev", "wg0", "nodad")
	far.IP("link", "set", "wg0", "up")
	for fi, f := range []struct {
		toolFam
		boxIn, farIn string
	}{{toolFams[0], "192.0.2.1", "192.0.2.2"}, {toolFams[1], "2001:db8:77::1", "2001:db8:77::2"}} {
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t, far.t = t, t, t
			if !far.Ping(f.boxIn) {
				t.Fatalf("the tunnel does not carry %s, so there is nothing to read", f.boxIn)
			}
			port := 5320 + fi
			bg(t, b.NS, "iperf3", "-s", "-1", "-B", f.boxIn, "-p", strconv.Itoa(port))
			time.Sleep(500 * time.Millisecond)
			client := make(chan string, 1)
			go func() {
				out, _ := far.Try("iperf3", "-"+f.pick("4", "6"), "-c", f.boxIn, "-p", strconv.Itoa(port), "-u", "-b", "8M", "-t", "16", "-l", "1000")
				client <- out
			}()
			time.Sleep(1500 * time.Millisecond)
			traffic := func(iface string, more obj) obj {
				o := obj{"interface": iface, "duration": "2s", "family": f.pick("ipv4", "ipv6")}
				for k, v := range more {
					o[k] = v
				}
				return b.Action("/rest/tool/traffic/action/run", o)
			}
			in := traffic("twt", obj{"ip-protocol": "udp", "port": port, "direction": "rx"})
			if r := trafficRx(t, in); r < 7.2 || r > 9.4 {
				t.Errorf("the traffic tool on the tunnel read %.2f Mbit/s of an 8 Mbit/s stream: %v", r, in["total"])
			}
			// The packets are the inner ones: the far end's tunnel address is the source, and the underlay
			// address, the control, is a source of nothing.
			if r := trafficRx(t, traffic("twt", obj{"ip-protocol": "udp", "port": port, "src-address": f.farIn})); r < 7.2 {
				t.Errorf("the stream's source on the tunnel read %.2f Mbit/s", r)
			}
			if r := trafficRx(t, traffic("twt", obj{"ip-protocol": "udp", "port": port, "family": "ipv4", "src-address": "198.51.100.2"})); r != 0 {
				t.Errorf("the underlay's address was a source on the tunnel at %.2f Mbit/s", r)
			}
			// The control: the stream's port on the underlay is nowhere, though the underlay is busy.
			if r := trafficRx(t, traffic("wgu1", obj{"ip-protocol": "udp", "port": port, "family": "ipv4"})); r != 0 {
				t.Errorf("the stream's port was read on the underlay at %.2f Mbit/s", r)
			}
			wire := traffic("wgu1", obj{"ip-protocol": "udp", "port": 51901, "family": "ipv4", "direction": "rx"})
			if r := trafficRx(t, wire); r < 8 {
				t.Errorf("the tunnel's own UDP on the underlay should carry the stream and more: %.2f Mbit/s %v", r, wire["total"])
			}
			if o := <-client; t.Failed() {
				t.Logf("iperf3 client:\n%s", o)
				t.Logf("wg on the box:\n%s", b.NS.Run("wg", "show", "twt"))
			}
		})
	}
}

// startUnbound runs unbound in a namespace with a zone written by hand, on the given addresses.
func startUnbound(t *testing.T, ns *NS, listen ...string) {
	t.Helper()
	dir := t.TempDir()
	zone := "$ORIGIN lab.internal.\n$TTL 60\n@ IN SOA ns.lab.internal. h.lab.internal. 1 3600 600 86400 60\n@ IN NS ns.lab.internal.\nns IN A 198.51.100.9\n" +
		"www IN A 192.0.2.77\nwww IN AAAA 2001:db8::77\n"
	os.WriteFile(filepath.Join(dir, "lab.zone"), []byte(zone), 0o644)
	var ifs strings.Builder
	for _, a := range listen {
		fmt.Fprintf(&ifs, " interface: %s\n", a)
	}
	conf := fmt.Sprintf("server:\n%s access-control: 0.0.0.0/0 allow\n access-control: ::/0 allow\n directory: %q\n chroot: \"\"\n pidfile: %q\n do-ip6: yes\nauth-zone:\n name: lab.internal.\n zonefile: lab.zone\n", ifs.String(), dir, filepath.Join(dir, "u.pid"))
	os.WriteFile(filepath.Join(dir, "unbound.conf"), []byte(conf), 0o644)
	bg(t, ns, "unbound", "-d", "-c", filepath.Join(dir, "unbound.conf"))
	time.Sleep(time.Second)
}

// lookupRaw runs dns-lookup and says whether it answered NOERROR with the wanted text. A refusal, a
// timeout and a wrong answer all come back as false, with what was said.
func (l *toolLab) lookupWorks(args obj, want string) (bool, string) {
	code, data := l.b.do("POST", "/rest/tool/dns-lookup/action/run", "", args)
	s := string(data)
	return code == 200 && strings.Contains(s, `"NOERROR"`) && strings.Contains(s, want), s
}

// T-TOOL-6: dns-lookup by routing table and to a link-local server. The main table has no route to the
// server and the table does, so the answer comes only by the table; a link-local server answers with
// the interface it is on and not with another.
func TestToolDNSLookupTableAndLinkLocal(t *testing.T) {
	if _, err := exec.LookPath("unbound"); err != nil {
		t.Skip("unbound isn't installed on this machine")
	}
	l := newToolLab(t)
	startUnbound(t, l.host, "198.51.100.9", "2001:db8:51::9")
	startUnbound(t, l.router, "0.0.0.0", "::0")
	x := l.b.Begin()
	tbl := x.Add("/routing/table", obj{"name": "alt"})
	for _, f := range toolFams {
		x.Add(f.route(), obj{"dst-address": f.hostNet, "gateway": []string{f.router}, "routing-table": tbl})
	}
	x.Commit()
	l.mainRoutes(false)
	ll := strings.TrimSpace(l.router.Run("sh", "-c", "ip -6 -o addr show dev r0 scope link | sed -n 's/.*inet6 \\([^/ ]*\\)\\/.*/\\1/p' | head -1"))
	if !strings.HasPrefix(ll, "fe80:") {
		t.Fatalf("the router's link-local address: %q", ll)
	}
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t, l.router.t = t, t, t
			q := obj{"name": "www.lab.internal", "type": f.pick("A", "AAAA"), "server": f.host, "timeout": "1s", "tcp-fallback": false}
			want := f.pick("192.0.2.77", "2001:db8::77")
			// The control: with the table's routes out of reach, nothing answers.
			if ok, s := l.lookupWorks(q, want); ok {
				t.Fatalf("answered with no route to the server: %s", s)
			}
			q["table"] = "alt"
			if ok, s := l.lookupWorks(q, want); !ok {
				t.Errorf("by the table: %s", s)
			}
			// A table that is not there is refused, and so is an interface with a table.
			bad := obj{"name": "www.lab.internal", "server": f.host, "table": "no-such-table"}
			if body := l.fails("dns-lookup", bad); !strings.Contains(body, "no routing table") {
				t.Errorf("an unknown table: %s", body)
			}
			if body := l.fails("dns-lookup", obj{"name": "www.lab.internal", "server": f.host, "table": "alt", "interface": "t0"}); !strings.Contains(body, "E-LOOKUP-4") {
				t.Errorf("table with interface: %s", body)
			}
			if rules := l.b.NS.IP(f.flag, "rule", "show"); strings.Contains(rules, "fwmark") {
				t.Errorf("the temporary rule is still there:\n%s", rules)
			}
			// The device-bound server, the router on the link: it answers through t0, and not through lo.
			srv := f.pick(f.router, ll)
			dq := obj{"name": "www.lab.internal", "type": f.pick("A", "AAAA"), "server": srv, "timeout": "1s", "tcp-fallback": false, "interface": "t0"}
			if ok, s := l.lookupWorks(dq, want); !ok {
				t.Errorf("by interface t0 to %s: %s", srv, s)
			}
			dq["interface"] = "lo"
			if ok, s := l.lookupWorks(dq, want); ok {
				t.Errorf("answered through lo, which is not on the link: %s", s)
			}
			if f.v == 6 {
				if body := l.fails("dns-lookup", obj{"name": "www.lab.internal", "server": ll}); !strings.Contains(body, "E-LOOKUP-3") {
					t.Errorf("link-local with no interface: %s", body)
				}
			}
		})
	}
}

// T-TOOL-4, the quota: the capture dataset is a small tmpfs, a filler takes the rest of it while a
// capture runs, and the run ends stopped-by quota with the file it had. The same run with room ends
// at its count.
func TestToolCaptureQuota(t *testing.T) {
	args, dir := captureArgs(t, "3m")
	l := newToolLabArgs(t, args...)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			traffic := func(n int) {
				go func() {
					time.Sleep(time.Second)
					l.host.Try("ping", "-"+f.pick("4", "6"), "-c", strconv.Itoa(n), "-i", "0.01", "-s", "1000", "-W", "1", f.box)
				}()
			}
			// The control: room to spare, and the run ends at its count.
			traffic(30)
			ok := l.run("capture", obj{"interface": "t0", "count": 20, "duration": "20s", "file-name": "room-" + f.name, "size-limit": "1M", "filter": echoFilter(f), "exclude-own-session": false})
			if ok["stopped-by"] != "count" || num(ok["packets"]) != 20 {
				t.Fatalf("with room: %v", ok)
			}
			// Take the rest of the space but a page or two, once the run is going.
			go func() {
				time.Sleep(600 * time.Millisecond)
				var st syscall.Statfs_t
				syscall.Statfs(dir, &st)
				free := int64(st.Bavail) * int64(st.Bsize)
				os.WriteFile(filepath.Join(dir, "filler"), make([]byte, free-8192), 0o600)
			}()
			traffic(400)
			out := l.run("capture", obj{"interface": "t0", "duration": "20s", "file-name": "full-" + f.name, "filter": echoFilter(f), "exclude-own-session": false, "size-limit": "1M"})
			if out["stopped-by"] != "quota" {
				t.Errorf("a full dataset should stop the run by quota: %v\nlog:\n%s", out, tailLines(l.b.Log(), 6))
			}
			if _, err := os.Stat(filepath.Join(dir, "filler")); err != nil {
				t.Errorf("the filler isn't there, so the quota was never reached: %v", err)
			}
			os.Remove(filepath.Join(dir, "filler"))
			list := fmt.Sprint(l.b.Action("/rest/tool/capture/action/list", obj{})["captures"])
			if !strings.Contains(list, "full-"+f.name) || !strings.Contains(list, "quota") {
				t.Errorf("the capture should be listed with its reason: %s", list)
			}
		})
	}
}
