//go:build linux

package nettest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// family is what a test is doing on one family: the addresses it uses, and the words ip wants.
type family struct {
	name string
	v    int
	flag string // ip's family switch
	any  string
}

var (
	ipv4 = family{"ipv4", 4, "-4", "default"}
	ipv6 = family{"ipv6", 6, "-6", "default"}
	both = []family{ipv4, ipv6}
)

// pick gives the address of a family.
func (f family) pick(v4, v6 string) string {
	if f.v == 4 {
		return v4
	}
	return v6
}

// route is the product's table for a family's static routes.
func (f family) route() string { return f.pick(ipfam.Route4, ipfam.Route6) }

// addrRow is an address row for the family's table: IPv6 rows skip duplicate address detection.
func addrRow(f family, addr, iface string) obj {
	if f.v == 6 {
		return obj{"address": addr, "interface": iface, "no-dad": true}
	}
	return obj{"address": addr, "interface": iface}
}

// routePath is the table a route to this destination belongs in.
func routePath(dst string) string { return ipfam.RoutePathFor(dst) }

// kroute is one route as ip -j gives it.
type kroute = map[string]any

// routes reads a table with ip, never with the product's own code.
func (n *NS) routes(f family, table string) []kroute {
	n.t.Helper()
	var out []kroute
	data := n.IP(f.flag, "-d", "-j", "route", "show", "table", table)
	if strings.TrimSpace(data) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(data), &out); err != nil {
		n.t.Fatalf("ip -j route show table %s: %v\n%s", table, err, data)
	}
	return out
}

// route finds one route of a table by destination, as ip prints it, and metric. A metric below 0
// takes the first with that destination.
func (n *NS) route(f family, table, dst string, metric int) kroute {
	n.t.Helper()
	for _, r := range n.routes(f, table) {
		if r["dst"] == dst && (metric < 0 || num(r["metric"]) == metric) {
			return r
		}
	}
	return nil
}

func hasRoute(n *NS, f family, table, dst string, metric int) bool {
	n.t.Helper()
	return n.route(f, table, dst, metric) != nil
}

// routeDump is everything in every table but local, as text, to compare before and after.
func (n *NS) routeDump() string {
	n.t.Helper()
	var b strings.Builder
	for _, f := range both {
		b.WriteString(n.IP(f.flag, "route", "show", "table", "all"))
		b.WriteString(n.IP(f.flag, "rule", "show"))
	}
	var keep []string
	for _, l := range strings.Split(b.String(), "\n") {
		if !strings.Contains(l, "table local") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// rules reads the rule list with ip. Each rule's protocol is the kernel's number, from a second,
// numeric (-N) listing: ip prints a name for a number named in /etc/iproute2/rt_protos.d, and a lab VM
// that has run the product names 240, so a test's protocol == "240" would never match there (A-3136).
// Everything else is as ip names it. The two listings are matched rule by rule on priority, and read
// again if the list changed between them.
func (n *NS) rules(f family) []map[string]any {
	n.t.Helper()
	read := func(args ...string) []map[string]any {
		var out []map[string]any
		if err := json.Unmarshal([]byte(n.IP(append([]string{f.flag}, args...)...)), &out); err != nil {
			n.t.Fatal(err)
		}
		return out
	}
	for try := 0; ; try++ {
		out, numeric := read("-j", "rule", "show"), read("-N", "-j", "rule", "show")
		same := len(out) == len(numeric)
		for i := 0; same && i < len(out); i++ {
			same = num(out[i]["priority"]) == num(numeric[i]["priority"])
		}
		if !same {
			if try < 5 {
				continue
			}
			n.t.Fatalf("the rule list kept changing between two readings: %v, then %v", out, numeric)
		}
		for i := range out {
			if p, ok := numeric[i]["protocol"]; ok {
				out[i]["protocol"] = p
			}
		}
		return out
	}
}

// routeGet asks the kernel which way a packet goes.
func (n *NS) routeGet(f family, args ...string) string {
	n.t.Helper()
	out, _ := n.Try("ip", append([]string{f.flag, "route", "get"}, args...)...)
	return strings.TrimSpace(out)
}

// watchRouting records every route and rule event. A marker it has to see first proves it's
// running, and one it has to see last proves it's flushed, so an empty answer means nothing
// happened, rather than nothing was recorded.
func watchRouting(t testing.TB, n *NS) (stop func() []string) {
	t.Helper()
	file := filepath.Join(os.TempDir(), fmt.Sprintf("fwmon%s%d.txt", runTag, nsCounter.Add(1)))
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(file) })
	cmd := exec.Command("ip", "netns", "exec", n.Name, "ip", "-o", "monitor", "route", "rule")
	cmd.Stdout = f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	seen := func(word string) bool {
		data, _ := os.ReadFile(file)
		return strings.Contains(string(data), word)
	}
	mark := func(word string) {
		t.Helper()
		// A table nobody uses, and a destination in the benchmarking range nothing else touches.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			n.IP("route", "add", "blackhole", word, "table", "4444", "metric", "7")
			n.IP("route", "del", "blackhole", word, "table", "4444", "metric", "7")
			time.Sleep(50 * time.Millisecond)
			if seen(word) {
				return
			}
		}
		t.Fatalf("ip monitor never saw its marker %s, so it can't be trusted", word)
	}
	mark("198.18.0.1")
	data, _ := os.ReadFile(file)
	start := bytes.LastIndex(data, []byte("198.18.0.1"))
	if at := bytes.IndexByte(data[start:], '\n'); at >= 0 {
		start += at + 1
	}
	return func() []string {
		t.Helper()
		mark("198.18.0.2")
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		data, _ := os.ReadFile(file)
		var out []string
		for _, l := range strings.Split(string(data[start:]), "\n") {
			if l != "" && !strings.Contains(l, "198.18.0.1") && !strings.Contains(l, "198.18.0.2") {
				out = append(out, l)
			}
		}
		return out
	}
}

// pcapCount runs tcpdump to a pcap, and counts its records. It's known to be running first, and
// flushed by --immediate-mode, and a file that isn't a pcap fails rather than reading as nothing
// sent: an empty capture once read as 1, and a correct design once read as 0.
func pcapCount(t testing.TB, n *NS, dev, filter string) (stop func() int) {
	t.Helper()
	file := filepath.Join(os.TempDir(), fmt.Sprintf("fwcap%s%d.pcap", runTag, nsCounter.Add(1)))
	t.Cleanup(func() { os.Remove(file) })
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "-n", "--immediate-mode", "-U", "-Z", "root", "-w", file, "-i", dev, filter)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	var msg strings.Builder
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			msg.WriteString(sc.Text() + "\n")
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
		t.Fatalf("tcpdump on %s didn't start: %s", dev, msg.String())
	}
	return func() int {
		t.Helper()
		// A last moment for what's in flight, then the flush tcpdump does when asked to stop.
		time.Sleep(100 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGINT)
		cmd.Wait()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("reading the capture: %v", err)
		}
		return countPcap(t, data)
	}
}

func countPcap(t testing.TB, data []byte) int {
	t.Helper()
	if len(data) < 24 {
		t.Fatalf("a pcap of %d bytes has no header, so this capture never ran", len(data))
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch binary.LittleEndian.Uint32(data) {
	case 0xa1b2c3d4, 0xa1b23c4d:
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.BigEndian
	default:
		t.Fatalf("not a pcap: starts %x", data[:4])
	}
	at, count := 24, 0
	for at+16 <= len(data) {
		incl := int(order.Uint32(data[at+8:]))
		at += 16 + incl
		count++
	}
	return count
}

// Helpers that run in a namespace as their own process, so traffic comes from a real socket there.
// They're told what to do by the environment, and otherwise skip.

// TestHelperServe answers on one port: its token over TCP, a DNS reply, or an HTTP status.
func TestHelperServe(t *testing.T) {
	spec := os.Getenv("FLINTWALL_SERVE")
	if spec == "" {
		t.Skip("a helper, run by the routing tests")
	}
	parts := strings.Split(spec, ",")
	kind, addr, word := parts[0], parts[1], parts[2]
	switch kind {
	case "tcp":
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if word == "whoami" {
				// Says back the address it saw the connection come from: which way it came, and what
				// NAT made of it, in one answer.
				fmt.Fprintln(c, c.RemoteAddr().(*net.TCPAddr).IP.String())
				c.Close()
				continue
			}
			if word == "echo" {
				// Says back what it was sent, so a check's tcp-send and tcp-expect can be read.
				c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				fmt.Fprintf(c, "got %s\n", buf[:n])
				c.Close()
				continue
			}
			fmt.Fprintln(c, word)
			c.Close()
		}
	case "udp":
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if word == "whoami" {
				c.WriteTo([]byte(from.(*net.UDPAddr).IP.String()+"\n"), from)
				continue
			}
			if n >= 3 && word == "dns" {
				buf[2] |= 0x80
				c.WriteTo(buf[:n], from)
				continue
			}
			if a, ok := strings.CutPrefix(word, "dnsa="); ok && n >= 12 {
				// One answer: the question's name, by a pointer to it, with this address.
				ip := net.ParseIP(a)
				rr := []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}
				if ip.To4() != nil {
					rr = append(rr, ip.To4()...)
				} else {
					rr[3], rr[11] = 28, 16
					rr = append(rr, ip.To16()...)
				}
				out := append([]byte(nil), buf[:n]...)
				out[2] |= 0x80
				out[7] = 1 // one answer
				c.WriteTo(append(out, rr...), from)
				continue
			}
			if n >= 4 && strings.HasPrefix(word, "rcode") {
				rc, _ := strconv.Atoi(word[5:])
				buf[2] |= 0x80
				buf[3] = byte(rc)
				c.WriteTo(buf[:n], from)
				continue
			}
			c.WriteTo([]byte(word+"\n"), from)
		}
	case "smtp":
		// A mail server that takes one message and holds the connection open for 3 seconds after DATA,
		// so a test can read who the client is from the box's sockets while the dialogue is under way.
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Println("HIT") // a connection reached this receiver (counted by serveHits)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				r := bufio.NewReader(c)
				fmt.Fprint(c, "220 test ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						fmt.Fprint(c, "250 test\r\n")
					case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
						fmt.Fprint(c, "250 ok\r\n")
					case cmd == "DATA":
						fmt.Fprint(c, "354 go on\r\n")
						time.Sleep(3 * time.Second)
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if l == ".\r\n" {
								break
							}
						}
						fmt.Fprint(c, "250 queued\r\n")
					case cmd == "QUIT":
						fmt.Fprint(c, "221 bye\r\n")
						return
					default:
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
			}()
		}
	case "http":
		code, _ := strconv.Atoi(word)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Println("HIT") // a request reached this receiver (counted by serveHits)
			w.WriteHeader(code)
		}))
	}
}

// TestHelperAsk connects, and prints what comes back, after a RAN line that says it started. A drop
// or a refusal, on the connect or the read, and a connect a blackhole route fails EINVAL, print
// NOANSWER; any other error (a source address that isn't there, a bad argument) prints ERROR, which ask turns into a failed test, never into a denial.
func TestHelperAsk(t *testing.T) {
	spec := os.Getenv("FLINTWALL_ASK")
	if spec == "" {
		t.Skip("a helper, run by the routing tests")
	}
	fmt.Println("RAN")
	parts := strings.Split(spec, ",")
	proto, addr, src, markS := parts[0], parts[1], parts[2], parts[3]
	mark, _ := strconv.Atoi(markS)
	d := net.Dialer{Timeout: 2 * time.Second}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var e error
			c.Control(func(fd uintptr) { e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) })
			return e
		}
	}
	if src != "" {
		// An address, or an address and a port, as [addr]:port on IPv6.
		port := 0
		if h, p, err := net.SplitHostPort(src); err == nil {
			src = h
			port, _ = strconv.Atoi(p)
		}
		ip := net.ParseIP(src)
		if proto == "tcp" {
			d.LocalAddr = &net.TCPAddr{IP: ip, Port: port}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: ip, Port: port}
		}
	}
	c, err := d.Dial(proto, addr)
	if err != nil {
		fmt.Println(askErrLine(err, src != ""))
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if proto == "udp" {
		c.Write([]byte("hello"))
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		fmt.Println(askErrLine(err, src != ""))
		return
	}
	fmt.Println("TOKEN", strings.TrimSpace(line))
}

// serve starts a helper server in a namespace, and waits until it's listening.
func serve(t testing.TB, n *NS, kind, addr, word string) (stop func()) {
	t.Helper()
	stop, _ = serveHits(t, n, kind, addr, word)
	return stop
}

// serveHits is serve, and hits says how many connections (smtp) or requests (http) have reached it.
func serveHits(t testing.TB, n *NS, kind, addr, word string) (stop func(), hits func() int) {
	t.Helper()
	var count atomic.Int32
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperServe$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_SERVE="+kind+","+addr+","+word)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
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
			if sc.Text() == "HIT" {
				count.Add(1)
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatalf("the helper server on %s didn't come up", addr)
	}
	return stop, func() int { return int(count.Load()) }
}

// ask connects from a namespace, and says who answered. An empty answer means the network gave none:
// a drop, a refusal or a reset. A probe that failed for any other reason, or never ran, fails the
// test, so a deny with no positive control can't pass on a broken probe.
func ask(t testing.TB, n *NS, proto, addr, src string, mark uint32) string {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperAsk$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_ASK=%s,%s,%s,%d", proto, addr, src, mark))
	out, runErr := cmd.CombinedOutput()
	got, err := askResult(out, runErr)
	if err != nil {
		t.Fatalf("ask %s %s from %q in %s: %v", proto, addr, src, n.Name, err)
	}
	return got
}

// pingFrom pings with a source, and says whether every reply came (ping exits 0 on any one).
func (n *NS) pingFrom(src, dst string) bool {
	args := []string{"-c", "2", "-i", "0.2", "-W", "1", "-q", "-I", src, dst}
	if strings.Contains(dst, ":") {
		args = append([]string{"-6"}, args...)
	}
	out, err := n.Try("ping", args...)
	return pingAll(out, err)
}

// wanLink is one cable from the box to something, numbered on both families.
type wanLink struct {
	dev, far   string
	addr4, gw4 string
	addr6, gw6 string
	NS         *NS
}

func (l *wanLink) addr(f family) string { return f.pick(l.addr4, l.addr6) }
func (l *wanLink) gw(f family) string   { return f.pick(l.gw4, l.gw6) }

// wan makes a namespace behind a cable from the box, with addresses at the far end, and a route
// back to anything behind the box, so it behaves as a real next hop. It's numbered from ranges
// that depend on n, and also holds a far address, which it answers for with its own token.
func wan(t testing.TB, b *Box, n int, role string) *wanLink {
	t.Helper()
	far := newNS(t, role)
	dev, peer := fmt.Sprintf("wan%d", n), fmt.Sprintf("up%d", n)
	veth(t, b.NS, dev, far, peer)
	l := &wanLink{dev: dev, far: peer, NS: far,
		addr4: fmt.Sprintf("198.51.100.%d", n*16+1), gw4: fmt.Sprintf("198.51.100.%d", n*16+2),
		addr6: fmt.Sprintf("2001:db8:%x::1", 0x100+n), gw6: fmt.Sprintf("2001:db8:%x::2", 0x100+n)}
	far.IP("addr", "add", l.gw4+"/28", "dev", peer)
	far.IP("-6", "addr", "add", l.gw6+"/64", "dev", peer, "nodad")
	far.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	far.IP("route", "add", "default", "via", l.addr4)
	far.IP("-6", "route", "add", "default", "via", l.addr6)
	far.IP("addr", "add", "203.0.113.9/32", "dev", "lo")
	far.IP("-6", "addr", "add", "2001:db8:ffff::9/128", "dev", "lo")
	return l
}

// farUp brings the far end's link back, with what the kernel took away when it went down: its
// default route on both families, and on IPv6 its address too.
func (l *wanLink) farUp(t testing.TB) {
	t.Helper()
	l.NS.IP("link", "set", l.far, "up")
	l.NS.IP("-6", "addr", "replace", l.gw6+"/64", "dev", l.far, "nodad")
	l.NS.IP("route", "replace", "default", "via", l.addr4)
	l.NS.IP("-6", "route", "replace", "default", "via", l.addr6)
}

// farIP is what each WAN answers for: one address on all of them, so which one answers says which
// way the packet went.
func farIP(f family) string { return f.pick("203.0.113.9", "2001:db8:ffff::9") }

func joinPort(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }

// addWAN adds the box's side of a cable to a candidate.
func addWAN(x *Tx, l *wanLink) {
	x.Add("/ip/address", obj{"address": l.addr4 + "/28", "interface": l.dev})
	x.Add("/ipv6/address", obj{"address": l.addr6 + "/64", "interface": l.dev, "no-dad": true})
}

// problemCodes lists a report's problem codes, for a check and for its message.
func (r *Report) problemCodes() []string {
	var out []string
	for _, p := range r.Problems {
		out = append(out, p.Code)
	}
	return out
}

func (r *Report) hasProblem(code, severity string) bool {
	for _, p := range r.Problems {
		if p.Code == code && (severity == "" || p.Severity == severity) {
			return true
		}
	}
	return false
}

// routingDrift is what a report says is wrong with routes and rules, leaving out what's waiting for
// an interface, as the rest of the report covers other subsystems.
func (r *Report) routingDrift() []string {
	var out []string
	for _, d := range r.Drift {
		if (d.Subsystem == "routes" || d.Subsystem == "rules" || d.Subsystem == "checks") && d.Got != "interface-missing" {
			out = append(out, d.Object+" "+d.Field+": "+d.Got)
		}
	}
	return out
}
