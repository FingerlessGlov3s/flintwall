//go:build linux

package nettest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// newFWBox is a box with its firewall on. Every other test's box runs with --no-firewall, which the
// test build of the daemon has and the shipped one doesn't (A-89), as they
// test interfaces and routing, and a firewall in the way would only hide what they read.
func newFWBox(t *testing.T, role string) *Box {
	t.Helper()
	b := newBox(t, role)
	b.Args = nil
	b.NS.Run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	return b
}

// fams is what every firewall test runs on: IPv4 and IPv6, as different kernel code runs (D-69).
var fams = []family{ipv4, ipv6}

// fwHost is a host in a namespace, on a cable to the box.
type fwHost struct {
	name         string
	ns           *NS
	boxDev, dev  string
	addr4, addr6 string
	gw4, gw6     string
}

func (h *fwHost) addr(f family) string { return f.pick(h.addr4, h.addr6) }
func (h *fwHost) gw(f family) string   { return f.pick(h.gw4, h.gw6) }

// addHost cables a new namespace to the box, with subnet n on each family.
func addHost(t testing.TB, b *Box, name string, n int) *fwHost {
	t.Helper()
	ns := newNS(t, name)
	boxDev := name
	veth(t, b.NS, boxDev, ns, "e0")
	h := &fwHost{name: name, ns: ns, boxDev: boxDev, dev: "e0",
		addr4: fmt.Sprintf("10.%d.0.2", n), gw4: fmt.Sprintf("10.%d.0.1", n),
		addr6: fmt.Sprintf("2001:db8:%x::2", 0x1000+n), gw6: fmt.Sprintf("2001:db8:%x::1", 0x1000+n)}
	ns.IP("addr", "add", h.addr4+"/24", "dev", "e0")
	ns.IP("-6", "addr", "add", h.addr6+"/64", "dev", "e0", "nodad")
	ns.IP("route", "add", "default", "via", h.gw4)
	ns.IP("-6", "route", "add", "default", "via", h.gw6)
	return h
}

// addrRows gives the box's side of a host's cable.
func (h *fwHost) addrRows(x *Tx) {
	x.Add("/ip/address", obj{"address": h.gw4 + "/24", "interface": h.boxDev})
	x.Add("/ipv6/address", obj{"address": h.gw6 + "/64", "interface": h.boxDev, "no-dad": true})
}

// nftList reads the table through nft itself, never through the product.
func nftList(t testing.TB, n *NS) string {
	t.Helper()
	out, err := n.Try("nft", "list", "table", "inet", "flintwall")
	if err != nil {
		t.Fatalf("nft list: %v\n%s", err, out)
	}
	return out
}

// nftCounter reads a named counter from the kernel.
func nftCounter(t testing.TB, n *NS, name string) int {
	t.Helper()
	out, err := n.Try("nft", "-j", "list", "counter", "inet", "flintwall", name)
	if err != nil {
		t.Fatalf("nft list counter %s: %v\n%s", name, err, out)
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets int `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, x := range doc.Nftables {
		if x.Counter != nil {
			return x.Counter.Packets
		}
	}
	t.Fatalf("no counter %s", name)
	return 0
}

// ctEntries reads conntrack through the conntrack tool, for one address.
func ctEntries(n *NS, f family, match string) []string {
	out, _ := n.Try("conntrack", "-L", "-f", f.pick("ipv4", "ipv6"))
	var hits []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, match) {
			hits = append(hits, l)
		}
	}
	return hits
}

// TestHelperServeMany answers on several ports at once. Each reply says which host answered.
//
//	FLINTWALL_SERVEMANY=word;tcp:[addr]:port;udp:addr:port...
func TestHelperServeMany(t *testing.T) {
	spec := os.Getenv("FLINTWALL_SERVEMANY")
	if spec == "" {
		t.Skip("a helper, run by the firewall tests")
	}
	parts := strings.Split(spec, ";")
	word := parts[0]
	for _, p := range parts[1:] {
		kind, addr, _ := strings.Cut(p, ":")
		switch kind {
		case "tcp":
			l, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatal(addr, err)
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
		case "udp":
			c, err := net.ListenPacket("udp", addr)
			if err != nil {
				t.Fatal(addr, err)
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
	}
	fmt.Println("READY")
	select {}
}

// serveMany starts one host's server, answering on each of these on both families.
func serveMany(t testing.TB, n *NS, word string, addrs []string, tcp, udp []int) {
	t.Helper()
	spec := word
	for _, a := range addrs {
		for _, p := range tcp {
			spec += ";tcp:" + joinPort(a, p)
		}
		for _, p := range udp {
			spec += ";udp:" + joinPort(a, p)
		}
	}
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperServeMany$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_SERVEMANY="+spec)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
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
		t.Fatalf("the helper server in %s didn't come up", n.Name)
	}
}

// capText is the same capture, with tcpdump's own reading of each packet, for checks that read a
// value such as an MSS.
func capText(t testing.TB, n *NS, dev, filter string) (stop func() string) {
	t.Helper()
	dir := t.TempDir()
	file := dir + "/c.pcap"
	args := []string{"netns", "exec", n.Name, "tcpdump", "--immediate-mode", "-U", "-nn", "-i", dev, "-w", file}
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
	stopped := false
	return func() string {
		if !stopped {
			stopped = true
			time.Sleep(200 * time.Millisecond)
			cmd.Process.Signal(os.Interrupt)
			cmd.Wait()
		}
		out, err := exec.Command("tcpdump", "-nn", "-v", "-r", file).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "reading from") {
			t.Fatalf("reading a capture: %v\n%s", err, out)
		}
		return string(out)
	}
}

var mssRE = regexp.MustCompile(`mss (\d+)`)

// mssOfFlag reads the MSS on the first packet with these TCP flags, from tcpdump's own line: it has
// to be that packet's line, as IPv6 prints one line per packet.
func mssOfFlag(text, flags string) int {
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "Flags ["+flags+"],") {
			if m := mssRE.FindStringSubmatch(l); m != nil {
				n, _ := strconv.Atoi(m[1])
				return n
			}
		}
	}
	return 0
}

// probe is one attempt at a connection, and who answered.
func probe(t testing.TB, n *NS, proto, addr string) string {
	t.Helper()
	return ask(t, n, proto, addr, "", 0)
}

// wantAnswer fails unless the right host answered.
func wantAnswer(t testing.TB, n *NS, proto, addr, word, what string) {
	t.Helper()
	if got := probe(t, n, proto, addr); got != word {
		t.Errorf("%s: %s to %s: answered by %q, wanted %q", what, proto, addr, got, word)
	}
}

// wantNoAnswer fails if anyone answered.
func wantNoAnswer(t testing.TB, n *NS, proto, addr, what string) {
	t.Helper()
	if got := probe(t, n, proto, addr); got != "" {
		t.Errorf("%s: %s to %s: answered by %q, and should have been denied", what, proto, addr, got)
	}
}

// logRecords reads the connection log, as the operator would.
func logRecords(b *Box, query string) []map[string]any {
	// A view over 1,000 rows answers its first 1,000 unless paged, so the pages are followed to the end.
	var out []map[string]any
	sep := "?"
	if query != "" {
		sep = "&"
	}
	after := ""
	for {
		doc := b.Get("/rest/firewall/connection-log" + query + sep + "limit=10000" + after)
		rows, _ := doc["rows"].([]any)
		for _, r := range rows {
			out = append(out, r.(map[string]any))
		}
		next, _ := doc["next"].(string)
		if more, _ := doc["more"].(bool); !more || next == "" {
			return out
		}
		after = "&after=" + url.QueryEscape(next)
	}
}

// recordFor waits for a record with these values to appear, or returns nil.
func recordFor(b *Box, wait time.Duration, match map[string]string) map[string]any {
	deadline := time.Now().Add(wait)
	for {
		for _, r := range logRecords(b, "") {
			ok := true
			for k, v := range match {
				if fmt.Sprint(r[k]) != v {
					ok = false
					break
				}
			}
			if ok {
				return r
			}
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// strv reads a record's field.
func strv(r map[string]any, k string) string {
	if r == nil || r[k] == nil {
		return ""
	}
	return fmt.Sprint(r[k])
}

// pick2 is pick, for numbers.
func (f family) pick2(v4, v6 int) int {
	if f.v == 4 {
		return v4
	}
	return v6
}

// Discard throws a candidate away.
func (x *Tx) Discard() {
	x.b.t.Helper()
	code, data := x.b.do("POST", "/rest/discard", x.id, nil)
	if code >= 300 {
		x.b.t.Fatalf("discarding: %d %s", code, data)
	}
}

// Move puts a row of an ordered list ahead of another.
func (x *Tx) Move(path, selector, before string) {
	x.b.t.Helper()
	code, data := x.b.do("POST", "/rest"+path+"/"+selector+"/move", x.id, obj{"before": before})
	if code >= 300 {
		x.b.t.Fatalf("moving %s %s: %d %s", path, selector, code, data)
	}
}

// AddBefore adds a row ahead of another.
func (x *Tx) AddBefore(path, before string, fields obj) string {
	x.b.t.Helper()
	code, data := x.b.do("POST", "/rest"+path+"?before="+before, x.id, fields)
	if code != 201 {
		x.b.t.Fatalf("adding to %s: %d %s", path, code, data)
	}
	var out struct {
		ID string `json:"id"`
	}
	json.Unmarshal(data, &out)
	return out.ID
}

// TestHelperBlast sends a steady stream until it's killed, so a capture can count what leaks.
//
//	FLINTWALL_BLAST=udp|tcp,[addr]:port,everyMs,count
func TestHelperBlast(t *testing.T) {
	spec := os.Getenv("FLINTWALL_BLAST")
	if spec == "" {
		t.Skip("a helper, run by the firewall tests")
	}
	parts := strings.Split(spec, ",")
	proto, addr := parts[0], parts[1]
	every, _ := strconv.Atoi(parts[2])
	count, _ := strconv.Atoi(parts[3])
	sent, got := 0, 0
	done := func() bool { return count > 0 && sent >= count }
	for !done() {
		sent++
		if proto == "tcp" {
			c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				got++
				c.Close()
			}
		} else {
			c, err := net.Dial("udp", addr)
			if err == nil {
				c.Write([]byte("x"))
				c.SetReadDeadline(time.Now().Add(time.Duration(every) * time.Millisecond))
				buf := make([]byte, 64)
				if _, err := c.Read(buf); err == nil {
					got++
				}
				c.Close()
			}
		}
		time.Sleep(time.Duration(every) * time.Millisecond)
	}
	fmt.Println("BLAST", sent, got)
}

// blast starts a steady stream in a namespace. stop kills it, and gives how many were answered.
func blast(t testing.TB, n *NS, proto, addr string, everyMs int) (stop func()) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperBlast$", "-test.v", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_BLAST=%s,%s,%d,0", proto, addr, everyMs))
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
	return stop
}

func envOrSkip(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skip("a helper, run by the firewall tests")
	}
	return v
}

// serveStreamHere keeps a stream going to whoever connects, until killed.
func serveStreamHere(addr string) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	fmt.Println("READY")
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			for {
				if _, err := c.Write([]byte("data\n")); err != nil && !isTimeout(err) {
					c.Close()
					return
				}
				c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// serveStream runs one in a namespace.
func serveStream(t testing.TB, n *NS, addr string) (stop func()) {
	t.Helper()
	return runHelper(t, n, "TestHelperStream", "FLINTWALL_STREAM="+addr, true)
}

func runHelper(t testing.TB, n *NS, test, env string, waitReady bool) (stop func()) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^"+test+"$", "-test.v", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), env)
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
				select {
				case ready <- true:
				default:
				}
			}
		}
	}()
	if waitReady {
		select {
		case <-ready:
		case <-time.After(15 * time.Second):
			t.Fatalf("helper %s didn't come up", test)
		}
	}
	return stop
}

// TestHelperWait connects, from an address, and reads until killed.
func TestHelperWait(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_WAIT")
	src, addr, _ := strings.Cut(spec, ",")
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		fmt.Println("ERROR", err)
		return
	}
	buf := make([]byte, 1024)
	for {
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// connectAndWait holds a connection open from a namespace.
func connectAndWait(t testing.TB, n *NS, src, addr string) (stop func()) {
	t.Helper()
	return runHelper(t, n, "TestHelperWait", "FLINTWALL_WAIT="+src+","+addr, false)
}

// TestHelperBulk sends a large amount to whoever connects.
func TestHelperBulk(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_BULK")
	addr, sizeS, _ := strings.Cut(spec, ",")
	size, _ := strconv.Atoi(sizeS)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("READY")
	buf := make([]byte, 65536)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			left := size
			for left > 0 {
				n, err := c.Write(buf[:min(len(buf), left)])
				if err != nil {
					return
				}
				left -= n
			}
		}()
	}
}

func serveBulk(t testing.TB, n *NS, addr string, size int) (stop func()) {
	t.Helper()
	return runHelper(t, n, "TestHelperBulk", fmt.Sprintf("FLINTWALL_BULK=%s,%d", addr, size), true)
}

// TestHelperFetch connects, reads everything, and says how much.
func TestHelperFetch(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_FETCH")
	src, addr, _ := strings.Cut(spec, ",")
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		fmt.Println("BYTES 0", err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 65536)
	var total int64
	for {
		n, err := c.Read(buf)
		total += int64(n)
		if err != nil {
			break
		}
	}
	fmt.Println("BYTES", total)
}

func fetchBulk(t testing.TB, n *NS, src, addr string) int64 {
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperFetch$", "-test.v", "-test.timeout=2m")
	cmd.Env = append(os.Environ(), "FLINTWALL_FETCH="+src+","+addr)
	out, _ := cmd.CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "BYTES "); ok {
			v, _ := strconv.ParseInt(strings.Fields(s)[0], 10, 64)
			return v
		}
	}
	return 0
}

func netDial(addr string) (net.Conn, error) { return net.Dial("udp", addr) }
