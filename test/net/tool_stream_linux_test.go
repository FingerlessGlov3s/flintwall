//go:build linux

package nettest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A-520: the tools run as from a shell. Their output arrives while they run, Ctrl-C through the
// CLI's relay stops them with what they had, a caller going ends them, and the bandwidth server's
// port is open only while it runs.

// liveRun is a streamed action: each line with the time it arrived.
type liveRun struct {
	mu     sync.Mutex
	lines  []timedLine
	result obj
	failed obj
	body   io.Closer
	done   chan struct{}
}

type timedLine struct {
	at   time.Time
	text string
}

// stream starts POST <path>?stream=1, reading its lines as they come.
func (b *Box) stream(path string, args obj) *liveRun {
	b.t.Helper()
	return b.streamWith(path, args, nil)
}

// streamWith is stream with more request headers, such as a run's name (A-4911).
func (b *Box) streamWith(path string, args obj, hdr map[string]string) *liveRun {
	b.t.Helper()
	data, _ := json.Marshal(args)
	req, err := http.NewRequest("POST", "http://box"+path+"?stream=1", bytes.NewReader(data))
	if err != nil {
		b.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	// No timeout on the whole: a stream lasts as long as the run. But the core answers only with the
	// run's first line, so a run that never prints is given up on here, rather than hanging the test.
	ctx, cancel := context.WithCancel(context.Background())
	b.t.Cleanup(cancel)
	timer := time.AfterFunc(20*time.Second, cancel)
	res, err := (&http.Client{Transport: b.client.Transport}).Do(req.WithContext(ctx))
	if !timer.Stop() {
		b.t.Fatalf("%s: nothing came back within 20s: a run that prints nothing", path)
	}
	if err != nil {
		b.t.Fatalf("%s: %v", path, err)
	}
	if res.StatusCode != 200 {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		b.t.Fatalf("%s: %d %s", path, res.StatusCode, body)
	}
	r := &liveRun{body: res.Body, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var l struct {
				Text   *string `json:"text"`
				Result obj     `json:"result"`
				Error  obj     `json:"error"`
			}
			if json.Unmarshal(sc.Bytes(), &l) != nil {
				continue
			}
			r.mu.Lock()
			switch {
			case l.Text != nil:
				r.lines = append(r.lines, timedLine{time.Now(), *l.Text})
			case l.Result != nil:
				r.result = l.Result
			case l.Error != nil:
				r.failed = l.Error
			}
			r.mu.Unlock()
		}
	}()
	return r
}

// tryStream starts a streamed run that should be refused, and gives the status and body. One that
// starts instead is ended at once, so a mistake fails here rather than running on.
func (b *Box) tryStream(path string, args obj) (int, string) {
	b.t.Helper()
	data, _ := json.Marshal(args)
	req, _ := http.NewRequest("POST", "http://box"+path+"?stream=1", bytes.NewReader(data))
	c := &http.Client{Transport: b.client.Transport, Timeout: 15 * time.Second}
	res, err := c.Do(req)
	if err != nil {
		b.t.Fatalf("%s: %v", path, err)
	}
	defer res.Body.Close()
	if res.StatusCode == 200 {
		return 200, "it started"
	}
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// wait waits for a line matching a pattern, and gives it with when it came.
func (r *liveRun) wait(t testing.TB, pattern string, d time.Duration) timedLine {
	t.Helper()
	rx := regexp.MustCompile(pattern)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, l := range r.lines {
			if rx.MatchString(l.text) {
				r.mu.Unlock()
				return l
			}
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("waited %s for %q, and the stream had:\n%s", d, pattern, r.text())
	return timedLine{}
}

func (r *liveRun) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var s []string
	for _, l := range r.lines {
		s = append(s, l.text)
	}
	return strings.Join(s, "\n")
}

// end waits for the run's result, and gives it with when it came.
func (r *liveRun) end(t testing.TB, d time.Duration) (obj, time.Time) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(d):
		t.Fatalf("no end within %s:\n%s", d, r.text())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.result == nil {
		t.Fatalf("the stream ended with no result: %v\n%s", r.failed, strings.Join(func() []string {
			var s []string
			for _, l := range r.lines {
				s = append(s, l.text)
			}
			return s
		}(), "\n"))
	}
	return r.result, time.Now()
}

// procs lists the programs running in a namespace whose command line has all of the words.
func procs(n *NS, words ...string) []string {
	out, _ := try("ip", "netns", "pids", n.Name)
	var hits []string
	for _, p := range strings.Fields(out) {
		cmd, err := os.ReadFile("/proc/" + p + "/cmdline")
		if err != nil {
			continue
		}
		line := strings.ReplaceAll(string(cmd), "\x00", " ")
		all := true
		for _, w := range words {
			all = all && strings.Contains(line, w)
		}
		if all {
			hits = append(hits, line)
		}
	}
	return hits
}

// ptyProc is a program on a pseudo-terminal, driven by keys, as a person at the CLI would.
type ptyProc struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	buf    bytes.Buffer
	done   chan struct{}
}

// cliOnPTY runs flint, the CLI, in the box's namespace on a terminal, as root on the box's socket.
func (b *Box) cliOnPTY(t *testing.T) *ptyProc {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 200})
	cmd := exec.Command("ip", "netns", "exec", b.NS.Name, filepath.Join(b.bin, "flint"), "--socket", b.socket)
	// No colour, so the prompt is plain text, and no home, so no history file.
	cmd.Env = []string{"TERM=dumb", "NO_COLOR=1", "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	p := &ptyProc{t: t, master: master, cmd: cmd, done: make(chan struct{})}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			p.mu.Lock()
			p.buf.Write(buf[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() { cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		master.Close()
	})
	p.expect(`\] > `, 20*time.Second)
	return p
}

func (p *ptyProc) send(s string) { p.master.Write([]byte(s)) }

func (p *ptyProc) mark() {
	p.mu.Lock()
	p.buf.Reset()
	p.mu.Unlock()
}

func (p *ptyProc) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.String()
}

// expect waits for a pattern in what's been printed since the mark.
func (p *ptyProc) expect(pattern string, d time.Duration) string {
	p.t.Helper()
	rx := regexp.MustCompile(pattern)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if s := p.text(); rx.MatchString(s) {
			return s
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatalf("waited %s for %q, and the terminal showed:\n%s", d, pattern, p.text())
	return ""
}

// T-TOOL-3, ping, traceroute and the bandwidth test watched over REST, on both families: their lines
// arrive spread over the run, not together at its end, and a caller going ends the run, its program
// with it. The control for each end is the same run going on while the caller stays.
func TestToolStreams(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			// ping count=0, at an interval no other test uses, so its process can be found.
			run := l.b.stream("/rest/tool/ping/action/run", obj{"address": f.host, "count": 0, "interval": "237ms"})
			first := run.wait(t, `bytes from `+regexp.QuoteMeta(f.host), 5*time.Second)
			third := run.wait(t, `icmp_seq=3 `, 5*time.Second)
			if gap := third.at.Sub(first.at); gap < 300*time.Millisecond {
				t.Errorf("the first and third replies arrived %s apart: they should come as ping prints them, 237ms apart", gap)
			}
			if st := l.b.Status("/tool/ping", ""); runningOf(t, st) != 1 || len(procs(l.b.NS, "ping", "-i 0.237", f.host)) != 1 {
				t.Fatalf("one ping should be running, with the caller still there: %v %v", st, procs(l.b.NS, "ping", "-i 0.237"))
			}
			run.body.Close()
			eventually(t, 5*time.Second, "ping ends when its caller goes", func() bool {
				return runningOf(t, l.b.Status("/tool/ping", "")) == 0 && len(procs(l.b.NS, "ping", "-i 0.237")) == 0
			})

			// traceroute: each hop as it's found, then the result.
			run = l.b.stream("/rest/tool/traceroute/action/run", obj{"address": f.host, "queries": 2, "timeout": "2s"})
			hop := run.wait(t, `^ 1  .*`+regexp.QuoteMeta(f.router), 5*time.Second)
			run.wait(t, `^ 2  .*`+regexp.QuoteMeta(f.host), 5*time.Second)
			res, _ := run.end(t, 10*time.Second)
			if res["reached"] != true || !strings.Contains(hop.text, " ms") {
				t.Errorf("traceroute: %q %v", hop.text, res)
			}
			// repeat until stopped: a table each round, until the caller goes.
			run = l.b.stream("/rest/tool/traceroute/action/run", obj{"address": f.host, "repeat": true, "count": 0, "interval": "200ms", "timeout": "500ms", "max-hops": 3})
			run.wait(t, `^round 3$`, 10*time.Second)
			run.wait(t, `^ 2  `+regexp.QuoteMeta(f.host)+` .*loss +0\.0%`, 2*time.Second)
			if st := l.b.Status("/tool/traceroute", ""); runningOf(t, st) != 1 {
				t.Fatalf("the repeating traceroute should be running: %v", st)
			}
			run.body.Close()
			eventually(t, 5*time.Second, "traceroute's repeat ends when its caller goes", func() bool {
				return runningOf(t, l.b.Status("/tool/traceroute", "")) == 0
			})

			// The bandwidth test: each second as it ends, the first well before the result.
			srv := exec.Command("ip", "netns", "exec", l.host.Name, "iperf3", "-s", "-1", "-p", "5302")
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { srv.Process.Kill(); srv.Wait() }()
			time.Sleep(500 * time.Millisecond)
			run = l.b.stream("/rest/tool/bandwidth-test/action/run", obj{"address": f.host, "port": 5302, "duration": "3s"})
			sec := run.wait(t, `^ +0\.00-1\.0\d +sec .*bits/sec`, 10*time.Second)
			res, at := run.end(t, 15*time.Second)
			if at.Sub(sec.at) < 1500*time.Millisecond || res["status"] != "done" || num(res["tx-total-average"]) < 1_000_000 {
				t.Errorf("the first second came %s before the end of a 3s test: %v", at.Sub(sec.at), res)
			}
			if !strings.Contains(run.text(), "sender") || !strings.Contains(run.text(), "receiver") {
				t.Errorf("the totals should be shown as iperf3 shows them:\n%s", run.text())
			}
		})
	}
}

// T-TOOL-3, the CLI: ping count=0 and traceroute's repeat print as they go on the terminal, and
// Ctrl-C, through the CLI's relay, stops them: ping prints its own summary, as in a shell, and the
// prompt comes back with nothing left running. The control is the run going on before Ctrl-C.
func TestToolCtrlCThroughTheCLI(t *testing.T) {
	l := newToolLab(t)
	p := l.b.cliOnPTY(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t, p.t = t, t, t
			p.mark()
			p.send("/tool/ping run address=" + f.host + " count=0 interval=237ms\r")
			p.expect(`icmp_seq=3 `, 10*time.Second)
			time.Sleep(500 * time.Millisecond)
			if strings.Contains(p.text(), "packets transmitted") || len(procs(l.b.NS, "ping", "-i 0.237", f.host)) != 1 {
				t.Fatalf("ping should still be going, with no summary:\n%s", p.text())
			}
			p.send("\x03")
			out := p.expect(`(?s)packets transmitted.*\] > `, 10*time.Second)
			if !strings.Contains(out, "^C") || !regexp.MustCompile(`rtt min/avg/max`).MatchString(out) {
				t.Errorf("Ctrl-C should show ^C and ping's own summary:\n%s", out)
			}
			eventually(t, 5*time.Second, "no ping left after Ctrl-C", func() bool {
				return len(procs(l.b.NS, "ping", "-i 0.237")) == 0 && runningOf(t, l.b.Status("/tool/ping", "")) == 0
			})
			if st := l.b.Status("/tool/ping", ""); st["stopped"] != true || num(st["received"]) < 3 {
				t.Errorf("the run's status is the stopped run's: %v", st)
			}

			p.mark()
			p.send("/tool/traceroute run address=" + f.host + " repeat=yes count=0 interval=200ms timeout=500ms max-hops=3\r")
			p.expect(`round 2`, 10*time.Second)
			if runningOf(t, l.b.Status("/tool/traceroute", "")) != 1 {
				t.Fatal("the repeating traceroute should be running")
			}
			p.send("\x03")
			p.expect(`\^C(?s).*\] > `, 10*time.Second)
			eventually(t, 5*time.Second, "traceroute ends at Ctrl-C", func() bool {
				return runningOf(t, l.b.Status("/tool/traceroute", "")) == 0
			})
		})
	}
}

// serverLab is a box with its firewall on, a LAN host and a WAN host, each in a zone of its own,
// with nothing letting either reach the box.
func serverLab(t *testing.T, args ...string) (*Box, *fwHost, *fwHost) {
	b := newFWBox(t, "fw")
	// iperf3 runs as an account of its own that isn't root, the image's flintiperf by number (the lab
	// has none by name), beside the image's capture user, whose output the firewall drops. A later flag wins.
	b.Args = append(b.Args, "--capture-user", fmt.Sprintf("%d:%d", capUID, capUID), "--bandwidth-user", fmt.Sprintf("%d:%d", bwUID, bwUID))
	b.Args = append(b.Args, args...)
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.apply()
	return b, lan, wan
}

// reaches runs a one-second iperf3 test from a host to the box, on TCP or UDP.
func reaches(h *fwHost, f family, port int, udp bool) bool {
	args := []string{"-c", h.gw(f), "-p", fmt.Sprint(port), "-t", "1", "--connect-timeout", "2000"}
	if udp {
		args = append(args, "-u", "-b", "1M")
	}
	_, err := h.ns.Try("iperf3", args...)
	return err == nil
}

// ownListener is an iperf3 server the test starts on the box itself, with no tool: with the
// firewall's port closed, a host can't reach it, and the box's own loopback can, which shows it's
// listening.
func ownListener(t *testing.T, b *Box, port int) func() {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", b.NS.Name, "iperf3", "-s", "-p", fmt.Sprint(port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	return func() { cmd.Process.Kill(); cmd.Wait() }
}

func toolChain(t *testing.T, b *Box) string {
	t.Helper()
	out, err := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "tool")
	if err != nil {
		t.Fatalf("the tool chain should always be there: %v %s", err, out)
	}
	return out
}

// closedNow checks the port is shut to both hosts on both families, with something listening on it,
// which the box's own loopback reaches.
func closedNow(t *testing.T, b *Box, lan, wan *fwHost, port int, when string) {
	t.Helper()
	stop := ownListener(t, b, port)
	defer stop()
	if _, err := b.NS.Try("iperf3", "-c", "127.0.0.1", "-p", fmt.Sprint(port), "-t", "1"); err != nil {
		t.Fatalf("%s: the test's own listener should answer on loopback: %v", when, err)
	}
	for _, f := range fams {
		for _, h := range []*fwHost{lan, wan} {
			if reaches(h, f, port, false) {
				t.Errorf("%s: %s reached port %d on %s", when, h.name, port, f.name)
			}
		}
	}
	if strings.Contains(toolChain(t, b), "dport") {
		t.Errorf("%s: the tool chain has a rule:\n%s", when, toolChain(t, b))
	}
}

// T-TOOL-2, /tool/bandwidth-server (A-520), on both families: the port is closed before, open while
// it runs only to its source and only on the source's family, still open across a commit, and
// closed after, with iperf3 gone. Its output arrives while it runs: a client's connection is shown
// before the server stops. Each closed check has a listener of the test's own on the port, reached
// on loopback, so a closed port is the firewall's doing and not an empty port.
func TestToolBandwidthServer(t *testing.T) {
	b, lan, wan := serverLab(t)
	// A flowtable, so a commit can move it, which reloads every chain around it.
	x := b.Begin()
	x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "offload": true})
	x.apply()
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			port := f.pick2(5211, 5212)
			other := f.pick("ipv6", "ipv4")
			closedNow(t, b, lan, wan, port, "before")
			run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "source": lan.addr(f)})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to %s`, port, regexp.QuoteMeta(lan.addr(f))), 10*time.Second)
			chain := toolChain(t, b)
			if !strings.Contains(chain, fmt.Sprintf("dport %d", port)) || !strings.Contains(chain, f.pick("ip saddr ", "ip6 saddr ")+lan.addr(f)) || !strings.Contains(chain, "tool:bandwidth-server") {
				t.Errorf("the chain should hold the one accept, from the source:\n%s", chain)
			}
			if st := b.Status("/tool/bandwidth-server", ""); st["status"] != "running" || runningOf(t, st) != 1 || num(st["port"]) != port {
				t.Errorf("status while it runs: %v", st)
			}
			if !reaches(lan, f, port, false) || !reaches(lan, f, port, true) {
				t.Fatalf("the source should reach the server over TCP and UDP on %s:\n%s", f.name, run.text())
			}
			seen := run.wait(t, `Accepted connection from .*`+regexp.QuoteMeta(lan.addr(f)), 5*time.Second)
			if reaches(wan, f, port, false) {
				t.Errorf("a host that isn't the source reached the server")
			}
			fo := ipv4
			if f.v == 4 {
				fo = ipv6
			}
			if reaches(lan, fo, port, false) {
				t.Errorf("the source's %s address reached the server, which is open to its %s address only", other, f.name)
			}
			// A commit while it runs leaves the port open: one that changes input, and one that moves the
			// flowtable, which empties and reloads every chain in one transaction.
			x := b.Begin()
			x.Add("/firewall/zone", obj{"name": "DMZ" + f.pick("4", "6")})
			x.apply()
			if !strings.Contains(toolChain(t, b), fmt.Sprintf("dport %d", port)) || !reaches(lan, f, port, false) {
				t.Errorf("a commit closed the running server's port:\n%s", toolChain(t, b))
			}
			prio := f.pick2(-5, -9)
			x = b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload-priority": prio})
			if r := x.commitAcked(); r.Status != "applied" {
				t.Fatalf("flow-offload-priority: %s", r)
			}
			if text, _ := b.NS.Try("nft", "list", "flowtable", "inet", "flintwall", "ft"); !strings.Contains(text, fmt.Sprintf("priority filter - %d", -prio)) {
				t.Fatalf("the flowtable didn't move, so this says nothing: %s", text)
			}
			if !strings.Contains(toolChain(t, b), fmt.Sprintf("dport %d", port)) || !reaches(lan, f, port, false) {
				t.Errorf("moving the flowtable closed the running server's port:\n%s", toolChain(t, b))
			}
			// The connection was shown with the server still running, as the stream is still open: a
			// server whose output only came at its end would have failed the wait above.
			if runningOf(t, b.Status("/tool/bandwidth-server", "")) != 1 || seen.text == "" {
				t.Errorf("the server should still be running")
			}
			// The caller goes: the server stops, its port closes and iperf3 is gone.
			run.body.Close()
			eventually(t, 5*time.Second, "the server stops when its caller goes", func() bool {
				return runningOf(t, b.Status("/tool/bandwidth-server", "")) == 0 && len(procs(b.NS, "iperf3", "-s", fmt.Sprint(port))) == 0
			})
			if st := b.Status("/tool/bandwidth-server", ""); st["status"] != "stopped" {
				t.Errorf("status after: %v", st)
			}
			closedNow(t, b, lan, wan, port, "after")

			// With nothing named it is open to anyone arriving on the zones that are not WAN zones (A-2062),
			// on both families: the LAN host reaches it and the WAN host does not. Stop ends it too.
			run = b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to anyone, arriving on the zones that are not WAN zones \(LAN: lan0\), and not on the WAN`, port), 10*time.Second)
			for _, ff := range fams {
				if !reaches(lan, ff, port, false) || !reaches(lan, ff, port, true) {
					t.Errorf("with nothing named, the LAN host should reach it on %s", ff.name)
				}
				if reaches(wan, ff, port, false) || reaches(wan, ff, port, true) {
					t.Errorf("with nothing named, the WAN host reached it on %s", ff.name)
				}
			}
			if got := b.Action("/rest/tool/bandwidth-server/action/stop", obj{}); num(got["stopped"]) != 1 {
				t.Errorf("stop: %v", got)
			}
			res, _ := run.end(t, 10*time.Second)
			if res["stopped"] != true {
				t.Errorf("%v", res)
			}
			closedNow(t, b, lan, wan, port, "after stop")
		})
	}
}

// T-TOOL-2, the bandwidth server's zone, in-interface and max-run (TOOL-1, A-520), on both families:
// with a zone the accept is limited to that zone's interface and the other zone's host is shut out,
// and the same with the zones the other way round, so a host is reached when it is in the zone (the
// positive control) and not when it is outside. TCP and UDP both. in-interface does the same for one
// interface. The notice says where and for how long, and with max-run=none and nothing limiting it, that
// the WAN is open with no end time.
func TestToolBandwidthServerZoneAndMaxRun(t *testing.T) {
	b, lan, wan := serverLab(t)
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			port := f.pick2(5231, 5232)
			t.Cleanup(func() { b.Action("/rest/tool/bandwidth-server/action/stop", obj{}) }) // a failure must not leave the server for the next family
			for _, tc := range []struct {
				arg       string
				val       string
				in, out   *fwHost
				inIface   string
				noticeFor string
			}{
				{"zone", "LAN", lan, wan, "lan0", `arriving on zone LAN \(lan0\)`},
				{"zone", "WAN", wan, lan, "wan0", `arriving on zone WAN \(wan0\)`},
				{"in-interface", "lan0", lan, wan, "lan0", `arriving on interface lan0`},
			} {
				run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, tc.arg: tc.val})
				run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to anyone, %s, in the firewall's tool chain, until this stops, at most 1h\.`, port, tc.noticeFor), 10*time.Second)
				chain := toolChain(t, b)
				if !regexp.MustCompile(`iifname (\{ )?"`+tc.inIface+`"( \})?`).MatchString(chain) || !strings.Contains(chain, fmt.Sprintf("dport %d", port)) {
					t.Errorf("%s=%s: the accept should name the interface:\n%s", tc.arg, tc.val, chain)
				}
				// Both protocols from the host inside, the control; neither from the host outside.
				for _, udp := range []bool{false, true} {
					if !reaches(tc.in, f, port, udp) {
						t.Errorf("%s=%s: %s (udp=%v) should reach the server on %s:\n%s", tc.arg, tc.val, tc.in.name, udp, f.name, run.text())
					}
					if reaches(tc.out, f, port, udp) {
						t.Errorf("%s=%s: %s (udp=%v) reached a server that is open to %s only, on %s", tc.arg, tc.val, tc.out.name, udp, tc.in.name, f.name)
					}
				}
				if st := b.Status("/tool/bandwidth-server", ""); st["max-run"] != "1h" {
					t.Errorf("status max-run: %v", st["max-run"])
				}
				b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
				run.end(t, 10*time.Second)
				closedNow(t, b, lan, wan, port, tc.arg+"="+tc.val+" after stop")
			}

			// A zone and a source together: the source inside the zone is reached, the same host's other
			// family is not, and the other zone's host is not.
			run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "zone": "LAN", "source": lan.addr(f)})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to %s(/\d+)?, arriving on zone LAN`, port, regexp.QuoteMeta(lan.addr(f))), 10*time.Second)
			if !reaches(lan, f, port, false) || reaches(wan, f, port, false) {
				t.Errorf("zone and source: the source in the zone should be reached and the other zone's host not")
			}
			b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
			run.end(t, 10*time.Second)

			// max-run=none with nothing limiting it: the zones that are not WAN zones, with no end time, and
			// not the WAN. A source alone leaves every interface open to that source, so the WAN host that is
			// the source reaches it (the control that the default is what shut it).
			run = b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "max-run": "unlimited"})
			run.wait(t, `not WAN zones \(LAN: lan0\), and not on the WAN, in the firewall's tool chain, with no end time`, 10*time.Second)
			if !reaches(lan, f, port, false) || reaches(wan, f, port, false) {
				t.Errorf("max-run=none and no limit: the LAN host should reach it and the WAN host not, on %s", f.name)
			}
			b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
			run.end(t, 10*time.Second)
			run = b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "source": wan.addr(f)})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to %s(/\d+)?, on every interface`, port, regexp.QuoteMeta(wan.addr(f))), 10*time.Second)
			if !reaches(wan, f, port, false) {
				t.Errorf("source only: the WAN host that is the source should reach it on %s", f.name)
			}
			b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
			run.end(t, 10*time.Second)
			closedNow(t, b, lan, wan, port, "max-run=none after stop")

			// Refusals leave the chain empty.
			for name, args := range map[string]obj{"unknown zone": {"zone": "NOPE"}, "both": {"zone": "LAN", "in-interface": "lan0"}, "bad max-run": {"max-run": "soon"}} {
				args["port"] = port
				code, data := b.tryStream("/rest/tool/bandwidth-server/action/run", args)
				if code == 200 || strings.Contains(toolChain(t, b), "dport") {
					t.Errorf("%s: %d %s\n%s", name, code, data, toolChain(t, b))
				}
			}
		})
	}
}

// The refusals, and a crash: one server at a time, a port something else holds on UDP, and a rule a
// crash of the core leaves in the chain removed when it comes back, with the rule there before it
// does as the control.
func TestToolBandwidthServerRefusalsAndCrash(t *testing.T) {
	b, lan, _ := serverLab(t)
	run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": 5213})
	run.wait(t, `^Port 5213`, 10*time.Second)
	code, data := b.tryStream("/rest/tool/bandwidth-server/action/run", obj{"port": 5214})
	if code == 200 || !strings.Contains(data, "one at a time") || strings.Contains(toolChain(t, b), "dport 5214") {
		t.Errorf("a second server: %d %s", code, data)
	}
	run.body.Close()
	eventually(t, 5*time.Second, "the first server stops", func() bool {
		return runningOf(t, b.Status("/tool/bandwidth-server", "")) == 0
	})
	// What the wait says is also in the kernel: the first server's port is closed and its rule gone.
	if strings.Contains(toolChain(t, b), "dport 5213") {
		t.Errorf("the first server is counted as stopped and its rule is still there:\n%s", toolChain(t, b))
	}
	// Something else on UDP 5215, or on TCP 5217, the test's own servers: refused, and nothing
	// opened. The control is 5213 a moment ago, with nothing on it, which opened.
	serveMany(t, b.NS, "holder", []string{"::"}, []int{5217}, []int{5215})
	for port, want := range map[int]string{5215: "in use on UDP", 5217: "in use on TCP"} {
		code, data = b.tryStream("/rest/tool/bandwidth-server/action/run", obj{"port": port})
		if code == 200 || !strings.Contains(data, want) || strings.Contains(toolChain(t, b), "dport") {
			t.Errorf("port %d held by another program: %d %s\n%s", port, code, data, toolChain(t, b))
		}
	}
	// A crash with the port open: the rule stays in the kernel until the core is back.
	run = b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": 5216})
	run.wait(t, `^Port 5216`, 10*time.Second)
	b.Kill()
	if !strings.Contains(toolChain(t, b), "dport 5216") {
		t.Fatalf("the control: the rule should still be in the kernel with the core down:\n%s", toolChain(t, b))
	}
	b.Start()
	eventually(t, 15*time.Second, "the left rule is removed when the core is back", func() bool {
		return !strings.Contains(toolChain(t, b), "dport")
	})
	if !strings.Contains(b.Log(), "has been removed") {
		t.Errorf("removing it should be logged:\n%s", b.Log())
	}
	stop := ownListener(t, b, 5216)
	defer stop()
	if reaches(lan, ipv4, 5216, false) {
		t.Error("the port left open by the crash is still open")
	}
}

// The CLI: /tool/bandwidth-server prints iperf3's output on the terminal as it comes, a client's
// connection among it, and Ctrl-C stops it, closing the port, with the prompt back. Both families.
func TestToolBandwidthServerCtrlCThroughTheCLI(t *testing.T) {
	b, lan, wan := serverLab(t)
	p := b.cliOnPTY(t)
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t, p.t = t, t, t
			port := f.pick2(5221, 5222)
			p.mark()
			p.send(fmt.Sprintf("/tool/bandwidth-server run port=%d source=%s\r", port, lan.addr(f)))
			p.expect(fmt.Sprintf(`Port %d, TCP and UDP, is open`, port), 10*time.Second)
			p.expect(`Server listening on `+fmt.Sprint(port), 5*time.Second)
			if !reaches(lan, f, port, false) {
				t.Fatalf("the source should reach it:\n%s", p.text())
			}
			p.expect(`Accepted connection from .*`+regexp.QuoteMeta(lan.addr(f)), 5*time.Second)
			if reaches(wan, f, port, false) {
				t.Error("a host that isn't the source reached it")
			}
			p.send("\x03")
			p.expect(`\^C(?s).*\] > `, 10*time.Second)
			eventually(t, 5*time.Second, "Ctrl-C stops the server and closes its port", func() bool {
				return len(procs(b.NS, "iperf3", "-s", fmt.Sprint(port))) == 0 && !strings.Contains(toolChain(t, b), "dport")
			})
			closedNow(t, b, lan, wan, port, "after Ctrl-C")
		})
	}
}

// runningOf is how many runs of a tool the status says are going. A status with no running is a failure
// of the test that read it, not a count of none: a wait for none that is met because the field is missing
// would pass while the server it waits for still runs.
func runningOf(t testing.TB, st obj) int {
	t.Helper()
	v, ok := st["running"]
	if !ok {
		t.Fatalf("the tool status has no running count: %v", st)
	}
	switch v.(type) {
	case float64, int:
		return num(v)
	}
	t.Fatalf("running is %v (%T), not a count", v, v)
	return 0
}
