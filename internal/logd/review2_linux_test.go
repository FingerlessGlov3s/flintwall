//go:build linux

package logd

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Findings in flintwall-logd that were found by reading,
// each run against the binary with its control.
// They fail until their finding is fixed, and then they are its regression tests.

func longEntries(from, n int) []Entry {
	var out []Entry
	pad := strings.Repeat("x", 300)
	for i := from; i < from+n; i++ {
		out = append(out, Entry{Topic: "system", Severity: Info, Program: "test", Message: fmt.Sprintf("message %d %s", i, pad)})
	}
	return out
}

var messageNo = regexp.MustCompile(`message (\d+) `)

// distinct is how many different numbered messages arrived, whatever came twice.
func distinct(msgs []string) int {
	seen := map[string]bool{}
	for _, m := range msgs {
		if s := messageNo.FindStringSubmatch(m); s != nil {
			seen[s[1]] = true
		}
	}
	return len(seen)
}

// until polls ok for up to d, and says whether it came true: unlike waitFor it doesn't end the test.
func until(d time.Duration, ok func() bool) bool {
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

func (p *proc) tryAction(name string) map[string]any {
	st, err := NewClient(p.sock).Status(context.Background())
	if err != nil {
		return map[string]any{"status-error": err.Error()}
	}
	return st.Actions[name]
}

// L-1: what waits for a collector while it's away arrives when it's back, over TLS as over TCP. The
// controls: the same backlog over plain TCP, and over TLS a backlog well under 64 KiB.
func TestReview2BacklogOverTLS(t *testing.T) {
	caPEM, cert := testCA(t, "collector.example.net")
	for _, tc := range []struct {
		name string
		tls  bool
		n    int
	}{
		{"tcp-1000-waiting-control", false, 1000},
		{"tls-20-waiting-control", true, 20},
		{"tls-1000-waiting", true, 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &collector{t: t, network: "tcp4"}
			a := Action{QueueSize: 5000}
			if tc.tls {
				c.tlsConf = &tls.Config{Certificates: []tls.Certificate{cert}}
				a.Protocol, a.CAPEM, a.TLSServerName, a.CheckCertificate = "tls", caPEM, "collector.example.net", true
			}
			c.start()
			t.Cleanup(c.stop)
			p := newProc(t)
			p.start()
			p.setConfig(remoteConfig(c, a))
			cl := p.client()
			if err := cl.Submit(context.Background(), longEntries(0, 1), false); err != nil {
				t.Fatal(err)
			}
			if got := c.wait(1, hasText("message 0 "), 5*time.Second); len(got) != 1 {
				t.Fatalf("the first message didn't arrive: %v", p.tryAction("collector"))
			}
			c.stop()
			time.Sleep(300 * time.Millisecond)
			if err := cl.Submit(context.Background(), longEntries(1, tc.n), false); err != nil {
				t.Fatal(err)
			}
			until(5*time.Second, func() bool { q, _ := p.tryAction("collector")["queued"].(float64); return int(q) >= tc.n })
			t.Logf("while the collector is away: %v", p.tryAction("collector"))
			c.start()
			// A reconnect can wait 30 s: the outage's submits each end a backoff early (L-7), so it grows to its most
			until(45*time.Second, func() bool { return distinct(c.got()) >= tc.n+1 })
			st := p.tryAction("collector")
			got := distinct(c.got())
			t.Logf("RESULT %s: %d of %d arrived; messages-sent=%v send-errors=%v queued=%v last-error=%q",
				tc.name, got, tc.n+1, st["messages-sent"], st["send-errors"], st["queued"], st["last-error"])
			if got < tc.n+1 {
				t.Errorf("%d of %d arrived after the outage", got, tc.n+1)
			}
		})
	}
}

func fdCount(pid int) int {
	es, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	return len(es)
}

func openFilesLimit(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Max open files") {
			return strings.Join(strings.Fields(l), " ")
		}
	}
	return ""
}

// L-2: file descriptors sent with a datagram to /dev/log don't stay open in logd. The control: the
// same datagrams with none, which leave its count as it was.
func TestReview2DescriptorsSentToDevLog(t *testing.T) {
	for _, with := range []bool{false, true} {
		t.Run(fmt.Sprintf("descriptors=%v", with), func(t *testing.T) {
			p := newProc(t)
			p.start()
			p.setConfig(memoryConfig(-1))
			pid := p.cmd.Process.Pid
			null, err := os.Open("/dev/null")
			if err != nil {
				t.Fatal(err)
			}
			defer null.Close()
			s, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Close(s)
			to := &syscall.SockaddrUnix{Name: p.devlog}
			var oob []byte
			if with {
				fd := int(null.Fd())
				oob = syscall.UnixRights(fd, fd, fd, fd)
			}
			time.Sleep(300 * time.Millisecond)
			before := fdCount(pid)
			const n = 300
			sent := 0
			var firstErr error
			for i := 0; i < n; i++ {
				if err := syscall.Sendmsg(s, []byte(fmt.Sprintf("<14>review2: datagram %d", i)), oob, to, 0); err == nil {
					sent++
				} else if firstErr == nil {
					firstErr = err
				}
				time.Sleep(2 * time.Millisecond)
			}
			if sent < n {
				t.Errorf("%d of %d datagrams sent, the first error: %v", sent, n, firstErr)
			}
			time.Sleep(time.Second)
			after := fdCount(pid)
			_, serr := NewClient(p.sock).Status(context.Background())
			took := -1
			if serr == nil {
				took = len(p.read(Filter{Text: "review2: datagram"}))
			}
			t.Logf("RESULT descriptors=%v: %d of %d datagrams sent, %d read back from logd; logd's open descriptors %d before, %d after; %s; a status request after: error=%v",
				with, sent, n, took, before, after, openFilesLimit(pid), serr)
			if after > before+2 {
				t.Errorf("logd holds %d more descriptors than before", after-before)
			}
			if serr != nil {
				t.Errorf("logd doesn't answer after: %v", serr)
			}
		})
	}
}

// cpuTicks is a process's user and system time so far, in clock ticks (100 a second).
func cpuTicks(pid int) int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 {
		return -1
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 13 {
		return -1
	}
	u, _ := strconv.Atoi(f[11])
	k, _ := strconv.Atoi(f[12])
	return u + k
}

var droppedNo = regexp.MustCompile(`dropped=(\d+)`)

// L-5: a spool on a disk that fills loses nothing without saying so, and logd doesn't spin. Every
// record submitted either arrives or is in a notice's count, and with nothing to send logd is idle.
// The control: the same on a disk with room, where all of them arrive.
func TestReview2SpoolOnAFullDisk(t *testing.T) {
	needRoot(t)
	for _, size := range []string{"64m", "1m"} {
		t.Run("disk="+size, func(t *testing.T) {
			c := newCollector(t, "tcp4", false)
			p := newProc(t)
			if err := os.MkdirAll(p.logs, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mount("tmpfs", p.logs, "tmpfs", 0, "size="+size); err != nil {
				t.Fatalf("mounting a tmpfs: %v", err)
			}
			t.Cleanup(func() {
				p.stop()
				if err := syscall.Unmount(p.logs, 2); err != nil { // MNT_DETACH
					t.Errorf("unmounting %s: %v", p.logs, err)
				}
			})
			p.start()
			cfg := remoteConfig(c, Action{QueueToDisk: true, QueueDiskMax: 32 << 20})
			cfg.Actions, cfg.Rules = cfg.Actions[:1], cfg.Rules[:1] // the collector only: nothing else writes to the disk
			p.setConfig(cfg)
			pid := p.cmd.Process.Pid
			cl := p.client()
			if err := cl.Submit(context.Background(), longEntries(0, 1), false); err != nil {
				t.Fatal(err)
			}
			if got := c.wait(1, hasText("message 0 "), 5*time.Second); len(got) != 1 {
				t.Fatalf("the first message didn't arrive: %v", p.tryAction("collector"))
			}
			c.stop()
			time.Sleep(300 * time.Millisecond)
			const n = 6000
			submitErrs := 0
			for i := 1; i <= n; i += 500 {
				if err := cl.Submit(context.Background(), longEntries(i, 500), false); err != nil {
					submitErrs++
					t.Logf("submit from %d: %v", i, err)
				}
			}
			time.Sleep(time.Second)
			var fs syscall.Statfs_t
			syscall.Statfs(p.logs, &fs)
			t.Logf("with the collector away: %v; disk %d KiB free of %d KiB; submit errors %d",
				p.tryAction("collector"), fs.Bavail*uint64(fs.Bsize)>>10, fs.Blocks*uint64(fs.Bsize)>>10, submitErrs)
			t0 := cpuTicks(pid)
			time.Sleep(2 * time.Second)
			away := cpuTicks(pid) - t0
			c.start()
			// Until all have arrived, or arrivals stop for 40 seconds (a reconnect can wait 30), or 2 minutes
			last, lastAt := -1, time.Now()
			until(120*time.Second, func() bool {
				if d := distinct(c.got()); d != last {
					last, lastAt = d, time.Now()
				}
				return last >= n+1 || time.Since(lastAt) > 40*time.Second
			})
			t1 := cpuTicks(pid)
			time.Sleep(2 * time.Second)
			idle := cpuTicks(pid) - t1
			msgs := c.got()
			arrived := distinct(msgs)
			var noticed int
			for _, m := range msgs {
				if s := droppedNo.FindStringSubmatch(m); s != nil {
					v, _ := strconv.Atoi(s[1])
					noticed += v
				}
			}
			st := p.tryAction("collector")
			t.Logf("RESULT disk=%s: submitted %d; arrived %d; in drop notices %d; unaccounted %d; status dropped-queue-full=%v queued=%v queued-on-disk=%v send-errors=%v last-error=%q; CPU ticks in 2 s: %d collector away, %d after (200 is one whole core)",
				size, n+1, arrived, noticed, n+1-arrived-noticed, st["dropped-queue-full"], st["queued"], st["queued-on-disk"], st["send-errors"], st["last-error"], away, idle)
			if arrived+noticed < n+1 {
				t.Errorf("%d records neither arrived nor were said as dropped", n+1-arrived-noticed)
			}
			if away > 100 || idle > 100 {
				t.Errorf("logd used %d and %d ticks of CPU in 2 s with nothing it could send", away, idle)
			}
		})
	}
}

// lockedBuf is what a process says, read while it's still saying it.
type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// splitLogd starts the shipped command, parent and worker (A-434), in a directory of its own, and
// stops it with the test. It returns the parent, its control socket and what it says.
func splitLogd(t *testing.T) (*exec.Cmd, string, *lockedBuf) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "logd-review2-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	sock := filepath.Join(dir, "logd.sock")
	cmd := exec.Command(logdBinary(t), "-user", "64999:64999", "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
		"-socket", sock, "-dev-log", filepath.Join(dir, "log"), "-kmsg=")
	out := &lockedBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGCONT)
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		t.Logf("logd said:\n%s", out)
		os.RemoveAll(dir)
	})
	waitFor(t, "the control socket", 5*time.Second, func() bool { _, err := os.Stat(sock); return err == nil })
	return cmd, sock, out
}

// childOf is a process's first child, or 0.
func childOf(pid int) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	for _, task := range tasks {
		kids, _ := os.ReadFile(task)
		if f := strings.Fields(string(kids)); len(f) > 0 {
			var c int
			fmt.Sscan(f[0], &c)
			return c
		}
	}
	return 0
}

// askingParent says whether one of the worker's nflog threads is in recvmsg (47 on x86_64): it has
// asked the parent for a socket and waits for the answer.
func askingParent(pid int) bool {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*", pid))
	for _, task := range tasks {
		comm, _ := os.ReadFile(filepath.Join(task, "comm"))
		sc, _ := os.ReadFile(filepath.Join(task, "syscall"))
		if strings.TrimSpace(string(comm)) == "nflog" && strings.HasPrefix(string(sc), "47 ") {
			return true
		}
	}
	return false
}

func procState(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "gone"
	}
	s := string(b)
	if i := strings.LastIndex(s, ")"); i >= 0 && len(s) > i+2 {
		return s[i+2 : i+3]
	}
	return "?"
}

// L-9: a worker killed between asking the parent for an NFLOG socket and reading the answer leaves
// nothing behind for the next worker. The parent is stopped (SIGSTOP) while the worker asks for group
// 22, so the request waits; the worker is killed; the parent goes on. The next worker binds 22, then
// moves to 23, and every answer it reads is to the request it made: no bind is said to fail, and the
// firewall's lines logged to each group arrive at once, on IPv4 and IPv6. Out of step, the next worker
// takes the dead one's socket for 22, and the answer to its own request (an error, as 22 is bound) is
// what it reads when it asks for 23: a failure said for a group that was bound, and 23's lines only
// after a retry 3 s later. The control: the same with the worker not killed.
func TestReview2WorkerKilledMidRequest(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	rules := ""
	actions := map[string]string{}
	for _, g := range []int{21, 22, 23} {
		for _, f := range []struct{ fam, dst string }{{"ip", "198.51.100.7"}, {"ip6", "2001:db8:1::7"}} {
			name := fmt.Sprintf("g%d-%s", g, map[string]string{"ip": "v4", "ip6": "v6"}[f.fam])
			rules += fmt.Sprintf("\t\t%s daddr %s udp dport %d log group %d prefix \"fw:self>wan:%s \" drop\n", f.fam, f.dst, g, g, name)
			actions[name] = "drop"
		}
	}
	nft(t, "table inet logdtest {\n\tchain out {\n\t\ttype filter hook output priority 0;\n"+rules+"\t}\n}\n")
	for _, kill := range []bool{false, true} {
		t.Run(fmt.Sprintf("kill=%v", kill), func(t *testing.T) {
			cmd, sock, out := splitLogd(t)
			parent := cmd.Process.Pid
			setGroup := func(g int) {
				t.Helper()
				cfg := memoryConfig(g)
				cfg.RuleActions = actions
				// the group the parent may bind is the one the core wrote (L-14)
				if err := WriteGroupFile(GroupFilePath(sock), g); err != nil {
					t.Fatal(err)
				}
				var err error
				for i := 0; i < 50; i++ { // a worker just started may not answer yet
					if _, err = NewClient(sock).SetConfig(context.Background(), cfg); err == nil {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Fatalf("set-config, group %d: %v", g, err)
			}
			// lines sends to group g's port on both families until both of its lines are read, or d.
			lines := func(g int, d time.Duration) (v4, v6 int) {
				until(d, func() bool {
					sendUDP(t, fmt.Sprintf("198.51.100.7:%d", g), 1)
					sendUDP(t, fmt.Sprintf("[2001:db8:1::7]:%d", g), 1)
					time.Sleep(200 * time.Millisecond)
					es, err := NewClient(sock).Read(context.Background(), Filter{Actions: []string{"m"}, Topics: []string{"firewall"}})
					if err != nil {
						return false
					}
					v4, v6 = 0, 0
					for _, e := range es {
						switch e.Fields.Get("rule") {
						case fmt.Sprintf("g%d-v4", g):
							v4++
						case fmt.Sprintf("g%d-v6", g):
							v6++
						}
					}
					return v4 > 0 && v6 > 0
				})
				return
			}
			setGroup(21)
			waitFor(t, "the worker", 5*time.Second, func() bool { return childOf(parent) != 0 })
			if v4, v6 := lines(21, 10*time.Second); v4 == 0 || v6 == 0 {
				t.Fatalf("group 21 before anything: v4 %d, v6 %d lines", v4, v6)
			}
			worker := childOf(parent)
			if err := syscall.Kill(parent, syscall.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			setGroup(22)
			waiting := until(5*time.Second, func() bool { return askingParent(worker) })
			t.Logf("with the parent stopped, the worker %d waits for its answer: %v", worker, waiting)
			if !waiting {
				syscall.Kill(parent, syscall.SIGCONT)
				t.Fatal("the worker never asked, so this tests nothing")
			}
			if kill {
				syscall.Kill(worker, syscall.SIGKILL)
				if !until(5*time.Second, func() bool { s := procState(worker); return s == "Z" || s == "gone" }) {
					syscall.Kill(parent, syscall.SIGCONT)
					t.Fatalf("worker %d didn't die: %s", worker, procState(worker))
				}
			}
			syscall.Kill(parent, syscall.SIGCONT)
			if kill {
				waitFor(t, "a new worker", 10*time.Second, func() bool { w := childOf(parent); return w != 0 && w != worker })
			}
			g22v4, g22v6 := lines(22, 10*time.Second)
			setGroup(23)
			at := time.Now()
			v4, v6 := lines(23, 10*time.Second)
			took := time.Since(at).Round(100 * time.Millisecond)
			// Not the first, group 0 of logd's defaults before the core has said anything: the parent
			// refuses it until the core writes the group file (L-14)
			failed := strings.Count(out.String(), "binding the firewall's log group") - strings.Count(out.String(), "binding the firewall's log group\" program=flintwall-logd group=0 ")
			t.Logf("RESULT kill=%v: group 22 v4 %d v6 %d lines; then group 23 v4 %d v6 %d lines, both in %v; binds said to fail %d; worker %d then %d",
				kill, g22v4, g22v6, v4, v6, took, failed, worker, childOf(parent))
			if g22v4 == 0 || g22v6 == 0 || v4 == 0 || v6 == 0 {
				t.Errorf("lines didn't arrive: group 22 v4 %d v6 %d, group 23 v4 %d v6 %d", g22v4, g22v6, v4, v6)
			}
			if failed != 0 {
				t.Errorf("%d binds said to fail, every group being free: an answer out of step", failed)
			}
			if took > 2500*time.Millisecond {
				t.Errorf("group 23's lines took %v: a bind retried", took)
			}
		})
	}
}

// ask writes one raw line to logd's control socket and reads the line back, or says why not.
func ask(sock string, line []byte) string {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return "dial: " + err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	go c.Write(line)
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "read: " + err.Error()
	}
	return strings.TrimSpace(got)
}

// L-3: a request nested past the reader's limit is refused, counted and said, and logd goes on; a
// line that isn't JSON is counted the same way. 200,000 deep ended the worker on a connection
// thread's stack. The control: a request that reads is answered, and nothing is counted for it.
func TestReview2RequestsOverTheLimits(t *testing.T) {
	p := newProc(t)
	p.start()
	pid := p.cmd.Process.Pid
	hello := ask(p.sock, []byte("{\"id\":1,\"op\":\"hello\"}\n"))
	control := p.status().Refused
	deep := append([]byte(`{"id":2,"op":"read","x":`), []byte(strings.Repeat("[", 200000)+strings.Repeat("]", 200000)+"}\n")...)
	refusedDeep := ask(p.sock, deep)
	notJSON := ask(p.sock, []byte("not json\n"))
	time.Sleep(300 * time.Millisecond)
	alive := procState(pid)
	st, serr := NewClient(p.sock).Status(context.Background())
	t.Logf("RESULT hello: %q, refused after it %d; 200,000 deep: %q; not JSON: %q; logd %s, status error %v, refused %d",
		hello, control, refusedDeep, notJSON, alive, serr, st.Refused)
	if !strings.Contains(hello, `"version":1`) || control != 0 {
		t.Errorf("the control: hello %q, refused %d", hello, control)
	}
	if serr != nil {
		t.Fatalf("logd doesn't answer after the deep request: %v (it's %s)", serr, alive)
	}
	if !strings.Contains(refusedDeep, "over logd's limit: nested deeper than 64") {
		t.Errorf("the deep request: %q", refusedDeep)
	}
	if st.Refused != 2 {
		t.Errorf("refused %d, not 2", st.Refused)
	}
	if !strings.Contains(p.out.String(), "a request was refused") {
		t.Errorf("not said: %s", p.out.String())
	}
}

// L-10: a worker that can't be started again doesn't take the parent down: the failure is said, and
// the start tried again until it works. Forking is made to fail by the parent's limit on processes
// (RLIMIT_NPROC at 0: the worker's uid has processes, and the parent kept only CAP_NET_ADMIN), the
// worker is killed, and the limit is put back 3 s later. The control: the same with no limit.
func TestReview2WorkerStartFails(t *testing.T) {
	needRoot(t)
	for _, limit := range []bool{false, true} {
		t.Run(fmt.Sprintf("limit=%v", limit), func(t *testing.T) {
			cmd, sock, out := splitLogd(t)
			parent := cmd.Process.Pid
			waitFor(t, "the worker", 5*time.Second, func() bool {
				_, err := NewClient(sock).Status(context.Background())
				return childOf(parent) != 0 && err == nil
			})
			worker := childOf(parent)
			var old unix.Rlimit
			if limit {
				if err := unix.Prlimit(parent, unix.RLIMIT_NPROC, nil, &old); err != nil {
					t.Fatal(err)
				}
				if err := unix.Prlimit(parent, unix.RLIMIT_NPROC, &unix.Rlimit{Cur: 0, Max: old.Max}, nil); err != nil {
					t.Fatal(err)
				}
			}
			syscall.Kill(worker, syscall.SIGKILL)
			time.Sleep(3 * time.Second)
			during := procState(parent)
			failures := strings.Count(out.String(), "the worker couldn't be started")
			if limit {
				unix.Prlimit(parent, unix.RLIMIT_NPROC, &old, nil)
			}
			back := until(15*time.Second, func() bool {
				w := childOf(parent)
				_, err := NewClient(sock).Status(context.Background())
				return w != 0 && w != worker && err == nil
			})
			t.Logf("RESULT limit=%v: the parent %s while the worker couldn't start (gone or Z is ended); starts said to fail %d; a new worker answering after: %v",
				limit, during, failures, back)
			if during == "gone" || during == "Z" {
				t.Errorf("the parent ended")
			}
			if !back {
				t.Errorf("no new worker answered")
			}
			if limit && failures == 0 {
				t.Errorf("the failed starts weren't said, or the limit didn't make them fail, so this tests nothing")
			}
			if !limit && failures != 0 {
				t.Errorf("the control said %d failed starts", failures)
			}
		})
	}
}

// pagesUnsynced is how many of a file's pages in the page cache are dirty or being written back,
// by cachestat(2) (Linux 6.5): what a power cut now would lose.
func pagesUnsynced(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	rng := struct{ Off, Len uint64 }{0, 0} // to the end
	var cs struct{ Cache, Dirty, Writeback, Evicted, RecentlyEvicted uint64 }
	if _, _, e := syscall.Syscall6(451, f.Fd(), uintptr(unsafe.Pointer(&rng)), uintptr(unsafe.Pointer(&cs)), 0, 0, 0); e != 0 {
		return 0, e
	}
	return cs.Dirty + cs.Writeback, nil
}

// L-11: when a durable submit is answered, nothing it wrote waits in the page cache: not the disk
// action's file rotated part way through the batch, nor a spool segment finished part way through,
// as well as the ones being written. Read from the kernel's page cache with cachestat, on a disk
// file system (the lab's ext4). The control: a submit that isn't durable, a second after (logd's
// own flush), leaves dirty pages, so the check can see them.
func TestReview2DurableAcrossRotation(t *testing.T) {
	for _, durable := range []bool{false, true} {
		t.Run(fmt.Sprintf("durable=%v", durable), func(t *testing.T) {
			c := newCollector(t, "tcp4", false)
			c.stop() // away: what's submitted stays in the spool
			p := newProc(t)
			p.start()
			cfg := remoteConfig(c, Action{QueueToDisk: true, QueueDiskMax: 1 << 20}) // 128 KiB segments
			cfg.Actions[1].DiskMaxSize, cfg.Actions[1].DiskFileCount = 64<<10, 20
			p.setConfig(cfg)
			cl := p.client()
			if err := cl.Submit(context.Background(), longEntries(0, 1), true); err != nil {
				t.Fatal(err)
			}
			time.Sleep(1500 * time.Millisecond)
			if err := cl.Submit(context.Background(), longEntries(1, 1000), durable); err != nil {
				t.Fatal(err)
			}
			if !durable {
				time.Sleep(1500 * time.Millisecond)
			}
			files, _ := filepath.Glob(filepath.Join(p.logs, "log*"))
			segs, _ := filepath.Glob(filepath.Join(p.logs, "spool", "collector", "*.seg"))
			var total uint64
			var detail []string
			for _, f := range append(files, segs...) {
				n, err := pagesUnsynced(f)
				if err != nil {
					t.Fatalf("cachestat %s: %v", f, err)
				}
				total += n
				detail = append(detail, fmt.Sprintf("%s=%d", filepath.Base(f), n))
			}
			t.Logf("RESULT durable=%v: %d log files, %d spool segments; unsynced pages %d: %s", durable, len(files), len(segs), total, strings.Join(detail, " "))
			if len(files) < 3 || len(segs) < 3 {
				t.Fatalf("the batch didn't cross a rotation and a new segment, so this tests nothing")
			}
			if durable && total != 0 {
				t.Errorf("%d pages of an acknowledged durable submit aren't on disk", total)
			}
			if !durable && total == 0 {
				t.Errorf("the control: nothing unsynced after a submit that isn't durable, so the check can't tell")
			}
		})
	}
}

// segStarts is where each record of a spool segment starts, by the lengths in their headers.
func segStarts(b []byte) []int {
	var out []int
	for at := 0; at+8 <= len(b); at += 8 + int(binary.LittleEndian.Uint32(b[at:])) {
		out = append(out, at)
	}
	return out
}

// L-12: a spool record damaged while logd was stopped, in a segment that isn't the last, loses the
// rest of that segment, and that's said: every record submitted arrives or is in a drop notice's
// count after the restart. The control: the same restart undamaged, and all of them arrive.
func TestReview2SpoolDamagedAtStart(t *testing.T) {
	for _, damage := range []bool{false, true} {
		t.Run(fmt.Sprintf("damaged=%v", damage), func(t *testing.T) {
			c := newCollector(t, "tcp4", false)
			p := newProc(t)
			p.start()
			cfg := remoteConfig(c, Action{QueueToDisk: true, QueueDiskMax: 4 << 20})
			cfg.Actions, cfg.Rules = cfg.Actions[:1], cfg.Rules[:1]
			p.setConfig(cfg)
			cl := p.client()
			if err := cl.Submit(context.Background(), longEntries(0, 1), false); err != nil {
				t.Fatal(err)
			}
			if got := c.wait(1, hasText("message 0 "), 5*time.Second); len(got) != 1 {
				t.Fatalf("the first message didn't arrive: %v", p.tryAction("collector"))
			}
			c.stop()
			time.Sleep(300 * time.Millisecond)
			const n = 4000 // about 1.8 MB, in 512 KiB segments
			for i := 1; i <= n; i += 500 {
				if err := cl.Submit(context.Background(), longEntries(i, 500), true); err != nil {
					t.Fatal(err)
				}
			}
			p.stop()
			segs, _ := filepath.Glob(filepath.Join(p.logs, "spool", "collector", "*.seg"))
			sort.Strings(segs)
			if len(segs) < 3 {
				t.Fatalf("%d segments: this tests nothing", len(segs))
			}
			b, err := os.ReadFile(segs[0])
			if err != nil {
				t.Fatal(err)
			}
			at := segStarts(b)
			if damage {
				b[at[len(at)/2]+8+5] ^= 0xff
				if err := os.WriteFile(segs[0], b, 0o640); err != nil {
					t.Fatal(err)
				}
			}
			p.start()
			c.start()
			last, lastAt := -1, time.Now()
			until(120*time.Second, func() bool {
				if d := distinct(c.got()); d != last {
					last, lastAt = d, time.Now()
				}
				return last >= n+1 || time.Since(lastAt) > 40*time.Second
			})
			msgs := c.got()
			arrived := distinct(msgs)
			var noticed int
			for _, m := range msgs {
				if s := droppedNo.FindStringSubmatch(m); s != nil {
					v, _ := strconv.Atoi(s[1])
					noticed += v
				}
			}
			st := p.tryAction("collector")
			said := strings.Contains(p.out.String(), "a spool segment can't be read whole")
			t.Logf("RESULT damaged=%v: %d segments, the first holding %d records; submitted %d; arrived %d; in drop notices %d; unaccounted %d; dropped-queue-full=%v; said at start: %v",
				damage, len(segs), len(at), n+1, arrived, noticed, n+1-arrived-noticed, st["dropped-queue-full"], said)
			if arrived+noticed < n+1 {
				t.Errorf("%d records neither arrived nor were said as dropped", n+1-arrived-noticed)
			}
			if damage && !said {
				t.Errorf("the loss at start wasn't said in logd's own log")
			}
			if !damage && (arrived != n+1 || noticed != 0) {
				t.Errorf("the control: %d arrived, %d in notices", arrived, noticed)
			}
		})
	}
}
