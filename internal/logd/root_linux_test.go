//go:build linux

package logd

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These need root and Linux, as well as LOGD_BINARY: NFLOG in a network namespace of the test's own,
// /dev/kmsg, and the privilege split.

// inNetns runs the calling test again in a network namespace of its own, so its firewall rules and
// NFLOG groups touch nothing else on the machine. It returns true in the namespace, where the test
// carries on, and false outside, where the run's result has been reported.
func inNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("LOGD_TEST_NETNS") == t.Name() {
		return true
	}
	logdBinary(t)
	needRoot(t)
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "LOGD_TEST_NETNS="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("in its own network namespace:\n%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "--- PASS") {
		t.Fatal("the run in the namespace didn't pass")
	}
	return false
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// netSetup gives the namespace a dummy port with a documentation address on each family, and routes
// to a far network on each, so packets to it leave by the output hook.
func netSetup(t *testing.T) {
	run(t, "ip", "link", "set", "lo", "up")
	run(t, "ip", "link", "add", "dummy0", "type", "dummy")
	run(t, "ip", "link", "set", "dummy0", "up")
	run(t, "ip", "addr", "add", "192.0.2.1/24", "dev", "dummy0")
	run(t, "ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "dummy0", "nodad")
	run(t, "ip", "route", "add", "198.51.100.0/24", "dev", "dummy0")
	run(t, "ip", "-6", "route", "add", "2001:db8:1::/64", "dev", "dummy0")
}

func nft(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s\n%s", err, out, script)
	}
}

func sendUDP(t *testing.T, dst string, n int) {
	t.Helper()
	c, err := net.Dial("udp", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < n; i++ {
		c.Write([]byte("x")) // dropped by the rule, so an error is expected
	}
}

func memoryConfig(group int) Config {
	return Config{Kernel: true, NflogGroup: group, RuleActions: map[string]string{"log-v4": "drop", "log-v6": "reject"},
		Actions: []Action{{Name: "m", Target: "memory", MemoryLines: 65535}},
		Rules:   []Rule{{ID: "r", Severity: Debug, Action: "m", Facility: -1}}}
}

func (p *proc) read(f Filter) []Entry {
	p.t.Helper()
	es, err := NewClient(p.sock).Read(context.Background(), f)
	if err != nil {
		p.t.Fatal(err)
	}
	return es
}

// T-LOGD-4: the firewall's log lines arrive through NFLOG, on IPv4 and IPv6, read from what the kernel
// handed over, with the control that a packet no rule logs gives no line.
func TestNflogIPv4AndIPv6(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	nft(t, `table inet logdtest {
	chain out {
		type filter hook output priority 0;
		ip daddr 198.51.100.7 udp dport 9 log group 7 prefix "fw:self>wan:log-v4 " drop
		ip6 daddr 2001:db8:1::7 udp dport 9 log group 7 prefix "fw:self>wan:log-v6 " drop
		udp dport 11 drop
	}
}`)
	p := newProc(t)
	p.start()
	p.setConfig(memoryConfig(7))
	time.Sleep(500 * time.Millisecond)
	sendUDP(t, "198.51.100.7:9", 3)
	sendUDP(t, "[2001:db8:1::7]:9", 3)
	sendUDP(t, "198.51.100.7:11", 3) // the control: dropped, never logged
	var es []Entry
	waitFor(t, "six firewall lines", 5*time.Second, func() bool {
		es = p.read(Filter{Actions: []string{"m"}, Topics: []string{"firewall"}})
		return len(es) >= 6
	})
	time.Sleep(300 * time.Millisecond)
	es = p.read(Filter{Actions: []string{"m"}, Topics: []string{"firewall"}})
	if len(es) != 6 {
		t.Fatalf("%d lines, want 6: the unlogged packet made one", len(es))
	}
	var v4, v6 int
	for _, e := range es {
		t.Logf("%s", e.Text())
		f := e.Fields
		switch f.Get("rule") {
		case "log-v4":
			if f.Get("action") != "drop" || f.Get("zone-pair") != "self->wan" || f.Get("src") != "192.0.2.1" || f.Get("dst") != "198.51.100.7" ||
				f.Get("proto") != "udp" || f.Get("dpt") != "9" || f.Get("out") != "dummy0" || f.Get("ttl") == "" || f.Get("hlim") != "" {
				t.Errorf("v4: %s", e.Text())
			}
			v4++
		case "log-v6":
			if f.Get("action") != "reject" || f.Get("src") != "2001:db8::1" || f.Get("dst") != "2001:db8:1::7" ||
				f.Get("proto") != "udp" || f.Get("dpt") != "9" || f.Get("out") != "dummy0" || f.Get("hlim") == "" || f.Get("ttl") != "" {
				t.Errorf("v6: %s", e.Text())
			}
			v6++
		default:
			t.Errorf("unexpected: %s", e.Text())
		}
	}
	if v4 != 3 || v6 != 3 {
		t.Fatalf("v4 %d, v6 %d", v4, v6)
	}
	if st := p.status(); st.Dropped["nflog"] != 0 || st.Received["nflog"] != 6 {
		t.Fatalf("received %d, dropped %d", st.Received["nflog"], st.Dropped["nflog"])
	}
}

// What NFLOG couldn't hand over is counted from the gap in its sequence numbers: received and dropped
// add up to what was logged. logd is stopped (SIGSTOP) while the packets are sent: 2,000 fit in its
// socket's buffer and none drop, the control; 300,000 don't (the group copies headers, in batches), and the drops are counted.
func TestNflogDropsAreCounted(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	nft(t, `table inet logdtest {
	chain out {
		type filter hook output priority 0;
		ip daddr 198.51.100.7 udp dport 9 log group 8 prefix "fw:self>wan:flood " drop
		ip6 daddr 2001:db8:1::7 udp dport 9 log group 8 prefix "fw:self>wan:flood " drop
	}
}`)
	for _, n := range []int{1000, 150000} {
		p := newProc(t)
		p.start()
		p.setConfig(memoryConfig(8))
		time.Sleep(500 * time.Millisecond)
		p.cmd.Process.Signal(syscall.SIGSTOP)
		sendUDP(t, "198.51.100.7:9", n)
		sendUDP(t, "[2001:db8:1::7]:9", n)
		p.cmd.Process.Signal(syscall.SIGCONT)
		// A gap shows at the next message after it, so one more follows once the socket's read.
		time.Sleep(500 * time.Millisecond)
		sendUDP(t, "198.51.100.7:9", 1)
		want := uint64(2*n + 1)
		var st Status
		waitFor(t, "the socket to be read", 15*time.Second, func() bool {
			st = p.status()
			return st.Received["nflog"]+st.Dropped["nflog"] >= want
		})
		time.Sleep(300 * time.Millisecond)
		st = p.status()
		t.Logf("%d a family: received %d, dropped %d", n, st.Received["nflog"], st.Dropped["nflog"])
		if st.Received["nflog"]+st.Dropped["nflog"] != want {
			t.Errorf("received %d + dropped %d isn't the %d logged", st.Received["nflog"], st.Dropped["nflog"], want)
		}
		if n > 1000 && st.Dropped["nflog"] == 0 {
			t.Error("a full buffer dropped nothing, so this can't tell a count from none")
		}
		if n == 1000 && st.Dropped["nflog"] != 0 {
			t.Error("the control dropped")
		}
		p.stop()
	}
}

// The firewall's log group asks the kernel for the headers it reads, not whole packets, and
// batches them, so the socket's buffer holds many times more of a flood of full-size packets. logd is
// stopped while 24,000 packets of 1,400 bytes are logged (12,000 a family): all must be there, with
// none dropped. Before the change the kernel copied each whole packet into a datagram of its own and
// the buffer held a few thousand. The packets are the control for the line itself: each is parsed
// from the headers alone, on both families.
func TestNflogBufferHoldsHeadersNotWholePackets(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	nft(t, `table inet logdtest {
	chain out {
		type filter hook output priority 0;
		ip daddr 198.51.100.7 udp dport 9 log group 9 prefix "fw:self>wan:big " drop
		ip6 daddr 2001:db8:1::7 udp dport 9 log group 9 prefix "fw:self>wan:big " drop
	}
}`)
	const n = 12000
	p := newProc(t)
	p.start()
	p.setConfig(memoryConfig(9))
	time.Sleep(500 * time.Millisecond)
	p.cmd.Process.Signal(syscall.SIGSTOP)
	big := make([]byte, 1400)
	for _, dst := range []string{"198.51.100.7:9", "[2001:db8:1::7]:9"} {
		c, err := net.Dial("udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			c.Write(big)
		}
		c.Close()
	}
	p.cmd.Process.Signal(syscall.SIGCONT)
	time.Sleep(500 * time.Millisecond)
	sendUDP(t, "198.51.100.7:9", 1) // a gap shows at the message after it
	var st Status
	waitFor(t, "the socket to be read", 30*time.Second, func() bool {
		st = p.status()
		return st.Received["nflog"]+st.Dropped["nflog"] >= 2*n+1
	})
	t.Logf("2 x %d packets of 1,400 bytes: received %d, dropped %d", n, st.Received["nflog"], st.Dropped["nflog"])
	if st.Dropped["nflog"] != 0 {
		t.Errorf("the buffer lost %d of %d lines", st.Dropped["nflog"], 2*n+1)
	}
	es := p.read(Filter{Actions: []string{"m"}, Topics: []string{"firewall"}, Limit: 100000})
	var v4, v6 int
	for _, e := range es {
		switch {
		case e.Fields.Get("src") == "192.0.2.1" && e.Fields.Get("dst") == "198.51.100.7" && e.Fields.Get("dpt") == "9" && e.Fields.Get("proto") == "udp":
			v4++
		case e.Fields.Get("src") == "2001:db8::1" && e.Fields.Get("dst") == "2001:db8:1::7" && e.Fields.Get("dpt") == "9" && e.Fields.Get("proto") == "udp":
			v6++
		}
	}
	if v4 == 0 || v6 == 0 {
		t.Errorf("lines parsed from the headers: %d on IPv4, %d on IPv6", v4, v6)
	}
	p.stop()
}

// The kernel's log is read, and kernel-messages=no keeps it out while the firewall's own kernel-log
// lines still come in. The lines are written into /dev/kmsg here, so this covers reading and parsing,
// not nft's log statement.
func TestKmsg(t *testing.T) {
	logdBinary(t)
	needRoot(t)
	for _, wanted := range []bool{true, false} {
		p := newProc(t)
		p.extra = []string{"-kmsg=/dev/kmsg"}
		p.start()
		cfg := memoryConfig(-1)
		cfg.Kernel = wanted
		p.setConfig(cfg)
		m := marker()
		w, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(w, "<5>%s plain\n", m)
		fmt.Fprintf(w, "<4>fw:lan>wan:%s IN=eth1 OUT=eth0 SRC=2001:db8::5 DST=2001:db8:1::9 LEN=80 HOPLIMIT=63 PROTO=TCP SPT=1 DPT=2 SYN\n", m)
		w.Close()
		var fwLines []Entry
		waitFor(t, "the firewall line", 5*time.Second, func() bool {
			fwLines = p.read(Filter{Actions: []string{"m"}, Topics: []string{"firewall"}, Text: m})
			return len(fwLines) == 1
		})
		time.Sleep(300 * time.Millisecond)
		plain := p.read(Filter{Actions: []string{"m"}, Topics: []string{"system"}, Text: m})
		if fwLines[0].Fields.Get("src") != "2001:db8::5" || fwLines[0].Fields.Get("hlim") != "63" || fwLines[0].Severity != Warning {
			t.Errorf("firewall line: %s", fwLines[0].Text())
		}
		if wanted && (len(plain) != 1 || plain[0].Severity != Notice || plain[0].Source != "kernel") {
			t.Errorf("kernel-messages=yes: %+v", plain)
		}
		if !wanted && len(plain) != 0 {
			t.Errorf("kernel-messages=no kept %+v", plain)
		}
		p.stop()
	}
}

// A kernel record already written is not offered again after logd is killed. Its position
// is saved on the clock, so a quiet kernel's last record is saved within a second or two of being
// written, not when the next record comes. Here a marker is written to /dev/kmsg, seen in memory,
// then nothing for 3 s, then logd is killed (SIGKILL, no clean stop) and started again on the same
// state: the marker must not come back. The positive control: a marker written after the restart is
// read, so the new logd reads the kernel's log. (Before the fix the old marker came back with the
// restart's time, when no other kernel record came in the 3 s, as on a quiet VM.)
func TestKmsgNotOfferedAgainAfterAKill(t *testing.T) {
	logdBinary(t)
	needRoot(t)
	p := newProc(t)
	p.extra = []string{"-kmsg=/dev/kmsg"}
	p.start()
	p.setConfig(memoryConfig(-1))
	write := func(m string) {
		w, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(w, "<5>%s\n", m)
		w.Close()
	}
	count := func(m string) int {
		n := 0
		for _, e := range p.read(Filter{Actions: []string{"m"}, Text: m}) {
			if e.Message == m {
				n++
			}
		}
		return n
	}
	before := marker()
	write(before)
	waitFor(t, "the marker", 5*time.Second, func() bool { return count(before) == 1 })
	time.Sleep(3 * time.Second)
	p.kill()
	p.start()
	after := marker()
	write(after)
	waitFor(t, "the marker written after the restart", 5*time.Second, func() bool { return count(after) == 1 })
	time.Sleep(500 * time.Millisecond)
	if n := count(before); n != 0 {
		t.Errorf("the marker written before the kill was offered again (%d), with the restart's time", n)
	}
	p.stop()
}

// clientEnv makes the test binary a client that tries to set a config, as whatever user it's run as.
const clientEnv = "LOGD_TEST_CLIENT"

func TestHelperClient(t *testing.T) {
	sock := os.Getenv(clientEnv)
	if sock == "" {
		t.Skip("run by TestPrivilegeSplit")
	}
	_, err := NewClient(sock).SetConfig(context.Background(), Defaults())
	fmt.Printf("set-config: %v\n", err)
}

func procStatus(t *testing.T, pid int) map[string]string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// T-LOGD-6: the shipped command splits as A-434 says. The parent keeps CAP_NET_ADMIN alone, as
// flintlog's uid, and the worker has no capabilities and can't gain any, yet NFLOG on both families,
// /dev/log and the control socket all work through the split. A worker killed is started again with
// the same sockets. Another user's set-config is refused, with root's as the control.
func TestPrivilegeSplit(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	nft(t, `table inet logdtest {
	chain out {
		type filter hook output priority 0;
		ip daddr 198.51.100.7 udp dport 9 log group 9 prefix "fw:self>wan:split-v4 " drop
		ip6 daddr 2001:db8:1::7 udp dport 9 log group 9 prefix "fw:self>wan:split-v6 " drop
	}
}`)
	bin := logdBinary(t)
	dir, err := os.MkdirTemp("/tmp", "logd-agent-split-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	sock, devlog := filepath.Join(dir, "logd.sock"), filepath.Join(dir, "log")
	cmd := exec.Command(bin, "-user", "64999:64999", "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
		"-socket", sock, "-dev-log", devlog, "-kmsg=")
	out := &lockedBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		t.Logf("logd said:\n%s", out.String())
	}()
	waitFor(t, "the control socket", 5*time.Second, func() bool { _, err := os.Stat(sock); return err == nil })
	time.Sleep(300 * time.Millisecond)
	cl := NewClient(sock)
	defer cl.Close()
	// L-14: the parent binds for the worker only the group the core wrote to the file in root's directory
	if err := WriteGroupFile(GroupFilePath(sock), 9); err != nil {
		t.Fatal(err)
	}
	cfg := memoryConfig(9)
	cfg.RuleActions = map[string]string{"split-v4": "drop", "split-v6": "drop"}
	if _, err := cl.SetConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	workerPid := func() int {
		tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", cmd.Process.Pid))
		for _, task := range tasks {
			kids, _ := os.ReadFile(task)
			if f := strings.Fields(string(kids)); len(f) > 0 {
				var pid int
				fmt.Sscan(f[0], &pid)
				return pid
			}
		}
		return 0
	}
	waitFor(t, "the worker", 5*time.Second, func() bool { return workerPid() != 0 })
	parent, worker := procStatus(t, cmd.Process.Pid), procStatus(t, workerPid())
	t.Logf("parent: Uid %s CapEff %s CapPrm %s CapBnd %s; worker: Uid %s CapEff %s CapPrm %s NoNewPrivs %s",
		parent["Uid"], parent["CapEff"], parent["CapPrm"], parent["CapBnd"], worker["Uid"], worker["CapEff"], worker["CapPrm"], worker["NoNewPrivs"])
	if !strings.HasPrefix(parent["Uid"], "64999\t") || parent["CapEff"] != "0000000000001000" || parent["CapPrm"] != "0000000000001000" || parent["CapBnd"] != "0000000000001000" {
		t.Errorf("the parent should be uid 64999 with CAP_NET_ADMIN alone")
	}
	if !strings.HasPrefix(worker["Uid"], "64999\t") || worker["CapEff"] != "0000000000000000" || worker["CapPrm"] != "0000000000000000" || worker["CapBnd"] != "0000000000001000" || worker["NoNewPrivs"] != "1" {
		t.Errorf("the worker should be uid 64999 with no capabilities and no_new_privs")
	}

	m := marker()
	s, err := net.Dial("unixgram", devlog)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(s, "<38>Nov  6 12:00:00 sshd[1]: %s", m)
	s.Close()
	time.Sleep(300 * time.Millisecond)
	sendUDP(t, "198.51.100.7:9", 1)
	sendUDP(t, "[2001:db8:1::7]:9", 1)
	waitFor(t, "the lines through the split", 5*time.Second, func() bool {
		es, _ := cl.Read(context.Background(), Filter{Actions: []string{"m"}})
		var n int
		for _, e := range es {
			if strings.Contains(e.Message, m) && e.Topic == "auth" && e.UID != nil && *e.UID == 0 ||
				e.Fields.Get("rule") == "split-v4" && e.Fields.Get("src") == "192.0.2.1" ||
				e.Fields.Get("rule") == "split-v6" && e.Fields.Get("src") == "2001:db8::1" {
				n++
			}
		}
		return n == 3
	})

	first := workerPid()
	syscall.Kill(first, syscall.SIGKILL)
	waitFor(t, "a new worker", 5*time.Second, func() bool { p := workerPid(); return p != 0 && p != first })
	m2 := marker()
	waitFor(t, "a line through the new worker", 5*time.Second, func() bool {
		s, err := net.Dial("unixgram", devlog)
		if err != nil {
			return false
		}
		fmt.Fprintf(s, "<38>Nov  6 12:00:00 sshd[1]: %s", m2)
		s.Close()
		time.Sleep(100 * time.Millisecond)
		es, err := NewClient(sock).Read(context.Background(), Filter{Actions: []string{"m"}, Text: m2})
		return err == nil && len(es) > 0
	})
	if got, err := NewClient(sock).GetConfig(context.Background()); err != nil || got.NflogGroup != 9 {
		t.Fatalf("the new worker runs %+v, %v", got, err)
	}
	if !strings.Contains(out.String(), "the worker stopped (signal: killed) and is started again") {
		t.Errorf("the parent didn't say the worker died: %s", out)
	}
	// (logd's defaults ask for group 0 before the core has said anything, and are refused, said)
	if strings.Contains(out.String(), "group=9 ") && strings.Contains(out.String(), "not given") {
		t.Errorf("control: the group the core wrote was refused: %s", out)
	}
	// A group the core did not write is refused by the parent, and said
	cfg10 := memoryConfig(10)
	cfg10.RuleActions = cfg.RuleActions
	if _, err := NewClient(sock).SetConfig(context.Background(), cfg10); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the refusal", 8*time.Second, func() bool {
		return strings.Contains(out.String(), "the worker asked for an NFLOG group it was not given") &&
			strings.Contains(out.String(), "NFLOG group 10 is not the one the core configured (9)")
	})

	helper := filepath.Join(dir, "client")
	data, _ := os.ReadFile(os.Args[0])
	os.WriteFile(helper, data, 0o755)
	os.Chmod(sock, 0o666) // so the refusal is logd's, by credentials, and not the file's mode
	c := exec.Command(helper, "-test.run=^TestHelperClient$")
	c.Env = append(os.Environ(), clientEnv+"="+sock)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65000, Gid: 65000}}
	got, _ := c.CombinedOutput()
	if !strings.Contains(string(got), "set-config: refused: uid 65000 may not set-config") {
		t.Errorf("uid 65000: %s", got)
	}
}
