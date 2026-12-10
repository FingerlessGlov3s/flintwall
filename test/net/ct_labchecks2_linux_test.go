//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// CT-LAB-CHECKS-2 item 8: the port-mapping addon with a write rate of 1 and a burst of
// mapping requests from a LAN host. The deletes the box refuses are owed, shown in the instance's
// message, kept in the kernel's map until withdrawn, and then done. The control is the same burst of
// deletes at the default write rate, which owes nothing.
func TestAddonPortMapOwedWithdrawsAtWriteRate1(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
	lan.IP("-6", "addr", "add", ctLAN6+"/64", "dev", "e0", "nodad")
	lan.IP("route", "add", "default", "via", ctLANGW4)
	lan.IP("-6", "route", "add", "default", "via", ctLANGW6)
	if code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": ctLANGW6 + "/64", "interface": "lan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	// A device's own pace is off here: the test is of the addon's write rate, which it fills from one device.
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd1", "changes-per-minute": 0})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()
	eventually(t, 60*time.Second, "the addon answers", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	ruleset := func() string { o, _ := l.b.NS.Try("nft", "list", "ruleset"); return o }
	inRules := func(base, n int) int {
		rs, c := ruleset(), 0
		for i := 0; i < n; i++ {
			if strings.Contains(rs, fmt.Sprintf("%s . %d", upnpLAN, 9000+i)) {
				c++
			}
		}
		return c
	}
	msg := func() string { return fmt.Sprint(l.b.Status("/addon/port-mapping/instance", "i1")["message"]) }
	delAll := func(base, n int) (ok int) {
		for i := 0; i < n; i++ {
			if c, _ := soap(t, lan, upnpLAN, "DeletePortMapping", fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>`, base+i)); c == 200 {
				ok++
			}
		}
		return
	}
	const n = 12
	add := func(base int) {
		for i := 0; i < n; i++ {
			if c, body := soap(t, lan, upnpLAN, "AddPortMapping", addMapping(base+i, 9000+i, upnpLAN)); c != 200 {
				t.Fatalf("mapping %d: %d %s", base+i, c, body)
			}
		}
	}
	// The control: a burst of deletes at the default rate owes nothing, and the entries go.
	add(42000)
	eventually(t, 20*time.Second, "the mappings are in the kernel's ruleset", func() bool { return inRules(42000, n) >= n })
	delAll(42000, n)
	if !poll(20*time.Second, func() bool { return inRules(42000, n) == 0 }) {
		for _, ln := range strings.Split(ruleset(), "\n") {
			if strings.Contains(ln, upnpLAN+" . 90") {
				t.Logf("still there: %s", strings.TrimSpace(ln))
			}
		}
		t.Fatalf("the control's entries are not withdrawn; instance message %q", msg())
	}
	if m := msg(); strings.Contains(m, "could not be withdrawn") {
		t.Errorf("the control owes withdraws at the default write rate: %s", m)
	}
	// Write rate 1, burst 1.
	add(43000)
	eventually(t, 20*time.Second, "the second set is in the ruleset", func() bool { return inRules(43000, n) >= n })
	x = l.b.Begin()
	x.Set("/system/addon", "port-mapping", obj{"write-rate": 1, "write-burst": 1})
	x.Commit()
	delAll(43000, n)
	sawOwed := false
	for i := 0; i < 120 && !sawOwed; i++ {
		if strings.Contains(msg(), "could not be withdrawn") {
			sawOwed = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	left := inRules(43000, n)
	t.Logf("at write rate 1: owed seen %v, %d of %d still in the ruleset, message %q", sawOwed, left, n, msg())
	if !sawOwed {
		t.Errorf("no withdraw was owed at write rate 1 and a burst of %d deletes", n)
	}
	eventually(t, 120*time.Second, "every owed withdraw is done", func() bool { return inRules(43000, n) == 0 && !strings.Contains(msg(), "could not be withdrawn") })
	if rs := ruleset(); strings.Contains(rs, upnpLAN+" . 90") {
		t.Errorf("an entry stayed in the kernel's map after the owed withdraws were done")
	}
}

// logdLab is a core with logd as a process of the test, a stream of auth lines into /dev/log and a
// rule sending them to one remote action. send writes a line as sshd would.
type logdLab struct {
	b      *Box
	sock   string
	devlog string
}

func newLogdLab(t *testing.T, name string) *logdLab {
	t.Helper()
	requireLab(t)
	b := newBox(t, name)
	sock, devlog := startLogd(t, b)
	b.Start()
	return &logdLab{b, sock, devlog}
}

func (l *logdLab) conn(t *testing.T) net.Conn {
	c, err := net.Dial("unixgram", l.devlog)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (l *logdLab) settings() obj { return l.b.Status("/system/logging/settings", "") }

func (l *logdLab) alive(t *testing.T, what string) {
	t.Helper()
	if st := l.settings(); st["logd"] != "running" {
		t.Fatalf("%s: logd is %v", what, st["logd"])
	}
}

// tlsDown is a remote action to a TLS collector that nothing listens for, with a queue on disk.
func tlsDown(name, addr string, port int, extra obj) obj {
	o := obj{"name": name, "target": "remote", "remote": addr, "remote-port": port, "remote-protocol": "tls", "check-certificate": false,
		"queue-to-disk": true, "queue-size": 1000000, "queue-disk-max": "1G"}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func num64(v any) int64 { n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64); return n }

// CT-LAB-CHECKS-2 item 4: the host name changed on a box whose TLS collector is down and whose
// spool is large, with lines arriving all the while. What a rule sent to an action that was being
// remade is counted in dropped-no-action, and every line is accounted for: queued, dropped from a full
// queue, or counted there. The control reads the counter before the change.
func TestLogdHostnameChangeCountsTheWindow(t *testing.T) {
	l := newLogdLab(t, "lhost")
	x := l.b.Begin()
	// With the built-in actions off the one action is the only one a line can be lost to, so the count
	// can be compared with lines. (The counter counts a line once for each action it was owed to.)
	x.Set("/system/logging/settings", "", obj{"default-rules": false})
	x.Add(logAction, tlsDown("tlsdown", "127.0.0.1", 1, nil))
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "tlsdown"})
	x.Commit()
	c := l.conn(t)
	defer c.Close()
	var sent atomic.Int64
	send := func(i int) {
		fmt.Fprintf(c, "<38>Nov  6 12:00:00 sshd[42]: spool-line-%07d %s", i, strings.Repeat("x", 200))
		if n := sent.Add(1); n%100 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	for i := 0; i < 60000; i++ {
		send(i)
	}
	// Datagrams the socket could not hold are counted by logd (dropped-syslog-socket), so what must be
	// in the spool is what was sent less those.
	inSpool := func() int64 {
		st := l.b.Status(logAction, "tlsdown")
		return num64(st["queued"]) + num64(st["dropped-queue-full"]) + num64(st["messages-sent"]) + num64(l.settings()["dropped-no-action"])
	}
	if !poll(60*time.Second, func() bool {
		return inSpool()+num64(l.settings()["dropped-syslog-socket"]) >= sent.Load()
	}) {
		t.Fatalf("the spool does not hold what was sent (%d): %v / %v", sent.Load(), l.b.Status(logAction, "tlsdown"), l.settings())
	}
	before := num64(l.settings()["dropped-no-action"])
	t.Logf("before the change: %d sent, queued %v, dropped-no-action %d", sent.Load(), l.b.Status(logAction, "tlsdown")["queued"], before)
	if before != 0 {
		t.Errorf("the control: dropped-no-action is %d before any change", before)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 100000; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			send(i)
		}
	}()
	for i := 0; i < 6; i++ {
		x = l.b.Begin()
		x.Set("/system/identity", "", obj{"name": fmt.Sprintf("host-%d", i)})
		x.Set("/system/logging/settings", "", obj{"hostname": fmt.Sprintf("lab-host-%d", i)})
		x.Commit()
		x = l.b.Begin()
		x.Set(logAction, "tlsdown", obj{"queue-disk-max": fmt.Sprintf("%dM", 1000+i)})
		x.Commit()
	}
	close(stop)
	wg.Wait()
	time.Sleep(3 * time.Second)
	l.alive(t, "after the changes")
	st := l.b.Status(logAction, "tlsdown")
	dropped := num64(l.settings()["dropped-no-action"])
	recv := num64(l.settings()["received-syslog"])
	accounted := inSpool() + num64(l.settings()["dropped-syslog-socket"])
	t.Logf("after: %d sent from here, logd received %d, queued %v, dropped-queue-full %v, messages-sent %v, dropped-syslog-socket %v, dropped-no-action %d, accounted %d",
		sent.Load(), recv, st["queued"], st["dropped-queue-full"], st["messages-sent"], l.settings()["dropped-syslog-socket"], dropped, accounted)
	if accounted != sent.Load() {
		t.Errorf("%d lines sent and %d accounted for: %d are unaccounted for", sent.Load(), accounted, sent.Load()-accounted)
	}
}

// CT-LAB-CHECKS-2 item 5: a spooled action's test while configuration changes replace it. After
// a close the delivery pushes into the closed spool: logd must stay up, answering, and no segment file
// appears that the open action does not own.
func TestLogdActionTestWhileItIsReplaced(t *testing.T) {
	l := newLogdLab(t, "ltest")
	x := l.b.Begin()
	x.Add(logAction, tlsDown("spooled", "127.0.0.1", 1, nil))
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "spooled"})
	x.Commit()
	c := l.conn(t)
	defer c.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var tests, refused atomic.Int64
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				code, _ := l.b.do("POST", "/rest/system/logging/action/spooled/action/test", "", obj{})
				if code == 200 {
					tests.Add(1)
				} else {
					refused.Add(1)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			fmt.Fprintf(c, "<38>Nov  6 12:00:00 sshd[42]: while-replaced-%d", i)
			time.Sleep(time.Millisecond)
		}
	}()
	for i := 0; i < 40; i++ {
		x = l.b.Begin()
		x.Set(logAction, "spooled", obj{"remote-port": 1 + i%2, "queue-size": 1000 + i})
		x.Commit()
	}
	close(stop)
	wg.Wait()
	l.alive(t, "after 40 replacements under test calls")
	t.Logf("%d test calls answered 200, %d not", tests.Load(), refused.Load())
	if tests.Load() == 0 {
		t.Errorf("no test call was answered, so the check never ran against a live action")
	}
	segs := func() string {
		o, _ := exec.Command("sh", "-c", "find "+l.b.dir+" -path '*spool*' -type f | sort").Output()
		return strings.TrimSpace(string(o))
	}
	first := segs()
	time.Sleep(5 * time.Second)
	if again := segs(); again != first {
		t.Errorf("spool files changed with nothing going on:\n%s\nthen\n%s", first, again)
	}
	t.Logf("spool files after:\n%s", first)
	// The control: the action still works after all that.
	if code, out := l.b.runAction("/rest/system/logging/action/spooled/action/test", obj{}); code != 200 {
		t.Errorf("the action's test fails after the replacements: %d %v", code, out)
	}
}

// CT-LAB-CHECKS-2 item 6: the zone changed on a running box, as the core does it, by pointing
// /etc/localtime at another zone file. An RFC 3164 line, whose timestamp is in the box's zone, shows the
// new zone within two minutes. The control is the line before the change, in the old zone.
func TestLogdZoneChangeReadAgain(t *testing.T) {
	if _, err := os.Lstat("/etc/localtime"); err == nil {
		t.Skip("this VM has an /etc/localtime of its own; the test replaces it and puts it back")
	}
	l := newLogdLab(t, "lzone")
	t.Cleanup(func() { os.Remove("/etc/localtime") })
	if err := os.Symlink("/usr/share/zoneinfo/UTC", "/etc/localtime"); err != nil {
		t.Fatal(err)
	}
	// logd looks at the zone file again every 60 s, so a link made after it started counts as a change.
	time.Sleep(70 * time.Second)
	var mu sync.Mutex
	var lines []string
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(cn)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, _ := strconv.Atoi(strings.TrimSpace(n))
					buf := make([]byte, size)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					mu.Lock()
					lines = append(lines, string(buf))
					mu.Unlock()
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	x := l.b.Begin()
	x.Add(logAction, obj{"name": "z", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(port), "remote-protocol": "tcp", "remote-log-format": "rfc3164"})
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "z"})
	x.Commit()
	c := l.conn(t)
	defer c.Close()
	hourOf := func(tag string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, ln := range lines {
			if i := strings.Index(ln, tag); i >= 0 {
				// <PRI>Mmm dd hh:mm:ss host ...
				f := strings.Fields(ln[strings.Index(ln, ">")+1:])
				if len(f) >= 3 {
					return f[2][:2], true
				}
			}
		}
		return "", false
	}
	send := func(tag string) { fmt.Fprintf(c, "<38>Nov  6 12:00:00 sshd[42]: %s", tag) }
	send("zone-before")
	var h0 string
	eventually(t, 10*time.Second, "the line before the change", func() bool { var ok bool; h0, ok = hourOf("zone-before"); return ok })
	if now := time.Now().UTC().Format("15"); h0 != now {
		t.Fatalf("the control: the line has hour %s, UTC is %s", h0, now)
	}
	os.Remove("/etc/localtime")
	if err := os.Symlink("/usr/share/zoneinfo/Asia/Tokyo", "/etc/localtime"); err != nil {
		t.Fatal(err)
	}
	changed := time.Now()
	want := time.Now().In(time.FixedZone("JST", 9*3600)).Format("15")
	var got string
	for i := 0; time.Since(changed) < 150*time.Second; i++ {
		tag := fmt.Sprintf("zone-after-%d", i)
		send(tag)
		time.Sleep(2 * time.Second)
		if h, ok := hourOf(tag); ok && h == want {
			got = h
			break
		}
	}
	if got == "" {
		t.Errorf("no line showed the new zone's hour %s within 150 s", want)
	} else {
		t.Logf("the new zone showed after %v", time.Since(changed).Round(time.Second))
		if time.Since(changed) > 2*time.Minute {
			t.Errorf("the zone took %v to be read again", time.Since(changed))
		}
	}
}

// holdScript gives a process that is not the fetch child a duplicate of each socket the child holds
// (pidfd_getfd), as a child that forked would have, and keeps them for 300 s. With a cgroup path it first
// moves itself into the child's cgroup.
const holdScript = `
import ctypes, os, sys, time
libc = ctypes.CDLL(None, use_errno=True)
pid = int(sys.argv[1])
cg = sys.argv[2] if len(sys.argv) > 2 else ""
pfd = os.pidfd_open(pid)
held = []
for n in os.listdir("/proc/%d/fd" % pid):
    try:
        if os.readlink("/proc/%d/fd/%s" % (pid, n)).startswith("socket:"):
            r = libc.syscall(438, pfd, int(n), 0)
            if r >= 0:
                held.append(r)
    except OSError:
        pass
if cg:
    open(cg + "/cgroup.procs", "w").write(str(os.getpid()))
print("held", len(held), flush=True)
time.sleep(300)
`

// CT-LAB-CHECKS-2 item 7: a fetch child that has a forked relative holding its pipes. The pull
// must end at its timeout and free its slot (the child and its cgroup gone) however long that relative
// lives. The relative is made with pidfd_getfd, as the child's own fork is not reachable from outside;
// in one run it sits in the child's cgroup, in the other outside it. The control is the child alone.
func TestContainerFetchChildWithAForkedRelative(t *testing.T) {
	l := newCTLab(t)
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", l.wan.Name, self, "-test.run=^TestHelperStallServer$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_STALL=[::]:9443")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	buf := make([]byte, 64)
	out.Read(buf)
	l.manager()
	x := l.b.Begin()
	for _, h := range []struct{ name, host string }{{"stall4", ctReg4 + ":9443"}, {"stall6", ctReg6 + ":9443"}} {
		x.Add("/container/registry", obj{"name": h.name, "host": h.host, "trusted-key": []string{strings.TrimSpace(l.trusted)}, "pull-timeout": "10s"})
	}
	x.commitAcked()
	for _, f := range []struct{ name, host string }{{"IPv4", ctReg4}, {"IPv6", ctReg6}} {
		for _, v := range []string{"alone", "relative-outside-cgroup", "relative-in-cgroup"} {
			t.Run(f.name+"/"+v, func(t *testing.T) {
				var wg sync.WaitGroup
				wg.Add(1)
				start := time.Now()
				var took time.Duration
				go func() { defer wg.Done(); l.pullRaw(f.host + ":9443/stall/x:v1"); took = time.Since(start) }()
				var pid int
				eventually(t, 20*time.Second, "a fetch child runs", func() bool {
					if c := fetchChildren(); len(c) == 1 {
						pid = c[0]
						return true
					}
					return false
				})
				cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
				dir := "/sys/fs/cgroup" + strings.TrimPrefix(strings.TrimSpace(string(cg)), "0::")
				var holder *exec.Cmd
				if v != "alone" {
					args := []string{"-I", "-c", holdScript, strconv.Itoa(pid)}
					if v == "relative-in-cgroup" {
						args = append(args, dir)
					}
					holder = exec.Command("python3", args...)
					hout, _ := holder.StdoutPipe()
					var herr strings.Builder
					holder.Stderr = &herr
					if err := holder.Start(); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { holder.Process.Kill(); holder.Wait() })
					b := make([]byte, 32)
					n, _ := hout.Read(b)
					if !strings.Contains(string(b[:n]), "held") || strings.Contains(string(b[:n]), "held 0") {
						t.Fatalf("the relative holds no socket of the child: %q %s", b[:n], herr.String())
					}
				}
				wg.Wait()
				t.Logf("the pull ended after %v", took.Round(100*time.Millisecond))
				if took > 20*time.Second {
					t.Errorf("the pull took %v with a 10 s timeout", took)
				}
				if took < 8*time.Second {
					t.Errorf("the pull ended after %v, before its timeout: the stalled server was not what it waited for", took)
				}
				eventually(t, 15*time.Second, "the child and its cgroup are gone", func() bool {
					_, err := os.Stat(dir)
					return err != nil && len(fetchChildren()) == 0
				})
				if holder != nil {
					// A process the kernel has killed is a zombie until the test, its parent, reaps it.
					st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", holder.Process.Pid))
					alive := len(st) > 0 && !strings.HasPrefix(string(st[strings.LastIndex(string(st), ")")+2:]), "Z")
					t.Logf("the relative is still alive after the pull ended: %v", alive)
					if v == "relative-in-cgroup" && alive {
						t.Errorf("a relative inside the child's cgroup outlived the pull")
					}
				}
				// The slot is free: the next pull (of the other family's stall) starts at once.
				if time.Since(start) > 40*time.Second {
					t.Errorf("slow")
				}
			})
		}
	}
}
