//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/sandbox"
)

// T-WEB-16 (A-3500): the web process is held down in itself. The first half runs the web process's own
// hardening (sandbox.WebHarden, the call flintwall-web makes before it reads a byte) in a child of this test
// as an unprivileged account, and probes what it can still do, each denial beside the same probe made before the
// hardening, so it is the hardening that said no and not the file's mode: files and sockets that mode lets any
// account use are denied after, an inherited listener on each family is still accepted from, a Unix socket
// still connects (the way to the core), and a new process, a TCP connection and an internet socket are refused.
// The second half is the real flintwall-web in the rig, which must still serve a login on both families and show
// the seccomp filter on itself.
func TestWebSandbox(t *testing.T) {
	if os.Getenv("FW_SANDBOX_CHILD") == "1" {
		sandboxChild()
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to run the child as the web account")
	}
	if sandbox.LandlockABI() < sandbox.WebLandlockMinABI {
		t.Fatalf("Landlock ABI %d: the web sandbox needs %d", sandbox.LandlockABI(), sandbox.WebLandlockMinABI)
	}
	dir, err := os.MkdirTemp("", "fwsb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	allowed := filepath.Join(dir, "web")
	outside := filepath.Join(dir, "state")
	for _, d := range []string{allowed, outside} {
		os.Mkdir(d, 0o777)
		os.Chmod(d, 0o777)
	}
	os.WriteFile(filepath.Join(allowed, "settings.json"), []byte("{}"), 0o644)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o666)
	os.WriteFile(filepath.Join(allowed, "w.txt"), []byte("x"), 0o666)
	for _, f := range []string{filepath.Join(allowed, "w.txt"), filepath.Join(outside, "secret.txt"), filepath.Join(allowed, "settings.json")} {
		os.Chmod(f, 0o666) // the umask took bits off: any account may use these, so a refusal is the hardening's
	}
	exe := filepath.Join(dir, "probe")
	data, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(exe, data, 0o755)
	// A TCP listener per family the child will try to connect to, a Unix socket, and the child's own inherited
	// listeners (fd 3 and 4) that it must still be able to accept from.
	tcp4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp4.Close()
	go acceptAll(tcp4)
	var tcp6 net.Listener
	if l, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		tcp6 = l
		defer l.Close()
		go acceptAll(l)
	}
	usock := filepath.Join(outside, "core.sock")
	ul, err := net.Listen("unix", usock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	os.Chmod(usock, 0o666)
	go acceptAll(ul)
	in4, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer in4.Close()
	var files []*os.File
	f4, _ := in4.(*net.TCPListener).File()
	files = append(files, f4)
	in6addr := ""
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer l6.Close()
		f6, _ := l6.(*net.TCPListener).File()
		files = append(files, f6)
		in6addr = l6.Addr().String()
	}
	// A wildcard IPv6 listener the child accepts a link-local client from, to see how it names the client's zone.
	llAddr, llZone, llFD := "", "", ""
	if ifname, ip := upLinkLocal(); ifname != "" {
		if lll, err := net.Listen("tcp6", "[::]:0"); err == nil {
			defer lll.Close()
			f, _ := lll.(*net.TCPListener).File()
			files = append(files, f)
			llFD = strconv.Itoa(2 + len(files))
			llAddr = net.JoinHostPort(ip+"%"+ifname, strconv.Itoa(lll.Addr().(*net.TCPAddr).Port))
			llZone = ifname
		}
	}
	cmd := exec.Command(exe, "-test.run=^TestWebSandbox$")
	cmd.Env = []string{"FW_SANDBOX_CHILD=1", "FW_ALLOWED=" + allowed, "FW_OUTSIDE=" + outside, "FW_TCP4=" + tcp4.Addr().String(), "FW_UNIX=" + usock, "FW_LL_FD=" + llFD}
	if tcp6 != nil {
		cmd.Env = append(cmd.Env, "FW_TCP6="+tcp6.Addr().String())
	}
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 988, Gid: 988, Groups: []uint32{}}}
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// While the child waits at its "hardened" line, connect to its inherited listeners: they must still accept.
	res := map[string]string{}
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		res[k] = v
		if k == "hardened" {
			for name, addr := range map[string]string{"accept4": in4.Addr().String(), "accept6": in6addr, "acceptll": llAddr} {
				if addr == "" {
					continue
				}
				cn, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					res[name+"-dial"] = err.Error()
					continue
				}
				cn.Write([]byte("hi"))
				cn.Close()
			}
		}
	}
	cmd.Wait()
	for _, k := range []string{"read-outside", "write-allowed", "tcp4", "tcp6", "exec", "inet-socket"} {
		if k == "tcp6" && tcp6 == nil {
			t.Log("no IPv6 loopback here: the IPv6 connect probe is not run")
			continue
		}
		if v := res["before-"+k]; v != "ok" {
			t.Errorf("control: before the hardening %s was %q, so the probe shows nothing", k, v)
		}
		if v := res["after-"+k]; v == "ok" || v == "" {
			t.Errorf("after the hardening %s was %q, want a refusal", k, v)
		}
	}
	// A-5747: the one netlink socket the process may make, a raw NETLINK_ROUTE one, works before and after, so
	// the net package can name an interface; another netlink protocol is made before and refused after.
	for _, k := range []string{"nl-route", "interfaces", "nl-netfilter"} {
		if v := res["before-"+k]; v != "ok" {
			t.Errorf("control: before the hardening %s was %q, so the probe shows nothing", k, v)
		}
	}
	for _, k := range []string{"nl-route", "interfaces"} {
		if v := res["after-"+k]; v != "ok" {
			t.Errorf("after the hardening %s was %q, want it to work", k, v)
		}
	}
	if v := res["after-nl-netfilter"]; v == "ok" || v == "" {
		t.Errorf("after the hardening a NETLINK_NETFILTER socket was %q, want a refusal", v)
	}
	if llZone != "" {
		if v := res["after-llzone"]; v != llZone {
			t.Errorf("a link-local client on %s was named with the zone %q after the hardening, want %q (a number is the netlink lookup refused)", llZone, v, llZone)
		}
	} else {
		t.Log("no link-local address on an up interface here: the zone-name probe is not run")
	}
	for _, k := range []string{"read-allowed", "unix", "accept4", "accept6"} {
		if k == "accept6" && in6addr == "" {
			continue
		}
		if v := res["after-"+k]; v != "ok" {
			t.Errorf("after the hardening %s was %q, want it to work", k, v)
		}
	}
	if res["hardened"] != "yes" {
		t.Fatalf("the child was not hardened: %v", res)
	}
	// Every Unix socket that answers an unprivileged account after the hardening is listed. The way to the core
	// (this test's stand-in) is meant to; the log daemon's intake is open to every account by design (its entries
	// carry the sender's own uid); a socket the box's own packages leave open is a finding to read, not to hide.
	var answering, before []string
	found := 0
	for k, v := range res {
		if p, ok := strings.CutPrefix(k, "sockbefore "); ok {
			found++
			if v == "ok" {
				before = append(before, p)
			}
		}
		if p, ok := strings.CutPrefix(k, "sockafter "); ok && v == "ok" && p != usock {
			answering = append(answering, p)
		}
	}
	slices.Sort(answering)
	slices.Sort(before)
	t.Logf("unix sockets found by the account before the hardening: %d; answering before it: %v", found, before)
	t.Logf("unix sockets that answer the hardened web process besides the way to the core: %v", answering)
	for _, p := range answering {
		if p == "/dev/log" || p == "/run/systemd/journal/dev-log" {
			continue
		}
		t.Errorf("%s answers the web process after the hardening (it is open to the account): close its mode or list it as meant", p)
	}
	if res["sockbefore "+usock] != "ok" || res["sockafter "+usock] != "ok" {
		t.Errorf("control: the way to the core was %q before and %q after", res["sockbefore "+usock], res["sockafter "+usock])
	}

	// The real process, in the rig: serves a login on both families, and has its seccomp filter on.
	r := newWebRig(t, nil)
	pid := webPID(t, r.b)
	if s := procField(t, pid, "Seccomp"); s != "2" {
		t.Errorf("Seccomp: %q, want 2 (a filter)", s)
	}
	for _, f := range fams {
		base := webURL(r.mgmt.gw(f), 443, "")
		code, cookie := formLogin(r.mgmt, base, "alice", webPW)
		if code != "303" || cookie == "" {
			t.Errorf("%v: a login under the sandbox: %s %q", f, code, cookie)
		}
		if code, _ := formLogin(r.mgmt, base, "alice", "wrong"); code != "401" {
			t.Errorf("%v: a wrong password under the sandbox: %s, want 401", f, code)
		}
	}
	if r.b.hasAlarm("web-sandbox") {
		t.Error("web-sandbox is raised though the process started")
	}
}

// unixSockets are the sockets under the places a box keeps them, and /dev/log.
func unixSockets() []string {
	var out []string
	for _, root := range []string{"/run", "/var/run", "/tmp", "/var/tmp", "/dev/shm", "/var/lib", "/dev"} {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSocket != 0 {
				out = append(out, p)
			}
			return nil
		})
	}
	return out
}

func acceptAll(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() { c.Read(make([]byte, 8)); c.Close() }()
	}
}

// sandboxChild probes, hardens, probes again, and says what it saw.
func sandboxChild() {
	say := func(k string, err error) {
		if err == nil {
			fmt.Printf("%s=ok\n", k)
		} else {
			fmt.Printf("%s=%v\n", k, err)
		}
	}
	allowed, outside := os.Getenv("FW_ALLOWED"), os.Getenv("FW_OUTSIDE")
	probe := func(phase string) {
		_, err := os.ReadFile(filepath.Join(outside, "secret.txt"))
		say(phase+"-read-outside", err)
		_, err = os.ReadFile(filepath.Join(allowed, "settings.json"))
		say(phase+"-read-allowed", err)
		f, err := os.OpenFile(filepath.Join(allowed, "w.txt"), os.O_WRONLY, 0)
		if err == nil {
			f.Close()
		}
		say(phase+"-write-allowed", err)
		c, err := net.DialTimeout("tcp", os.Getenv("FW_TCP4"), 2*time.Second)
		if err == nil {
			c.Close()
		}
		say(phase+"-tcp4", err)
		if a := os.Getenv("FW_TCP6"); a != "" {
			c, err := net.DialTimeout("tcp", a, 2*time.Second)
			if err == nil {
				c.Close()
			}
			say(phase+"-tcp6", err)
		} else {
			say(phase+"-tcp6", nil)
		}
		c, err = net.DialTimeout("unix", os.Getenv("FW_UNIX"), 2*time.Second)
		if err == nil {
			c.Close()
		}
		say(phase+"-unix", err)
		say(phase+"-exec", exec.Command("/bin/true").Run())
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err == nil {
			syscall.Close(fd)
		}
		say(phase+"-inet-socket", err)
		for name, proto := range map[string]int{"nl-route": syscall.NETLINK_ROUTE, "nl-netfilter": syscall.NETLINK_NETFILTER} {
			fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
			if err == nil {
				syscall.Close(fd)
			}
			say(phase+"-"+name, err)
		}
		_, err = net.Interfaces()
		say(phase+"-interfaces", err)
	}
	probe("before")
	// Every Unix socket on the box the account can see, found before the hardening and connected to before and
	// after it: Landlock's file rules do not cover a connect by path, so what answers after is what a
	// taken-over web process reaches.
	socks := unixSockets()
	for _, p := range socks {
		c, err := net.DialTimeout("unix", p, time.Second)
		if err == nil {
			c.Close()
		}
		say("sockbefore "+p, err)
	}
	if err := sandbox.WebHarden([]string{allowed}, uint32(os.Getpid())); err != nil {
		fmt.Printf("hardened=%v\n", err)
		return
	}
	fmt.Println("hardened=yes")
	probe("after")
	for _, p := range socks {
		c, err := net.DialTimeout("unix", p, time.Second)
		if err == nil {
			c.Close()
		}
		say("sockafter "+p, err)
	}
	for i, name := range []string{"accept4", "accept6"} {
		f := os.NewFile(uintptr(3+i), name)
		l, err := net.FileListener(f)
		if err != nil {
			if name == "accept6" && os.Getenv("FW_TCP6") == "" {
				continue
			}
			say("after-"+name, err)
			continue
		}
		l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
		say("after-"+name, err)
	}
	if n, err := strconv.Atoi(os.Getenv("FW_LL_FD")); err == nil {
		l, err := net.FileListener(os.NewFile(uintptr(n), "ll"))
		if err != nil {
			say("after-llzone", err)
			return
		}
		l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := l.Accept()
		if err != nil {
			say("after-llzone", err)
			return
		}
		defer c.Close()
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			fmt.Printf("after-llzone=%s\n", a.Zone)
		}
	}
}

// upLinkLocal is an up interface's name and its IPv6 link-local address, "" when there is none.
func upLinkLocal() (string, string) {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() == nil && ipn.IP.IsLinkLocalUnicast() {
				return ifc.Name, ipn.IP.String()
			}
		}
	}
	return "", ""
}
