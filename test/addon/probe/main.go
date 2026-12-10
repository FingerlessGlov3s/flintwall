//go:build linux

// Command probe is a test addon: it runs inside the sandbox and reports, one line each, whether
// what should be refused is refused and what should work works, each refusal with its control. The
// lab packs it with test/addon/pack-probe.sh and reads its lines from the addon log (T-SANDBOX).
//
// Lines are "PROBE <name> pass|FAIL <detail>". It reports "probe done: <n> pass, <m> fail" as its
// status, and stays running so the supervisor counts it healthy.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"flintwall.org/flintwall/sdk/addon"
	"golang.org/x/sys/unix"
)

var pass, fail int

func report(c *addon.Client, name string, ok bool, detail string) {
	word := "pass"
	if ok {
		pass++
	} else {
		word = "FAIL"
		fail++
	}
	line := fmt.Sprintf("PROBE %s %s %s", name, word, detail)
	fmt.Println(line)
	c.Log(context.Background(), "info", line)
}

// refused checks a call fails with the errno it should, beside a control that must succeed.
func errnoOf(err error) syscall.Errno {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e
	}
	return 0
}

func main() {
	ctx := context.Background()
	c, err := addon.New()
	if err != nil {
		fmt.Println("PROBE api FAIL", err)
		os.Exit(1)
	}
	if err := c.Ready(ctx); err != nil {
		fmt.Println("PROBE ready FAIL", err)
	}

	// seccomp: socket families, with AF_INET as the control.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	report(c, "socket-inet", err == nil, fmt.Sprint(err))
	unix.Close(fd)
	fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	report(c, "socket-inet6", err == nil, fmt.Sprint(err))
	unix.Close(fd)
	_, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, 0)
	report(c, "socket-netlink-refused", errnoOf(err) == unix.EPERM, fmt.Sprint(err))
	_, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	report(c, "socket-packet-refused", errnoOf(err) == unix.EPERM, fmt.Sprint(err))
	err = unix.Unshare(unix.CLONE_NEWUSER)
	report(c, "unshare-refused", errnoOf(err) == unix.EPERM, fmt.Sprint(err))
	_, _, e := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
	report(c, "clone3-enosys", e == unix.ENOSYS, e.Error())
	_, _, e = unix.Syscall(unix.SYS_PTRACE, unix.PTRACE_TRACEME, 0, 0)
	report(c, "ptrace-refused", e == unix.EPERM, e.Error())
	_, _, e = unix.Syscall(unix.SYS_BPF, 0, 0, 0)
	report(c, "bpf-refused", e == unix.EPERM, e.Error())

	// Privileges, from the kernel rather than /proc/self/status, as the sandbox has no /proc (A-815).
	// The bounding set: PR_CAPBSET_READ answers 0 for every capability; the controls are the call
	// itself working, and a number past the last capability answering EINVAL. fw-addon-run checks
	// the effective, permitted and inheritable sets empty with capget before it starts the addon;
	// with the bounding set empty, ambient cleared and no_new_privs, an exec can't give any back.
	held, bad := 0, ""
	for cp := 0; cp <= unix.CAP_LAST_CAP; cp++ {
		v, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(cp), 0, 0, 0)
		if err != nil {
			bad = fmt.Sprintf("capability %d: %v", cp, err)
			break
		}
		held += v
	}
	_, past := unix.PrctlRetInt(unix.PR_CAPBSET_READ, 64, 0, 0, 0)
	report(c, "no-capabilities", bad == "" && held == 0 && errnoOf(past) == unix.EINVAL, fmt.Sprintf("%d held %s, past the last %v", held, bad, past))
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	report(c, "no-new-privs", err == nil && nnp == 1, fmt.Sprint(nnp, err))
	report(c, "uid", os.Getuid() >= 3000 && os.Geteuid() == os.Getuid(), fmt.Sprint(os.Getuid()))
	// Its parent is the sandbox's init, pid 1 of its own namespace. Its own pid isn't a test: the
	// init's Go threads take the first few numbers (10 on the lab VM).
	report(c, "pid-namespace", os.Getppid() == 1, fmt.Sprintf("pid %d, parent %d", os.Getpid(), os.Getppid()))

	// The root: what's there, and what isn't.
	_, err = os.Stat("/etc/shadow")
	report(c, "no-shadow", os.IsNotExist(err), fmt.Sprint(err))
	_, err = os.Stat("/usr/sbin/flintwalld")
	report(c, "no-system-binaries", os.IsNotExist(err), fmt.Sprint(err))
	_, err = os.Stat("/etc/resolv.conf")
	report(c, "resolv-conf", err == nil, fmt.Sprint(err))
	err = os.WriteFile("/data/probe-test", []byte("#!/bin/sh\n"), 0o755)
	report(c, "data-writable", err == nil, fmt.Sprint(err))
	err = syscall.Exec("/data/probe-test", []string{"x"}, nil)
	report(c, "data-noexec", errnoOf(err) == unix.EACCES, fmt.Sprint(err))
	err = os.WriteFile("/pkg/probe-test", []byte("x"), 0o644)
	report(c, "pkg-read-only", err != nil, fmt.Sprint(err))
	err = os.WriteFile("/tmp/probe-test", []byte("x"), 0o644)
	report(c, "tmp-writable", err == nil, fmt.Sprint(err))

	// Landlock's scoping: an abstract socket outside the sandbox isn't reachable. Something must
	// listen there (the test request starts socat as root), or the kernel answers "connection
	// refused" before Landlock is asked, which isn't a pass.
	_, err = net.Dial("unix", "@flintwall-probe-outside")
	report(c, "abstract-unix-refused", err != nil && !strings.Contains(err.Error(), "connection refused"), fmt.Sprint(err))

	// The network, from its own config: granted zones reachable, others and the box not.
	r, err := c.Row(ctx, "/addon/probe", "")
	if err != nil {
		report(c, "config", false, fmt.Sprint(err))
	} else {
		try := func(name, field string, want bool) {
			addr, _ := r[field].(string)
			if addr == "" {
				fmt.Printf("PROBE %s skip %s not set\n", name, field)
				return
			}
			conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if conn != nil {
				conn.Close()
			}
			report(c, name, (err == nil) == want, addr+": "+fmt.Sprint(err))
		}
		try("granted-v4", "granted-v4", true)
		try("granted-v6", "granted-v6", true)
		try("denied-v4", "denied-v4", false)
		try("denied-v6", "denied-v6", false)
		try("box-v4", "box-v4", false)
		try("box-v6", "box-v6", false)
	}
	// No /proc at all without host-metrics (A-815): not its own entries, not the box's sockets,
	// neighbours or routes. The controls are the root's other files read above.
	for _, p := range []string{"/proc/self/cmdline", "/proc/net/tcp6", "/proc/net/arp", "/proc/net/route", "/proc/1/status"} {
		_, err = os.ReadFile(p)
		report(c, "no-proc:"+p, os.IsNotExist(err), fmt.Sprint(err))
	}

	c.Status(ctx, fmt.Sprintf("probe done: %d pass, %d fail", pass, fail), false)
	for {
		time.Sleep(time.Hour)
	}
}
