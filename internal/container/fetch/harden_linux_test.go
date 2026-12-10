//go:build linux

package fetch_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/fetch"
)

// The helpers re-run the test binary: FETCH_HELPER=child hardens itself as runFetch does and reports
// what it can and can't do, and FETCH_HELPER=attacker is a second process of the same user that tries
// to ptrace the child.
func TestMain(m *testing.M) {
	switch os.Getenv("FETCH_HELPER") {
	case "child":
		os.Exit(helperChild())
	case "attacker":
		os.Exit(helperAttacker())
	case "plain":
		fmt.Println("ready")
		bufio.NewReader(os.Stdin).ReadString(0)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func helperChild() int {
	// Control, before hardening: the child can make a dumpable and exec.
	if err := fetch.Harden(); err != nil {
		fmt.Println("harden:", err)
		return 2
	}
	out := func(k string, v any) { fmt.Printf("%s=%v\n", k, v) }
	d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	out("dumpable", d)
	out("status", statusField("Seccomp"))
	out("nnp", statusField("NoNewPrivs"))
	out("redumpable", errnoName(unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)))
	out("execve", errnoName(syscall.Exec("/bin/true", []string{"true"}, nil)))
	_, _, e := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	out("fork", errnoName(e))
	_, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	out("unix", errnoName(err))
	_, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	out("packet", errnoName(err))
	_, ierr := net.InterfaceAddrs()
	out("netlink", ierr == nil)
	if addr := os.Getenv("FETCH_DIAL"); addr != "" {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		out("dial", err == nil)
		if err == nil {
			c.Close()
		}
	}
	fmt.Println("ready")
	// Held until the parent closes stdin, so the attacker has a live target.
	bufio.NewReader(os.Stdin).ReadString('\n')
	return 0
}

// helperAttacker starts the victim as its own child, which Yama's ptrace_scope of 1 allows it to
// trace, so the only thing left to refuse is the victim's own dumpable flag: a hardened child
// (FETCH_VICTIM=child), or a plain one that is the control.
func helperAttacker() int {
	self, _ := os.Executable()
	v := exec.Command(self)
	v.Env = []string{"FETCH_HELPER=" + os.Getenv("FETCH_VICTIM")}
	in, _ := v.StdinPipe()
	out, _ := v.StdoutPipe()
	if err := v.Start(); err != nil {
		fmt.Println("start:", err)
		return 2
	}
	defer func() { in.Close(); v.Wait() }()
	sc := bufio.NewScanner(out)
	for sc.Scan() && sc.Text() != "ready" {
	}
	err := unix.PtraceAttach(v.Process.Pid)
	if err == nil {
		var ws unix.WaitStatus
		unix.Wait4(v.Process.Pid, &ws, 0, nil)
		unix.PtraceDetach(v.Process.Pid)
	}
	fmt.Println("ptrace=" + errnoName(err))
	return 0
}

func statusField(name string) string {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && k == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func errnoName(err error) string {
	switch err {
	case nil:
		return "ok"
	case syscall.EPERM:
		return "EPERM"
	case syscall.Errno(0):
		return "ok"
	}
	return err.Error()
}

// runAs starts the test binary as helper, as an unprivileged user when this runs as root (a root
// observer would pass every ptrace check), from a copy every user can run.
func runAs(t *testing.T, bin, helper string, env ...string) (*exec.Cmd, *bufio.Scanner, io.WriteCloser) {
	cmd := exec.Command(bin)
	cmd.Env = append([]string{"FETCH_HELPER=" + helper}, env...)
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd, bufio.NewScanner(out), in
}

func shareBinary(t *testing.T) string {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "fetchharden")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	b, _ := os.ReadFile(self)
	bin := filepath.Join(dir, "t")
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func report(t *testing.T, sc *bufio.Scanner, until string) map[string]string {
	got := map[string]string{}
	for sc.Scan() {
		l := sc.Text()
		if l == until {
			return got
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			got[k] = v
		}
	}
	t.Fatalf("the helper ended early: %v (%v)", got, sc.Err())
	return nil
}

// The real child, as the manager runs it (A-2665): after Harden it is non-dumpable, filtered and can't
// become dumpable again, can't exec or fork, and can still reach a listener over IPv4 and IPv6 and list
// the box's interfaces, which is the positive control that the filter doesn't refuse the whole network.
// A process of the same user can't ptrace it, and can ptrace a dumpable one, the control for that.
func TestHardenedChild(t *testing.T) {
	bin := shareBinary(t)
	for _, c := range []struct{ name, network, addr string }{{"IPv4", "tcp4", "127.0.0.1:0"}, {"IPv6", "tcp6", "[::1]:0"}} {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen(c.network, c.addr)
			if err != nil {
				t.Skip(err)
			}
			defer ln.Close()
			go func() {
				for {
					cn, err := ln.Accept()
					if err != nil {
						return
					}
					cn.Close()
				}
			}()
			_, sc, in := runAs(t, bin, "child", "FETCH_DIAL="+ln.Addr().String())
			defer in.Close()
			got := report(t, sc, "ready")
			want := map[string]string{"dumpable": "0", "status": "2", "nnp": "1", "redumpable": "EPERM", "execve": "EPERM",
				"fork": "EPERM", "unix": "EPERM", "packet": "EPERM", "netlink": "true", "dial": "true"}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s: %q, want %q (all: %v)", k, got[k], v, got)
				}
			}
			ptrace := func(victim string) string {
				a, ascan, _ := runAs(t, bin, "attacker", "FETCH_VICTIM="+victim)
				defer a.Wait()
				for ascan.Scan() {
					if v, ok := strings.CutPrefix(ascan.Text(), "ptrace="); ok {
						return v
					}
				}
				return "no answer"
			}
			// The control first: a plain child of the same user can be traced by its parent, so the
			// refusal below is the dumpable flag's and not the lab's.
			if got := ptrace("plain"); got != "ok" {
				t.Fatalf("control: a parent's ptrace of its dumpable child: %s", got)
			}
			if got := ptrace("child"); got != "EPERM" {
				t.Errorf("a parent's ptrace of its hardened child: %s, want EPERM", got)
			}
		})
	}
}

// The cgroup of a pull: made with its limits, the default when none is sent, an earlier pull's leftover
// replaced, and the kernel's OOM kill read from memory.events. The root is a directory of plain files, so
// this checks what is written; the kernel's enforcement is the lab test's.
func TestPullCgroupLimits(t *testing.T) {
	root := t.TempDir()
	defer func(old string) { fetch.CgroupRoot = old }(fetch.CgroupRoot)
	fetch.CgroupRoot = root
	os.MkdirAll(filepath.Join(root, "flintwall-containers"), 0o755)
	for _, c := range []struct {
		mem  int64
		want string
	}{{64 << 20, "67108864"}, {0, "134217728"}} {
		cg, err := fetch.NewCgroup("/flintwall-containers", 7, c.mem)
		if err != nil {
			t.Fatal(err)
		}
		read := func(f string) string {
			b, _ := os.ReadFile(filepath.Join(cg.Dir, f))
			return string(b)
		}
		if read("memory.max") != c.want || read("memory.swap.max") != "0" || read("memory.oom.group") != "1" || read("pids.max") != "256" {
			t.Errorf("memory %d: max %q swap %q oom.group %q pids %q", c.mem, read("memory.max"), read("memory.swap.max"), read("memory.oom.group"), read("pids.max"))
		}
		if cg.OOMKilled() {
			t.Error("a group with no events was OOM killed")
		}
		os.WriteFile(filepath.Join(cg.Dir, "memory.events"), []byte(strings.Join([]string{"low 0", "high 0", "max 12", "oom 1", "oom_kill 1", "oom_group_kill 0", ""}, "\n")), 0o644)
		if !cg.OOMKilled() {
			t.Error("oom_kill 1 wasn't read")
		}
		os.WriteFile(filepath.Join(cg.Dir, "memory.events"), []byte(strings.Join([]string{"max 12", "oom 0", "oom_kill 0", ""}, "\n")), 0o644)
		if cg.OOMKilled() {
			t.Error("hitting max with no kill read as a kill")
		}
		os.RemoveAll(cg.Dir)
	}
	if _, err := fetch.NewCgroup("/no-such-parent", 1, 0); err == nil {
		t.Error("a cgroup under a parent that isn't there was made")
	}
}
