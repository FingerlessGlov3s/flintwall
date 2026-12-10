//go:build linux

package logd_test

// A-3044: logd's worker runs behind a system call filter and an address space limit. These start the
// shipped command, parent and worker, as root on a lab VM (test/lab/run-logd-tests.sh), and need
// LOGD_BINARY as the package's other tests do.

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon/logging"
	"flintwall.org/flintwall/internal/testenv"
)

type outBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *outBuf) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *outBuf) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func until(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return f()
}

// confinedLogd starts the shipped command split in two, with extra flags, and stops it with the test.
// It returns the parent's pid, the control socket, /dev/log's path and what the parent says.
func confinedLogd(t *testing.T, extra ...string) (int, string, string, *outBuf) {
	t.Helper()
	bin := os.Getenv("LOGD_BINARY")
	if bin == "" {
		t.Skip("lab tier: needs LOGD_BINARY, the built flintwall-logd from rust/logd (test/lab/run-logd-tests.sh builds it)")
	}
	testenv.NeedRoot(t, "root is needed")
	dir, err := os.MkdirTemp("/tmp", "logd-confine-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	sock, devlog := filepath.Join(dir, "logd.sock"), filepath.Join(dir, "log")
	args := append([]string{"-user", "64999:64999", "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
		"-socket", sock, "-dev-log", devlog, "-kmsg="}, extra...)
	cmd := exec.Command(bin, args...)
	out := &outBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		t.Logf("logd said:\n%s", out)
		os.RemoveAll(dir)
	})
	if !until(5*time.Second, func() bool { _, err := os.Stat(sock); return err == nil }) {
		t.Fatalf("no control socket: %s", out)
	}
	return cmd.Process.Pid, sock, devlog, out
}

// workerOf is the parent's child, the worker, or 0.
func workerOf(parent int) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", parent))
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

func procField(pid int, file, key string) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, file))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, key) {
			return strings.TrimSpace(strings.TrimPrefix(l, key))
		}
	}
	return ""
}

func status(t *testing.T, sock string) logd.Status {
	t.Helper()
	var st logd.Status
	var err error
	if !until(10*time.Second, func() bool { st, err = logd.NewClient(sock).Status(context.Background()); return err == nil }) {
		t.Fatalf("status: %v", err)
	}
	return st
}

// threadNamed is the worker's thread of that name.
func threadNamed(pid int, name string) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*", pid))
	for _, task := range tasks {
		comm, _ := os.ReadFile(filepath.Join(task, "comm"))
		if strings.TrimSpace(string(comm)) == name {
			var tid int
			fmt.Sscan(filepath.Base(task), &tid)
			return tid
		}
	}
	return 0
}

// makeCall makes the thread tid make system call nr, with a first argument of 0, in place of the next
// call it enters: attached by ptrace, stopped at a call's entry, its number changed, and let go. The
// kernel checks the filter after the tracer's change (since 4.8), so the filter sees nr.
func makeCall(t *testing.T, tid int, nr uint64) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := syscall.PtraceAttach(tid); err != nil {
		t.Fatalf("attach %d: %v", tid, err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(tid, &ws, syscall.WALL, nil); err != nil {
		t.Fatal(err)
	}
	// The kernel says which stop is a call's entry only to a tracer that asked for syscall stops to
	// be marked
	if err := syscall.PtraceSetOptions(tid, syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		t.Fatal(err)
	}
	const getSyscallInfo = 0x420e
	for i := 0; i < 50; i++ {
		if err := syscall.PtraceSyscall(tid, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Wait4(tid, &ws, syscall.WALL, nil); err != nil {
			t.Fatal(err)
		}
		var info [88]byte
		if _, _, e := syscall.Syscall6(syscall.SYS_PTRACE, getSyscallInfo, uintptr(tid), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0); e != 0 {
			t.Fatalf("PTRACE_GET_SYSCALL_INFO: %v", e)
		}
		if info[0] != 1 { // not a call's entry
			continue
		}
		var r syscall.PtraceRegs
		if err := syscall.PtraceGetRegs(tid, &r); err != nil {
			t.Fatal(err)
		}
		r.Orig_rax, r.Rdi = nr, 0
		if err := syscall.PtraceSetRegs(tid, &r); err != nil {
			t.Fatal(err)
		}
		if err := syscall.PtraceDetach(tid); err != nil {
			t.Fatal(err)
		}
		return
	}
	syscall.PtraceDetach(tid)
	t.Fatal("the thread entered no call")
}

// TestWorkerSystemCallFilter: the worker runs with a filter (Seccomp 2) and no_new_privs, and the
// parent doesn't (it is not confined by this). A call the worker never makes, put in its pipeline
// thread's place by a tracer, ends it with SIGSYS; the parent starts it again, says how it stopped,
// counts it in status, and the core's logging subsystem raises logd-worker-restarted from that
// status; the new worker takes a message. The controls: the same injection of getpid, which is on the
// list, and the worker lives with no restart counted and no alarm.
func TestWorkerSystemCallFilter(t *testing.T) {
	for _, tc := range []struct {
		name string
		nr   uint64
		dies bool
	}{
		{"getpid, on the list", 39, false},
		{"getppid, not on the list", 110, true},
		{"unshare, not on the list", 272, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, sock, devlog, out := confinedLogd(t)
			var worker int
			if !until(5*time.Second, func() bool { worker = workerOf(parent); return worker != 0 && threadNamed(worker, "pipeline") != 0 }) {
				t.Fatalf("no worker: %s", out)
			}
			status(t, sock)
			if s, n := procField(worker, "status", "Seccomp:"), procField(worker, "status", "NoNewPrivs:"); s != "2" || n != "1" {
				t.Fatalf("the worker: Seccomp %q NoNewPrivs %q", s, n)
			}
			if s := procField(parent, "status", "Seccomp:"); s != "0" {
				t.Errorf("control: the parent has Seccomp %q", s)
			}
			makeCall(t, threadNamed(worker, "pipeline"), tc.nr)
			ctx := context.Background()
			sub := logging.New(logging.Options{Client: logd.NewClient(sock)})
			if !tc.dies {
				time.Sleep(time.Second)
				st := status(t, sock)
				if w := workerOf(parent); w != worker || st.WorkerRestarts != 0 {
					t.Fatalf("control: the worker %d is now %d, restarts %d, %q", worker, w, st.WorkerRestarts, st.WorkerLastExit)
				}
				for _, a := range sub.Alerts(ctx, nil) {
					if a.Kind == "logd-worker-restarted" {
						t.Errorf("control: %+v", a)
					}
				}
				return
			}
			if !until(10*time.Second, func() bool { w := workerOf(parent); return w != 0 && w != worker }) {
				t.Fatalf("the worker %d was not started again: %s", worker, out)
			}
			st := status(t, sock)
			if st.WorkerRestarts != 1 || st.WorkerLastExit != "signal: bad system call" {
				t.Errorf("status: restarts %d, last exit %q", st.WorkerRestarts, st.WorkerLastExit)
			}
			if !strings.Contains(out.String(), "the worker stopped (signal: bad system call) and is started again") {
				t.Errorf("the parent didn't say it: %s", out)
			}
			var raised []string
			for _, a := range sub.Alerts(ctx, nil) {
				raised = append(raised, a.Kind+": "+a.Detail)
			}
			if !strings.Contains(strings.Join(raised, "\n"), "logd-worker-restarted: flintwall-logd's worker stopped (signal: bad system call)") {
				t.Errorf("alarms: %q", raised)
			}
			// The new worker works: a message through /dev/log reaches memory
			setMemoryConfig(t, sock)
			m := fmt.Sprintf("after-the-filter-%d", time.Now().UnixNano())
			sendSyslog(t, devlog, "<14>test: "+m)
			if !until(5*time.Second, func() bool {
				es, err := logd.NewClient(sock).Read(ctx, logd.Filter{Actions: []string{"m"}, Text: m})
				return err == nil && len(es) == 1
			}) {
				t.Errorf("the new worker didn't take a message")
			}
			t.Logf("RESULT %s: worker %d ended, %d started; status restarts %d, %q; alarms %q", tc.name, worker, workerOf(parent), st.WorkerRestarts, st.WorkerLastExit, raised)
		})
	}
}

func setMemoryConfig(t *testing.T, sock string) {
	t.Helper()
	cfg := logd.Config{Kernel: false, NflogGroup: -1, Revision: 1,
		Actions: []logd.Action{{Name: "m", Target: "memory", MemoryLines: 65535}},
		Rules:   []logd.Rule{{ID: "r", Severity: logd.Debug, Action: "m", Facility: -1}}}
	if _, err := logd.NewClient(sock).SetConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
}

func sendSyslog(t *testing.T, devlog, line string) error {
	t.Helper()
	c, err := net.Dial("unixgram", devlog)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(line))
	return err
}

// TestWorkerMemoryLimit: the worker's address space is limited, as /proc says, and the limit holds:
// a memory action of 65,535 lines filled with 60 KiB messages through /dev/log (3.8 GiB if kept)
// ends a worker limited to 100 MiB (a memory action holds at most 64 MiB by weight now, so the limit is below that and the worker's own base), which is started again, said and counted, and the parent lives.
// The control: the same flood with the default limit (half the VM's memory, at least 1 GiB) and a
// memory action of 2,000 lines (117 MiB) is held with no restart.
func TestWorkerMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flag  string
		lines int
		dies  bool
	}{
		{"default limit, 2000 lines", "", 2000, false},
		{"100 MiB, 65535 lines", "-worker-memory=104857600", 65535, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var extra []string
			if tc.flag != "" {
				extra = append(extra, tc.flag)
			}
			parent, sock, devlog, out := confinedLogd(t, extra...)
			var worker int
			if !until(5*time.Second, func() bool { worker = workerOf(parent); return worker != 0 }) {
				t.Fatalf("no worker: %s", out)
			}
			status(t, sock)
			limit := procField(worker, "limits", "Max address space")
			want := "104857600"
			if tc.flag == "" {
				want = ""
			}
			if f := strings.Fields(limit); len(f) < 2 || (want != "" && f[0] != want) || f[0] == "unlimited" {
				t.Fatalf("the worker's address space limit: %q", limit)
			}
			if f := strings.Fields(procField(parent, "limits", "Max address space")); len(f) == 0 || f[0] != "unlimited" {
				t.Errorf("control: the parent is limited: %v", f)
			}
			cfg := logd.Config{Kernel: false, NflogGroup: -1, Revision: 1,
				Actions: []logd.Action{{Name: "m", Target: "memory", MemoryLines: tc.lines}},
				Rules:   []logd.Rule{{ID: "r", Severity: logd.Debug, Action: "m", Facility: -1}}}
			if _, err := logd.NewClient(sock).SetConfig(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			body := strings.Repeat("x", 60<<10)
			sent := 0
			for i := 0; i < 6000 && workerOf(parent) == worker; i++ {
				if sendSyslog(t, devlog, fmt.Sprintf("<14>flood: %d %s", i, body)) == nil {
					sent++
				}
				if i%50 == 0 {
					time.Sleep(5 * time.Millisecond)
				}
			}
			ended := until(10*time.Second, func() bool { w := workerOf(parent); return w != 0 && w != worker })
			st := status(t, sock)
			t.Logf("RESULT %s: limit %q, %d datagrams sent, worker ended %v, restarts %d, %q, VmPeak of the worker now %s",
				tc.name, limit, sent, ended, st.WorkerRestarts, st.WorkerLastExit, procField(workerOf(parent), "status", "VmPeak:"))
			if !tc.dies {
				if ended || st.WorkerRestarts != 0 {
					t.Fatalf("control: the worker stopped (%q) under the default limit", st.WorkerLastExit)
				}
				return
			}
			if !ended || st.WorkerRestarts != 1 || st.WorkerLastExit == "" {
				t.Fatalf("the limit didn't end the worker: ended %v, restarts %d, %q\n%s", ended, st.WorkerRestarts, st.WorkerLastExit, out)
			}
			if syscall.Kill(parent, 0) != nil {
				t.Fatal("the parent died")
			}
		})
	}
}

// TestWorkerSurvivesAClockStepBack: an entry on a disk file made before the clock is stepped back is
// ahead of the clock afterwards, so the sink moves the file's mtime on to it (utimensat on the open
// file), which the worker's filter must allow: no SIGSYS, no restart, no logd-worker-restarted alarm,
// and the file's mtime really is ahead of the clock. The control: the same run with no step, where the
// mtime is not ahead and nothing is moved. Steps the VM's clock (as root, on a lab VM) and puts it
// back, by the monotonic time that passed, when the test ends.
func TestWorkerSurvivesAClockStepBack(t *testing.T) {
	for _, step := range []bool{false, true} {
		name := "no step, the control"
		if step {
			name = "a step back of an hour"
		}
		t.Run(name, func(t *testing.T) {
			parent, sock, devlog, out := confinedLogd(t)
			var worker int
			if !until(5*time.Second, func() bool { worker = workerOf(parent); return worker != 0 && threadNamed(worker, "pipeline") != 0 }) {
				t.Fatalf("no worker: %s", out)
			}
			status(t, sock)
			ctx := context.Background()
			cfg := logd.Config{Kernel: false, NflogGroup: -1, Revision: 1,
				Actions: []logd.Action{{Name: "d", Target: "disk", DiskFileName: "log", DiskMaxSize: 1 << 20, DiskFileCount: 2}},
				Rules:   []logd.Rule{{ID: "r", Severity: logd.Debug, Action: "d", Facility: -1}}}
			if _, err := logd.NewClient(sock).SetConfig(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			read := func(m string) bool {
				es, err := logd.NewClient(sock).Read(ctx, logd.Filter{Actions: []string{"d"}, Text: m})
				return err == nil && len(es) == 1
			}
			before := fmt.Sprintf("before-the-step-%d", time.Now().UnixNano())
			sendSyslog(t, devlog, "<14>test: "+before)
			if !until(5*time.Second, func() bool { return read(before) }) {
				t.Fatalf("no entry on the disk file: %s", out)
			}
			if step {
				const back = time.Hour
				at := time.Now()
				tv := syscall.NsecToTimeval(at.Add(-back).UnixNano())
				if err := syscall.Settimeofday(&tv); err != nil {
					t.Skipf("cannot step the clock: %v", err)
				}
				t.Cleanup(func() {
					// the clock is the true time less the hour: put the hour back
					tv := syscall.NsecToTimeval(time.Now().Add(back).UnixNano())
					syscall.Settimeofday(&tv)
				})
			}
			after := fmt.Sprintf("after-the-step-%d", time.Now().UnixNano())
			sendSyslog(t, devlog, "<14>test: "+after)
			if !until(5*time.Second, func() bool { return read(after) }) {
				t.Fatalf("the entry after the step did not reach the file: %s", out)
			}
			// two flushes' time, for the stamp
			time.Sleep(3 * time.Second)
			st := status(t, sock)
			if w := workerOf(parent); w != worker || st.WorkerRestarts != 0 {
				t.Errorf("the worker %d is now %d, restarts %d, %q\n%s", worker, w, st.WorkerRestarts, st.WorkerLastExit, out)
			}
			for _, a := range logging.New(logging.Options{Client: logd.NewClient(sock)}).Alerts(ctx, nil) {
				if a.Kind == "logd-worker-restarted" {
					t.Errorf("alarm: %+v", a)
				}
			}
			files, _ := filepath.Glob(filepath.Join(filepath.Dir(devlog), "var", "log*"))
			var newest time.Time
			for _, f := range files {
				if fi, err := os.Stat(f); err == nil && fi.ModTime().After(newest) {
					newest = fi.ModTime()
				}
			}
			ahead := newest.After(time.Now().Add(30 * time.Minute))
			if len(files) == 0 || ahead != step {
				t.Errorf("files %v: newest mtime %v, now %v: ahead of the clock by 30 minutes %v, want %v", files, newest, time.Now(), ahead, step)
			}
			t.Logf("RESULT step=%v: worker %d, restarts %d, newest mtime %v ahead %v", step, worker, st.WorkerRestarts, newest.Format(time.RFC3339), ahead)
		})
	}
}

// openIn makes the thread tid open path read-only, with openat in place of the next call it enters, and
// says what the kernel answered: a descriptor, which is closed again in the thread, or -errno. The path
// is written below the thread's stack pointer, where nothing lives while it is stopped. The call it was
// entering is then made as it would have been: the registers put back and the instruction run again.
func openIn(t *testing.T, tid int, path string, flags uint64) int64 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := syscall.PtraceAttach(tid); err != nil {
		t.Fatalf("attach %d: %v", tid, err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(tid, &ws, syscall.WALL, nil); err != nil {
		t.Fatal(err)
	}
	defer syscall.PtraceDetach(tid)
	if err := syscall.PtraceSetOptions(tid, syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		t.Fatal(err)
	}
	// to the next call's entry
	const getSyscallInfo = 0x420e
	step := func() {
		if err := syscall.PtraceSyscall(tid, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Wait4(tid, &ws, syscall.WALL, nil); err != nil {
			t.Fatal(err)
		}
	}
	entry := false
	for i := 0; i < 50 && !entry; i++ {
		step()
		var info [88]byte
		if _, _, e := syscall.Syscall6(syscall.SYS_PTRACE, getSyscallInfo, uintptr(tid), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0); e != 0 {
			t.Fatalf("PTRACE_GET_SYSCALL_INFO: %v", e)
		}
		entry = info[0] == 1
	}
	if !entry {
		t.Fatal("the thread entered no call")
	}
	var saved syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &saved); err != nil {
		t.Fatal(err)
	}
	addr := uintptr((saved.Rsp - 16384) &^ 15)
	if _, err := syscall.PtracePokeData(tid, addr, append([]byte(path), 0)); err != nil {
		t.Fatalf("writing the path: %v", err)
	}
	const atFDCWD = ^uint64(99) // -100
	r := saved
	r.Orig_rax, r.Rdi, r.Rsi, r.Rdx, r.R10 = syscall.SYS_OPENAT, atFDCWD, uint64(addr), flags|syscall.O_CLOEXEC, 0
	if err := syscall.PtraceSetRegs(tid, &r); err != nil {
		t.Fatal(err)
	}
	step() // to the call's exit
	if err := syscall.PtraceGetRegs(tid, &r); err != nil {
		t.Fatal(err)
	}
	got := int64(r.Rax)
	if got >= 0 {
		// close it in the thread: the syscall instruction again, as close
		c := r
		c.Rip -= 2
		c.Rax, c.Rdi = syscall.SYS_CLOSE, uint64(got)
		if err := syscall.PtraceSetRegs(tid, &c); err != nil {
			t.Fatal(err)
		}
		step() // close's entry
		step() // and exit
	}
	// the call it was entering, made again
	back := saved
	back.Rip -= 2
	back.Rax = saved.Orig_rax
	if err := syscall.PtraceSetRegs(tid, &back); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestWorkerLandlock: the worker is held by Landlock to its own directories (A-3985). A file outside them
// that its uid may read (the test's own, mode 0644 in a directory anyone may enter) is refused with
// EACCES when the worker's pipeline thread is made to open it; its log directory, read the same way, is
// opened. Without the sandbox the outside file opens (the break check removes it), and a process of the
// worker's uid with no sandbox reads it. The worker lives through all of it: no restart counted. Not a network test,
// so there is no IPv4 or IPv6 side to it.
func TestWorkerLandlock(t *testing.T) {
	parent, sock, _, out := confinedLogd(t)
	dir := filepath.Dir(sock)
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("not the worker's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(outside, 0o644)
	var w int
	if !until(5*time.Second, func() bool { w = workerOf(parent); return w != 0 && threadNamed(w, "pipeline") != 0 }) {
		t.Fatalf("no worker with a pipeline thread: %s", out)
	}
	tid := threadNamed(w, "pipeline")
	before := status(t, sock).WorkerRestarts
	// the control first: its own log directory opens
	if got := openIn(t, tid, filepath.Join(dir, "var"), syscall.O_RDONLY|syscall.O_DIRECTORY); got < 0 {
		t.Fatalf("control: the worker's own log directory did not open: %d (%v)", got, syscall.Errno(-got))
	}
	got := openIn(t, tid, outside, syscall.O_RDONLY)
	if got != -int64(syscall.EACCES) {
		t.Errorf("a file outside the worker's directories: %d, want -EACCES (%d): the worker is not held by Landlock", got, -int64(syscall.EACCES))
	}
	// and one in the state directory's parent that is not on the list (/etc/passwd is world-readable)
	if got := openIn(t, tid, "/etc/passwd", syscall.O_RDONLY); got != -int64(syscall.EACCES) {
		t.Errorf("/etc/passwd: %d, want -EACCES", got)
	}
	// control: the same files are readable by the worker's uid with no sandbox
	for _, f := range []string{outside, "/etc/passwd"} {
		cat := exec.Command("/bin/cat", f)
		cat.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 64999, Gid: 64999}}
		if b, err := cat.Output(); err != nil || len(b) == 0 {
			t.Fatalf("control: %s read as the worker's uid with no sandbox: %v", f, err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if w2, st := workerOf(parent), status(t, sock); w2 != w || st.WorkerRestarts != before {
		t.Fatalf("the worker %d is now %d, restarts %d then %d: %s", w, w2, before, st.WorkerRestarts, out)
	}
}
