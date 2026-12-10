//go:build linux

package nettest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Every test that runs BIRD fails on any BIRD crash in the kernel log while it ran, its teardown included
// (BIRD-STOP-340-1, A-3131). A teardown stops the box's BIRD and the neighbours', and a crash there was seen by
// nothing: 3.4.0's segmentation fault on a stop with BFD sessions passed every test for that reason. requireBIRD,
// which every BIRD lab calls first, starts the watch, so its cleanup runs after the lab's own (cleanups run last in,
// first out). The kernel log is read from /dev/kmsg by sequence number, so a ring buffer that wrapped or a dmesg
// clear can't hide a line or count one twice.

// birdCrashRe matches the kernel's lines for a BIRD process (or any of its threads, which share the name) ended by a
// fault or a fatal signal: "bird[4745]: segfault at ...", "traps: bird[12] general protection fault ...", and, with
// kernel.print-fatal-signals on, "bird: bird: potentially unexpected fatal signal 6." (no pid; read from the lab's
// 6.18 kernel, A-3087).
var birdCrashRe = regexp.MustCompile(`(^|\s)(traps: )?bird(\[[0-9]+\])?:? .*(segfault at|general protection|trap |potentially unexpected fatal signal)`)

type kmsgLine struct {
	seq uint64
	msg string
}

// readKmsg reads every record the kernel log still holds. A record overwritten while reading (EPIPE) is skipped,
// as the kernel's own readers do.
func readKmsg() ([]kmsgLine, error) {
	fd, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/kmsg: %w", err)
	}
	defer syscall.Close(fd)
	var out []kmsgLine
	buf := make([]byte, 16384)
	for {
		n, err := syscall.Read(fd, buf)
		if err == syscall.EAGAIN {
			return out, nil
		}
		if err == syscall.EPIPE || err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read /dev/kmsg: %w", err)
		}
		// "pri,seq,usec,flags[,...];text\n[ continuation lines]"
		rec := buf[:n]
		semi := bytes.IndexByte(rec, ';')
		if semi < 0 {
			continue
		}
		f := strings.Split(string(rec[:semi]), ",")
		if len(f) < 2 {
			continue
		}
		seq, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		msg, _, _ := strings.Cut(string(rec[semi+1:]), "\n")
		out = append(out, kmsgLine{seq, msg})
	}
}

// kmsgNext is the sequence number the kernel's next log record will have.
func kmsgNext() (uint64, error) {
	lines, err := readKmsg()
	if err != nil {
		return 0, err
	}
	if len(lines) == 0 {
		return 0, nil
	}
	return lines[len(lines)-1].seq + 1, nil
}

// birdCrashesSince is the kernel log's BIRD crash lines from sequence number from on.
func birdCrashesSince(from uint64) ([]string, error) {
	lines, err := readKmsg()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range lines {
		if l.seq >= from && birdCrashRe.MatchString(l.msg) {
			out = append(out, l.msg)
		}
	}
	return out, nil
}

// crashWatchTB is what the watch needs of a test, so its own test can hand it a recorder.
type crashWatchTB interface {
	Helper()
	Cleanup(func())
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

var birdWatched sync.Map // the tests being watched, so a second requireBIRD in one test adds nothing

// watchBirdCrashes fails t if any BIRD process crashes between now and the end of t's cleanups that were registered
// after this call. It turns kernel.print-fatal-signals on (an abort has no other line) and reads it back.
func watchBirdCrashes(t crashWatchTB) {
	t.Helper()
	if _, dup := birdWatched.LoadOrStore(t, true); dup {
		return
	}
	exec.Command("sysctl", "-w", "kernel.print-fatal-signals=1").Run()
	if raw, _ := os.ReadFile("/proc/sys/kernel/print-fatal-signals"); strings.TrimSpace(string(raw)) != "1" {
		birdWatched.Delete(t)
		t.Fatalf("kernel.print-fatal-signals is %q: a BIRD abort would not be in the kernel log", strings.TrimSpace(string(raw)))
	}
	from, err := kmsgNext()
	if err != nil {
		birdWatched.Delete(t)
		t.Fatalf("BIRD crash watch: %v", err)
	}
	t.Cleanup(func() {
		defer birdWatched.Delete(t)
		// A teardown's stop may still be ending: wait (a while, not for ever) for every BIRD process to be gone, so
		// its crash is in the log before it is read.
		poll(10*time.Second, func() bool { out, _ := exec.Command("pidof", "bird").Output(); return len(bytes.TrimSpace(out)) == 0 })
		lines, err := birdCrashesSince(from)
		if err != nil {
			t.Errorf("BIRD crash watch: %v", err)
			return
		}
		if len(lines) > 0 {
			t.Errorf("BIRD crashed during the test or its teardown (kernel log):\n%s", strings.Join(lines, "\n"))
		}
	})
}

// crashRecorder stands for a test in TestBirdCrashWatch: it keeps the cleanups and the errors.
type crashRecorder struct {
	cleanups []func()
	errs     []string
}

func (r *crashRecorder) Helper()          {}
func (r *crashRecorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *crashRecorder) Errorf(format string, a ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, a...))
}
func (r *crashRecorder) Fatalf(format string, a ...any) { panic(fmt.Sprintf(format, a...)) }
func (r *crashRecorder) end() {
	for i := len(r.cleanups) - 1; i >= 0; i-- {
		r.cleanups[i]()
	}
}

// TestBirdCrashWatch proves the watch can fail. A real BIRD, killed with SIGSEGV inside a watched span, must fail
// it, with the kernel's line in the error; one stopped cleanly with SIGTERM (the control) must not, nor must a crash
// from before the span started. And requireBIRD must start the watch for the test that calls it.
func TestBirdCrashWatch(t *testing.T) {
	// In a subtest of its own, as this test crashes BIRD on purpose and its own span must not be watched.
	t.Run("requireBIRD starts the watch", func(st *testing.T) {
		requireBIRD(st)
		if _, ok := birdWatched.Load(st); !ok {
			st.Fatalf("requireBIRD did not start the BIRD crash watch")
		}
	})
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird")
	}
	ns := newNS(t, "bc")
	dir := t.TempDir()
	conf := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(conf, []byte("router id 192.0.2.1;\nprotocol device {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n := 0
	start := func() *exec.Cmd {
		n++
		sock := filepath.Join(dir, fmt.Sprintf("b%d.ctl", n))
		cmd := exec.Command("ip", "netns", "exec", ns.Name, "/usr/sbin/bird", "-f", "-c", conf, "-s", sock, "-P", filepath.Join(dir, fmt.Sprintf("b%d.pid", n)))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if !poll(10*time.Second, func() bool { _, err := os.Stat(sock); return err == nil }) {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("BIRD did not start")
		}
		return cmd
	}
	stop := func(cmd *exec.Cmd, sig syscall.Signal) {
		cmd.Process.Signal(sig)
		cmd.Wait()
	}

	// A crash before the span: not this test's.
	stop(start(), syscall.SIGSEGV)
	time.Sleep(time.Second)

	// The control: a clean stop inside the span.
	clean := &crashRecorder{}
	watchBirdCrashes(clean)
	stop(start(), syscall.SIGTERM)
	clean.end()
	if len(clean.errs) != 0 {
		t.Errorf("control: a clean stop (or the crash before the span) failed the watch: %v", clean.errs)
	}

	// A crash inside the span.
	crash := &crashRecorder{}
	watchBirdCrashes(crash)
	cmd := start()
	pid := cmd.Process.Pid
	stop(cmd, syscall.SIGSEGV)
	crash.end()
	if len(crash.errs) == 0 {
		t.Fatalf("BIRD (pid %d) killed with SIGSEGV did not fail the watch", pid)
	}
	if !strings.Contains(strings.Join(crash.errs, "\n"), "fatal signal 11") {
		t.Errorf("the watch's error does not carry the kernel's line: %v", crash.errs)
	}
}
