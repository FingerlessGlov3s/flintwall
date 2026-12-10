//go:build linux

package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ExecAsUpdater runs a program as the updater's own user: uid and gid 994, no other groups, no
// capabilities (a non-root process holds none, and its environment is empty), in /. The download and
// the network half of a check run so (A-1394).
//
// What it prints is kept up to a limit, past which the run fails, so a compromised updater can't fill
// the core's memory (A-1965). Each run starts in a control group of its own, below
// updaterCgroupRoot, and the whole group is killed (cgroup.kill) when the run ends or is cancelled,
// then removed: a process of the updater's uid cannot leave the group, as it can leave a process
// group with setsid(), so nothing of the run outlives it (A-2068). A group that cannot be made is
// a run refused, never one run without it (ErrUpdaterCgroup).
func ExecAsUpdater(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cg, err := newUpdaterRun()
	if err != nil {
		return nil, nil, err
	}
	defer cg.close()
	outR, outW, err := os.Pipe()
	if err != nil {
		cg.end()
		return nil, nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		cg.end()
		return nil, nil, err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = outW, errW
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/var/empty"}
	// Born in its group (clone3 with CLONE_INTO_CGROUP): there is no moment it runs outside it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: cg.fd,
		Credential: &syscall.Credential{Uid: UpdaterUID, Gid: UpdaterUID, Groups: []uint32{}}}
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		cg.end()
		return nil, nil, err
	}
	out, errb := &capped{max: maxUpdaterOut}, &capped{max: maxUpdaterErr}
	var copies sync.WaitGroup
	for _, c := range []struct {
		r *os.File
		w *capped
	}{{outR, out}, {errR, errb}} {
		copies.Add(1)
		go func() {
			defer copies.Done()
			// On the limit the copy stops and the read end closes: the writer gets EPIPE.
			io.Copy(c.w, c.r)
			c.r.Close()
		}()
	}
	done := make(chan struct{})
	var cancelled atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
			cancelled.Store(true)
			cg.kill()
		case <-done:
		}
	}()
	state, err := cmd.Process.Wait()
	close(done)
	// Whatever the run left goes with its group, whatever session or process group it is in. The
	// process group is killed too, as it was before the group existed.
	endErr := cg.end()
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if endErr != nil {
		// Something of the run may still hold its output open: stop reading rather than wait on it.
		outR.Close()
		errR.Close()
	}
	copies.Wait()
	if err == nil && !state.Success() {
		err = &exec.ExitError{ProcessState: state}
	}
	if err != nil && cancelled.Load() && ctx.Err() != nil {
		err = fmt.Errorf("%w: %v", ctx.Err(), err)
	}
	if err == nil && (out.over || errb.over) {
		err = fmt.Errorf("the updater printed more than %d bytes, and was stopped", out.max)
	}
	if err == nil && endErr != nil {
		err = endErr
	}
	return out.b.Bytes(), errb.b.Bytes(), err
}

// updaterCgroupRoot is the parent of every updater run's control group. Each run is a child of it,
// named run-<n>; nothing else is put there. A test points it elsewhere.
var updaterCgroupRoot = "/sys/fs/cgroup/flintwall-updater"

// ErrUpdaterCgroup is a run refused because its control group could not be made or used.
var ErrUpdaterCgroup = errors.New("the updater's run could not be given a control group of its own, so it was not run")

var runSeq atomic.Uint64

// updaterRun is one run's control group: its directory and a descriptor of it for clone3.
type updaterRun struct {
	dir string
	fd  int
}

// newUpdaterRun makes the run's group. The parent must be on a cgroup2 file system whose kernel has
// cgroup.kill (5.14 and later), or the run is refused: without it the group could not be ended whole.
func newUpdaterRun() (*updaterRun, error) {
	fail := func(err error) (*updaterRun, error) { return nil, fmt.Errorf("%w: %v", ErrUpdaterCgroup, err) }
	if err := os.Mkdir(updaterCgroupRoot, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fail(err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(updaterCgroupRoot, &st); err != nil {
		return fail(err)
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return fail(fmt.Errorf("%s is not on a cgroup2 file system", updaterCgroupRoot))
	}
	dir := filepath.Join(updaterCgroupRoot, fmt.Sprintf("run-%d-%d", os.Getpid(), runSeq.Add(1)))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fail(err)
	}
	r := &updaterRun{dir: dir, fd: -1}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); err != nil {
		r.end()
		return fail(fmt.Errorf("this kernel has no cgroup.kill: %v", err))
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		r.end()
		return fail(err)
	}
	r.fd = fd
	return r, nil
}

func (r *updaterRun) kill() error {
	return os.WriteFile(filepath.Join(r.dir, "cgroup.kill"), []byte("1"), 0o644)
}

func (r *updaterRun) close() {
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
}

// end kills everything in the group, waits for it to empty and removes it. A group that does not
// empty is left for the sweep at the core's next start, and said.
func (r *updaterRun) end() error {
	return endCgroup(r.dir, 5*time.Second)
}

// endCgroup kills a run's group, waits up to wait for it to empty, and removes it.
func endCgroup(dir string, wait time.Duration) error {
	procs := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		return strings.TrimSpace(string(b))
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: ending the run's group %s: %v", ErrUpdaterCgroup, dir, err)
	}
	var err error
	for end := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		// rmdir succeeds once the group has no process left (EBUSY until then).
		if err = os.Remove(dir); err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if time.Now().After(end) {
			break
		}
	}
	return fmt.Errorf("%w: the run's group %s did not empty (left: %s): %v", ErrUpdaterCgroup, dir, procs(), err)
}

// SweepUpdaterRuns ends every run's group left below the parent, as a core that stopped or crashed
// during a run leaves one, with whatever the run had started still in it. The core calls it at its
// start, before any run of its own. It says how many it ended.
func SweepUpdaterRuns() (int, error) {
	ents, err := os.ReadDir(updaterCgroupRoot)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrUpdaterCgroup, err)
	}
	n := 0
	var errs []error
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "run-") {
			continue
		}
		if err := endCgroup(filepath.Join(updaterCgroupRoot, e.Name()), 5*time.Second); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// The most of the updater's output kept: fetch-index's is the index and its signatures, a few
// MiB at most, and its errors are a line.
const maxUpdaterOut, maxUpdaterErr = 32 << 20, 1 << 20

// capped keeps what is written up to max bytes, and says if more came.
type capped struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return 0, errTooMuchOutput
	}
	return c.b.Write(p)
}

var errTooMuchOutput = errors.New("too much output")

// ExecNet runs ip and nft for download-via, with a script on stdin when given.
func ExecNet(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return execNetStdin(ctx, "", name, args...)
}

// ExecNetStdin is ExecNet with a script on stdin.
func ExecNetStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, []byte, error) {
	return execNetStdin(ctx, stdin, name, args...)
}

func execNetStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, []byte, error) {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

// killWithChildren makes a cancelled run end the program's whole process group, not only the program:
// fw-update's chroot of the new image's daemon checks is its child, and left running it holds the mounts
// the cancel then has to take down.
func killWithChildren(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
