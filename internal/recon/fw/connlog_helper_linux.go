//go:build linux

package fw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/compile/nft"
)

// helperExitSocket is the helper's exit status when a socket the core handed it failed: the core
// opens new ones for the next.
const helperExitSocket = 3


// helperSockets is the log group's socket and conntrack's events socket, which the core opens, as
// that needs CAP_NET_ADMIN, and hands each helper it starts: the helper needs no privilege to read
// them, and a helper started again reads on where the last stopped, the group's numbering unbroken,
// with what came meanwhile waiting in the sockets' 32 MiB (A-765).
type helperSockets struct {
	log, events *os.File
	logBuffer   int
	evBuffer    int
}

func openHelperSockets() (*helperSockets, error) {
	lfd, lb, err := openLogGroup(nft.LogGroup)
	if err != nil {
		return nil, err
	}
	efd, eb, err := netfilterSocket(1<<(nfnlgrpCtNew-1) | 1<<(nfnlgrpCtDestroy-1))
	if err != nil {
		unix.Close(lfd)
		return nil, fmt.Errorf("conntrack events: %w", err)
	}
	return &helperSockets{log: os.NewFile(uintptr(lfd), "connection log group"), events: os.NewFile(uintptr(efd), "conntrack events"), logBuffer: lb, evBuffer: eb}, nil
}

func (s *helperSockets) close() {
	if s != nil {
		s.log.Close()
		s.events.Close()
	}
}

// helperCred is who the helper runs as: user by name or as uid:gid, with no supplementary groups.
// "" is the core's own.
func helperCred(name string) (*syscall.Credential, error) {
	if name == "" {
		return nil, nil
	}
	var uid, gid int
	if a, b, ok := strings.Cut(name, ":"); ok {
		u, err1 := strconv.Atoi(a)
		g, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("connection log user %q: not uid:gid", name)
		}
		uid, gid = u, g
	} else {
		u, err := user.Lookup(name)
		if err != nil {
			return nil, fmt.Errorf("connection log user %q: %w", name, err)
		}
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	if uid == 0 {
		return nil, fmt.Errorf("connection log user %q is root", name)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}, nil
}

// run starts the helper and starts it again whenever it stops, until ctx ends (supervise).
func (h *connHelper) run(ctx context.Context, log *slog.Logger) {
	// Pdeathsig fires when the OS thread that forked the helper exits, not when the process does. The
	// thread is held for as long as this goroutine runs, and never given back, so it ends with the
	// supervisor and the Go runtime can't retire it while a helper is up (Go issue 27505).
	runtime.LockOSThread()
	defer func() {
		h.bound.Store(false)
		h.sockets.close()
		h.sockets = nil
	}()
	once := h.once
	if h.spawn != nil {
		once = h.spawn
	}
	h.supervise(ctx, log, func() (string, error) { return once(ctx, log) }, func(d time.Duration) { sleep(ctx, d) })
}

// once runs one helper until it goes. why is how it ended; err is a failure to start it.
func (h *connHelper) once(ctx context.Context, log *slog.Logger) (why string, err error) {
	if h.sockets == nil {
		if h.sockets, err = openHelperSockets(); err != nil {
			return "", err
		}
		h.bound.Store(true)
	}
	cred, err := helperCred(h.user)
	if err != nil {
		return "", err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	// Room for a tick's lines at a flood's rate, so neither side waits on the other
	for _, fd := range fds {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 8<<20)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20)
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "connection log helper"), os.NewFile(uintptr(fds[1]), "connection log helper's end")
	conn, err := net.FileConn(ours)
	ours.Close()
	if err != nil {
		theirs.Close()
		return "", err
	}
	// fd 3 the core, 4 the log group, 5 the events. Nothing from the core's environment; its own
	// uid with no capabilities, and the kernel ends it if the core goes.
	cmd := exec.Command(h.path, "run", "--sockets")
	cmd.ExtraFiles = []*os.File{theirs, h.sockets.log, h.sockets.events}
	cmd.Env = []string{}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: cred}
	h.mu.Lock()
	h.stats = nil
	h.mu.Unlock()
	if err := cmd.Start(); err != nil {
		theirs.Close()
		conn.Close()
		return "", err
	}
	theirs.Close()
	pid := cmd.Process.Pid
	// Before it's given the IP database, so it can lock it
	if err := unix.Prlimit(pid, unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: helperMemlock, Max: helperMemlock}, nil); err != nil {
		log.Warn("connection log helper: the IP database can't be locked in memory", "error", err)
	}
	h.wmu.Lock()
	h.conn = conn
	h.wmu.Unlock()
	done := make(chan struct{})
	h.mu.Lock()
	h.done = done
	h.mu.Unlock()
	h.setState("starting", pid)
	log.Info("connection log helper started", "path", h.path, "pid", pid, "user", h.user)
	// A helper that stops sending its stats frame is ended, and said (it has stopped, though it is
	// still there)
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go h.watch(stopWatch, func() { _ = cmd.Process.Kill() }, time.Now)
	h.hello()
	var asked atomic.Bool
	stop := context.AfterFunc(ctx, func() {
		asked.Store(true)
		h.send('X', nil)
	})
	serr := h.serve(conn, func(s string) { log.Warn("connection log helper", "said", s) })
	stop()
	h.wmu.Lock()
	if h.conn != nil {
		h.conn.Close()
		h.conn = nil
	}
	h.wmu.Unlock()
	// A helper that stops talking is stopped: it can't be made to talk again.
	if serr != nil && !errors.Is(serr, os.ErrClosed) && ctx.Err() == nil {
		cmd.Process.Kill()
	}
	werr := cmd.Wait()
	close(done)
	st := cmd.ProcessState
	code, sig := st.ExitCode(), ""
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		sig = ws.Signal().String()
	}
	fresh := code == helperExitSocket
	if fresh {
		h.sockets.close()
		h.sockets = nil
	}
	why = exitWords(code, sig)
	h.mu.Lock()
	if h.killedFor != "" {
		why += " (" + h.killedFor + ")"
		h.killedFor = ""
	}
	h.mu.Unlock()
	h.stopped(why, asked.Load() || ctx.Err() != nil, fresh)
	if werr != nil && ctx.Err() == nil {
		log.Warn("connection log helper", "stopped", why, "read", serr)
	}
	return why, nil
}

// stop asks the helper to write what it holds and go, and waits a little for it.
func (h *connHelper) stop() {
	h.send('X', nil)
	h.mu.Lock()
	done := h.done
	h.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}
