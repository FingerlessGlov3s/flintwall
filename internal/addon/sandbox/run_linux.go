//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Command starts fw-addon-run for a spec: in new mount, PID, IPC, UTS and cgroup namespaces, not a
// network one (audit: "Namespaces"), straight into the addon's cgroup, so nothing it starts is ever
// outside it. The spec goes on stdin.
func Command(helper string, s Spec, cgroupFD int, stdout, stderr io.Writer) (*exec.Cmd, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go func() { w.Write(b); w.Close() }()
	cmd := &exec.Cmd{Path: helper, Args: []string{"fw-addon-run", s.Name}, Stdin: r, Stdout: stdout, Stderr: stderr,
		Env: []string{}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		UseCgroupFD: true, CgroupFD: cgroupFD,
		Pdeathsig: syscall.SIGKILL,
	}
	return cmd, nil
}

// Run is fw-addon-run: it reads a spec from stdin and becomes the addon's init. It builds the
// root, drops every privilege, applies Landlock and seccomp, then starts the addon and reaps
// whatever it leaves, passing on SIGTERM. Any step failing stops the start: an addon never runs
// with less of its sandbox than the spec says (fail closed).
func Run() int {
	var s Spec
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&s); err != nil {
		fmt.Fprintln(os.Stderr, "fw-addon-run: reading the spec:", err)
		return 125
	}
	runtime.LockOSThread()
	if err := enter(s); err != nil {
		fmt.Fprintln(os.Stderr, "fw-addon-run:", s.Name+":", err)
		return 125
	}
	return supervise(s)
}

func enter(s Spec) error {
	if err := unix.Sethostname([]byte(s.Hostname)); err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mounts private: %w", err)
	}
	if err := os.MkdirAll(s.Root, 0o755); err != nil {
		return err
	}
	for i, m := range s.Mounts {
		target := filepath.Join(s.Root, m.Target)
		if i > 0 {
			if err := mountpoint(m, target); err != nil {
				return err
			}
		}
		if err := mount(m, target); err != nil {
			return fmt.Errorf("mount %s: %w", m.Target, err)
		}
	}
	for _, p := range s.Masks {
		t := filepath.Join(s.Root, p)
		if _, err := os.Stat(t); err != nil {
			continue
		}
		if err := unix.Mount("tmpfs", t, "tmpfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=0"); err != nil {
			return fmt.Errorf("masking %s: %w", p, err)
		}
	}
	old := filepath.Join(s.Root, ".old")
	if err := os.Mkdir(old, 0o700); err != nil {
		return err
	}
	if err := unix.PivotRoot(s.Root, old); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	if err := unix.Unmount("/.old", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("leaving the old root: %w", err)
	}
	os.Remove("/.old")
	if err := unix.Mount("", "/", "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return fmt.Errorf("making the root read-only: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(s.NoFile), Max: uint64(s.NoFile)}); err != nil {
		return err
	}
	if err := dropPrivileges(s); err != nil {
		return err
	}
	// Changing user cleared the parent-death signal the core set at clone (prctl(2): it's cleared
	// when the effective or filesystem user or group changes), so set it again. Without it the
	// sandbox outlived the core: on the lab VM a core stopped, or restarted for a new addon
	// (A-666), left the addon running, and the next core started a second one in its cgroup.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("parent-death signal: %w", err)
	}
	if err := landlock(s); err != nil {
		return fmt.Errorf("landlock: %w", err)
	}
	return seccomp(s.Sockopts)
}

func mountpoint(m Mount, target string) error {
	if m.Bind {
		fi, err := os.Stat(m.Source)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.Target, err)
		}
		if !fi.IsDir() {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			return f.Close()
		}
	}
	return os.MkdirAll(target, 0o755)
}

func mount(m Mount, target string) error {
	var flags uintptr = unix.MS_NOSUID
	dev := m.Target == "/dev" || filepath.Dir(m.Target) == "/dev"
	if !dev {
		flags |= unix.MS_NODEV
	}
	if m.NoExec {
		flags |= unix.MS_NOEXEC
	}
	if !m.Bind {
		if m.ReadOnly {
			flags |= unix.MS_RDONLY
		}
		return unix.Mount(m.Source, target, m.FSType, flags, m.Data)
	}
	if err := unix.Mount(m.Source, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	// A bind mount takes its flags only on a remount.
	if m.ReadOnly {
		flags |= unix.MS_RDONLY
	}
	return unix.Mount("", target, "", unix.MS_BIND|unix.MS_REMOUNT|flags, "")
}

const (
	secbitNoroot            = 1 << 0
	secbitNorootLocked      = 1 << 1
	secbitNoSetuidFixup     = 1 << 2
	secbitNoSetuidFixupLock = 1 << 3
	secbitKeepCapsLocked    = 1 << 5
	secbitNoAmbientRaise    = 1 << 6
	secbitNoAmbientLocked   = 1 << 7
)

// dropPrivileges empties every capability set, locks the securebits so none come back, and turns
// on no_new_privs (audit: "Capabilities and privileges").
func dropPrivileges(s Spec) error {
	for c := 0; c <= unix.CAP_LAST_CAP; c++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("dropping capability %d from the bounding set: %w", c, err)
		}
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clearing ambient capabilities: %w", err)
	}
	bits := secbitNoroot | secbitNorootLocked | secbitNoSetuidFixupLock | secbitKeepCapsLocked | secbitNoAmbientRaise | secbitNoAmbientLocked
	_ = secbitNoSetuidFixup // left off, so setuid below clears the permitted and effective sets
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, uintptr(bits), 0, 0, 0); err != nil {
		return fmt.Errorf("securebits: %w", err)
	}
	if err := syscall.Setgroups(s.Groups); err != nil {
		return err
	}
	if err := syscall.Setgid(s.GID); err != nil {
		return err
	}
	if err := syscall.Setuid(s.UID); err != nil {
		return err
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("clearing the inheritable set: %w", err)
	}
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	if data != [2]unix.CapUserData{} {
		return errors.New("capabilities remain after dropping them")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// Landlock rights by ABI, requested best-effort as the kernel's documentation advises. With no
// Landlock at all the start fails, as the image always has it (audit, wrong item 9).
func fsRights(abi int) uint64 {
	r := uint64(0x1fff) // ABI 1: execute to make_sym
	if abi >= 2 {
		r |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		r |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		r |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 9 {
		r |= unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	}
	return r
}

const (
	fileRead  = unix.LANDLOCK_ACCESS_FS_READ_FILE
	dirRead   = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	dirWrite  = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	fileWrite = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
)

// LandlockABI is the kernel's Landlock ABI, 0 if it has none.
func LandlockABI() int {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

func landlock(s Spec) error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 || int(abi) < 1 {
		return fmt.Errorf("the kernel has no Landlock (%v), so the addon isn't started", errno)
	}
	handled := fsRights(int(abi))
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	if abi >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP
		if !s.AnyTCPConnect {
			attr.Handled_access_net |= unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		}
	}
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("creating the ruleset: %w", errno)
	}
	defer unix.Close(int(fd))
	for _, p := range s.Paths {
		pf, err := unix.Open(p.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("%s: %w", p.Path, err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(pf, &st); err != nil {
			unix.Close(pf)
			return err
		}
		dir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		var access uint64
		switch {
		case p.Access == "r" && dir:
			access = dirRead
		case p.Access == "r":
			access = fileRead
		case p.Access == "rx":
			access = dirRead | unix.LANDLOCK_ACCESS_FS_EXECUTE
		case p.Access == "rw" && dir:
			access = dirRead | dirWrite
		case p.Access == "w" && st.Mode&unix.S_IFMT == unix.S_IFSOCK:
			access = unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
		case p.Access == "w":
			access = fileRead | fileWrite
		default:
			unix.Close(pf)
			return fmt.Errorf("%s: access %q", p.Path, p.Access)
		}
		access &= handled
		if access != 0 {
			rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(pf)}
			_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
			if errno != 0 {
				unix.Close(pf)
				return fmt.Errorf("rule for %s: %w", p.Path, errno)
			}
		}
		unix.Close(pf)
	}
	if abi >= 4 {
		for _, p := range s.Ports {
			right := uint64(unix.LANDLOCK_ACCESS_NET_CONNECT_TCP)
			if p.Bind {
				right = unix.LANDLOCK_ACCESS_NET_BIND_TCP
			}
			if right&attr.Handled_access_net == 0 {
				continue
			}
			rule := struct {
				Allowed uint64
				Port    uint64
			}{right, uint64(p.Port)}
			_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, 2 /* LANDLOCK_RULE_NET_PORT */, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
			if errno != 0 {
				return fmt.Errorf("port rule %d: %w", p.Port, errno)
			}
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("restricting: %w", errno)
	}
	return nil
}

func seccomp(so Sockopts) error { return Install(Profile{Sockopts: so}) }

// Install puts the profile's filter on this process and every thread of it. It needs no privilege
// once no_new_privs is set.
func Install(pr Profile) error {
	p, err := FilterProfile(pr)
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(p)
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC so every thread of this process has it; LOG so a refused call reaches the audit log.
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC|unix.SECCOMP_FILTER_FLAG_LOG, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}

// supervise starts the addon and stays as its init: it reaps every orphan, passes on the signals
// the supervisor sends, and exits with the addon's status.
func supervise(s Spec) int {
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, unix.SIGTERM, unix.SIGINT, unix.SIGHUP)
	cmd := &exec.Cmd{Path: s.Argv[0], Args: s.Argv, Env: s.Env, Dir: "/data", Stdout: os.Stdout, Stderr: os.Stderr}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "fw-addon-run: starting", s.Argv[0]+":", err)
		return 126
	}
	main := cmd.Process.Pid
	go func() {
		for sig := range sigs {
			unix.Kill(main, sig.(unix.Signal))
		}
	}()
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, 0, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 125
		}
		if pid == main {
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
	}
}
