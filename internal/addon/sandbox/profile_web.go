//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// The web process holds the TLS key and sees every password, cookie and token that passes through it
// (A-3500), so before it reads a byte from the network it is held down in itself, with the same tables an addon
// and the image-fetch child are held by: a seccomp allowlist narrowed to what a web server needs, a Landlock
// ruleset that leaves it a read of its own directory and no TCP at all, and no core dump or ptrace. Its
// listeners are inherited, and it reaches the core by a Unix socket, so it never needs to make a TCP socket.

// WebLandlockMinABI is the lowest Landlock ABI the web process starts on: 4 is the first with the TCP bind and
// connect rules, which are what keep it off the network. The image's kernel has 6.
const WebLandlockMinABI = LandlockNetABI

// webDropped are the calls the web process never makes once it is running: it makes no process of its own,
// signals no other process, and has no use for a socket pair.
var webDropped = []uint32{
	57,  // fork
	58,  // vfork
	59,  // execve
	62,  // kill
	53,  // socketpair
	200, // tkill
	129, // rt_sigqueueinfo
	434, // pidfd_open
	424, // pidfd_send_signal
}

// WebProfile is the web process's seccomp profile: the addon's allowlist with no exec, fork or kill, threads
// only from clone, and tgkill held to its own thread group. It makes one netlink socket, a raw NETLINK_ROUTE
// one, which is how Go's net package names an interface for a link-local source (fe80::1%eth0 and not
// fe80::1%2); with it refused, every such request tried and was denied, and the zone read as an index
// (A-5747). The stacked filter in WebHarden lets only that one non-Unix family through to this one.
func WebProfile(tgid uint32) Profile {
	return Profile{Drop: append([]uint32(nil), webDropped...), ThreadsOnly: true, OwnTgid: tgid, Netlink: true, NetlinkRawOnly: true}
}

// noInetFilter refuses socket() for every family but AF_UNIX and AF_NETLINK, with EPERM. It is a second filter
// under WebProfile's: the kernel takes the most restrictive answer of those stacked, so a netlink socket is
// let through here and held to a raw NETLINK_ROUTE one by the profile's own socket rule.
func noInetFilter() ([]bpf.Instruction, error) {
	p := []bpf.Instruction{
		bpf.LoadAbsolute{Off: offNr, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 41, SkipTrue: 1}, // socket
		bpf.RetConstant{Val: RetAllow},
		bpf.LoadAbsolute{Off: offArg0, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: afUnix, SkipTrue: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: afNetlink, SkipTrue: 1},
		bpf.RetConstant{Val: RetEPERM},
		bpf.RetConstant{Val: RetAllow},
	}
	if _, err := bpf.Assemble(p); err != nil {
		return nil, err
	}
	return p, nil
}

func installFilter(p []bpf.Instruction) error {
	raw, err := bpf.Assemble(p)
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC|unix.SECCOMP_FILTER_FLAG_LOG, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}

// WebHarden holds the calling process down, and every thread of it, as the design for the web process says:
// no new privileges, not dumpable, Landlock (the paths read-only, TCP bind and connect refused whole, and on
// ABI 6 the abstract Unix sockets and signals outside it), then the seccomp filters. Each step is fatal if
// it is refused: a process that could not be held down is not run (the caller exits with ExitSandbox).
// Landlock's ABI below WebLandlockMinABI is refused, not run half-held.
func WebHarden(readOnly []string, tgid uint32) error {
	abi := LandlockABI()
	if abi < WebLandlockMinABI {
		return fmt.Errorf("this kernel's Landlock is ABI %d and the web process needs ABI %d, for the rules that keep it off the network", abi, WebLandlockMinABI)
	}
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, unix.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("dumpable: %w", e)
	}
	if err := landlockAllThreads(readOnly, abi); err != nil {
		return fmt.Errorf("landlock: %w", err)
	}
	f, err := noInetFilter()
	if err != nil {
		return err
	}
	if err := installFilter(f); err != nil {
		return err
	}
	return Install(WebProfile(tgid))
}

// landlockAllThreads is the ruleset on every thread of the process. restrict_self is per thread, and the Go
// runtime has made threads before main runs, so it is made on all of them (AllThreadsSyscall, which needs a
// build without cgo and fails otherwise, stopping the process rather than leaving a gap).
func landlockAllThreads(readOnly []string, abi int) error {
	handled := fsRights(abi)
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled,
		Handled_access_net: unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP}
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("creating the ruleset: %w", errno)
	}
	defer unix.Close(int(fd))
	for _, p := range readOnly {
		pf, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(pf, &st); err != nil {
			unix.Close(pf)
			return err
		}
		access := uint64(fileRead)
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			access = dirRead
		}
		access &= handled
		rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(pf)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		unix.Close(pf)
		if errno != 0 {
			return fmt.Errorf("rule for %s: %w", p, errno)
		}
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0, 0, 0, 0); e != 0 {
		return errors.New("restricting: " + e.Error())
	}
	return nil
}
