package sandbox

import (
	"fmt"
	"slices"

	"golang.org/x/net/bpf"
)

// The seccomp profile is an allowlist (audit: "seccomp profile"). A call not on it answers EPERM,
// so a library probing for a call carries on, and the filter's log flag sends it to the audit log
// rather than killing the addon. Numbers are x86_64's, the only architecture the box runs.

// Values from the kernel's uapi headers.
const (
	auditArchX8664 = 0xc000003e
	x32Bit         = 0x40000000

	RetAllow = 0x7fff0000
	RetKill  = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	retErrno = 0x00050000
	ePerm    = 1
	eNoSys   = 38

	// RetEPERM and RetENOSYS are what refused calls answer.
	RetEPERM  = retErrno | ePerm
	RetENOSYS = retErrno | eNoSys

	afUnix    = 1
	afInet    = 2
	afInet6   = 10
	afNetlink = 16

	cloneThread     = 0x00010000
	cloneNamespaces = 0x00020000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000 | 0x02000000 | 0x00000080
	// NEWNS, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET, NEWCGROUP, NEWTIME

	prSetPdeathsig  = 1
	prGetDumpable   = 3
	prSetName       = 15
	prGetName       = 16
	prCapbsetRead   = 23
	prSetNoNewPrivs = 38
	prGetNoNewPrivs = 39
	prSetTimerslack = 29
	prGetTimerslack = 30
	prSetVMA        = 0x53564d41
)

// offsets in struct seccomp_data
const (
	offNr   = 0
	offArch = 4
	offArg0 = 16 // args[i] at 16 + 8*i, the low 32 bits first on x86_64
)

// argRule limits a call by its arguments.
type argRule int

const (
	anyArgs argRule = iota
	socketFamily
	unixOnly
	cloneFlags
	prctlOption
	enosys
	sockoptIface // setsockopt: the options that pick an interface, by level and name (A-780)
	socketKind   // socket: the family, and its type and protocol (A-798)
	ioctlRequest // ioctl: the requests on ioctlAllowed (A-798)
	tgkillOwn    // tgkill: a profile may hold it to its own thread group
)

// Sockopts are what the manifest grants of the socket options that pick an interface (A-780).
// Without a grant, setsockopt of each answers EPERM.
type Sockopts struct {
	// BindToDevice is the manifest's network bind-to-device: every option in IfaceOptions.
	BindToDevice bool `json:"bind-to-device,omitempty"`
	// MulticastIf lets a multicast's output interface be chosen, IP_MULTICAST_IF and
	// IPV6_MULTICAST_IF, and nothing else: an addon whose manifest listens for a multicast group,
	// as port-mapping's SSDP does, sends its own announcements out the interface it joined on.
	MulticastIf bool `json:"multicast-if,omitempty"`
}

// Socket option levels and names, from the kernel's uapi headers (asm-generic/socket.h, linux/in.h,
// linux/in6.h).
const (
	solIP   = 0  // IPPROTO_IP, SOL_IP
	solSock = 1  // SOL_SOCKET
	solIPv6 = 41 // IPPROTO_IPV6, SOL_IPV6
)

// IfaceOption is one socket option that picks the interface a socket's packets use.
type IfaceOption struct {
	Name        string
	Level, Opt  uint32
	MulticastIf bool // granted by Sockopts.MulticastIf as well as by BindToDevice
}

// IfaceOptions are the setsockopt options that choose an interface, audited against Linux 6.18
// (A-780). Each takes effect for a process without capabilities: SO_BINDTODEVICE and
// SO_BINDTOIFINDEX on a socket not yet bound to one (since 5.7), the rest always. What also picks an
// interface but travels in memory seccomp can't read (sendmsg's IP_PKTINFO and IPV6_PKTINFO control
// messages, an IPv6 link-local address's scope id, a multicast join's interface) isn't here, and the
// decision says what holds there instead.
var IfaceOptions = []IfaceOption{
	{Name: "SO_BINDTODEVICE", Level: solSock, Opt: 25},
	{Name: "SO_BINDTOIFINDEX", Level: solSock, Opt: 62},
	{Name: "IP_UNICAST_IF", Level: solIP, Opt: 50},
	{Name: "IP_MULTICAST_IF", Level: solIP, Opt: 32, MulticastIf: true},
	{Name: "IPV6_MULTICAST_IF", Level: solIPv6, Opt: 17, MulticastIf: true},
	{Name: "IPV6_UNICAST_IF", Level: solIPv6, Opt: 76},
	// The sticky form: a later send on an unbound socket leaves by this ifindex.
	{Name: "IPV6_PKTINFO", Level: solIPv6, Opt: 50},
}

// AlwaysRefused are setsockopt options no manifest grants, as each reaches kernel code an addon has
// no use for: kernel TLS's upper layer protocol, and socket filters, classic and eBPF (A-798).
var AlwaysRefused = []IfaceOption{
	{Name: "TCP_ULP", Level: 6, Opt: 31},
	{Name: "SO_ATTACH_FILTER", Level: solSock, Opt: 26},
	{Name: "SO_ATTACH_BPF", Level: solSock, Opt: 50},
	{Name: "SO_ATTACH_REUSEPORT_CBPF", Level: solSock, Opt: 51},
	{Name: "SO_ATTACH_REUSEPORT_EBPF", Level: solSock, Opt: 52},
	// The kernel's client port range for this one socket, which an addon could narrow to one port and
	// then ask for any port; level SOL_IP covers IPv6 sockets too.
	{Name: "IP_LOCAL_PORT_RANGE", Level: solIP, Opt: 51},
}

// Socket types and protocols an addon may ask for (A-798): a stream or a datagram socket, with the
// non-blocking and close-on-exec bits, and on Unix sockets a sequenced-packet one; on IPv4 and IPv6,
// TCP on a stream, and UDP, or ICMP and ICMPv6 for an unprivileged ping, on a datagram. Protocol 0
// is the type's default. Everything else, MPTCP, SCTP, UDP-Lite, raw and packet sockets, is refused.
const (
	sockStream    = 1
	sockDgram     = 2
	sockSeqpacket = 5
	sockRaw       = 3
	sockFlags     = 0x800 | 0x80000 // SOCK_NONBLOCK, SOCK_CLOEXEC
	ipprotoICMP   = 1
	ipprotoTCP    = 6
	ipprotoUDP    = 17
	ipprotoICMPv6 = 58
)

// ioctlAllowed are the ioctl requests a static Go, Rust or small C program makes: a socket's queued
// bytes, non-blocking and close-on-exec, isatty's terminal reads, and an interface's index, name,
// flags, address and MTU by name. Every addon has these, event grant or not: the name-to-index lookup
// is what a zone such as fe80::1%eth0 needs, and an interface's name, IPv4 address, MTU and flags
// are what an addon can already learn by connecting (A-798, A-1258). The rest answer EPERM.
var ioctlAllowed = []uint32{
	0x541b, // FIONREAD, SIOCINQ
	0x5411, // TIOCOUTQ, SIOCOUTQ
	0x5421, // FIONBIO
	0x5451, // FIOCLEX
	0x5450, // FIONCLEX
	0x5452, // FIOASYNC
	0x5401, // TCGETS
	0x5413, // TIOCGWINSZ
	0x8933, // SIOCGIFINDEX
	0x8910, // SIOCGIFNAME
	0x8913, // SIOCGIFFLAGS
	0x8915, // SIOCGIFADDR
	0x8921, // SIOCGIFMTU
}

// refused lists the options s doesn't grant, and those nothing grants.
func (s Sockopts) refused() []IfaceOption {
	out := slices.Clone(AlwaysRefused)
	for _, o := range IfaceOptions {
		if s.BindToDevice || o.MulticastIf && s.MulticastIf {
			continue
		}
		out = append(out, o)
	}
	return out
}

// Syscalls is the allowlist, by x86_64 number, with the rule each call's arguments must meet.
// Everything a static Go binary or a small C one uses, and nothing in the audit's list: no
// ptrace, bpf, perf_event_open, keyctl, add_key, request_key, mount, umount2, pivot_root, chroot,
// module or kexec calls, io_uring, userfaultfd, process_vm_*, unshare, setns, setuid and its
// family, personality, reboot, swapon, acct, quotactl, open_by_handle_at, iopl, ioperm, syslog,
// time setting, mknod or fanotify.
var Syscalls = map[uint32]argRule{
	0: anyArgs, 1: anyArgs, 2: anyArgs, 3: anyArgs, 4: anyArgs, 5: anyArgs, 6: anyArgs, 7: anyArgs, // read write open close stat fstat lstat poll
	8: anyArgs, 9: anyArgs, 10: anyArgs, 11: anyArgs, 12: anyArgs, 13: anyArgs, 14: anyArgs, 15: anyArgs, // lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn
	16: ioctlRequest, 17: anyArgs, 18: anyArgs, 19: anyArgs, 20: anyArgs, 21: anyArgs, 22: anyArgs, 23: anyArgs, // ioctl pread64 pwrite64 readv writev access pipe select
	24: anyArgs, 25: anyArgs, 26: anyArgs, 27: anyArgs, 28: anyArgs, 32: anyArgs, 33: anyArgs, 34: anyArgs, // sched_yield mremap msync mincore madvise dup dup2 pause
	35: anyArgs, 36: anyArgs, 37: anyArgs, 38: anyArgs, 39: anyArgs, 40: anyArgs, // nanosleep getitimer alarm setitimer getpid sendfile
	41: socketKind, 42: anyArgs, 43: anyArgs, 44: anyArgs, 45: anyArgs, 46: anyArgs, 47: anyArgs, // socket connect accept sendto recvfrom sendmsg recvmsg
	48: anyArgs, 49: anyArgs, 50: anyArgs, 51: anyArgs, 52: anyArgs, 53: unixOnly, 54: sockoptIface, 55: anyArgs, // shutdown bind listen getsockname getpeername socketpair setsockopt getsockopt
	56: cloneFlags, 57: anyArgs, 58: anyArgs, 59: anyArgs, 60: anyArgs, 61: anyArgs, 62: anyArgs, 63: anyArgs, // clone fork vfork execve exit wait4 kill uname
	72: anyArgs, 73: anyArgs, 74: anyArgs, 75: anyArgs, 76: anyArgs, 77: anyArgs, 78: anyArgs, 79: anyArgs, // fcntl flock fsync fdatasync truncate ftruncate getdents getcwd
	80: anyArgs, 81: anyArgs, 82: anyArgs, 83: anyArgs, 84: anyArgs, 85: anyArgs, 86: anyArgs, 87: anyArgs, // chdir fchdir rename mkdir rmdir creat link unlink
	88: anyArgs, 89: anyArgs, 90: anyArgs, 91: anyArgs, 95: anyArgs, 96: anyArgs, 97: anyArgs, 98: anyArgs, // symlink readlink chmod fchmod umask gettimeofday getrlimit getrusage
	99: anyArgs, 100: anyArgs, 102: anyArgs, 104: anyArgs, 107: anyArgs, 108: anyArgs, 109: anyArgs, 110: anyArgs, // sysinfo times getuid getgid geteuid getegid setpgid getppid
	111: anyArgs, 112: anyArgs, 115: anyArgs, 118: anyArgs, 120: anyArgs, 121: anyArgs, 124: anyArgs, // getpgrp setsid getgroups getresuid getresgid getpgid getsid
	127: anyArgs, 128: anyArgs, 129: anyArgs, 130: anyArgs, 131: anyArgs, 132: anyArgs, // rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigsuspend sigaltstack utime
	137: anyArgs, 138: anyArgs, 140: anyArgs, 141: anyArgs, // statfs fstatfs getpriority setpriority
	143: anyArgs, 145: anyArgs, 146: anyArgs, 147: anyArgs, 148: anyArgs, // sched_getparam sched_getscheduler sched_get_priority_max _min sched_rr_get_interval
	157: prctlOption, 158: anyArgs, 186: anyArgs, 200: anyArgs, 201: anyArgs, 202: anyArgs, // prctl arch_prctl gettid tkill time futex
	203: anyArgs, 204: anyArgs, 217: anyArgs, 218: anyArgs, 219: anyArgs, // sched_setaffinity sched_getaffinity getdents64 set_tid_address restart_syscall
	228: anyArgs, 229: anyArgs, 230: anyArgs, 231: anyArgs, 232: anyArgs, 233: anyArgs, 234: tgkillOwn, 235: anyArgs, // clock_gettime clock_getres clock_nanosleep exit_group epoll_wait epoll_ctl tgkill utimes
	213: anyArgs, 247: anyArgs, // epoll_create waitid
	257: anyArgs, 258: anyArgs, 262: anyArgs, 263: anyArgs, 264: anyArgs, 265: anyArgs, 266: anyArgs, 267: anyArgs, // openat mkdirat newfstatat unlinkat renameat linkat symlinkat readlinkat
	268: anyArgs, 269: anyArgs, 270: anyArgs, 271: anyArgs, 273: anyArgs, 274: anyArgs, 275: anyArgs, 276: anyArgs, // fchmodat faccessat pselect6 ppoll set_robust_list get_robust_list splice tee
	277: anyArgs, 280: anyArgs, 281: anyArgs, 282: anyArgs, 283: anyArgs, 284: anyArgs, 285: anyArgs, // sync_file_range utimensat epoll_pwait signalfd timerfd_create eventfd fallocate
	286: anyArgs, 287: anyArgs, 288: anyArgs, 289: anyArgs, 290: anyArgs, 291: anyArgs, 292: anyArgs, 293: anyArgs, // timerfd_settime timerfd_gettime accept4 signalfd4 eventfd2 epoll_create1 dup3 pipe2
	295: anyArgs, 296: anyArgs, 299: anyArgs, 302: anyArgs, 307: anyArgs, 309: anyArgs, // preadv pwritev recvmmsg prlimit64 sendmmsg getcpu
	316: anyArgs, 318: anyArgs, 319: anyArgs, 324: anyArgs, 326: anyArgs, 327: anyArgs, 328: anyArgs, 332: anyArgs, // renameat2 getrandom memfd_create membarrier copy_file_range preadv2 pwritev2 statx
	334: anyArgs, 434: anyArgs, 424: anyArgs, 435: enosys, 436: anyArgs, 437: anyArgs, 439: anyArgs, 441: anyArgs, // rseq pidfd_open pidfd_send_signal clone3 close_range openat2 faccessat2 epoll_pwait2
}

// Denied names calls the audit lists, by number, so a test can check none slipped onto the list.
var Denied = map[string]uint32{
	"ptrace": 101, "bpf": 321, "perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249,
	"mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "init_module": 175, "finit_module": 313,
	"delete_module": 176, "kexec_load": 246, "kexec_file_load": 320, "io_uring_setup": 425, "io_uring_enter": 426,
	"io_uring_register": 427, "userfaultfd": 323, "process_vm_readv": 310, "process_vm_writev": 311,
	"unshare": 272, "setns": 308, "setuid": 105, "setgid": 106, "setreuid": 113, "setregid": 114, "setgroups": 116,
	"setresuid": 117, "setresgid": 119, "capset": 126, "personality": 135, "reboot": 169, "swapon": 167, "acct": 163,
	"quotactl": 179, "open_by_handle_at": 304, "name_to_handle_at": 303, "iopl": 172, "ioperm": 173, "syslog": 103,
	"settimeofday": 164, "clock_settime": 227, "adjtimex": 159, "mknod": 133, "mknodat": 259, "fanotify_init": 300,
	"kcmp": 312, "lookup_dcookie": 212, "vhangup": 153, "move_mount": 429, "fsopen": 430, "fsmount": 432,
	"open_tree": 428, "mount_setattr": 442, "landlock_create_ruleset": 444, "seccomp": 317,
}

var prctlAllowed = []uint32{prSetPdeathsig, prGetDumpable, prSetName, prGetName, prCapbsetRead,
	prSetNoNewPrivs, prGetNoNewPrivs, prSetTimerslack, prGetTimerslack, prSetVMA}

// Filter compiles the allowlist into a classic BPF program for SECCOMP_SET_MODE_FILTER. A wrong
// architecture kills, as its numbers mean other calls. x32 numbers are refused, and so is each
// setsockopt option that picks an interface, unless so grants it.
func Filter(so Sockopts) ([]bpf.Instruction, error) {
	return FilterProfile(Profile{Sockopts: so})
}

// Profile is the allowlist narrowed or widened for a process that isn't an addon, as the image-fetch
// child is (A-2665): the same builder and the same numbers, so one table is audited.
type Profile struct {
	Sockopts
	// Netlink also lets socket() make a NETLINK_ROUTE socket (raw or datagram), which is how Go lists
	// the box's own interface addresses.
	Netlink bool
	// NetlinkRawOnly narrows Netlink to a SOCK_RAW socket, which is all Go's interface listing makes.
	NetlinkRawOnly bool
	// NoUnix refuses Unix sockets and socketpair.
	NoUnix bool
	// Drop are calls taken off the allowlist, by x86_64 number: they answer EPERM.
	Drop []uint32
	// ThreadsOnly lets clone make a thread (CLONE_THREAD) and nothing else, so a process made with no
	// thread flag, which fork makes, answers EPERM as fork does.
	ThreadsOnly bool
	// OwnTgid, when not 0, is the only thread group tgkill may signal: the process's own, which is
	// what the Go runtime signals. 0 leaves tgkill alone.
	OwnTgid uint32
}

// FilterProfile is Filter for a profile.
func FilterProfile(pr Profile) ([]bpf.Instruction, error) {
	p := []bpf.Instruction{
		bpf.LoadAbsolute{Off: offArch, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: auditArchX8664, SkipTrue: 1},
		bpf.RetConstant{Val: RetKill},
		bpf.LoadAbsolute{Off: offNr, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: x32Bit, SkipFalse: 1},
		bpf.RetConstant{Val: RetEPERM},
	}
	nrs := make([]uint32, 0, len(Syscalls))
	for nr := range Syscalls {
		if !slices.Contains(pr.Drop, nr) {
			nrs = append(nrs, nr)
		}
	}
	slices.Sort(nrs)
	for _, nr := range nrs {
		block := ruleBlock(Syscalls[nr], pr)
		if len(block) > 255 {
			return nil, fmt.Errorf("seccomp: block for %d too long", nr)
		}
		// A still holds the number here: every block ends in a return, so only the skip past it
		// reaches the next comparison.
		p = append(p, bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: nr, SkipTrue: uint8(len(block))})
		p = append(p, block...)
	}
	p = append(p, bpf.RetConstant{Val: RetEPERM})
	if _, err := bpf.Assemble(p); err != nil {
		return nil, err
	}
	return p, nil
}

func ruleBlock(r argRule, pr Profile) []bpf.Instruction {
	so := pr.Sockopts
	allow := bpf.RetConstant{Val: RetAllow}
	deny := bpf.RetConstant{Val: RetEPERM}
	arg0 := bpf.LoadAbsolute{Off: offArg0, Size: 4}
	switch r {
	case sockoptIface:
		return sockoptBlock(so.refused())
	case socketKind:
		return socketBlock(pr)
	case ioctlRequest:
		b := []bpf.Instruction{bpf.LoadAbsolute{Off: offArg0 + 8, Size: 4}}
		for i, req := range ioctlAllowed {
			b = append(b, bpf.JumpIf{Cond: bpf.JumpEqual, Val: req, SkipTrue: uint8(len(ioctlAllowed) - i)})
		}
		return append(b, deny, allow)
	case socketFamily:
		return []bpf.Instruction{arg0,
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: afUnix, SkipTrue: 2},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: afInet, SkipTrue: 1},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: afInet6, SkipFalse: 1},
			allow, deny}
	case unixOnly:
		return []bpf.Instruction{arg0, bpf.JumpIf{Cond: bpf.JumpEqual, Val: afUnix, SkipFalse: 1}, allow, deny}
	case cloneFlags:
		if pr.ThreadsOnly {
			return []bpf.Instruction{arg0, bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: cloneNamespaces, SkipTrue: 2},
				bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: cloneThread, SkipFalse: 1}, allow, deny}
		}
		return []bpf.Instruction{arg0, bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: cloneNamespaces, SkipTrue: 1}, allow, deny}
	case tgkillOwn:
		if pr.OwnTgid == 0 {
			return []bpf.Instruction{allow}
		}
		return []bpf.Instruction{arg0, bpf.JumpIf{Cond: bpf.JumpEqual, Val: pr.OwnTgid, SkipFalse: 1}, allow, deny}
	case prctlOption:
		b := []bpf.Instruction{arg0}
		for i, opt := range prctlAllowed {
			b = append(b, bpf.JumpIf{Cond: bpf.JumpEqual, Val: opt, SkipTrue: uint8(len(prctlAllowed) - i)})
		}
		return append(b, deny, allow)
	case enosys:
		// clone3 passes its flags in memory seccomp can't read, so it answers ENOSYS and libraries
		// fall back to clone, whose flags it can (audit: "Creating user namespaces").
		return []bpf.Instruction{bpf.RetConstant{Val: RetENOSYS}}
	}
	return []bpf.Instruction{allow}
}

// socketBlock allows socket(family, type, protocol) for the families, types and protocols above.
// Each is an int, so only the low 32 bits of each argument are read, which is all the kernel reads.
func socketBlock(pr Profile) []bpf.Instruction {
	var a asm
	a.ld(offArg0)
	if !pr.NoUnix {
		a.jeq(afUnix, "unix", "")
	}
	if pr.Netlink {
		a.jeq(afNetlink, "netlink", "")
	}
	a.jeq(afInet, "inet", "")
	a.jeq(afInet6, "inet", "deny")
	if !pr.NoUnix {
		a.label("unix")
		a.ld(offArg0 + 8)
		a.and(^uint32(sockFlags))
		a.jeq(sockStream, "proto0", "")
		a.jeq(sockDgram, "proto0", "")
		a.jeq(sockSeqpacket, "proto0", "deny")
	}
	if pr.Netlink {
		// Only the routing family, NETLINK_ROUTE (0), as a raw or datagram socket.
		a.label("netlink")
		a.ld(offArg0 + 8)
		a.and(^uint32(sockFlags))
		if pr.NetlinkRawOnly {
			a.jeq(sockRaw, "proto0", "deny")
		} else {
			a.jeq(sockRaw, "proto0", "")
			a.jeq(sockDgram, "proto0", "deny")
		}
	}
	a.label("proto0")
	a.ld(offArg0 + 16)
	a.jeq(0, "allow", "deny")
	a.label("inet")
	a.ld(offArg0 + 8)
	a.and(^uint32(sockFlags))
	a.jeq(sockStream, "stream", "")
	a.jeq(sockDgram, "dgram", "deny")
	a.label("stream")
	a.ld(offArg0 + 16)
	a.jeq(0, "allow", "")
	a.jeq(ipprotoTCP, "allow", "deny")
	a.label("dgram")
	a.ld(offArg0 + 16)
	a.jeq(0, "allow", "")
	a.jeq(ipprotoUDP, "allow", "")
	a.jeq(ipprotoICMP, "allow", "")
	a.jeq(ipprotoICMPv6, "allow", "deny")
	a.label("allow")
	a.ret(RetAllow)
	a.label("deny")
	a.ret(RetEPERM)
	return a.done()
}

// asm assembles a block with forward jumps to labels; an empty label is the next instruction.
type asm struct {
	p      []bpf.Instruction
	labels map[string]int
	jumps  []struct {
		at     int
		jt, jf string
	}
}

func (a *asm) ld(off uint32) { a.p = append(a.p, bpf.LoadAbsolute{Off: off, Size: 4}) }
func (a *asm) and(v uint32)  { a.p = append(a.p, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: v}) }
func (a *asm) ret(v uint32)  { a.p = append(a.p, bpf.RetConstant{Val: v}) }
func (a *asm) label(l string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	a.labels[l] = len(a.p)
}
func (a *asm) jeq(v uint32, jt, jf string) {
	a.jumps = append(a.jumps, struct {
		at     int
		jt, jf string
	}{len(a.p), jt, jf})
	a.p = append(a.p, bpf.JumpIf{Cond: bpf.JumpEqual, Val: v})
}

func (a *asm) done() []bpf.Instruction {
	skip := func(at int, l string) uint8 {
		if l == "" {
			return 0
		}
		to, ok := a.labels[l]
		if !ok || to <= at || to-at-1 > 255 {
			panic("seccomp: bad jump to " + l)
		}
		return uint8(to - at - 1)
	}
	for _, j := range a.jumps {
		ji := a.p[j.at].(bpf.JumpIf)
		ji.SkipTrue, ji.SkipFalse = skip(j.at, j.jt), skip(j.at, j.jf)
		a.p[j.at] = ji
	}
	return a.p
}

// sockoptBlock refuses setsockopt(fd, level, optname, ...) for each option in refused, and lets the
// rest through. It reads only the low 32 bits of level and optname, which is all the kernel reads of
// an int, so bits set above them change nothing: comparing all 64 would let them slip an option past.
//
//	ld level; for each level: jne level, next; ld optname; jeq opt, deny...; ret allow
//	ret allow; deny: ret EPERM
func sockoptBlock(refused []IfaceOption) []bpf.Instruction {
	if len(refused) == 0 {
		return []bpf.Instruction{bpf.RetConstant{Val: RetAllow}}
	}
	byLevel := map[uint32][]uint32{}
	for _, o := range refused {
		byLevel[o.Level] = append(byLevel[o.Level], o.Opt)
	}
	levels := make([]uint32, 0, len(byLevel))
	for l := range byLevel {
		levels = append(levels, l)
	}
	slices.Sort(levels)
	b := []bpf.Instruction{bpf.LoadAbsolute{Off: offArg0 + 8, Size: 4}}
	var toDeny []int // the jumps whose true branch is the final deny
	for _, l := range levels {
		opts := byLevel[l]
		// The level's body: the optname, a jump per option, and the allow after them.
		b = append(b, bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: l, SkipTrue: uint8(len(opts) + 2)})
		b = append(b, bpf.LoadAbsolute{Off: offArg0 + 16, Size: 4})
		for _, o := range opts {
			toDeny = append(toDeny, len(b))
			b = append(b, bpf.JumpIf{Cond: bpf.JumpEqual, Val: o})
		}
		b = append(b, bpf.RetConstant{Val: RetAllow})
	}
	b = append(b, bpf.RetConstant{Val: RetAllow}, bpf.RetConstant{Val: RetEPERM})
	last := len(b) - 1
	for _, i := range toDeny {
		j := b[i].(bpf.JumpIf)
		j.SkipTrue = uint8(last - i - 1)
		b[i] = j
	}
	return b
}
