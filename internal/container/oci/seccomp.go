package oci

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
)

// Seccomp is the runtime spec's seccomp section.
type Seccomp struct {
	DefaultAction   string    `json:"defaultAction"`
	DefaultErrnoRet uint      `json:"defaultErrnoRet"`
	Architectures   []string  `json:"architectures"`
	Syscalls        []Syscall `json:"syscalls"`
}

// Syscall is one rule.
type Syscall struct {
	Names    []string `json:"names"`
	Action   string   `json:"action"`
	ErrnoRet *uint    `json:"errnoRet,omitempty"`
	Args     []Arg    `json:"args,omitempty"`
}

// Arg compares one argument.
type Arg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

const (
	enosys       = 38 // ENOSYS: a library probing for a call it doesn't find falls back
	cloneNewUser = 0x10000000
)

// allowed is the default allow-list: what ordinary programs need, and nothing that reaches past the
// container's own namespaces. Calls not here return ENOSYS.
var allowed = []string{
	"accept", "accept4", "access", "alarm", "arch_prctl", "bind", "brk", "capget", "capset", "chdir", "chmod",
	"chown", "clock_getres", "clock_gettime", "clock_nanosleep", "close", "close_range", "connect",
	"copy_file_range", "creat", "dup", "dup2", "dup3", "epoll_create", "epoll_create1", "epoll_ctl",
	"epoll_pwait", "epoll_pwait2", "epoll_wait", "eventfd", "eventfd2", "execve", "execveat", "exit",
	"exit_group", "faccessat", "faccessat2", "fadvise64", "fallocate", "fanotify_mark", "fchdir", "fchmod",
	"fchmodat", "fchmodat2", "fchown", "fchownat", "fcntl", "fdatasync", "fgetxattr", "flistxattr", "flock",
	"fork", "fremovexattr", "fsetxattr", "fstat", "fstatfs", "fsync", "ftruncate", "futex", "futex_requeue",
	"futex_wait", "futex_waitv", "futex_wake", "futimesat", "get_robust_list", "get_thread_area", "getcpu",
	"getcwd", "getdents", "getdents64", "getegid", "geteuid", "getgid", "getgroups", "getitimer", "getpeername",
	"getpgid", "getpgrp", "getpid", "getppid", "getpriority", "getrandom", "getresgid", "getresuid", "getrlimit",
	"getrusage", "getsid", "getsockname", "getsockopt", "gettid", "gettimeofday", "getuid", "getxattr",
	"inotify_add_watch", "inotify_init", "inotify_init1", "inotify_rm_watch", "io_cancel", "io_destroy",
	"io_getevents", "io_pgetevents", "io_setup", "io_submit", "ioctl", "ioprio_get", "ioprio_set", "kill",
	"landlock_add_rule", "landlock_create_ruleset", "landlock_restrict_self", "lchown", "lgetxattr", "link",
	"linkat", "listen", "listxattr", "llistxattr", "lremovexattr", "lseek", "lsetxattr", "lstat", "madvise",
	"map_shadow_stack", "membarrier", "memfd_create", "memfd_secret", "mincore", "mkdir", "mkdirat", "mknod",
	"mknodat", "mlock", "mlock2", "mlockall", "mmap", "mprotect", "mq_getsetattr", "mq_notify", "mq_open",
	"mq_timedreceive", "mq_timedsend", "mq_unlink", "mremap", "msgctl", "msgget", "msgrcv", "msgsnd", "msync",
	"munlock", "munlockall", "munmap", "name_to_handle_at", "nanosleep", "newfstatat", "open", "openat",
	"openat2", "pause", "pidfd_getfd", "pidfd_open", "pidfd_send_signal", "pipe", "pipe2", "pkey_alloc",
	"pkey_free", "pkey_mprotect", "poll", "ppoll", "prctl", "pread64", "preadv", "preadv2", "prlimit64",
	"process_mrelease", "pselect6", "pwrite64", "pwritev", "pwritev2", "read", "readahead", "readlink",
	"readlinkat", "readv", "recvfrom", "recvmmsg", "recvmsg", "remap_file_pages", "removexattr", "rename",
	"renameat", "renameat2", "restart_syscall", "rmdir", "rseq", "rt_sigaction", "rt_sigpending",
	"rt_sigprocmask", "rt_sigqueueinfo", "rt_sigreturn", "rt_sigsuspend", "rt_sigtimedwait",
	"rt_tgsigqueueinfo", "sched_get_priority_max", "sched_get_priority_min", "sched_getaffinity",
	"sched_getattr", "sched_getparam", "sched_getscheduler", "sched_rr_get_interval", "sched_setaffinity",
	"sched_setattr", "sched_setparam", "sched_setscheduler", "sched_yield", "seccomp", "select", "semctl",
	"semget", "semop", "semtimedop", "sendfile", "sendmmsg", "sendmsg", "sendto", "set_robust_list",
	"set_thread_area", "set_tid_address", "setfsgid", "setfsuid", "setgid", "setgroups", "setitimer",
	"setpgid", "setpriority", "setregid", "setresgid", "setresuid", "setreuid", "setrlimit", "setsid",
	"setsockopt", "setuid", "setxattr", "shmat", "shmctl", "shmdt", "shmget", "shutdown", "sigaltstack",
	"signalfd", "signalfd4", "socket", "socketpair", "splice", "stat", "statfs", "statx", "symlink",
	"symlinkat", "sync", "sync_file_range", "syncfs", "sysinfo", "tee", "tgkill", "time", "timer_create",
	"timer_delete", "timer_getoverrun", "timer_gettime", "timer_settime", "timerfd_create", "timerfd_gettime",
	"timerfd_settime", "times", "tkill", "truncate", "umask", "uname", "unlink", "unlinkat", "utime",
	"utimensat", "utimes", "vfork", "vmsplice", "wait4", "waitid", "write", "writev",
}

// Refused are never allowed, whatever capabilities a container has: they reach the host's kernel,
// clock, keyrings or other processes, or are attack surface a container has no use for.
var Refused = []string{
	"bpf", "perf_event_open", "keyctl", "add_key", "request_key", "kexec_load", "kexec_file_load",
	"init_module", "finit_module", "delete_module", "userfaultfd", "io_uring_setup", "io_uring_enter",
	"io_uring_register", "open_by_handle_at", "swapon", "swapoff", "reboot", "acct", "settimeofday",
	"clock_settime", "adjtimex", "clock_adjtime", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount",
	"open_tree", "mount_setattr", "lookup_dcookie", "quotactl", "quotactl_fd", "nfsservctl", "vhangup",
	"uselib", "iopl", "ioperm", "syslog", "kcmp", "process_madvise",
}

// byCapability are allowed only with a capability, as the call is useless without it and a way past
// the container's own namespaces with it.
var byCapability = map[string][]string{
	"CAP_SYS_ADMIN":  {"mount", "umount2", "pivot_root", "setns", "sethostname", "setdomainname"},
	"CAP_SYS_CHROOT": {"chroot"},
	"CAP_SYS_PTRACE": {"ptrace", "process_vm_readv", "process_vm_writev"},
}

// Profile is the default profile with what a container's capabilities add. clone and unshare are
// allowed without CLONE_NEWUSER, as nested user namespaces are refused (A-401), and clone3, whose
// flags seccomp can't see, returns ENOSYS so the C library falls back to clone.
func Profile(caps []string) *Seccomp {
	names := slices.Clone(allowed)
	for _, c := range caps {
		names = append(names, byCapability[c]...)
	}
	sort.Strings(names)
	names = slices.Compact(names)
	errno := uint(enosys)
	p := &Seccomp{
		DefaultAction:   "SCMP_ACT_ERRNO",
		DefaultErrnoRet: enosys,
		Architectures:   []string{"SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"},
		Syscalls: []Syscall{
			{Names: names, Action: "SCMP_ACT_ALLOW"},
			{Names: []string{"clone"}, Action: "SCMP_ACT_ALLOW", Args: []Arg{{Index: 0, Value: cloneNewUser, ValueTwo: 0, Op: "SCMP_CMP_MASKED_EQ"}}},
			{Names: []string{"unshare"}, Action: "SCMP_ACT_ALLOW", Args: []Arg{{Index: 0, Value: cloneNewUser, ValueTwo: 0, Op: "SCMP_CMP_MASKED_EQ"}}},
			{Names: []string{"clone3"}, Action: "SCMP_ACT_ERRNO", ErrnoRet: &errno},
		},
	}
	// personality is allowed for the few values programs use. READ_IMPLIES_EXEC and
	// ADDR_NO_RANDOMIZE would let an exploit in the container weaken NX and ASLR for itself and its
	// children, so they, and everything else, return ENOSYS (A-1253). mknod stays: it makes a
	// fifo with no capability (mkfifo is mknod), and a device node needs CAP_MKNOD, which no container has.
	for _, v := range personalities {
		p.Syscalls = append(p.Syscalls, Syscall{Names: []string{"personality"}, Action: "SCMP_ACT_ALLOW", Args: []Arg{{Index: 0, Value: v, Op: "SCMP_CMP_EQ"}}})
	}
	return p
}

// personalities are the values personality may be called with, from the kernel's personality.h:
// PER_LINUX, PER_LINUX32, UNAME26, UNAME26 with PER_LINUX32, and 0xffffffff, which asks for the
// current one.
var personalities = []uint64{0, 0x8, 0x20000, 0x20008, 0xffffffff}

// ProfileHash is the SHA-256 of a profile as it's sent, for status.
func ProfileHash(p *Seccomp) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// DefaultHash is the hash of the profile with no capabilities added.
func DefaultHash() string { return ProfileHash(Profile(nil)) }
