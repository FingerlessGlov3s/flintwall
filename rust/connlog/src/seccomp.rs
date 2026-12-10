//! The helper's system call filter and memory limit (S-4).
//!
//! The helper reads hostile bytes (netlink messages built from packets, IP database files from a
//! download) and, apart from its uid, could do what any local process can. After its start it needs a
//! short list of calls, so everything else ends it: the kernel kills the process on a call outside the
//! list. A bug in this crate that someone finds a way to use then ends in a restart and a stop that is
//! said, not in a shell or a file read.
//!
//! The list is by system call number for x86_64 (the only target built). A filter that can't be
//! installed is an error for the caller to stop on: the helper does not run unconfined.

use std::os::raw::c_int;

extern "C" {
    fn prctl(op: c_int, a2: usize, a3: usize, a4: usize, a5: usize) -> c_int;
    fn setrlimit(resource: c_int, rlim: *const [u64; 2]) -> c_int;
}

const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_SET_SECCOMP: c_int = 22;
const SECCOMP_MODE_FILTER: usize = 2;
const RLIMIT_AS: c_int = 9;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;

pub const RET_ALLOW: u32 = 0x7fff_0000;
/// The call is made, and the kernel logs it (audit type 1326). Only for finding what a program
/// calls, in a build made for that: never what a shipped program runs with.
pub const RET_LOG: u32 = 0x7ffc_0000;
/// The kernel ends the whole process, every thread, with SIGSYS.
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;

/// seccomp_data: nr at 0, arch at 4, the arguments' low words from 16.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg(i: u32) -> u32 {
    16 + 8 * i
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0;

/// The x32 ABI's calls have this bit set, and are not the calls listed.
#[cfg(test)]
const X32_BIT: u32 = 0x4000_0000;

/// One allowed call: its number, and optionally which values its argument may have.
pub struct Allow {
    pub nr: u32,
    pub arg: Option<(u32, &'static [u32])>,
    /// The argument's high 32 bits must be zero as well (a pointer or a 64-bit value, not a 32-bit
    /// one): the kernel reads the whole word, so a check on the low half alone is not a check.
    pub wide: bool,
}

pub const fn any(nr: u32) -> Allow {
    Allow { nr, arg: None, wide: false }
}

pub const fn only(nr: u32, arg: u32, vals: &'static [u32]) -> Allow {
    Allow {
        nr,
        arg: Some((arg, vals)),
        wide: false,
    }
}

/// `only`, for an argument the kernel reads whole (a pointer): its high word must be zero too, so
/// the values are the whole word's, and a value above 32 bits never matches.
pub const fn only_wide(nr: u32, arg: u32, vals: &'static [u32]) -> Allow {
    Allow {
        nr,
        arg: Some((arg, vals)),
        wide: true,
    }
}

// x86_64 system call numbers
pub const SYS_READ: u32 = 0;
pub const SYS_WRITE: u32 = 1;
pub const SYS_CLOSE: u32 = 3;
pub const SYS_FSTAT: u32 = 5;
pub const SYS_POLL: u32 = 7;
pub const SYS_LSEEK: u32 = 8;
pub const SYS_MMAP: u32 = 9;
pub const SYS_MPROTECT: u32 = 10;
pub const SYS_MUNMAP: u32 = 11;
pub const SYS_BRK: u32 = 12;
pub const SYS_RT_SIGACTION: u32 = 13;
pub const SYS_RT_SIGPROCMASK: u32 = 14;
pub const SYS_RT_SIGRETURN: u32 = 15;
pub const SYS_IOCTL: u32 = 16;
pub const SYS_READV: u32 = 19;
pub const SYS_WRITEV: u32 = 20;
pub const SYS_SCHED_YIELD: u32 = 24;
pub const SYS_MREMAP: u32 = 25;
pub const SYS_MADVISE: u32 = 28;
pub const SYS_NANOSLEEP: u32 = 35;
pub const SYS_GETPID: u32 = 39;
pub const SYS_SOCKET: u32 = 41;
pub const SYS_CONNECT: u32 = 42;
pub const SYS_SENDTO: u32 = 44;
pub const SYS_RECVFROM: u32 = 45;
pub const SYS_SENDMSG: u32 = 46;
pub const SYS_RECVMSG: u32 = 47;
pub const SYS_SHUTDOWN: u32 = 48;
pub const SYS_BIND: u32 = 49;
pub const SYS_GETSOCKNAME: u32 = 51;
pub const SYS_SETSOCKOPT: u32 = 54;
pub const SYS_GETSOCKOPT: u32 = 55;
pub const SYS_CLONE: u32 = 56;
pub const SYS_EXIT: u32 = 60;
pub const SYS_FCNTL: u32 = 72;
pub const SYS_SIGALTSTACK: u32 = 131;
pub const SYS_PRCTL: u32 = 157;
pub const SYS_MLOCK: u32 = 149;
pub const SYS_MUNLOCK: u32 = 150;
pub const SYS_GETTID: u32 = 186;
pub const SYS_FUTEX: u32 = 202;
pub const SYS_SCHED_GETAFFINITY: u32 = 204;
pub const SYS_SET_TID_ADDRESS: u32 = 218;
/// What the kernel runs to finish an interrupted sleep or timed wait when the interruption ran no
/// handler: a stop then a continue, or a tracer attaching. Without it the helper is ended by the
/// filter for being looked at.
pub const SYS_RESTART_SYSCALL: u32 = 219;
pub const SYS_CLOCK_GETTIME: u32 = 228;
pub const SYS_CLOCK_NANOSLEEP: u32 = 230;
pub const SYS_EXIT_GROUP: u32 = 231;
pub const SYS_TGKILL: u32 = 234;
pub const SYS_PPOLL: u32 = 271;
pub const SYS_SET_ROBUST_LIST: u32 = 273;
pub const SYS_ACCEPT4: u32 = 288;
pub const SYS_PIPE2: u32 = 293;
pub const SYS_GETRANDOM: u32 = 318;
pub const SYS_RSEQ: u32 = 334;
pub const SYS_CLONE3: u32 = 435;

/// Socket families the helper makes sockets in when the core passed it its netlink sockets (--sockets,
/// as the image always starts it): local only, for its connection to logd and the datagram socket the
/// interface-name lookup makes. IPv4 and IPv6 it never makes, so a taken-over helper can't open a
/// connection out from the firewall or listen.
pub const FAMILIES_PASSED: &[u32] = &[1];
/// Without --sockets it opens its own netlink sockets as well.
pub const FAMILIES_OWN: &[u32] = &[1, 16];
/// The flags musl's pthread_create gives clone: a thread in this process and nothing else, so no new
/// process and no namespace (CLONE_NEWUSER, CLONE_NEWNET and the rest are other bits). CLONE_VM, FS,
/// FILES, SIGHAND, THREAD, SYSVSEM, SETTLS, PARENT_SETTID, CHILD_CLEARTID and DETACHED, no exit
/// signal. The kernel reads only the low 32 bits of clone's flags, which is what the filter compares.
pub const THREAD_CLONE: &[u32] = &[0x007d_0f00];
/// SIOCGIFNAME: the one ioctl, from index to interface name.
const IOCTLS: &[u32] = &[0x8910];
/// PR_SET_NAME, which naming a thread is, and PR_GET_NAME.
const PRCTLS: &[u32] = &[15, 16];

/// What the helper may call once it runs. Anything else is the end of it. The filter tries the list in
/// order, so the calls made at a flood's rate (reading the sockets, the futex under the channels,
/// sending to logd) come first.
pub const ALLOWED: &[Allow] = &[
    any(SYS_RECVFROM),
    any(SYS_FUTEX),
    any(SYS_SENDTO),
    any(SYS_RECVMSG),
    any(SYS_SENDMSG),
    any(SYS_READ),
    any(SYS_WRITE),
    any(SYS_POLL),
    any(SYS_PPOLL),
    any(SYS_MMAP),
    any(SYS_MUNMAP),
    any(SYS_MPROTECT),
    any(SYS_MADVISE),
    any(SYS_BRK),
    any(SYS_READV),
    any(SYS_WRITEV),
    any(SYS_CLOSE),
    any(SYS_FSTAT),
    any(SYS_LSEEK),
    any(SYS_MREMAP),
    any(SYS_MLOCK),
    any(SYS_MUNLOCK),
    any(SYS_RT_SIGACTION),
    any(SYS_RT_SIGPROCMASK),
    any(SYS_RT_SIGRETURN),
    any(SYS_SIGALTSTACK),
    only(SYS_IOCTL, 1, IOCTLS),
    any(SYS_SCHED_YIELD),
    any(SYS_NANOSLEEP),
    any(SYS_CLOCK_NANOSLEEP),
    any(SYS_RESTART_SYSCALL),
    any(SYS_CLOCK_GETTIME),
    any(SYS_GETPID),
    any(SYS_GETTID),
    any(SYS_CONNECT),
    any(SYS_SHUTDOWN),
    any(SYS_GETSOCKNAME),
    any(SYS_SETSOCKOPT),
    any(SYS_GETSOCKOPT),
    only(SYS_CLONE, 0, THREAD_CLONE),
    any(SYS_EXIT),
    any(SYS_EXIT_GROUP),
    any(SYS_FCNTL),
    only(SYS_PRCTL, 0, PRCTLS),
    any(SYS_SCHED_GETAFFINITY),
    any(SYS_SET_TID_ADDRESS),
    any(SYS_SET_ROBUST_LIST),
    any(SYS_RSEQ),
    any(SYS_GETRANDOM),
];

/// abort for a musl build, in the crate both programs link: SIGABRT to this thread by tgkill, which the worker's filter allows for its
/// own process, and not by musl's raise, which is tkill (no process argument, so it can't be held to
/// this process, and is off the list). An allocation past the memory limit, a panic that aborts and
/// the standard library's own aborts all end here, as SIGABRT, so the parent names them as before
/// (and for the helper too). If the signal is blocked or caught it is unblocked and the default put back, and last
/// the process exits with the status a shell reports for SIGABRT.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[no_mangle]
pub extern "C" fn abort() -> ! {
    extern "C" {
        fn syscall(n: std::os::raw::c_long, ...) -> std::os::raw::c_long;
    }
    const SYS_GETPID_N: std::os::raw::c_long = 39;
    const SYS_GETTID_N: std::os::raw::c_long = 186;
    const SYS_TGKILL_N: std::os::raw::c_long = 234;
    const SYS_RT_SIGPROCMASK_N: std::os::raw::c_long = 14;
    const SYS_RT_SIGACTION_N: std::os::raw::c_long = 13;
    const SYS_EXIT_GROUP_N: std::os::raw::c_long = 231;
    const SIGABRT: std::os::raw::c_long = 6;
    unsafe {
        let pid = syscall(SYS_GETPID_N);
        let tid = syscall(SYS_GETTID_N);
        // SIG_UNBLOCK = 1, the set of SIGABRT (bit 5), 8 bytes
        let set: u64 = 1 << (SIGABRT - 1);
        syscall(SYS_RT_SIGPROCMASK_N, 1 as std::os::raw::c_long, &set as *const u64, 0usize, 8usize);
        syscall(SYS_TGKILL_N, pid, tid, SIGABRT);
        // still here: a handler took it. The default action (the kernel's struct: handler 0, flags 0,
        // restorer 0, mask 0), and again
        let dfl = [0u64; 4];
        syscall(SYS_RT_SIGACTION_N, SIGABRT, dfl.as_ptr(), 0usize, 8usize);
        syscall(SYS_TGKILL_N, pid, tid, SIGABRT);
        syscall(SYS_EXIT_GROUP_N, 134 as std::os::raw::c_long);
        #[allow(clippy::empty_loop)] // the process is already killed; nothing may run after it
        loop {}
    }
}

/// What the helper may call: ALLOWED, and the socket calls for how it was started. With its sockets
/// passed it makes only local sockets and binds nothing; on its own it makes and binds netlink ones.
/// accept4, pipe2 and clone3 it never calls, and are not on either list.
pub fn allowed(passed: bool) -> Vec<Allow> {
    let mut v: Vec<Allow> = ALLOWED.iter().map(|a| Allow { nr: a.nr, arg: a.arg, wide: a.wide }).collect();
    if passed {
        v.push(only(SYS_SOCKET, 0, FAMILIES_PASSED));
    } else {
        v.push(only(SYS_SOCKET, 0, FAMILIES_OWN));
        v.push(any(SYS_BIND));
    }
    // tgkill only to its own process: abort goes by it (above), and no other process is reached
    let pid: &'static [u32] = Box::leak(Box::new([std::process::id()]));
    v.push(only(SYS_TGKILL, 0, pid));
    v
}

/// The classic BPF program for a list of allowed calls: the wrong architecture and the x32 calls
/// end the process, then each allowed call is a jump to the allow, and what is none of them is the end.
pub fn program(allowed: &[Allow]) -> Vec<SockFilter> {
    program_missing(allowed, RET_KILL_PROCESS)
}

/// program, with what a call outside the list gets: RET_KILL_PROCESS, or RET_LOG to find what a
/// program calls.
pub fn program_missing(allowed: &[Allow], miss: u32) -> Vec<SockFilter> {
    let ins = |code, jt, jf, k| SockFilter { code, jt, jf, k };
    // Instructions before the allowed list: load arch, check, load nr. (The x32 ABI's numbers have a bit
    // set that no listed number has, so they match nothing and end at the kill.)
    let mut body: Vec<SockFilter> = Vec::new();
    // Each allowed call: the plain one is one jump straight to the allow; the one with an argument's
    // values is a jump past its block when the number differs, and the block loads the argument and
    // compares it to each value.
    // Jumps are worked out from the size.
    // Positions are relative to the start of `body`; the four fixed instructions come first.
    let fixed = 3usize;
    let mut size = fixed;
    for a in allowed {
        size += match a.arg {
            None => 1,
            Some((_, vals)) => 1 + (if a.wide { 3 } else { 0 }) + 1 + vals.len() + 1,
        };
    }
    // What no entry matched falls through to the end, so the kill comes first and the allow after it
    let kill_at = size;
    let allow_at = size + 1;
    let jump = |from: usize, to: usize| -> u8 {
        let d = to - (from + 1);
        assert!(d <= 255, "the filter is too long for a jump");
        d as u8
    };
    body.push(ins(LD_W_ABS, 0, 0, OFF_ARCH));
    // arch matches: go on; else kill
    body.push(ins(JEQ_K, 0, jump(1, kill_at), AUDIT_ARCH));
    body.push(ins(LD_W_ABS, 0, 0, OFF_NR));
    for a in allowed {
        let at = body.len();
        match a.arg {
            None => body.push(ins(JEQ_K, jump(at, allow_at), 0, a.nr)),
            Some((i, vals)) => {
                let hi = if a.wide { 3 } else { 0 };
                let end = at + 1 + hi + 1 + vals.len() + 1;
                // a different number skips the block (the accumulator still holds the number)
                body.push(ins(JEQ_K, 0, jump(at, end), a.nr));
                if a.wide {
                    // the high word (little-endian: the next four bytes) must be zero: a zero skips the
                    // kill that follows
                    body.push(ins(LD_W_ABS, 0, 0, off_arg(i) + 4));
                    body.push(ins(JEQ_K, 1, 0, 0));
                    body.push(ins(RET_K, 0, 0, miss));
                }
                body.push(ins(LD_W_ABS, 0, 0, off_arg(i)));
                for (j, v) in vals.iter().enumerate() {
                    let p = at + 1 + hi + 1 + j;
                    body.push(ins(JEQ_K, jump(p, allow_at), 0, *v));
                }
                body.push(ins(RET_K, 0, 0, miss));
            }
        }
    }
    body.push(ins(RET_K, 0, 0, miss));
    body.push(ins(RET_K, 0, 0, RET_ALLOW));
    debug_assert_eq!(body.len(), allow_at + 1);
    body
}

/// Sets no_new_privs and installs the filter on this thread and every thread it makes after. The
/// caller stops, saying why, if this fails: the helper does not run unconfined (S-4).
pub fn install(allowed: &[Allow]) -> Result<(), String> {
    install_program(&program(allowed))
}

/// install, with RET_LOG for a call outside the list: for finding what a program calls.
pub fn install_logging(allowed: &[Allow]) -> Result<(), String> {
    install_program(&program_missing(allowed, RET_LOG))
}

/// install, for a program already made.
pub fn install_program(prog: &[SockFilter]) -> Result<(), String> {
    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "no_new_privs: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fp = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    if unsafe { prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp as *const _ as usize, 0, 0) } != 0 {
        return Err(format!(
            "seccomp filter: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Limits the address space the helper may map, soft and hard, so a runaway ends in an allocation
/// failure (and the restart that follows) and not in the box's memory (S-4).
pub fn limit_address_space(bytes: u64) -> Result<(), String> {
    let l = [bytes, bytes];
    if unsafe { setrlimit(RLIMIT_AS, &l) } != 0 {
        return Err(format!("address space limit: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the program on a call as the kernel would, for the instructions the builder makes.
    fn run(p: &[SockFilter], arch: u32, nr: u32, args: [u32; 6]) -> u32 {
        run_hi(p, arch, nr, args, [0; 6])
    }

    /// run, with the arguments' high words too.
    fn run_hi(p: &[SockFilter], arch: u32, nr: u32, args: [u32; 6], hi: [u32; 6]) -> u32 {
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = p[pc];
            pc += 1;
            match i.code {
                LD_W_ABS => {
                    a = match i.k {
                        OFF_NR => nr,
                        OFF_ARCH => arch,
                        k if (16..64).contains(&k) && (k - 16) % 8 == 0 => args[((k - 16) / 8) as usize],
                        k if (20..68).contains(&k) && (k - 20) % 8 == 0 => hi[((k - 20) / 8) as usize],
                        k => panic!("a load at {k}"),
                    }
                }
                JEQ_K => pc += if a == i.k { i.jt } else { i.jf } as usize,
                RET_K => return i.k,
                c => panic!("an instruction {c:#x}"),
            }
        }
    }

    fn verdict(nr: u32, args: [u32; 6]) -> u32 {
        run(&program(ALLOWED), AUDIT_ARCH, nr, args)
    }

    /// Every allowed call is allowed and (the control) the calls a taken-over helper would want are
    /// not: execve, fork, open, openat, ptrace, kill, chmod, mount, setuid, unlink, bpf, memfd_create.
    #[test]
    fn the_list_allows_what_it_lists_and_nothing_else() {
        for a in ALLOWED {
            let args = match a.arg {
                None => [0; 6],
                Some((i, vals)) => {
                    let mut x = [0; 6];
                    x[i as usize] = vals[0];
                    x
                }
            };
            assert_eq!(verdict(a.nr, args), RET_ALLOW, "call {}", a.nr);
        }
        for (name, nr) in [
            ("fork", 57),
            ("vfork", 58),
            ("execve", 59),
            ("kill", 62),
            ("open", 2),
            ("openat", 257),
            ("ptrace", 101),
            ("chmod", 90),
            ("unlink", 87),
            ("mount", 165),
            ("setuid", 105),
            ("bpf", 321),
            ("memfd_create", 319),
            ("execveat", 322),
            ("process_vm_writev", 311),
            ("symlink", 88),
            ("rename", 82),
            ("socketpair", 53),
            ("unshare", 272),
            ("setns", 308),
            ("clone3", 435),
            ("accept4", 288),
            ("pipe2", 293),
            ("bind", 49),
            ("socket", 41),
        ] {
            assert_eq!(verdict(nr, [0; 6]), RET_KILL_PROCESS, "{name} ({nr})");
        }
    }

    /// An argument's values are checked: a socket of the packet family, an ioctl that isn't the
    /// interface-name one, a prctl that isn't naming a thread are the end, and the allowed values pass.
    #[test]
    fn arguments_are_checked_where_the_list_says() {
        // socket(AF_PACKET = 17, ...) and AF_BLUETOOTH = 31, in either mode
        for passed in [true, false] {
            let p = program(&allowed(passed));
            let v = |nr, args| run(&p, AUDIT_ARCH, nr, args);
            assert_eq!(v(SYS_SOCKET, [17, 0, 0, 0, 0, 0]), RET_KILL_PROCESS);
            assert_eq!(v(SYS_SOCKET, [31, 0, 0, 0, 0, 0]), RET_KILL_PROCESS);
            // Never IPv4 or IPv6, so no connection out and no listener
            assert_eq!(v(SYS_SOCKET, [2, 1, 0, 0, 0, 0]), RET_KILL_PROCESS, "AF_INET, passed {passed}");
            assert_eq!(v(SYS_SOCKET, [10, 1, 0, 0, 0, 0]), RET_KILL_PROCESS, "AF_INET6, passed {passed}");
            // the control: a local socket, for logd and the name lookup
            assert_eq!(v(SYS_SOCKET, [1, 2, 0, 0, 0, 0]), RET_ALLOW, "AF_UNIX, passed {passed}");
            // a thread is started; a namespace, a new process or a fork-like clone is the end
            assert_eq!(v(SYS_CLONE, [THREAD_CLONE[0], 0, 0, 0, 0, 0]), RET_ALLOW);
            assert_eq!(v(SYS_CLONE, [THREAD_CLONE[0] | 0x1000_0000, 0, 0, 0, 0, 0]), RET_KILL_PROCESS, "CLONE_NEWUSER");
            assert_eq!(v(SYS_CLONE, [THREAD_CLONE[0] | 0x4000_0000, 0, 0, 0, 0, 0]), RET_KILL_PROCESS, "CLONE_NEWNET");
            assert_eq!(v(SYS_CLONE, [17, 0, 0, 0, 0, 0]), RET_KILL_PROCESS, "fork: SIGCHLD alone");
            assert_eq!(v(SYS_CLONE3, [0; 6]), RET_KILL_PROCESS);
            assert_eq!(v(SYS_ACCEPT4, [0; 6]), RET_KILL_PROCESS);
        }
        // With its sockets passed it makes no netlink socket and binds nothing; on its own it does
        let passed = program(&allowed(true));
        let own = program(&allowed(false));
        assert_eq!(run(&passed, AUDIT_ARCH, SYS_SOCKET, [16, 3, 12, 0, 0, 0]), RET_KILL_PROCESS);
        assert_eq!(run(&passed, AUDIT_ARCH, SYS_BIND, [0; 6]), RET_KILL_PROCESS);
        assert_eq!(run(&own, AUDIT_ARCH, SYS_SOCKET, [16, 3, 12, 0, 0, 0]), RET_ALLOW);
        assert_eq!(run(&own, AUDIT_ARCH, SYS_BIND, [0; 6]), RET_ALLOW);
        // ioctl(fd, TIOCSTI = 0x5412)
        assert_eq!(verdict(SYS_IOCTL, [0, 0x5412, 0, 0, 0, 0]), RET_KILL_PROCESS);
        assert_eq!(verdict(SYS_IOCTL, [0, 0x8910, 0, 0, 0, 0]), RET_ALLOW);
        // prctl(PR_SET_SECCOMP = 22), PR_SET_NO_NEW_PRIVS = 38, PR_SET_NAME = 15
        assert_eq!(verdict(SYS_PRCTL, [22, 0, 0, 0, 0, 0]), RET_KILL_PROCESS);
        assert_eq!(verdict(SYS_PRCTL, [38, 0, 0, 0, 0, 0]), RET_KILL_PROCESS);
        assert_eq!(verdict(SYS_PRCTL, [15, 0, 0, 0, 0, 0]), RET_ALLOW);
        // a call after an argument-checked one is still found (the block is skipped, not fallen into)
        assert_eq!(verdict(SYS_FUTEX, [0; 6]), RET_ALLOW);
        assert_eq!(verdict(SYS_GETRANDOM, [0; 6]), RET_ALLOW);
    }

    extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn _exit(code: c_int) -> !;
        fn syscall(n: std::os::raw::c_long, ...) -> std::os::raw::c_long;
        fn mmap(addr: *mut u8, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) -> *mut u8;
    }

    /// Runs f in a child process and says how it ended: Ok(exit status) or Err(signal). The child
    /// uses raw calls only after the fork, as a process made from a threaded one may.
    fn in_child(f: impl FnOnce() -> c_int) -> Result<c_int, c_int> {
        let pid = unsafe { fork() };
        if pid == 0 {
            let code = f();
            unsafe { _exit(code) }
        }
        let mut st: c_int = 0;
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        if st & 0x7f == 0 {
            Ok((st >> 8) & 0xff)
        } else {
            Err(st & 0x7f)
        }
    }

    /// S-4: the installed filter does what the program says. A child with it installed can make the
    /// calls the helper makes and is ended by SIGSYS (31) on one it doesn't, and a failure to install
    /// is an error and not a silent no-filter. The control: a child without the filter makes the same
    /// call and lives.
    #[test]
    fn an_installed_filter_ends_a_call_outside_the_list() {
        const SYS_GETPPID: std::os::raw::c_long = 110;
        const SYS_GETPID: std::os::raw::c_long = 39;
        let without = in_child(|| unsafe { (syscall(SYS_GETPPID) < 0) as c_int });
        assert_eq!(without, Ok(0), "control: getppid with no filter");
        let allowed = in_child(|| {
            if install(ALLOWED).is_err() {
                return 90;
            }
            unsafe { (syscall(SYS_GETPID) < 0) as c_int }
        });
        assert_eq!(allowed, Ok(0), "a listed call after the filter");
        let denied = in_child(|| {
            if install(ALLOWED).is_err() {
                return 90;
            }
            unsafe { syscall(SYS_GETPPID) };
            91
        });
        assert_eq!(denied, Err(31), "getppid is not listed: SIGSYS");
        // A filter that can't be installed (a program of no instructions) is an error, not silence
        let bad = in_child(|| install_program(&[]).is_err() as c_int);
        assert_eq!(bad, Ok(1), "an empty program is refused by the kernel, and said");
    }

    /// The helper's abort ends it by SIGABRT (6), as an allocation past its limit or a panic
    /// does, and not by SIGSYS as the C library's tkill did. Control: the same abort with no filter.
    /// Its tgkill reaches its own process only: a call at another process is the end (SIGSYS), and
    /// the control is the same call at its own process, which lives.
    #[test]
    fn the_helpers_abort_is_sigabrt_and_its_tgkill_is_its_own_process() {
        extern "C" {
            fn abort() -> !;
        }
        assert_eq!(in_child(|| unsafe { abort() }), Err(6), "control: abort with no filter");
        let filtered = |f: fn() -> c_int| {
            in_child(move || {
                if install(&allowed(true)).is_err() {
                    return 90;
                }
                f()
            })
        };
        assert_eq!(filtered(|| unsafe { abort() }), Err(6), "abort under the filter");
        let me = || std::process::id() as c_int;
        assert_eq!(
            filtered(|| { let p = std::process::id() as std::os::raw::c_long; (unsafe { syscall(234, p, p, 0usize) } != 0) as c_int }),
            Ok(0),
            "control: tgkill of its own process"
        );
        let _ = me;
        // the parent (the test process) is another process: not reached
        PARENT_PID.store(std::process::id() as i32, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            filtered(|| { let p = PARENT_PID.load(std::sync::atomic::Ordering::SeqCst) as std::os::raw::c_long; unsafe { syscall(234, p, p, 0usize) }; 91 }),
            Err(31),
            "tgkill of another process"
        );
    }
    static PARENT_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    /// Installed: a child with the helper's filter (sockets passed, as the image starts it)
    /// is ended by SIGSYS on an IPv4 socket, an IPv6 socket and a clone that makes a user namespace.
    /// The controls, with the same filter: a local socket and a thread start, which it lives through.
    #[test]
    fn the_installed_filter_ends_a_network_socket_and_a_namespace() {
        extern "C" {
            fn socket(d: c_int, t: c_int, p: c_int) -> c_int;
        }
        let with_filter = |f: fn() -> c_int| {
            in_child(move || {
                if install(&allowed(true)).is_err() {
                    return 90;
                }
                f()
            })
        };
        assert_eq!(with_filter(|| (unsafe { socket(1, 2, 0) } < 0) as c_int), Ok(0), "control: a local socket");
        assert_eq!(
            with_filter(|| std::thread::spawn(|| 7).join().map(|v| (v != 7) as c_int).unwrap_or(2)),
            Ok(0),
            "control: a thread starts and ends"
        );
        assert_eq!(with_filter(|| { unsafe { socket(2, 1, 0) }; 91 }), Err(31), "AF_INET");
        assert_eq!(with_filter(|| { unsafe { socket(10, 2, 0) }; 91 }), Err(31), "AF_INET6");
        // clone(CLONE_NEWUSER | SIGCHLD): what unshare -U does to make a namespace
        assert_eq!(
            with_filter(|| { unsafe { syscall(SYS_CLONE as std::os::raw::c_long, 0x1000_0000usize | 17, 0usize, 0usize, 0usize, 0usize) }; 91 }),
            Err(31),
            "a clone into a new user namespace"
        );
        // and without the filter the same socket is made: the controls for the denials
        assert_eq!(in_child(|| (unsafe { socket(2, 1, 0) } < 0) as c_int), Ok(0), "control: AF_INET with no filter");
    }

    /// A helper stopped and continued in the middle of a sleep lives: the kernel finishes the
    /// sleep with restart_syscall, which the filter allows. The control is the same filter with that
    /// call taken out, which ends the child with SIGSYS, so the test can tell.
    #[test]
    fn a_stopped_and_continued_helper_lives() {
        extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }
        const SYS_NANOSLEEP: std::os::raw::c_long = 35;
        let run = |list: &[Allow]| -> Result<c_int, c_int> {
            let pid = unsafe { fork() };
            if pid == 0 {
                if install(list).is_err() {
                    unsafe { _exit(90) }
                }
                let req: [i64; 2] = [1, 0];
                unsafe { syscall(SYS_NANOSLEEP, req.as_ptr(), 0usize) };
                unsafe { _exit(0) }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
            unsafe { kill(pid, 19) }; // SIGSTOP
            std::thread::sleep(std::time::Duration::from_millis(150));
            unsafe { kill(pid, 18) }; // SIGCONT
            let mut st: c_int = 0;
            assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
            if st & 0x7f == 0 {
                Ok((st >> 8) & 0xff)
            } else {
                Err(st & 0x7f)
            }
        };
        assert_eq!(run(ALLOWED), Ok(0), "stopped and continued in a sleep");
        let without: Vec<Allow> = ALLOWED
            .iter()
            .filter(|a| a.nr != SYS_RESTART_SYSCALL)
            .map(|a| Allow { nr: a.nr, arg: a.arg, wide: a.wide })
            .collect();
        assert_eq!(run(&without), Err(31), "control: the filter without restart_syscall");
    }

    /// S-4: the address space limit stops a mapping past it (the allocation fails, which the helper
    /// ends on), and a mapping inside it works. The control: no limit, the same large mapping works.
    #[test]
    fn the_address_space_limit_stops_a_mapping_past_it() {
        let big = |len: usize| unsafe {
            let p = mmap(std::ptr::null_mut(), len, 3, 0x22, -1, 0);
            (p as isize != -1) as c_int
        };
        assert_eq!(in_child(|| big(1 << 30)), Ok(1), "control: 1 GiB with no limit");
        let limited = in_child(|| {
            // the limit above what the test process maps now, plus 64 MiB
            let used = std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()))
                .unwrap_or(0)
                * 4096;
            if limit_address_space(used + (64 << 20)).is_err() {
                return 90;
            }
            let inside = big(16 << 20);
            let past = big(1 << 30);
            (inside * 2 + past) as c_int
        });
        assert_eq!(limited, Ok(2), "16 MiB inside the limit, 1 GiB past it refused");
    }

    /// An argument the kernel reads whole is checked whole. A value whose low word is allowed
    /// and whose high word is not zero is the end for a wide entry, and (the control that the test can
    /// tell) passes for a plain one, which is what the low-word-only check let through.
    #[test]
    fn a_wide_argument_is_checked_in_both_words() {
        const NR: u32 = 280;
        let wide = program(&[only_wide(NR, 1, &[0]), any(SYS_FUTEX)]);
        let narrow = program(&[only(NR, 1, &[0]), any(SYS_FUTEX)]);
        let v = |p: &[SockFilter], lo, hi| run_hi(p, AUDIT_ARCH, NR, [0, lo, 0, 0, 0, 0], [0, hi, 0, 0, 0, 0]);
        assert_eq!(v(&wide, 0, 0), RET_ALLOW, "a null pointer");
        assert_eq!(v(&wide, 0, 1), RET_KILL_PROCESS, "a pointer at 0x1_0000_0000");
        assert_eq!(v(&wide, 0, 0x7fff_ffff), RET_KILL_PROCESS, "a pointer with a high word");
        assert_eq!(v(&wide, 0x1000, 0), RET_KILL_PROCESS, "a low pointer");
        assert_eq!(v(&wide, 0x1000, 1), RET_KILL_PROCESS, "a pointer with both words set");
        // control: the plain entry compares the low word only, and lets the high-word pointer through
        assert_eq!(v(&narrow, 0, 1), RET_ALLOW, "control: a low-word-only check");
        assert_eq!(v(&narrow, 0x1000, 0), RET_KILL_PROCESS);
        // a call after the wide block is still found, and other calls still end
        assert_eq!(run_hi(&wide, AUDIT_ARCH, SYS_FUTEX, [0; 6], [1; 6]), RET_ALLOW);
        assert_eq!(run_hi(&wide, AUDIT_ARCH, 59, [0; 6], [0; 6]), RET_KILL_PROCESS);
    }

    /// The wrong architecture, and the x32 ABI's numbers (the allowed numbers with the x32 bit), end it.
    #[test]
    fn another_architecture_or_the_x32_abi_is_the_end() {
        let p = program(ALLOWED);
        assert_eq!(run(&p, 0x4000_0003, SYS_READ, [0; 6]), RET_KILL_PROCESS);
        assert_eq!(run(&p, AUDIT_ARCH, SYS_READ | X32_BIT, [0; 6]), RET_KILL_PROCESS);
        assert_eq!(run(&p, AUDIT_ARCH, SYS_READ, [0; 6]), RET_ALLOW);
    }

    /// A-4160: the helper is given no Landlock because it can open no file at all: no call that opens
    /// or makes a path (open, openat, openat2, creat, open_by_handle_at, mknod, mkdir, link, rename and
    /// their at forms) is on either list, so its program refuses each. Control: connect, which it
    /// makes, is allowed by the same program. A change that lets it open a path must give it a sandbox.
    #[test]
    fn the_helper_opens_no_path() {
        const PATH_CALLS: [u32; 18] = [2, 257, 437, 85, 304, 133, 259, 83, 258, 86, 265, 82, 264, 316, 88, 266, 87, 263];
        for passed in [true, false] {
            let p = program(&allowed(passed));
            for nr in PATH_CALLS {
                assert_ne!(run(&p, AUDIT_ARCH, nr, [0; 6]), RET_ALLOW, "call {nr} allowed (passed {passed})");
            }
            assert_eq!(run(&p, AUDIT_ARCH, SYS_CONNECT, [0; 6]), RET_ALLOW, "control: connect (passed {passed})");
        }
    }
}
