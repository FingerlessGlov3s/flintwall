//! The worker's system call filter (A-3044). The worker parses what any local process sends to
//! /dev/log, the firewall's packets from NFLOG, the helper's submits and a collector's side of a TLS
//! session, so a bug in it someone finds a way to use must end in a restart that is said, not in a
//! shell, a new process or a namespace. It has no capabilities and no_new_privs already (A-434); this
//! takes away the calls it never makes. Built with the connection log helper's module (S-4).
//!
//! What it may not do, that a process of its uid otherwise could: start a program (execve, fork),
//! make a namespace (clone's namespace flags, unshare, setns), trace or read another process
//! (ptrace, process_vm_readv), signal another process (kill, tkill, and tgkill to another process), load a
//! BPF program, mount, make a key, change its ids, or open a socket of a family other than local,
//! IPv4, IPv6 and netlink. Files are still opened by path: what it may open is what its uid may,
//! which is its two directories and what any user can read.
//!
//! It may not listen either (listen, accept): its sockets come from the parent already listening.
//!
//! The list is by x86_64 number, the only target built. It was checked by running internal/logd's
//! tests under a build that logs each call outside it (the seccomp-log feature) and reading the
//! kernel's log: test/lab/logd-seccomp-calls.sh, which names none outside it, and with calls left
//! off in turn (DROP=), which showed which of the file and scheduling calls the tests make. The file
//! calls they don't make (openat, unlinkat and the rest of their family) stay: removing a directory
//! tree, as turning a spool off does, makes them, and a path the tests miss must not end the worker.

use flintwall_connlog::seccomp::*;

// x86_64 numbers not in the helper's list
const SYS_OPEN: u32 = 2;
const SYS_STAT: u32 = 4;
const SYS_LSTAT: u32 = 6;
const SYS_PREAD64: u32 = 17;
const SYS_PWRITE64: u32 = 18;
const SYS_ACCESS: u32 = 21;
const SYS_DUP: u32 = 32;
const SYS_GETPEERNAME: u32 = 52;
const SYS_UNAME: u32 = 63;
const SYS_FSYNC: u32 = 74;
const SYS_FDATASYNC: u32 = 75;
const SYS_FTRUNCATE: u32 = 77;
const SYS_GETCWD: u32 = 79;
const SYS_RENAME: u32 = 82;
const SYS_MKDIR: u32 = 83;
const SYS_RMDIR: u32 = 84;
const SYS_UNLINK: u32 = 87;
const SYS_READLINK: u32 = 89;
const SYS_CHMOD: u32 = 90;
const SYS_FCHMOD: u32 = 91;
const SYS_UMASK: u32 = 95;
const SYS_GETUID: u32 = 102;
const SYS_GETGID: u32 = 104;
const SYS_GETEUID: u32 = 107;
const SYS_GETEGID: u32 = 108;
const SYS_STATFS: u32 = 137;
const SYS_FSTATFS: u32 = 138;
const SYS_SCHED_SETPARAM: u32 = 142;
const SYS_SCHED_GETPARAM: u32 = 143;
const SYS_SCHED_SETSCHEDULER: u32 = 144;
const SYS_SCHED_GETSCHEDULER: u32 = 145;
const SYS_GETDENTS64: u32 = 217;
const SYS_IOPRIO_SET: u32 = 251;
const SYS_OPENAT: u32 = 257;
const SYS_MKDIRAT: u32 = 258;
const SYS_NEWFSTATAT: u32 = 262;
const SYS_UNLINKAT: u32 = 263;
const SYS_RENAMEAT: u32 = 264;
const SYS_READLINKAT: u32 = 267;
const SYS_FCHMODAT: u32 = 268;
const SYS_UTIMENSAT: u32 = 280;
const SYS_EVENTFD2: u32 = 290;
const SYS_RENAMEAT2: u32 = 316;
const SYS_STATX: u32 = 332;

/// The flags musl's pthread_create gives clone: a thread in this process, and nothing else (no new
/// process, no namespace). CLONE_VM, FS, FILES, SIGHAND, THREAD, SYSVSEM, SETTLS, PARENT_SETTID,
/// CHILD_CLEARTID and DETACHED, with no exit signal. The kernel reads only the low 32 bits of clone's
/// flags, which is what the filter compares.
pub const THREAD_CLONE: &[u32] = &[0x007d_0f00];
/// Local, IPv4 and IPv6 (collectors, and the source address's interface lookup), and netlink
/// (getifaddrs, for a source address given as an interface).
const FAMILIES: &[u32] = &[1, 2, 10, 16];
/// FIONBIO, TIOCOUTQ (SIOCOUTQ: what a collector hasn't taken), SIOCGIFNAME (an NFLOG packet's
/// interface names).
const IOCTLS: &[u32] = &[0x5421, 0x5411, 0x8910];
/// fcntl's command: F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL and F_DUPFD_CLOEXEC. Not F_SETOWN,
/// F_SETOWN_EX or F_SETSIG, which make the kernel signal a process (the parent, of the same uid) when
/// a socket has input.
const FCNTLS: &[u32] = &[0, 1, 2, 3, 4, 1030];
/// PR_SET_NAME and PR_GET_NAME: naming a thread.
const PRCTLS: &[u32] = &[15, 16];

/// utimensat's pathname argument (the second) null: the open file's form (futimens, which musl's
/// set_modified is). The sink moves the file it is writing to the time of its newest entry when
/// that is ahead of the clock, as it is right after a backward clock step. The whole pointer is
/// compared (both words): a path at an address whose low 32 bits are zero is refused too.
const NO_PATH: &[u32] = &[0];

/// What the worker may call once it runs. tgkill only to its own process. Not tkill, which has no
/// process argument and so reaches the parent (same uid): abort goes by tgkill (below).
pub fn worker_allowed() -> Vec<Allow> {
    let mut v = vec![
        any(SYS_FUTEX),
        any(SYS_READ),
        any(SYS_WRITE),
        any(SYS_RECVFROM),
        any(SYS_RECVMSG),
        any(SYS_SENDTO),
        any(SYS_SENDMSG),
        any(SYS_POLL),
        any(SYS_PPOLL),
        any(SYS_CLOCK_GETTIME),
        any(SYS_MMAP),
        any(SYS_MUNMAP),
        any(SYS_MPROTECT),
        any(SYS_MADVISE),
        any(SYS_MREMAP),
        any(SYS_BRK),
        any(SYS_READV),
        any(SYS_WRITEV),
        any(SYS_PREAD64),
        any(SYS_PWRITE64),
        any(SYS_LSEEK),
        any(SYS_CLOSE),
        any(SYS_FSTAT),
        any(SYS_STAT),
        any(SYS_LSTAT),
        any(SYS_NEWFSTATAT),
        any(SYS_STATX),
        any(SYS_STATFS),
        any(SYS_FSTATFS),
        any(SYS_OPEN),
        any(SYS_OPENAT),
        any(SYS_ACCESS),
        any(SYS_GETDENTS64),
        any(SYS_FSYNC),
        any(SYS_FDATASYNC),
        any(SYS_FTRUNCATE),
        any(SYS_RENAME),
        any(SYS_RENAMEAT),
        any(SYS_RENAMEAT2),
        any(SYS_MKDIR),
        any(SYS_MKDIRAT),
        any(SYS_RMDIR),
        any(SYS_UNLINK),
        any(SYS_UNLINKAT),
        any(SYS_READLINK),
        any(SYS_READLINKAT),
        any(SYS_CHMOD),
        any(SYS_FCHMOD),
        any(SYS_FCHMODAT),
        only_wide(SYS_UTIMENSAT, 1, NO_PATH),
        any(SYS_UMASK),
        any(SYS_GETCWD),
        any(SYS_DUP),
        only(SYS_FCNTL, 1, FCNTLS),
        only(SYS_IOCTL, 1, IOCTLS),
        only(SYS_SOCKET, 0, FAMILIES),
        any(SYS_CONNECT),
        any(SYS_BIND),
        any(SYS_ACCEPT4),
        any(SYS_SHUTDOWN),
        any(SYS_GETSOCKNAME),
        any(SYS_GETPEERNAME),
        any(SYS_SETSOCKOPT),
        any(SYS_GETSOCKOPT),
        any(SYS_EVENTFD2),
        any(SYS_RT_SIGACTION),
        any(SYS_RT_SIGPROCMASK),
        any(SYS_RT_SIGRETURN),
        any(SYS_SIGALTSTACK),
        any(SYS_SCHED_YIELD),
        any(SYS_NANOSLEEP),
        any(SYS_CLOCK_NANOSLEEP),
        any(SYS_RESTART_SYSCALL),
        any(SYS_GETPID),
        any(SYS_GETTID),
        any(SYS_GETUID),
        any(SYS_GETGID),
        any(SYS_GETEUID),
        any(SYS_GETEGID),
        any(SYS_UNAME),
        any(SYS_GETRANDOM),
        any(SYS_SCHED_GETAFFINITY),
        any(SYS_SCHED_SETPARAM),
        any(SYS_SCHED_GETPARAM),
        any(SYS_SCHED_SETSCHEDULER),
        any(SYS_SCHED_GETSCHEDULER),
        any(SYS_IOPRIO_SET),
        only(SYS_PRCTL, 0, PRCTLS),
        only(SYS_CLONE, 0, THREAD_CLONE),
        any(SYS_SET_TID_ADDRESS),
        any(SYS_SET_ROBUST_LIST),
        any(SYS_RSEQ),
        any(SYS_EXIT),
        any(SYS_EXIT_GROUP),
    ];
    let pid: &'static [u32] = Box::leak(Box::new([std::process::id()]));
    v.push(only(SYS_TGKILL, 0, pid));
    // The build that finds what the worker calls can leave calls off the list, named by number in
    // LOGD_SECCOMP_DROP, to see whether the tests make them: each one made is logged
    #[cfg(feature = "seccomp-log")]
    if let Ok(d) = std::env::var("LOGD_SECCOMP_DROP") {
        let drop: Vec<u32> = d.split(',').filter_map(|n| n.trim().parse().ok()).collect();
        v.retain(|a| !drop.contains(&a.nr));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::raw::{c_int, c_long};

    extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn _exit(code: c_int) -> !;
        fn syscall(n: c_long, ...) -> c_long;
        fn socket(d: c_int, t: c_int, p: c_int) -> c_int;
    }

    /// The test process, read before the fork: getppid itself is not on the worker's list.
    static PARENT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    fn parent() -> c_int {
        PARENT.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A process of the same uid standing for logd's parent, which the worker's tkill must not reach:
    /// it sleeps until killed. Its pid is its main thread's id.
    /// The tests that use the victim run one at a time.
    static VICTIM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static VICTIM: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    fn victim() -> c_int {
        VICTIM.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn start_victim() {
        let pid = unsafe { fork() };
        if pid == 0 {
            // Ends by itself after a while, so a test that fails before it ends the victim leaves no
            // process holding the test's output open
            for _ in 0..30 {
                unsafe { syscall(35, [1i64, 0].as_ptr(), 0usize) };
            }
            unsafe { _exit(0) }
        }
        VICTIM.store(pid, std::sync::atomic::Ordering::SeqCst);
    }
    /// Whether the victim is still running, and then it is ended and reaped.
    fn victim_lived_and_is_ended() -> bool {
        extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }
        let mut st: c_int = 0;
        // WNOHANG: 0 while it still runs
        let lived = unsafe { waitpid(victim(), &mut st, 1) } == 0;
        unsafe { kill(victim(), 9) };
        unsafe { waitpid(victim(), &mut st, 0) };
        lived
    }

    /// Runs f in a child with the worker's filter installed, and says how it ended: Ok(exit status)
    /// or Err(signal).
    fn confined(f: fn() -> c_int) -> Result<c_int, c_int> {
        let pid = unsafe { fork() };
        if pid == 0 {
            if install(&worker_allowed()).is_err() {
                unsafe { _exit(90) }
            }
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

    /// A-3044: with the worker's filter, what it does works: a file made, written, synced, renamed
    /// and removed in a directory, a TCP socket to a collector, a netlink socket, a thread, the time.
    /// The controls for the denials below.
    #[test]
    fn what_the_worker_does_works_under_its_filter() {
        let r = confined(|| {
            let d = std::env::temp_dir().join(format!("logd-confine-{}", std::process::id()));
            let ok = (|| -> std::io::Result<()> {
                std::fs::create_dir_all(&d)?;
                let p = d.join("a");
                std::fs::write(&p, b"x")?;
                std::fs::File::open(&p)?.sync_all()?;
                std::fs::rename(&p, d.join("b"))?;
                for e in std::fs::read_dir(&d)? {
                    e?;
                }
                std::fs::remove_file(d.join("b"))?;
                std::fs::remove_dir(&d)?;
                Ok(())
            })();
            if ok.is_err() {
                return 3;
            }
            for fam in [1, 2, 10, 16] {
                if unsafe { socket(fam, 2 | 0o2000000, 0) } < 0 {
                    return 4;
                }
            }
            if std::thread::spawn(|| 5).join().unwrap_or(0) != 5 {
                return 5;
            }
            let _ = std::time::SystemTime::now();
            0
        });
        assert_eq!(r, Ok(0));
    }

    /// A file's mtime moved on to an entry's time that is ahead of the clock (the sink's stamp, after a
    /// backward clock step) is utimensat on an open file: musl's set_modified. It must not end the
    /// worker. Control: the same file's mtime really moved. The narrowness is the next test.
    #[test]
    fn the_worker_may_move_an_open_files_mtime() {
        let r = confined(|| {
            let p = std::env::temp_dir().join(format!("logd-confine-mtime-{}", std::process::id()));
            let t = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
            let ok = (|| -> std::io::Result<bool> {
                let f = std::fs::File::create(&p)?;
                f.set_modified(t)?;
                let got = f.metadata()?.modified()?;
                Ok(got.duration_since(t).or(t.duration_since(got)).map(|d| d.as_secs() < 2).unwrap_or(false))
            })();
            let _ = std::fs::remove_file(&p);
            match ok {
                Ok(true) => 0,
                Ok(false) => 2,
                Err(_) => 3,
            }
        });
        assert_eq!(r, Ok(0));
    }

    /// The same call by path (a worker taken over touching any file its uid may), or with a flag, or
    /// as the older utimes, ends it with SIGSYS: only the open file's form is on the list.
    #[test]
    fn the_worker_may_not_set_a_mtime_by_path() {
        // AT_FDCWD, a path, no times (now), no flags
        let by_path = || unsafe { syscall(280, -100isize, c"/tmp".as_ptr(), 0usize, 0usize) as c_int };
        // control: the open file form, with the filter, lives
        let by_fd = || unsafe { syscall(280, 0isize, 0usize, 0usize, 0usize) as c_int };
        assert_eq!(confined(by_path), Err(31), "utimensat with a path");
        assert!(confined(by_fd).is_ok(), "control: utimensat on a descriptor, no path");
        assert_eq!(confined(|| unsafe { syscall(235, c"/tmp".as_ptr(), 0usize) as c_int }), Err(31), "utimes");
        assert_eq!(confined(|| unsafe { syscall(132, c"/tmp".as_ptr(), 0usize) as c_int }), Err(31), "utime");
    }

    /// What ends the worker on purpose still ends it by SIGABRT (6), not SIGSYS: an abort, as
    /// the standard library's own on an allocation failure. The signal must be the one the parent says
    /// as "aborted". Control: the same abort in a child with no filter ends the same way, so the test
    /// can tell the override from the filter. And the parent, the test process, is alive after all of it.
    #[test]
    fn an_abort_ends_the_worker_by_sigabrt_and_never_touches_the_parent() {
        extern "C" {
            fn abort() -> !;
        }
        let r = confined(|| unsafe { abort() });
        assert_eq!(r, Err(6), "abort under the filter");
        let pid = unsafe { fork() };
        if pid == 0 {
            unsafe { abort() }
        }
        let mut st: c_int = 0;
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        assert_eq!(st & 0x7f, 6, "control: abort with no filter");
        // an allocation failure goes the same way: the standard library aborts through it
        let r = confined(|| {
            let layout = std::alloc::Layout::from_size_align(1 << 20, 8).unwrap();
            std::alloc::handle_alloc_error(layout)
        });
        assert_eq!(r, Err(6), "handle_alloc_error under the filter");
    }

    /// A path at an address whose low 32 bits are zero (the worker may map one: mmap is on the
    /// list) is refused too. The control, in a child with the same filter, is that the mapping and the
    /// string are made and the child lives; and a null path is still allowed.
    #[test]
    fn a_path_pointer_with_a_zero_low_word_is_refused() {
        // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE at 4 GiB
        const WHERE: usize = 0x1_0000_0000;
        extern "C" {
            fn mmap(addr: *mut u8, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) -> *mut u8;
        }
        fn map() -> bool {
            unsafe {
                let p = mmap(WHERE as *mut u8, 4096, 3, 0x22 | 0x10_0000, -1, 0);
                if p as usize != WHERE {
                    return false;
                }
                std::ptr::copy_nonoverlapping(c"/tmp".as_ptr() as *const u8, p, 5);
                true
            }
        }
        assert_eq!(confined(|| if map() { 0 } else { 77 }), Ok(0), "control: the mapping and the string are made");
        assert_eq!(
            confined(|| {
                if !map() {
                    return 77;
                }
                unsafe { syscall(280, -100isize, WHERE, 0usize, 0usize) as c_int }
            }),
            Err(31),
            "utimensat with a path at 0x1_0000_0000"
        );
    }

    /// The mechanism is real, and the filter closes it. Control (no filter): a socket whose
    /// owner is another process of the same uid, asking for signals on input, kills that process with
    /// SIGIO when a datagram arrives. Under the worker's filter the same sequence ends at F_SETOWN with
    /// SIGSYS and the process lives. What the worker does with fcntl (flags, descriptor flags, the
    /// dups) still works.
    #[test]
    fn a_socket_owner_cannot_be_used_to_signal_another_process() {
        extern "C" {
            fn socketpair(d: c_int, t: c_int, p: c_int, sv: *mut c_int) -> c_int;
        }
        fn sequence() -> c_int {
            unsafe {
                let mut sv = [0 as c_int; 2];
                if socketpair(1, 2, 0, sv.as_mut_ptr()) != 0 {
                    return 70;
                }
                if syscall(72, sv[0] as usize, 8usize, victim() as usize) != 0 {
                    return 71;
                }
                // O_ASYNC
                if syscall(72, sv[0] as usize, 4usize, 0o20000usize) != 0 {
                    return 72;
                }
                syscall(1, sv[1] as usize, c"x".as_ptr(), 1usize);
                0
            }
        }
        let _g = VICTIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        start_victim();
        // control: unfiltered, in a child
        let pid = unsafe { fork() };
        if pid == 0 {
            unsafe { _exit(sequence()) }
        }
        let mut st: c_int = 0;
        unsafe { waitpid(pid, &mut st, 0) };
        assert_eq!(st, 0, "control: the sequence runs unfiltered");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut vst: c_int = 0;
        let died = unsafe { waitpid(victim(), &mut vst, 1) } == victim();
        assert!(died && vst & 0x7f == 29, "control: the victim got SIGIO (status {vst:#x}, died {died})");
        // the filter's side, with a fresh victim
        start_victim();
        // (socketpair is not on the list, so the filtered child makes its socket with socket)
        let owner = || unsafe {
            let s = socket(1, 2, 0);
            (syscall(72, s as usize, 8usize, victim() as usize) != 0) as c_int
        };
        assert_eq!(confined(owner), Err(31), "under the filter");
        // the control for the narrowness: what the worker does with fcntl works
        let ok = confined(|| unsafe {
            let s = socket(2, 2 | 0o2000000, 0) as usize;
            let fl = syscall(72, s, 3usize);
            let ok = fl >= 0
                && syscall(72, s, 4usize, (fl as usize) | 0o4000) == 0
                && syscall(72, s, 2usize, 1usize) == 0
                && syscall(72, s, 1usize) >= 0
                && syscall(72, s, 1030usize, 3usize) >= 0
                && syscall(72, s, 0usize, 3usize) >= 0;
            if ok { 0 } else { 1 }
        });
        assert_eq!(ok, Ok(0), "control: flags and dups");
        assert!(victim_lived_and_is_ended(), "the victim was not signalled");
    }

    /// A-3044: the calls a taken-over worker would want end it with SIGSYS (31): a new program, a
    /// fork, a namespace, a packet socket, another process signalled or traced, an id changed. Each
    /// is made in a child that has the filter; the test above is the control that the child lives
    /// through what the worker does.
    #[test]
    fn what_the_worker_never_does_ends_it() {
        type Case = (&'static str, fn() -> c_int);
        let cases: [Case; 14] = [
            ("execve", || unsafe { syscall(59, c"/bin/sh".as_ptr(), 0usize, 0usize) as c_int }),
            ("fork", || unsafe { syscall(57) as c_int }),
            ("clone into a user namespace", || unsafe {
                syscall(56, 0x1000_0000usize | 17, 0usize, 0usize, 0usize, 0usize) as c_int
            }),
            ("unshare", || unsafe { syscall(272, 0usize) as c_int }),
            ("a packet socket", || unsafe { socket(17, 3, 0) }),
            ("kill the parent", || unsafe { syscall(62, parent(), 0usize) as c_int }),
            // Tkill has no process argument; a thread id of another process of the same uid
            // (the victim, a stand-in for logd's parent) is reached by it, with SIGABRT, which the
            // list used to allow
            ("tkill another process with SIGABRT", || unsafe { syscall(200, victim(), 6usize) as c_int }),
            ("tkill another process with signal 0", || unsafe { syscall(200, victim(), 0usize) as c_int }),
            ("tgkill another process", || unsafe { syscall(234, parent(), parent(), 0usize) as c_int }),
            // Fcntl's owner commands make the kernel signal a process of the same uid when
            // a socket has input
            ("fcntl F_SETOWN to another process", || unsafe {
                let s = socket(2, 2, 0);
                syscall(72, s as usize, 8usize, victim() as usize) as c_int
            }),
            ("fcntl F_SETOWN_EX", || unsafe {
                let s = socket(2, 2, 0);
                let owner = [1i32, victim()]; // F_OWNER_TID
                syscall(72, s as usize, 15usize, owner.as_ptr()) as c_int
            }),
            ("fcntl F_SETSIG", || unsafe {
                let s = socket(2, 2, 0);
                syscall(72, s as usize, 10usize, 9usize) as c_int
            }),
            ("ptrace", || unsafe { syscall(101, 0usize, 0usize, 0usize, 0usize) as c_int }),
            ("setuid", || unsafe { syscall(105, 0usize) as c_int }),
        ];
        let _g = VICTIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        PARENT.store(std::process::id() as c_int, std::sync::atomic::Ordering::SeqCst);
        start_victim();
        let mut ended = Vec::new();
        for (name, f) in cases {
            let r = confined(f);
            if r != Err(31) {
                ended.push(format!("{name}: {r:?}"));
            }
        }
        let lived = victim_lived_and_is_ended();
        assert!(ended.is_empty(), "not ended by SIGSYS: {ended:?}");
        assert!(lived, "the other process was signalled");
        // The control for the two signals: tgkill of its own process, with signal 0, is allowed
        assert_eq!(
            confined(|| unsafe { (syscall(234, std::process::id() as c_int, std::process::id() as c_int, 0usize) != 0) as c_int }),
            Ok(0),
            "control: tgkill of its own process"
        );
    }
}
