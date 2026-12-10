//! The worker's file sandbox (A-3985, A-4160). Its system call filter (confine.rs) cannot tell one path
//! from another, so without this the worker could open, by path, whatever its uid may: what any local
//! user can read, and anything else left to it. Landlock holds it to what it opens:
//!
//! - its state and log directories, to read and write (the config, sequence numbers, disk actions,
//!   spools and the search over them);
//! - to read only: the zone files (the box's zone is a link the core moves under /usr/share/zoneinfo),
//!   the resolver's files for a collector's name (/etc/hosts, and the directory resolv.conf's link
//!   points into, as the file there is replaced by whatever writes it), the CA bundle, /dev/urandom
//!   (a GELF message's id) and the two kernel files it reads (the host name, the boot id).
//!
//! The list was made from what the worker opens under the tests (every `std::fs` and `open` in the
//! crate, read; the tests in this file open each one under the real list). A stat, as the core's clock
//! hold file is looked at, is not a Landlock right, so it needs no rule.
//!
//! It is applied in the worker before the system call filter and before any thread: Landlock binds the
//! thread that asks and the threads it makes after. A kernel with no Landlock, or one that refuses the
//! rules, is the end of the worker, said, as a filter that can't be installed is: it does not run
//! unconfined (the image's kernel has Landlock in its LSM list, platform-facts). Network rights are not
//! handled: a collector may be on any port and a source address is bound with port 0.

use std::os::raw::{c_int, c_long};
use std::path::{Path, PathBuf};

extern "C" {
    fn syscall(n: c_long, ...) -> c_long;
    fn open(path: *const std::os::raw::c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
const CREATE_RULESET_VERSION: c_long = 1;
const RULE_PATH_BENEATH: c_long = 1;
const O_PATH: c_int = 0o10000000;
const O_CLOEXEC: c_int = 0o2000000;

pub const EXECUTE: u64 = 1 << 0;
pub const WRITE_FILE: u64 = 1 << 1;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
pub const REMOVE_DIR: u64 = 1 << 4;
pub const REMOVE_FILE: u64 = 1 << 5;
pub const MAKE_CHAR: u64 = 1 << 6;
pub const MAKE_DIR: u64 = 1 << 7;
pub const MAKE_REG: u64 = 1 << 8;
pub const MAKE_SOCK: u64 = 1 << 9;
pub const MAKE_FIFO: u64 = 1 << 10;
pub const MAKE_BLOCK: u64 = 1 << 11;
pub const MAKE_SYM: u64 = 1 << 12;
pub const REFER: u64 = 1 << 13;
pub const TRUNCATE: u64 = 1 << 14;
pub const IOCTL_DEV: u64 = 1 << 15;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
const SCOPE_SIGNAL: u64 = 2;

/// What a rule gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// A directory of its own: read, write, make, remove and rename under it.
    ReadWrite,
    /// A directory read: its files and listings.
    ReadDir,
    /// A directory's files read, not listed: the directory a replaced file lives in.
    ReadFiles,
    /// One file, read.
    ReadFile,
}

impl Access {
    fn bits(self) -> u64 {
        match self {
            Access::ReadWrite => {
                READ_FILE
                    | READ_DIR
                    | WRITE_FILE
                    | REMOVE_DIR
                    | REMOVE_FILE
                    | MAKE_DIR
                    | MAKE_REG
                    | MAKE_SOCK
                    | MAKE_FIFO
                    | MAKE_SYM
                    | REFER
                    | TRUNCATE
            }
            Access::ReadDir => READ_FILE | READ_DIR,
            Access::ReadFiles | Access::ReadFile => READ_FILE,
        }
    }
}

/// One rule: a path and what is allowed beneath it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: Access,
}

/// The rights handled at an ABI: everything the kernel can tell apart, so what no rule gives is refused.
pub fn handled(abi: i64) -> u64 {
    let mut r = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    if abi >= 2 {
        r |= REFER;
    }
    if abi >= 3 {
        r |= TRUNCATE;
    }
    if abi >= 5 {
        r |= IOCTL_DEV;
    }
    r
}

/// The kernel's Landlock ABI, or 0 when it has none (or it is off).
pub fn abi() -> i64 {
    let v = unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, 0usize, 0usize, CREATE_RULESET_VERSION) };
    v.max(0) as i64
}

/// The directory a file's link points into, when the path is a link: resolv.conf on the image is a
/// link into /run, where the file is written again (and so is a new file) by what sets the resolvers.
fn link_dir(p: &Path) -> Option<PathBuf> {
    let t = std::fs::read_link(p).ok()?;
    let t = if t.is_absolute() {
        t
    } else {
        p.parent()?.join(t)
    };
    t.parent().map(Path::to_path_buf)
}

/// What the worker may open, for its state and log directories. The two directories must be there;
/// a read-only path that isn't is left out (a box with no CA bundle reads none).
pub fn worker_rules(state_dir: &Path, log_dir: &Path) -> Vec<Rule> {
    let mut v = vec![
        Rule { path: state_dir.into(), access: Access::ReadWrite },
        Rule { path: log_dir.into(), access: Access::ReadWrite },
    ];
    let mut read = |p: PathBuf, access: Access| {
        if p.exists() && !v.iter().any(|r| r.path == p) {
            v.push(Rule { path: p, access });
        }
    };
    // The zone: the files under zoneinfo (the core moves its link between them), and the zone's own
    // path when it is somewhere else (TZ with a path, or a plain file at /etc/localtime)
    read("/usr/share/zoneinfo".into(), Access::ReadDir);
    if let Some(z) = crate::time::zone_path() {
        read(PathBuf::from(z), Access::ReadFile);
    }
    // A collector's name: musl reads /etc/hosts and resolv.conf at each lookup
    read("/etc/hosts".into(), Access::ReadFile);
    let resolv = Path::new("/etc/resolv.conf");
    if let Some(d) = link_dir(resolv) {
        read(d, Access::ReadFiles);
    }
    if resolv.is_symlink() {
        if let Some(d) = std::fs::canonicalize(resolv).ok().as_deref().and_then(Path::parent) {
            read(d.to_path_buf(), Access::ReadFiles);
        }
    }
    read(resolv.into(), Access::ReadFile);
    for f in crate::tls::ca_files() {
        read(f.into(), Access::ReadFile);
    }
    read("/dev/urandom".into(), Access::ReadFile);
    read("/proc/sys/kernel/hostname".into(), Access::ReadFile);
    read("/proc/sys/kernel/random/boot_id".into(), Access::ReadFile);
    v
}

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed: u64,
    parent_fd: i32,
}

/// Puts this thread, and every thread it makes after, under the rules. no_new_privs must be set.
pub fn restrict(rules: &[Rule]) -> Result<(), String> {
    let abi = abi();
    if abi < 1 {
        return Err("the kernel has no Landlock".into());
    }
    let fs = handled(abi);
    let attr = RulesetAttr {
        fs,
        net: 0,
        // A taken-over worker reaches no abstract socket and signals no process outside itself
        scoped: if abi >= 6 { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 },
    };
    // The size the kernel knows: an older one refuses a struct longer than its own with a field set
    let size = match abi {
        1..=3 => 8usize,
        4 | 5 => 16,
        _ => 24,
    };
    let rs = unsafe {
        syscall(SYS_LANDLOCK_CREATE_RULESET, &attr as *const RulesetAttr, size, 0usize)
    };
    if rs < 0 {
        return Err(format!("creating the ruleset: {}", std::io::Error::last_os_error()));
    }
    let rs = rs as c_int;
    let r = add_all(rs, rules, fs);
    let r = r.and_then(|()| {
        if unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, rs as c_long, 0usize) } < 0 {
            Err(format!("restricting: {}", std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    });
    unsafe { close(rs) };
    r
}

fn add_all(rs: c_int, rules: &[Rule], fs: u64) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    for rule in rules {
        let c = std::ffi::CString::new(rule.path.as_os_str().as_bytes())
            .map_err(|_| format!("{}: a path with a NUL", rule.path.display()))?;
        let fd = unsafe { open(c.as_ptr(), O_PATH | O_CLOEXEC) };
        if fd < 0 {
            return Err(format!("{}: {}", rule.path.display(), std::io::Error::last_os_error()));
        }
        let mut allowed = rule.access.bits() & fs;
        // A rule on a file may give only a file's rights
        if !std::fs::metadata(&rule.path).map(|m| m.is_dir()).unwrap_or(false) {
            allowed &= READ_FILE | WRITE_FILE | EXECUTE | TRUNCATE | IOCTL_DEV;
        }
        let pb = PathBeneath { allowed, parent_fd: fd };
        let r = unsafe {
            syscall(SYS_LANDLOCK_ADD_RULE, rs as c_long, RULE_PATH_BENEATH, &pb as *const PathBeneath, 0usize)
        };
        let e = std::io::Error::last_os_error();
        unsafe { close(fd) };
        if r < 0 {
            return Err(format!("the rule for {}: {e}", rule.path.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn _exit(code: c_int) -> !;
        fn prctl(op: c_int, a2: usize, a3: usize, a4: usize, a5: usize) -> c_int;
    }

    /// Runs f in a child, under the rules when `sandboxed`, and gives its exit status.
    fn in_child(sandboxed: bool, rules: &[Rule], f: &dyn Fn() -> c_int) -> c_int {
        let pid = unsafe { fork() };
        if pid == 0 {
            if sandboxed {
                if unsafe { prctl(38, 1, 0, 0, 0) } != 0 {
                    unsafe { _exit(90) }
                }
                if let Err(e) = restrict(rules) {
                    eprintln!("restrict: {e}");
                    unsafe { _exit(91) }
                }
            }
            let c = f();
            unsafe { _exit(c) }
        }
        let mut st: c_int = 0;
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        assert_eq!(st & 0x7f, 0, "the child ended by signal {}", st & 0x7f);
        (st >> 8) & 0xff
    }

    struct Dirs {
        top: PathBuf,
        state: PathBuf,
        log: PathBuf,
        outside: PathBuf,
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    fn dirs(name: &str) -> Dirs {
        let top = std::env::temp_dir().join(format!("logd-landlock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let d = Dirs {
            state: top.join("state"),
            log: top.join("log"),
            outside: top.join("outside"),
            top,
        };
        for p in [&d.state, &d.log, &d.outside] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(d.outside.join("secret"), b"not the worker's").unwrap();
        d
    }

    fn landlock_here() -> bool {
        if abi() < 1 {
            eprintln!("this kernel has no Landlock: the test can say nothing here");
            return false;
        }
        true
    }

    /// A-3985: under the worker's rules a file outside its directories cannot be read, written or
    /// made, and one can't be moved out of its directories. Control: with no sandbox the same reads and
    /// writes work, so what fails is the sandbox; and under it the worker's own directories still take
    /// everything the worker does there (make, write, rename, truncate, list, remove).
    #[test]
    fn the_worker_is_held_to_its_own_directories() {
        if !landlock_here() {
            return;
        }
        let d = dirs("held");
        let rules = worker_rules(&d.state, &d.log);
        let (state, log, outside) = (d.state.clone(), d.log.clone(), d.outside.clone());
        let outside_ops = move || -> c_int {
            let mut fails = 0;
            if std::fs::read(outside.join("secret")).is_ok() {
                fails |= 1;
            }
            if std::fs::write(outside.join("made"), b"x").is_ok() {
                fails |= 2;
            }
            if std::fs::read_dir(&outside).is_ok() {
                fails |= 4;
            }
            fails
        };
        assert_eq!(in_child(true, &rules, &outside_ops), 0, "under the sandbox: bit 1 read, 2 made, 4 listed");
        // control: the same with no sandbox does all three
        assert_eq!(in_child(false, &rules, &outside_ops), 7, "control: unsandboxed, all three work");
        let o2 = d.outside.clone();
        let own = move || -> c_int {
            let r = (|| -> std::io::Result<()> {
                for dir in [&state, &log] {
                    let sub = dir.join("spool").join("a");
                    std::fs::create_dir_all(&sub)?;
                    std::fs::write(sub.join("1"), b"one")?;
                    std::fs::rename(sub.join("1"), sub.join("2"))?;
                    std::fs::OpenOptions::new().write(true).open(sub.join("2"))?.set_len(1)?;
                    for e in std::fs::read_dir(&sub)? {
                        e?;
                    }
                    std::fs::remove_dir_all(dir.join("spool"))?;
                }
                // a file moved from the log directory to the state directory (both its own)
                std::fs::write(log.join("m"), b"m")?;
                std::fs::rename(log.join("m"), state.join("m"))?;
                Ok(())
            })();
            if r.is_err() {
                return 1;
            }
            // and not out of them
            std::fs::write(log.join("n"), b"n").ok();
            if std::fs::rename(log.join("n"), o2.join("n")).is_ok() {
                return 2;
            }
            0
        };
        assert_eq!(in_child(true, &rules, &own), 0, "its own directories under the sandbox (1: a step failed, 2: moved out)");
    }

    /// What the worker reads outside its directories is still read under the rules: the zone, the host
    /// name and boot id, /dev/urandom, /etc/hosts and resolv.conf, the CA bundle. Each is read by the
    /// worker's own function where it has one, so a path the list misses fails here. Control: a read of
    /// a file under none of the rules (the test's own) fails in the same child.
    #[test]
    fn what_the_worker_reads_outside_its_directories_is_on_the_list() {
        if !landlock_here() {
            return;
        }
        let d = dirs("reads");
        let rules = worker_rules(&d.state, &d.log);
        let outside = d.outside.clone();
        let reads = move || -> c_int {
            let mut fails = 0;
            let ok = |p: &str| !Path::new(p).exists() || std::fs::read(p).is_ok();
            if !ok("/proc/sys/kernel/hostname") || std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().is_empty()).unwrap_or(true) {
                fails |= 1;
            }
            if !ok("/proc/sys/kernel/random/boot_id") {
                fails |= 2;
            }
            // read as the GELF id is, 8 bytes: a read of the whole device would never end
            let mut id = [0u8; 8];
            if std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut id)).is_err() {
                fails |= 4;
            }
            if !ok("/etc/hosts") || !ok("/etc/resolv.conf") {
                fails |= 8;
            }
            if let Some(z) = crate::time::zone_path() {
                if !ok(&z) {
                    fails |= 16;
                }
            }
            if crate::tls::ca_files().iter().any(|f| !ok(f)) {
                fails |= 32;
            }
            if std::fs::read(outside.join("secret")).is_ok() {
                fails |= 64;
            }
            fails
        };
        assert_eq!(in_child(true, &rules, &reads), 0, "bits: 1 host name, 2 boot id, 4 urandom, 8 resolver, 16 zone, 32 CA, 64 the control read worked");
    }

    /// Every zone file is read under the rules, not only the one the box's zone link points at when
    /// the sandbox is made: the core moves that link to another zone without telling logd.
    #[test]
    fn another_zone_file_is_still_read() {
        if !landlock_here() || !Path::new("/usr/share/zoneinfo").is_dir() {
            eprintln!("no zoneinfo here");
            return;
        }
        let zones: Vec<PathBuf> = ["UTC", "Europe/London", "America/New_York", "Asia/Tokyo"]
            .iter()
            .map(|z| Path::new("/usr/share/zoneinfo").join(z))
            .filter(|p| p.is_file())
            .collect();
        if zones.len() < 2 {
            eprintln!("fewer than two zone files here");
            return;
        }
        let d = dirs("zone");
        let rules = worker_rules(&d.state, &d.log);
        let r = in_child(true, &rules, &move || zones.iter().filter(|z| std::fs::read(z).is_err()).count() as c_int);
        assert_eq!(r, 0, "zone files not read under the rules");
    }

    /// The rules list the state and log directories as the only ones written, and nothing is given
    /// more than reading outside them. A change that widens the list must change this test.
    #[test]
    fn only_the_two_directories_are_written() {
        let d = dirs("list");
        let rules = worker_rules(&d.state, &d.log);
        let written: Vec<&PathBuf> = rules.iter().filter(|r| r.access == Access::ReadWrite).map(|r| &r.path).collect();
        assert_eq!(written, vec![&d.state, &d.log]);
        for r in &rules {
            assert!(r.access.bits() & !(READ_FILE | READ_DIR) == 0 || r.access == Access::ReadWrite, "{r:?}");
            assert_ne!(r.path, Path::new("/"), "the root is never a rule");
            assert_ne!(r.path, Path::new("/etc"), "nor /etc whole, on the image");
        }
    }
}
