//! The process on Linux. It's two processes (A-434). OpenRC starts it as root. That process opens
//! what needs root: binds /dev/log and the control socket, and opens /dev/kmsg. Then it becomes the
//! flintlog user, keeping only CAP_NET_ADMIN, which binding an NFLOG group needs, and starts itself
//! again as the worker, which has no capabilities at all and does everything else. The worker asks
//! the parent for an NFLOG socket when the config names a group, and the parent hands one over. What
//! parses packets and messages from outside can't change the firewall, and what can bind a group
//! parses nothing. If the worker dies, the parent starts it again with the same sockets, so /dev/log
//! stays where it is.

use std::os::raw::{c_int, c_void};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::logd::{Logd, Options};
use crate::server::{connections_only, peer_cred, Cred, Server, READ_OPS};
use crate::sources::{
    listen_dev_log, prepare_dev_log, serve_dev_log, serve_kmsg, NflogRunner, Opener,
};

extern "C" {
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        alen: u32,
    ) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
    fn open(path: *const std::os::raw::c_char, flags: c_int, ...) -> c_int;
    fn prctl(op: c_int, a2: usize, a3: usize, a4: usize, a5: usize) -> c_int;
    fn setgroups(n: usize, list: *const u32) -> c_int;
    fn setresgid(r: u32, e: u32, s: u32) -> c_int;
    fn setresuid(r: u32, e: u32, s: u32) -> c_int;
    fn capset(hdr: *mut CapHeader, data: *const CapData) -> c_int;
    fn geteuid() -> u32;
    fn socketpair(d: c_int, t: c_int, p: c_int, sv: *mut c_int) -> c_int;
    fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn dup2(a: c_int, b: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn signal(sig: c_int, h: extern "C" fn(c_int)) -> usize;
    fn umask(mask: u32) -> u32;
    fn openat(dirfd: c_int, path: *const std::os::raw::c_char, flags: c_int, ...) -> c_int;
    fn setrlimit(resource: c_int, rlim: *const [u64; 2]) -> c_int;
    fn fchownat(
        dirfd: c_int,
        path: *const std::os::raw::c_char,
        uid: u32,
        gid: u32,
        flags: c_int,
    ) -> c_int;
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: c_int,
    pad1: c_int,
    control: *mut c_void,
    controllen: u32,
    pad2: c_int,
    flags: c_int,
}

const CAP_NET_ADMIN: u32 = 12;
const CAP_LAST_CAP: usize = 63;
const PR_CAPBSET_DROP: c_int = 24;
const PR_SET_KEEPCAPS: c_int = 8;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_SET_PDEATHSIG: c_int = 1;
const AF_UNIX: c_int = 1;
const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_SEQPACKET: c_int = 5;
const SOCK_CLOEXEC: c_int = 0o2000000;
const NETLINK_NETFILTER: c_int = 12;
const SIGTERM: c_int = 15;
const SIGINT: c_int = 2;
const SIGKILL: c_int = 9;
const RLIMIT_AS: c_int = 9;

/// Files the parent hands the worker, as fds 3 onward.
const FD_DEVLOG: RawFd = 3;
const FD_KMSG: RawFd = 4;
const FD_CONTROL: RawFd = 5;
const FD_NFLOG: RawFd = 6;
const FD_CONNLOG: RawFd = 7;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: c_int) {
    STOP.store(true, SeqCst);
}

fn catch_signals() {
    unsafe {
        signal(SIGTERM, on_signal);
        signal(SIGINT, on_signal);
    }
}

fn errno() -> std::io::Error {
    std::io::Error::last_os_error()
}

#[derive(Clone, Debug)]
pub struct Opts {
    pub state_dir: String,
    pub log_dir: String,
    pub socket: String,
    pub dev_log: String,
    pub kmsg: String,
    pub user: String,
    pub core_uid: i64,
    pub reader_gid: i64,
    pub rcvbuf: i64,
    pub connlog_socket: String,
    pub connlog_id: String,
    pub worker: bool,
    /// The most address space the worker may map; 0 is worker_memory_default's.
    pub worker_memory: i64,
    /// Given to a worker by the parent: how many workers stopped before it, and how the last did.
    pub worker_restarts: i64,
    pub worker_last_exit: String,
}

/// A user by name, from /etc/passwd, or as uid:gid.
pub fn lookup_user(s: &str) -> Result<(u32, u32), String> {
    if let Some((a, b)) = s.split_once(':') {
        if let (Ok(u), Ok(g)) = (a.parse(), b.parse()) {
            return Ok((u, g));
        }
    }
    let p = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    for l in p.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && f[0] == s {
            if let (Ok(u), Ok(g)) = (f[2].parse(), f[3].parse()) {
                return Ok((u, g));
            }
        }
    }
    Err(format!("user: unknown user {s}"))
}

fn cstr(p: &str) -> std::ffi::CString {
    std::ffi::CString::new(p).unwrap_or_default()
}

/// Binds a Unix socket that has `mode` from the moment it exists, not after a chmod: the umask is
/// set so bind makes it so, and put back. The process is single-threaded while it binds, so nothing
/// else makes a file under the changed mask.
pub fn bind_with_mode(path: &str, mode: u32) -> Result<UnixListener, String> {
    let old = unsafe { umask(!mode & 0o777) };
    let r = UnixListener::bind(path);
    unsafe { umask(old) };
    r.map_err(|e| format!("{path}: {e}"))
}

/// The control socket: root's only, as the core is root, or with a reader group its group's as well,
/// so its members can connect. Who may do what is then decided by peer credentials (A-430, A-522).
pub fn listen_control(path: &str, reader_gid: i64) -> Result<UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Some(d) = Path::new(path).parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
    let mode = if reader_gid >= 0 { 0o660 } else { 0o600 };
    let l = bind_with_mode(path, mode)?;
    if reader_gid >= 0 {
        std::os::unix::fs::lchown(path, None, Some(reader_gid as u32))
            .map_err(|e| format!("{path}: {e}"))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(l)
}

/// The connection log helper's socket (A-765): root's, and the helper's group's, so it can connect
/// without reaching the control socket. What it may do there is decided by its uid.
fn listen_connlog(o: &Opts) -> Result<UnixListener, String> {
    let (_, gid) =
        lookup_user(&o.connlog_id).map_err(|e| format!("--connlog-id {}: {e}", o.connlog_id))?;
    listen_control(&o.connlog_socket, gid as i64)
}

fn open_kmsg(path: &str) -> Result<RawFd, String> {
    let p = if path.is_empty() { "/dev/null" } else { path };
    let fd = unsafe { open(cstr(p).as_ptr(), 0o4000 | 0o2000000) }; // O_RDONLY|O_NONBLOCK|O_CLOEXEC
    if fd < 0 {
        return Err(format!("{p}: {}", errno()));
    }
    Ok(fd)
}

/// Every thread's uid and gid flintlog's, CAP_NET_ADMIN its only capability, the bounding set down
/// to that, so nothing it starts can ever have more. Called before any thread is started.
fn drop_privileges(uid: u32, gid: u32) -> Result<(), String> {
    unsafe {
        for c in 0..=CAP_LAST_CAP {
            if c as u32 == CAP_NET_ADMIN {
                continue;
            }
            if prctl(PR_CAPBSET_DROP, c, 0, 0, 0) < 0 && errno().raw_os_error() != Some(22) {
                return Err(format!(
                    "dropping capability {c} from the bounding set: {}",
                    errno()
                ));
            }
        }
        if prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0 {
            return Err(format!("keepcaps: {}", errno()));
        }
        if setgroups(0, std::ptr::null()) < 0 {
            return Err(format!("setgroups: {}", errno()));
        }
        if setresgid(gid, gid, gid) < 0 {
            return Err(format!("setresgid: {}", errno()));
        }
        if setresuid(uid, uid, uid) < 0 {
            return Err(format!("setresuid: {}", errno()));
        }
        let mut h = CapHeader {
            version: 0x20080522,
            pid: 0,
        };
        let d = [
            CapData {
                effective: 1 << CAP_NET_ADMIN,
                permitted: 1 << CAP_NET_ADMIN,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        if capset(&mut h, d.as_ptr()) < 0 {
            return Err(format!("capset: {}", errno()));
        }
        if prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) < 0 {
            return Err(format!("keepcaps off: {}", errno()));
        }
    }
    Ok(())
}

const O_DIRECTORY: c_int = 0o200000;
const O_NOFOLLOW: c_int = 0o400000;
const O_PATH: c_int = 0o10000000;
const O_CLOEXEC: c_int = 0o2000000;
const AT_EMPTY_PATH: c_int = 0x1000;

/// Gives a tree to uid and gid as root, in a tree the worker's user owns and so can rearrange while
/// this runs. Every step is on a descriptor, not a path: a directory is opened with O_NOFOLLOW, so
/// one swapped for a symlink is not entered, and each entry is opened O_PATH|O_NOFOLLOW and given by
/// descriptor, so a symlink is given itself, never its target. A regular file with more than one
/// link is left alone and returned: it may be a root-owned file linked in.
pub fn chown_tree(p: &Path, uid: u32, gid: u32) -> Vec<String> {
    let mut skipped = Vec::new();
    let fd = unsafe {
        open(
            cstr(&p.to_string_lossy()).as_ptr(),
            O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if fd < 0 {
        // not a directory (or a symlink where one was): not followed
        skipped.push(format!("{}: not entered", p.display()));
        return skipped;
    }
    chown_dir(fd, p, uid, gid, &mut skipped, 0);
    unsafe { close(fd) };
    skipped
}

fn chown_dir(dir: c_int, at: &Path, uid: u32, gid: u32, skipped: &mut Vec<String>, depth: u32) {
    use std::os::unix::fs::MetadataExt;
    let empty = cstr("");
    unsafe { fchownat(dir, empty.as_ptr(), uid, gid, AT_EMPTY_PATH) };
    if depth > 64 {
        skipped.push(format!("{}: nested too deep", at.display()));
        return;
    }
    let Ok(rd) = std::fs::read_dir(format!("/proc/self/fd/{dir}")) else {
        skipped.push(format!("{}: can't be listed", at.display()));
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Ok(c) = std::ffi::CString::new(name.as_encoded_bytes()) else {
            continue;
        };
        let path = at.join(&name);
        let fd = unsafe { openat(dir, c.as_ptr(), O_PATH | O_NOFOLLOW | O_CLOEXEC) };
        if fd < 0 {
            continue;
        }
        // O_PATH: fstat of the descriptor says what is there now, whatever it was when listed
        let held = unsafe { std::fs::File::from_raw_fd(fd) };
        match held.metadata() {
            Ok(m) if m.is_dir() => {
                let sub = unsafe { openat(dir, c.as_ptr(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) };
                if sub >= 0 {
                    chown_dir(sub, &path, uid, gid, skipped, depth + 1);
                    unsafe { close(sub) };
                }
            }
            Ok(m) if m.is_file() && m.nlink() > 1 => {
                skipped.push(format!("{}: has {} links", path.display(), m.nlink()));
            }
            Ok(_) => {
                // a symlink is given itself: the descriptor is the link
                unsafe { fchownat(fd, empty.as_ptr(), uid, gid, AT_EMPTY_PATH) };
            }
            Err(_) => {}
        }
    }
}

// ---- NFLOG, bound by whoever has CAP_NET_ADMIN ----

fn nla(t: u16, v: &[u8]) -> Vec<u8> {
    let l = 4 + v.len();
    let mut b = vec![0u8; (l + 3) & !3];
    b[0..2].copy_from_slice(&(l as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&t.to_ne_bytes());
    b[4..4 + v.len()].copy_from_slice(v);
    b
}

fn nflog_config(fd: c_int, seq: u32, group: u16, attr: &[u8]) -> Result<(), String> {
    let mut body = vec![0u8, 0];
    body.extend_from_slice(&group.to_be_bytes());
    body.extend_from_slice(attr);
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&((4u16 << 8) | 1).to_ne_bytes());
    msg.extend_from_slice(&(1u16 | 4).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&body);
    let sa = [AF_NETLINK as u16, 0, 0, 0, 0, 0];
    if unsafe {
        sendto(
            fd,
            msg.as_ptr() as *const c_void,
            msg.len(),
            0,
            sa.as_ptr() as *const c_void,
            12,
        )
    } < 0
    {
        return Err(format!("sendto: {}", errno()));
    }
    let mut buf = vec![0u8; 8192];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n < 0 {
            return Err(format!("recv: {}", errno()));
        }
        let mut res = None;
        flintwall_connlog::nl::messages(&buf[..n as usize], |typ, _, p| {
            if typ == 2 && p.len() >= 20 && u32::from_ne_bytes([p[12], p[13], p[14], p[15]]) == seq
            {
                res = Some(i32::from_ne_bytes([p[0], p[1], p[2], p[3]]));
            }
        });
        match res {
            None => continue,
            Some(0) => return Ok(()),
            Some(code) => return Err(std::io::Error::from_raw_os_error(-code).to_string()),
        }
    }
}

/// How much of each packet the kernel copies for logd. The IP header, any IPv6 extension headers and
/// the first bytes of the transport header are all it reads (parse::packet_fields), and 256 holds
/// those for a chain of extension headers. A rule's own snaplen can only lower it.
pub const NFLOG_COPY_RANGE: u32 = 256;
/// Messages the kernel holds before it sends them as one datagram, and the longest it holds them,
/// in 10 ms units. The reader takes every message in a datagram.
pub const NFLOG_BATCH: u32 = 64;
pub const NFLOG_BATCH_WAIT: u32 = 1;

/// The whole plan, in the order it is sent: the bind command, then the flags, then the rest. The
/// flags (the group's sequence numbers) come straight after the bind, not last: the kernel starts
/// copying packets to a group once it is bound, setup reads and sets aside whatever arrives before
/// its acknowledgement, and a message set aside without a sequence number is a loss nothing can
/// count; with the numbers on, the reader sees the hole at its first message.
fn nflog_plan(glue: bool) -> Vec<Vec<u8>> {
    let mut v = nflog_steps();
    let flags: u16 = if glue { 0x0001 | 0x0004 } else { 0x0001 };
    v.insert(1, nla(6, &flags.to_be_bytes()));
    v
}

/// The configuration messages' attributes for a group, in the order they are sent: the bind command,
/// the copy mode and range, the buffer, the delay and the batch size.
fn nflog_steps() -> Vec<Vec<u8>> {
    let mut mode = NFLOG_COPY_RANGE.to_be_bytes().to_vec();
    mode.extend_from_slice(&[2, 0]);
    vec![
        nla(1, &[1]),
        nla(2, &mode),
        nla(3, &(64u32 << 10).to_be_bytes()),
        nla(4, &NFLOG_BATCH_WAIT.to_be_bytes()),
        nla(5, &NFLOG_BATCH.to_be_bytes()),
    ]
}

/// Binds an NFLOG group: the packets' headers, the instance's sequence numbers so a gap can be counted, and
/// conntrack's state where the kernel can give it. It needs CAP_NET_ADMIN, which is why the parent
/// does this and hands the socket over (A-434).
pub fn open_nflog(group: u16) -> Result<RawFd, String> {
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
        if fd < 0 {
            return Err(format!("socket: {}", errno()));
        }
        let sa = [AF_NETLINK as u16, 0, 0, 0, 0, 0];
        if bind(fd, sa.as_ptr() as *const c_void, 12) < 0 {
            let e = errno();
            close(fd);
            return Err(format!("bind: {e}"));
        }
        let sz: c_int = 8 << 20;
        if setsockopt(fd, 1, 33, &sz as *const _ as *const c_void, 4) < 0 {
            setsockopt(fd, 1, 8, &sz as *const _ as *const c_void, 4);
        }
        let steps = nflog_plan(true);
        for (i, s) in steps.iter().enumerate() {
            if let Err(e) = nflog_config(fd, i as u32 + 1, group, s) {
                // Conntrack's state needs the kernel's glue. Without it, the line has no ct=.
                if i == 1 {
                    if let Err(e) = nflog_config(fd, 11, group, &nflog_plan(false)[1]) {
                        close(fd);
                        return Err(format!("nflog group {group} flags: {e}"));
                    }
                    continue;
                }
                close(fd);
                return Err(format!("nflog group {group}: {e}"));
            }
        }
        Ok(fd)
    }
}

/// A request's number, then its group: 8 bytes. An answer starts with the number of the request it
/// answers, so one meant for a request that was given up on is known and set aside (L-9).
fn request(id: u32, group: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&id.to_le_bytes());
    b[4..8].copy_from_slice(&group.to_le_bytes());
    b
}

const MSG_NOSIGNAL: c_int = 0x4000;

/// The name of the file the core writes the NFLOG group it configured to, beside logd's control socket (L-14).
pub const GROUP_FILE: &str = "logd-nflog-group";

/// Whether the parent may bind this group for the worker: only the one the core configured, which the
/// core wrote to a file in a directory only root can write to (the worker has the parent's uid and
/// can't write there). No file, an unreadable one or another group is a refusal, so a worker taken
/// over cannot bind any group it likes (L-14).
fn group_allowed(file: &Path, group: u32) -> Result<(), String> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| format!("the core has not said which NFLOG group to bind ({e})"))?;
    match text.trim().parse::<i64>() {
        Ok(g) if g == group as i64 => Ok(()),
        Ok(g) => Err(format!(
            "NFLOG group {group} is not the one the core configured ({g})"
        )),
        Err(_) => Err("the file naming the NFLOG group is not a number".into()),
    }
}

/// Answers one worker, on a socket pair of its own: a request in, and back its number with an NFLOG
/// socket by SCM_RIGHTS, or with an error's text. It ends when the worker's end closes, which is when
/// the worker goes, so nothing it asked is left for the next one, and an answer it never reads holds
/// up nothing but this thread, until then (L-9).
fn serve_nflog_requests(fd: RawFd, group_file: std::path::PathBuf) {
    let mut buf = [0u8; 16];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n < 0 {
            if errno().raw_os_error() == Some(4) {
                continue;
            }
            crate::say(
                "ERROR",
                "the worker's requests",
                &[("error", &errno().to_string())],
            );
            break;
        }
        if n == 0 {
            break; // the worker went
        }
        if n != 8 {
            continue;
        }
        let id = [buf[0], buf[1], buf[2], buf[3]];
        let group = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let reply = |text: &[u8], pass: Option<RawFd>| {
            let mut msg = id.to_vec();
            msg.extend_from_slice(text);
            let mut iov = IoVec {
                base: msg.as_ptr() as *mut c_void,
                len: msg.len(),
            };
            let mut ctl = [0u8; 24];
            let mut h = MsgHdr {
                name: std::ptr::null_mut(),
                namelen: 0,
                iov: &mut iov,
                iovlen: 1,
                pad1: 0,
                control: std::ptr::null_mut(),
                controllen: 0,
                pad2: 0,
                flags: 0,
            };
            if let Some(f) = pass {
                ctl[0..8].copy_from_slice(&20u64.to_ne_bytes()); // cmsg_len
                ctl[8..12].copy_from_slice(&1i32.to_ne_bytes()); // SOL_SOCKET
                ctl[12..16].copy_from_slice(&1i32.to_ne_bytes()); // SCM_RIGHTS
                ctl[16..20].copy_from_slice(&f.to_ne_bytes());
                h.control = ctl.as_mut_ptr() as *mut c_void;
                h.controllen = 24;
            }
            // A worker gone is EPIPE, and the next recv says so
            unsafe { sendmsg(fd, &h, MSG_NOSIGNAL) };
        };
        if group > 65535 {
            reply(b"group out of range", None);
            continue;
        }
        if let Err(e) = group_allowed(&group_file, group) {
            crate::say_slowly(
                "WARN",
                "the worker asked for an NFLOG group it was not given",
                &[("group", &group.to_string()), ("error", &e)],
            );
            reply(e.as_bytes(), None);
            continue;
        }
        match open_nflog(group as u16) {
            Ok(nf) => {
                reply(&[0], Some(nf));
                unsafe { close(nf) };
            }
            Err(e) => reply(e.as_bytes(), None),
        }
    }
    unsafe { close(fd) };
}

/// The worker's opener: one request at a time, to the parent. An answer to an earlier request, one
/// given up on when its read failed, is set aside, and any socket it carried closed.
fn ask_parent(fd: RawFd) -> Opener {
    let next = Mutex::new(0u32);
    Box::new(move |group: u16| {
        let mut id = next.lock().unwrap();
        *id = id.wrapping_add(1);
        let req = request(*id, group as u32);
        loop {
            if unsafe { write(fd, req.as_ptr() as *const c_void, req.len()) } >= 0 {
                break;
            }
            if errno().raw_os_error() != Some(4) {
                return Err(errno().to_string());
            }
        }
        loop {
            let mut buf = [0u8; 512];
            let mut ctl = [0u8; 64];
            let mut iov = IoVec {
                base: buf.as_mut_ptr() as *mut c_void,
                len: buf.len(),
            };
            let mut h = MsgHdr {
                name: std::ptr::null_mut(),
                namelen: 0,
                iov: &mut iov,
                iovlen: 1,
                pad1: 0,
                control: ctl.as_mut_ptr() as *mut c_void,
                controllen: ctl.len() as u32,
                pad2: 0,
                flags: 0,
            };
            let n = unsafe { recvmsg(fd, &mut h, crate::cmsg::MSG_CMSG_CLOEXEC) };
            if n < 0 {
                if errno().raw_os_error() == Some(4) {
                    continue;
                }
                return Err(errno().to_string());
            }
            if n == 0 {
                return Err("the parent closed the channel".into());
            }
            let n = n as usize;
            let cl = (h.controllen as usize).min(ctl.len());
            let fds = crate::cmsg::descriptors(&ctl[..cl]);
            if n < 4 || buf[0..4] != req[0..4] {
                for f in fds {
                    unsafe { close(f) };
                }
                continue;
            }
            if buf[4..n] == [0] && fds.len() == 1 {
                return Ok(fds[0]);
            }
            for f in fds {
                unsafe { close(f) };
            }
            return Err(String::from_utf8_lossy(&buf[4..n]).into_owned());
        }
    })
}

pub fn run(o: Opts) -> Result<(), String> {
    if o.worker {
        run_worker(o)
    } else if o.user.is_empty() {
        run_single(o)
    } else {
        run_parent(o)
    }
}

fn run_parent(o: Opts) -> Result<(), String> {
    if unsafe { geteuid() } != 0 {
        return Err(
            "the parent has to start as root, to open /dev/log; use -user= to run in one process"
                .into(),
        );
    }
    let (uid, gid) = lookup_user(&o.user).map_err(|e| format!("user {}: {e}", o.user))?;
    for (d, mode) in [(&o.state_dir, 0o700), (&o.log_dir, 0o750)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(d).map_err(|e| format!("{d}: {e}"))?;
        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode));
        // What an earlier version left, owned by root, has to be the worker's.
        for why in chown_tree(Path::new(d), uid, gid) {
            crate::say(
                "WARN",
                "left alone while giving logd's directory to its user",
                &[("path", &why)],
            );
        }
    }
    let devlog = listen_dev_log(&o.dev_log, o.rcvbuf as i32)?;
    let kmsg = open_kmsg(&o.kmsg)?;
    let ctl = listen_control(&o.socket, o.reader_gid)?;
    let connlog = if o.connlog_id.is_empty() {
        None
    } else {
        Some(listen_connlog(&o)?)
    };
    // To say a dead worker in the kernel's log, which needs root to open: flintlog can't later.
    let kmsg_w = unsafe { open(cstr("/dev/kmsg").as_ptr(), 1 | 0o2000000) };
    let memory = if o.worker_memory > 0 {
        o.worker_memory as u64
    } else {
        worker_memory_default()
    };
    drop_privileges(uid, gid).map_err(|e| format!("dropping privileges: {e}"))?;
    crate::say(
        "INFO",
        "started",
        &[
            ("uid", &uid.to_string()),
            ("gid", &gid.to_string()),
            ("capabilities", "CAP_NET_ADMIN"),
        ],
    );
    catch_signals();
    // The worker's NFLOG channel goes in at FD_NFLOG, a new one for each worker
    let mut fds = vec![devlog.into_raw_fd(), kmsg, ctl.into_raw_fd()];
    if let Some(c) = connlog {
        fds.push(c.into_raw_fd());
    }
    let mut args: Vec<String> = vec![
        "-worker".into(),
        "-state-dir".into(),
        o.state_dir.clone(),
        "-log-dir".into(),
        o.log_dir.clone(),
        "-socket".into(),
        o.socket.clone(),
    ];
    args.extend([
        "-core-uid".into(),
        o.core_uid.to_string(),
        "-reader-gid".into(),
        o.reader_gid.to_string(),
    ]);
    args.extend([
        "-connlog-socket".into(),
        o.connlog_socket.clone(),
        "-connlog-id".into(),
        o.connlog_id.clone(),
    ]);
    if o.kmsg.is_empty() {
        args.push("-kmsg=".into());
    }
    // Workers that stopped, and how the last did: each new worker is told, for its status, so the
    // core raises an alarm when one dies (A-3044)
    let mut restarts: u64 = 0;
    let mut last_exit = String::new();
    // While the worker is being started again, datagrams wait in /dev/log's queue, and past it their
    // writers would wait, so the first restart is at once. One that keeps dying backs off.
    let mut delay = Duration::from_millis(100);
    // Starts that failed in a row: a worker is usually started again because it was killed for
    // memory, which is when a fork fails. Each is said and the start tried again, backing off as a
    // worker that keeps dying does; the parent, and /dev/log with it, stays (L-10).
    let mut failed: u64 = 0;
    let say_failed = |failed: u64, e: &str, delay: Duration| {
        let msg = format!(
            "flintwall-logd: the worker couldn't be started ({failed} in a row), trying again in {} ms: {e}",
            delay.as_millis()
        );
        crate::say("ERROR", &msg, &[]);
        if kmsg_w >= 0 {
            let line = format!(
                "<3>{msg}
"
            );
            unsafe { write(kmsg_w, line.as_ptr() as *const c_void, line.len()) };
        }
    };
    let next_delay = |delay: Duration| (delay * 2).min(Duration::from_secs(5));
    while !STOP.load(SeqCst) {
        // A channel of the worker's own, so a worker that dies mid-request leaves nothing in it for the
        // next, and the parent's side sees it go (L-9).
        let mut pair = [0 as c_int; 2];
        if unsafe { socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.as_mut_ptr()) } < 0 {
            failed += 1;
            say_failed(failed, &format!("socketpair: {}", errno()), delay);
            pause(delay);
            delay = next_delay(delay);
            continue;
        }
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.args(&args);
        cmd.arg(format!("-worker-restarts={restarts}"));
        // the limit it runs under, for its status: it can't read it back once confined
        cmd.arg(format!("-worker-memory={memory}"));
        cmd.arg(format!("-worker-last-exit={last_exit}"));
        let mut pass = fds.clone();
        pass.insert((FD_NFLOG - 3) as usize, pair[1]);
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
                // Each fd to a place above them all first (F_DUPFD, 100 and up, so no copy can land
                // on 3 to 7 and be closed after), then down to 3 onward, CLOEXEC cleared by dup2
                let mut high = [0 as c_int; 8];
                for (i, &f) in pass.iter().enumerate() {
                    let h = fcntl(f, 0, 100 as c_int);
                    if h < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    high[i] = h;
                }
                for (i, &h) in high[..pass.len()].iter().enumerate() {
                    if dup2(h, 3 + i as c_int) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    close(h);
                }
                prctl(PR_SET_PDEATHSIG, SIGKILL as usize, 0, 0, 0);
                // The worker's memory: a runaway ends in an allocation failure, and this loop
                // starts it again and says so, not in the box's memory (A-3044)
                let lim = [memory, memory];
                if setrlimit(RLIMIT_AS, &lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let started = Instant::now();
        let spawned = cmd.spawn();
        unsafe { close(pair[1]) };
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                unsafe { close(pair[0]) };
                failed += 1;
                say_failed(failed, &e.to_string(), delay);
                pause(delay);
                delay = next_delay(delay);
                continue;
            }
        };
        if failed > 0 {
            crate::say(
                "INFO",
                "the worker is started",
                &[("failed-starts", &failed.to_string())],
            );
            failed = 0;
        }
        let parent_end = pair[0];
        let gf = Path::new(&o.socket)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(GROUP_FILE);
        if let Err(e) = std::thread::Builder::new()
            .name("nflog-requests".into())
            .spawn(move || serve_nflog_requests(parent_end, gf))
        {
            // The worker runs without NFLOG: its requests fail, said, until it's started again
            unsafe { close(parent_end) };
            crate::say(
                "ERROR",
                "the worker's requests",
                &[("error", &e.to_string())],
            );
        }
        let status = loop {
            if STOP.load(SeqCst) {
                unsafe { kill(child.id() as c_int, SIGTERM) };
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(15) {
                    if let Ok(Some(_)) = child.try_wait() {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
                return Ok(());
            }
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(e.to_string()),
            }
        };
        // Nothing silent: it goes to the parent's stderr, and to the kernel's log, which reaches the
        // console and, once the worker is back, the logs.
        restarts += 1;
        last_exit = exit_words(&status);
        let msg = format!(
            "flintwall-logd: the worker stopped ({last_exit}) and is started again"
        );
        crate::say("ERROR", &msg, &[]);
        if kmsg_w >= 0 {
            let line = format!("<3>{msg}\n");
            unsafe { write(kmsg_w, line.as_ptr() as *const c_void, line.len()) };
        }
        if started.elapsed() > Duration::from_secs(10) {
            delay = Duration::from_millis(100);
        } else {
            delay = next_delay(delay);
        }
        pause(delay);
    }
    Ok(())
}

/// A wait between starts that a stop ends early.
fn pause(d: Duration) {
    let until = Instant::now() + d;
    while !STOP.load(SeqCst) && Instant::now() < until {
        std::thread::sleep(
            Duration::from_millis(50).min(until.saturating_duration_since(Instant::now())),
        );
    }
}

/// What Go's exec says of an exit.
fn exit_words(s: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    if let Some(c) = s.code() {
        return format!("exit status {c}");
    }
    match s.signal() {
        Some(9) => "signal: killed".into(),
        Some(15) => "signal: terminated".into(),
        Some(6) => "signal: aborted".into(),
        Some(11) => "signal: segmentation fault".into(),
        Some(31) => "signal: bad system call".into(),
        Some(n) => format!("signal: {n}"),
        None => "stopped".into(),
    }
}

/// Half the box's memory, and at least 1 GiB: the worker's honest peak is set by the config (memory
/// actions, remote queues, searches, and a thread for each of up to 128 connections), which the core
/// bounds only by the box's memory, so the limit is a share of it, not a figure. What it stops is a
/// worker that would take the box down with it (A-3044).
pub fn worker_memory_default() -> u64 {
    let total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| {
            m.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
        * 1024;
    (total / 2).max(1 << 30)
}

fn run_worker(mut o: Opts) -> Result<(), String> {
    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(format!("no_new_privs: {}", errno()));
    }
    // What it may open, before the filter (which has no Landlock calls on its list) and before any
    // thread: its two directories, and to read only what it reads outside them (A-3985). The
    // directories are made first, as the sandbox's rules are made on what is there, and the helper's
    // user is looked up now, as /etc/passwd is not on the list.
    for d in [&o.state_dir, &o.log_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("{d}: {e}"))?;
    }
    if !o.connlog_id.is_empty() {
        let (u, g) = lookup_user(&o.connlog_id)?;
        o.connlog_id = format!("{u}:{g}");
    }
    crate::landlock::restrict(&crate::landlock::worker_rules(
        Path::new(&o.state_dir),
        Path::new(&o.log_dir),
    ))
    .map_err(|e| format!("the worker could not hold itself to its files, so it does not run: {e}"))?;
    // What it may call, before it reads a byte of anything hostile and before any thread: a call
    // outside the list ends it, and the parent starts it again and says how it stopped (A-3044). It
    // does not run unconfined: a filter that can't be installed is the end of it, said.
    #[cfg(not(feature = "seccomp-log"))]
    let confined = flintwall_connlog::seccomp::install(&crate::confine::worker_allowed());
    #[cfg(feature = "seccomp-log")]
    let confined = flintwall_connlog::seccomp::install_logging(&crate::confine::worker_allowed());
    confined
        .map_err(|e| format!("the worker could not confine itself, so it does not run: {e}"))?;
    let devlog = unsafe { UnixDatagram::from_raw_fd(FD_DEVLOG) };
    prepare_dev_log(devlog.as_raw_fd(), 0)?;
    let kmsg = if o.kmsg.is_empty() {
        None
    } else {
        Some(FD_KMSG)
    };
    let ctl = unsafe { UnixListener::from_raw_fd(FD_CONTROL) };
    let connlog = if o.connlog_id.is_empty() {
        None
    } else {
        Some(unsafe { UnixListener::from_raw_fd(FD_CONNLOG) })
    };
    serve(o, devlog, kmsg, ctl, connlog, ask_parent(FD_NFLOG))
}

fn run_single(o: Opts) -> Result<(), String> {
    let devlog = listen_dev_log(&o.dev_log, o.rcvbuf as i32)?;
    let kmsg = if o.kmsg.is_empty() {
        None
    } else {
        Some(open_kmsg(&o.kmsg)?)
    };
    let ctl = listen_control(&o.socket, o.reader_gid)?;
    let connlog = if o.connlog_id.is_empty() {
        None
    } else {
        Some(listen_connlog(&o)?)
    };
    serve(o, devlog, kmsg, ctl, connlog, Box::new(open_nflog))
}

fn serve(
    o: Opts,
    devlog: UnixDatagram,
    kmsg: Option<RawFd>,
    ctl: UnixListener,
    connlog: Option<UnixListener>,
    opener: Opener,
) -> Result<(), String> {
    // The build that finds what the worker calls watches one-process mode too, from here on, where
    // it does what the worker does (test/lab/logd-seccomp-calls.sh)
    #[cfg(feature = "seccomp-log")]
    if !o.worker {
        flintwall_connlog::seccomp::install_logging(&crate::confine::worker_allowed())?;
    }
    catch_signals();
    let nf = NflogRunner::new(opener);
    let kernel = Arc::new(AtomicBool::new(true));
    let mut opts = Options::new(Path::new(&o.state_dir), Path::new(&o.log_dir));
    opts.worker_restarts = o.worker_restarts.max(0) as u64;
    opts.worker_last_exit = o.worker_last_exit.clone();
    opts.worker_memory = o.worker_memory.max(0) as u64;
    let nf2 = nf.clone();
    opts.on_group = Some(Box::new(move |g| nf2.set(g)));
    let k2 = kernel.clone();
    opts.on_kernel = Some(Box::new(move |on| k2.store(on, SeqCst)));
    let l = Logd::new(opts).map_err(|e| e.to_string())?;
    nf.start(l.clone());
    let (hash, rev, kept) = l.config_id();
    if kept {
        crate::say(
            "INFO",
            "running the config the core last gave",
            &[("revision", &rev.to_string()), ("hash", &hash)],
        );
    } else {
        crate::say(
            "WARN",
            "the core has never given a config, so logd's defaults are in use",
            &[],
        );
    }
    let lr = l.clone();
    let run = std::thread::Builder::new()
        .name("pipeline".into())
        .spawn(move || lr.run())
        .map_err(|e| e.to_string())?;
    let ld = l.clone();
    std::thread::Builder::new()
        .name("devlog".into())
        .spawn(move || serve_dev_log(ld, devlog, false))
        .map_err(|e| e.to_string())?;
    // Joined at the end, after the pipeline, so the position it saves is there when the process ends
    let kmsg_thread = match kmsg {
        Some(fd) => {
            let lk = l.clone();
            let k = kernel.clone();
            Some(
                std::thread::Builder::new()
                    .name("kmsg".into())
                    .spawn(move || serve_kmsg(lk, fd, k))
                    .map_err(|e| e.to_string())?,
            )
        }
        None => None,
    };
    let core_uid = o.core_uid;
    let reader_gid = o.reader_gid;
    let srv = Server {
        l: l.clone(),
        peer: peer_cred,
        allow: Arc::new(move |c: Cred, op: &str| {
            c.uid as i64 == core_uid
                || c.uid == 0
                || (reader_gid >= 0 && c.gid as i64 == reader_gid && READ_OPS.contains(&op))
        }),
        check: None,
    };
    if let Some(cl) = connlog {
        let (uid, _) = lookup_user(&o.connlog_id)?;
        let cs = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(move |c: Cred, op: &str| c.uid == uid && op == "submit"),
            check: Some(connections_only),
        };
        std::thread::Builder::new()
            .name("connlog-socket".into())
            .spawn(move || {
                cs.serve_with(
                    cl,
                    crate::server::HELPER_MAX_CONNS,
                    crate::server::FIRST_REQUEST_WAIT,
                )
            })
            .map_err(|e| e.to_string())?;
    }
    std::thread::Builder::new()
        .name("control".into())
        .spawn(move || srv.serve(ctl))
        .map_err(|e| e.to_string())?;
    while !STOP.load(SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    l.stop.store(true, SeqCst);
    let _ = run.join();
    if let Some(h) = kmsg_thread {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    /// L-14: the parent binds only the group the core wrote, and a worker that asks for another is
    /// answered with a refusal (no descriptor). Controls: the group the core named is allowed, and a
    /// request for it is not refused for that reason.
    #[test]
    fn the_parent_refuses_a_group_the_core_did_not_configure() {
        let d = crate::testutil::tempdir("group-file");
        let f = d.join(GROUP_FILE);
        assert!(group_allowed(&f, 9).unwrap_err().contains("has not said"));
        std::fs::write(
            &f, "9
",
        )
        .unwrap();
        assert!(
            group_allowed(&f, 9).is_ok(),
            "control: the configured group"
        );
        assert!(group_allowed(&f, 10).unwrap_err().contains("not the one"));
        std::fs::write(&f, "nonsense").unwrap();
        assert!(group_allowed(&f, 9).is_err());
        std::fs::write(&f, "9").unwrap();
        let (a, b) = UnixDatagram::pair().unwrap();
        let fd = a.into_raw_fd();
        let gf = f.clone();
        std::thread::spawn(move || serve_nflog_requests(fd, gf));
        b.send(&request(41, 10)).unwrap();
        let mut buf = [0u8; 256];
        let n = b.recv(&mut buf).unwrap();
        assert_eq!(&buf[0..4], &request(41, 10)[0..4]);
        let text = String::from_utf8_lossy(&buf[4..n]).into_owned();
        assert!(text.contains("not the one the core configured"), "{text}");
    }
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn owner(p: &std::path::Path) -> (u32, u32) {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.uid(), m.gid())
    }

    /// The group asks for headers, in batches, with a delay bound. A queue threshold of 1
    /// and a copy range of 65,535 sent each packet whole in a datagram of its own.
    #[test]
    fn the_nflog_group_asks_for_headers_in_batches() {
        let attr = |t: u16| -> Vec<u8> {
            let steps = nflog_steps();
            let a = steps
                .iter()
                .find(|a| u16::from_ne_bytes([a[2], a[3]]) == t)
                .unwrap_or_else(|| panic!("no attribute {t}"));
            let l = u16::from_ne_bytes([a[0], a[1]]) as usize;
            a[4..l].to_vec()
        };
        let range = u32::from_be_bytes(attr(2)[0..4].try_into().unwrap());
        assert!((128..=512).contains(&range), "copy range {range}");
        assert_eq!(attr(2)[4], 2, "packet mode");
        assert!(
            u32::from_be_bytes(attr(5).try_into().unwrap()) > 1,
            "threshold"
        );
        assert!(
            u32::from_be_bytes(attr(4).try_into().unwrap()) >= 1,
            "delay"
        );
    }

    /// The sequence-number flags are set right after the bind, before the copy mode and the
    /// rest, so a packet set aside during setup is numbered and the reader counts the hole. The
    /// control: the plan still holds every other step, once each.
    #[test]
    fn the_nflog_sequence_flags_come_straight_after_the_bind() {
        for glue in [true, false] {
            let plan = nflog_plan(glue);
            let kinds: Vec<u16> = plan
                .iter()
                .map(|a| u16::from_ne_bytes([a[2], a[3]]))
                .collect();
            assert_eq!(kinds, vec![1, 6, 2, 3, 4, 5], "glue {glue}");
            let flags = u16::from_be_bytes([plan[1][4], plan[1][5]]);
            assert_eq!(flags, if glue { 5 } else { 1 });
        }
    }

    /// A socket has its mode from bind on, whatever the umask, and the umask is put back.
    #[test]
    fn a_control_socket_has_its_mode_from_bind() {
        let d = crate::testutil::tempdir("ctlmode");
        let old = unsafe { umask(0) }; // the loosest, where a chmod after bind leaves a window
        for (name, mode) in [("a", 0o600), ("b", 0o660)] {
            let p = d.join(name);
            let _l = bind_with_mode(p.to_str().unwrap(), mode).unwrap();
            let got = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(got, mode, "{name}: the socket as bind made it");
        }
        let was = unsafe { umask(old) };
        assert_eq!(was, 0, "the umask is as it was before");
    }

    /// Chown_tree gives a tree away, but not what a link in it leads to: a symlink is given
    /// itself, a root-owned file linked in is left alone and said. Needs root; the control is a
    /// plain file and a directory, which are given.
    #[test]
    fn chown_tree_gives_the_tree_not_what_links_lead_to() {
        if unsafe { geteuid() } != 0 {
            eprintln!("not root: skipped");
            return;
        }
        let d = crate::testutil::tempdir("chowntree");
        let outside = d.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"x").unwrap();
        let tree = d.join("tree");
        std::fs::create_dir_all(tree.join("sub/deeper")).unwrap();
        std::fs::write(tree.join("plain"), b"x").unwrap();
        std::fs::write(tree.join("sub/deeper/file"), b"x").unwrap();
        std::os::unix::fs::symlink(&secret, tree.join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("sub/dirlink")).unwrap();
        std::fs::hard_link(&secret, tree.join("hard")).unwrap();
        let before = owner(&secret);
        let skipped = chown_tree(&tree, 4242, 4343);
        assert_eq!(owner(&tree), (4242, 4343));
        assert_eq!(owner(&tree.join("plain")), (4242, 4343), "a plain file");
        assert_eq!(owner(&tree.join("sub/deeper/file")), (4242, 4343), "deep");
        assert_eq!(owner(&tree.join("link")), (4242, 4343), "the link itself");
        assert_eq!(
            owner(&secret),
            before,
            "what the link and the hard link lead to"
        );
        assert_eq!(owner(&outside), owner(&d), "what a directory link leads to");
        assert_eq!(owner(&tree.join("sub/dirlink")), (4242, 4343));
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].contains("hard") && skipped[0].contains("2 links"),
            "{skipped:?}"
        );
        // a tree that is itself a symlink is not entered
        let l = d.join("treelink");
        std::os::unix::fs::symlink(&tree, &l).unwrap();
        let skipped = chown_tree(&l, 1, 1);
        assert_eq!(skipped.len(), 1);
        assert_eq!(owner(&tree.join("plain")), (4242, 4343));
    }
}
