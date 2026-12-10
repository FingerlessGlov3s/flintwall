//! The live helper on Linux: the two netlink sockets, the core's socket pair, logd's socket, and the
//! loop between them. System calls are declared here against the C library Rust's std already links
//! (musl, statically), so the crate has no dependencies.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::connlog::{open_db, ConnLog, Entries, Geo, Opened};
use crate::mmdb::Db;
use crate::nl::{self, SeqGap};
use crate::pool::{
    pool, Giver, Pool, EVENT_BATCH_BYTES, EVENT_LIMIT_BYTES, KEEP, LOG_BATCH_BYTES,
    LOG_LIMIT_BYTES, MAX_BATCHES,
};
use crate::ship::{self, reply, ShipQ, BATCH_BYTES, IN_FLIGHT};
use crate::tick::{Clock, Ticker};
use crate::wire::{self, put_str, Body};

#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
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
    fn if_indextoname(idx: u32, buf: *mut c_char) -> *mut c_char;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn shutdown(fd: c_int, how: c_int) -> c_int;
}

const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2000000;
const NETLINK_NETFILTER: c_int = 12;
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_RCVBUFFORCE: c_int = 33;
const MSG_DONTWAIT: c_int = 0x40;
const EAGAIN: i32 = 11;
const EINTR: i32 = 4;
const ENOBUFS: i32 = 105;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

/// The connection log's NFLOG group (nft.LogGroup), and how its messages come: as the core configures it
/// (openLogGroup in internal/recon/fw/connlog_linux.go).
const LOG_GROUP: u16 = 65534;
const SOCKET_BUFFER: c_int = 32 << 20;
const COPY_RANGE: u32 = 256;
const LOG_BATCH: u32 = 64;
const LOG_TIMEOUT: u32 = 1;
const LOG_BUF_SIZE: u32 = 64 << 10;
const TICK: i64 = 100_000_000;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Monotonic nanoseconds since the helper started. Schedules and retry times use this; the
/// wall clock is for the stamps on records only, and a time daemon can step it either way.
fn mono_nanos() -> i64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

struct Sys;

impl Clock for Sys {
    fn wall(&self) -> i64 {
        now_nanos()
    }
    fn mono(&self) -> i64 {
        mono_nanos()
    }
}

fn nla(t: u16, v: &[u8]) -> Vec<u8> {
    let l = 4 + v.len();
    let mut b = vec![0u8; (l + 3) & !3];
    b[0..2].copy_from_slice(&(l as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&t.to_ne_bytes());
    b[4..4 + v.len()].copy_from_slice(v);
    b
}

/// A netlink socket to netfilter, joined to groups, its receive buffer forced to size. It says
/// what the kernel gave.
fn netfilter_socket(groups: u32) -> Result<(c_int, u64), String> {
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
        if fd < 0 {
            return Err(format!("socket: errno {}", errno()));
        }
        let sa = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups,
        };
        if bind(
            fd,
            &sa as *const _ as *const c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            let e = errno();
            close(fd);
            return Err(format!("bind: errno {e}"));
        }
        let sz = SOCKET_BUFFER;
        if setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVBUFFORCE,
            &sz as *const _ as *const c_void,
            4,
        ) < 0
        {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &sz as *const _ as *const c_void,
                4,
            );
        }
        let mut got: c_int = 0;
        let mut l: u32 = 4;
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVBUF,
            &mut got as *mut _ as *mut c_void,
            &mut l,
        );
        Ok((fd, got.max(0) as u64))
    }
}

fn nflog_config(fd: c_int, seq: u32, group: u16, attr: &[u8]) -> Result<(), String> {
    let mut body = vec![0u8, 0];
    body.extend_from_slice(&group.to_be_bytes());
    body.extend_from_slice(attr);
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&((nl::NFNL_SUBSYS_ULOG << 8) | 1).to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&body);
    let sa = SockaddrNl {
        family: AF_NETLINK as u16,
        pad: 0,
        pid: 0,
        groups: 0,
    };
    unsafe {
        if sendto(
            fd,
            msg.as_ptr() as *const c_void,
            msg.len(),
            0,
            &sa as *const _ as *const c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            return Err(format!("sendto: errno {}", errno()));
        }
    }
    let mut buf = vec![0u8; 8192];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n < 0 {
            return Err(format!("recv: errno {}", errno()));
        }
        let mut res = None;
        nl::messages(&buf[..n as usize], |typ, _, p| {
            if typ == NLMSG_ERROR
                && p.len() >= 20
                && u32::from_ne_bytes([p[12], p[13], p[14], p[15]]) == seq
            {
                res = Some(i32::from_ne_bytes([p[0], p[1], p[2], p[3]]));
            }
        });
        match res {
            None => continue,
            Some(0) => return Ok(()),
            Some(code) => return Err(format!("errno {}", -code)),
        }
    }
}

/// The group's configuration in the order it is sent. The flags (the group's sequence numbers) come
/// straight after the bind: the kernel copies packets to a group once it is bound, and a message
/// that arrives while setup waits for an acknowledgement is set aside, so it must already be
/// numbered for the reader's gap count to see the hole.
fn nflog_log_plan(mode: &[u8]) -> [Vec<u8>; 6] {
    [
        nla(1, &[1]),
        nla(6, &(0x0001u16 | 0x0004).to_be_bytes()),
        nla(2, mode),
        nla(3, &LOG_BUF_SIZE.to_be_bytes()),
        nla(5, &LOG_BATCH.to_be_bytes()),
        nla(4, &LOG_TIMEOUT.to_be_bytes()),
    ]
}

fn open_log_group() -> Result<(c_int, u64), String> {
    let (fd, rcv) = netfilter_socket(0)?;
    let mut mode = COPY_RANGE.to_be_bytes().to_vec();
    mode.extend_from_slice(&[2, 0]);
    let steps = nflog_log_plan(&mode);
    for (i, s) in steps.iter().enumerate() {
        if let Err(e) = nflog_config(fd, i as u32 + 1, LOG_GROUP, s) {
            unsafe { close(fd) };
            return Err(format!(
                "nflog group {LOG_GROUP}, config step {}: {e}",
                i + 1
            ));
        }
    }
    Ok((fd, rcv))
}

/// Interface names by index, kept a few seconds, as a PPP interface's index changes on reconnect.
struct Names {
    m: HashMap<u32, (Rc<str>, Instant)>,
}

impl Names {
    fn get(&mut self, i: u32) -> Rc<str> {
        if i == 0 {
            return "".into();
        }
        let now = Instant::now();
        if let Some((n, at)) = self.m.get(&i) {
            if now.duration_since(*at) < Duration::from_secs(5) {
                return n.clone();
            }
        }
        let mut buf = [0u8; 16];
        let p = unsafe { if_indextoname(i, buf.as_mut_ptr() as *mut c_char) };
        let name: Rc<str> = if p.is_null() {
            format!("if{i}").into()
        } else {
            let l = buf.iter().position(|&c| c == 0).unwrap_or(16);
            String::from_utf8_lossy(&buf[..l]).into_owned().into()
        };
        if self.m.len() > 4096 {
            self.m.clear();
        }
        self.m.insert(i, (name.clone(), now));
        name
    }
}

// ---- logd ----

pub struct Shipper {
    m: Mutex<ShipQ>,
    cv: Condvar,
}

enum Next {
    Connect(String),
    Send(Vec<u8>),
    Broken,
}

impl Shipper {
    pub fn new() -> Arc<Shipper> {
        Arc::new(Shipper {
            m: Mutex::new(ShipQ::new()),
            cv: Condvar::new(),
        })
    }

    /// Queues a tick's entries, taking them.
    pub fn send(&self, es: &mut Entries) {
        if es.is_empty() {
            return;
        }
        let e = std::mem::take(es);
        let mut q = self.m.lock().unwrap();
        q.queued += e.len();
        q.bytes += e.data.len();
        q.q.push_back(e);
        q.trim();
        drop(q);
        self.cv.notify_all();
    }

    fn set_path(&self, p: String, lost: u64) {
        let mut q = self.m.lock().unwrap();
        q.path = p;
        q.lost += lost;
        drop(q);
        self.cv.notify_all();
    }

    /// Sends until the process ends: up to IN_FLIGHT submits on their way, a thread of its own reading
    /// the answers. A broken connection puts what was on its way back and tries again, sooner first.
    pub fn run(self: Arc<Self>) {
        let mut conn: Option<UnixStream> = None;
        let mut id = 0u64;
        let mut req = Vec::with_capacity(BATCH_BYTES + (128 << 10));
        let mut backoff = Duration::from_millis(100);
        loop {
            let next = {
                let mut q = self.m.lock().unwrap();
                loop {
                    if q.broken && conn.is_some() {
                        q.requeue();
                        break Next::Broken;
                    }
                    if conn.is_none() {
                        if q.queued > 0 && !q.path.is_empty() {
                            break Next::Connect(q.path.clone());
                        }
                    } else if q.queued > 0 && q.flight.len() < IN_FLIGHT {
                        id += 1;
                        ship::request(&mut q, id, &mut req);
                        break Next::Send(std::mem::take(&mut req));
                    }
                    q = self.cv.wait(q).unwrap();
                }
            };
            match next {
                Next::Broken => {
                    if let Some(s) = conn.take() {
                        unsafe { shutdown(s.as_raw_fd(), 2) };
                    }
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
                Next::Connect(path) => {
                    match UnixStream::connect(&path).and_then(|s| s.try_clone().map(|r| (s, r))) {
                        Ok((s, r)) => {
                            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
                            let gen = {
                                let mut q = self.m.lock().unwrap();
                                q.gen += 1;
                                q.broken = false;
                                q.gen
                            };
                            let me = self.clone();
                            std::thread::spawn(move || me.replies(r, gen));
                            conn = Some(s);
                        }
                        Err(e) => {
                            self.m.lock().unwrap().error = format!("{path}: {e}");
                            std::thread::sleep(backoff);
                            backoff = (backoff * 2).min(Duration::from_secs(2));
                        }
                    }
                }
                Next::Send(b) => {
                    let ok = conn.as_mut().is_some_and(|s| s.write_all(&b).is_ok());
                    req = b;
                    if ok {
                        backoff = Duration::from_millis(100);
                    } else {
                        let mut q = self.m.lock().unwrap();
                        q.broken = true;
                        if q.error.is_empty() {
                            q.error = "writing to flintwall-logd failed".into();
                        }
                    }
                }
            }
        }
    }

    /// Reads logd's answers on one connection, in order, each finishing the oldest submit on its way.
    fn replies(self: Arc<Self>, r: UnixStream, gen: u64) {
        self.replies_waiting(r, gen, REPLY_WAIT)
    }

    /// replies, with how long to wait for logd to say anything. Two waits in a row with a submit on
    /// its way and no word is a logd that has stopped answering (S-7): the connection is broken, and
    /// the sender makes another. A wait with nothing on its way is only an idle connection.
    fn replies_waiting(self: Arc<Self>, r: UnixStream, gen: u64, wait: Duration) {
        let _ = r.set_read_timeout(Some(wait));
        let mut r = BufReader::with_capacity(1 << 16, r);
        let mut line = Vec::with_capacity(256);
        let mut stalled = false;
        loop {
            line.clear();
            let ok = loop {
                match r.read_until(b'\n', &mut line) {
                    Ok(n) => break n > 0,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        // Bytes read before the wait ran out stay in line
                        let mut q = self.m.lock().unwrap();
                        if q.gen != gen {
                            return;
                        }
                        if q.flight.is_empty() {
                            stalled = false;
                        } else if stalled {
                            q.broken = true;
                            q.error = "flintwall-logd did not answer".into();
                            drop(q);
                            self.cv.notify_all();
                            return;
                        } else {
                            stalled = true;
                        }
                    }
                    Err(_) => break false,
                }
            };
            stalled = false;
            let mut q = self.m.lock().unwrap();
            if q.gen != gen {
                return;
            }
            let (rid, err) = if ok { reply(&line) } else { (None, None) };
            // An error for the oldest submit on its way, with its id: logd is there and has refused
            // what it holds. Sent again it would be refused again, for ever, with the queue behind
            // it, so it's dropped, counted and said, and the connection stays. With no id
            // (logd couldn't read the request) it hangs up, and the reason is kept as the error.
            if let (true, Some(id), Some(why)) = (ok, rid, err.as_ref()) {
                if id != 0 && q.flight.front().map(|f| f.id) == Some(id) {
                    q.refuse(why);
                    q.error = format!("flintwall-logd refused a submit, which is dropped: {why}");
                    drop(q);
                    self.cv.notify_all();
                    continue;
                }
            }
            let good =
                ok && err.is_none() && rid.is_some() && q.flight.front().map(|f| f.id) == rid;
            if good {
                let f = q.flight.pop_front().unwrap();
                q.sent += f.batch.len() as u64;
                q.lost -= f.notice;
                q.saying -= f.notice;
                q.error.clear();
            } else {
                q.broken = true;
                q.error = match (ok, err) {
                    (false, _) => "flintwall-logd closed the connection".into(),
                    (_, Some(e)) => format!("flintwall-logd: {e}"),
                    _ => "an answer from flintwall-logd out of order".into(),
                };
            }
            drop(q);
            self.cv.notify_all();
            if !good {
                return;
            }
        }
    }

    /// Sent, dropped, and waiting (queued or on the way).
    fn counts(&self) -> (u64, u64, u64) {
        let q = self.m.lock().unwrap();
        (
            q.sent,
            q.dropped,
            (q.queued + q.flight.iter().map(|f| f.batch.len()).sum::<usize>()) as u64,
        )
    }

    fn error(&self) -> String {
        self.m.lock().unwrap().error.clone()
    }
}

/// How long the helper's reader of logd's answers waits for a word (S-7).
const REPLY_WAIT: Duration = Duration::from_secs(30);

// ---- the core ----

fn send_frame(ctl: &mut UnixStream, typ: u8, body: &[u8]) {
    let mut h = [0u8; 5];
    h[..4].copy_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    h[4] = typ;
    if ctl.write_all(&h).is_err() || ctl.write_all(body).is_err() {
        std::process::exit(0); // The core is gone
    }
}

fn warn(ctl: &mut UnixStream, msg: &str) {
    send_frame(ctl, b'W', msg.as_bytes());
}

/// What the threads hand the join: datagrams with the time they were read, or what went wrong.
enum Msg {
    Log(Datagrams),
    Events(Datagrams),
    LogOverrun,
    EventOverrun,
    LogFailed(i32),
    EventsFailed(i32),
    Ctl(Vec<u8>),
    CtlClosed,
}

/// Datagrams read together, one after another in data, each ending where ends says. The join hands
/// each back to its reader once it's done with it, so a flood reads into the same space over and over.
struct Datagrams {
    /// When it was read, on the monotonic clock, and on the wall clock (C-3)
    now: i64,
    wall: i64,
    data: Vec<u8>,
    ends: Vec<usize>,
}

impl Datagrams {
    fn each(&self, mut f: impl FnMut(&[u8])) {
        let mut at = 0;
        for &e in &self.ends {
            f(&self.data[at..e]);
            at = e;
        }
    }
}

/// The most one datagram can be: the log group's are at most its buffer size (64 KiB), and an
/// event's a few hundred bytes. A read always has this much room.
const DATAGRAM_ROOM: usize = 128 << 10;

/// A socket's reader: a thread of its own that only receives, so the kernel's queue is emptied as
/// fast as it fills while the join works. The first read waits; what's queued behind it is taken
/// too, up to a batch, straight into the batch's space.
/// What waits for the join is bounded in bytes by its pool (A-814): past that, it waits for a batch
/// back, and the kernel's queue holds the rest.
fn reader(
    fd: c_int,
    events: bool,
    tx: std::sync::mpsc::SyncSender<Msg>,
    mut free: Pool<Datagrams>,
) {
    // The reader owns the socket from here: however it ends, the socket is closed, or one the helper
    // opened itself stays bound to its NFLOG group and the next one's bind fails.
    struct Owned(c_int);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }
    let _owned = Owned(fd);
    let (n, size) = if events {
        (256, EVENT_BATCH_BYTES)
    } else {
        (16, LOG_BATCH_BYTES)
    };
    let mut spare: Option<Datagrams> = None;
    loop {
        let Some(mut d) = spare.take().or_else(|| {
            free.take(|| Datagrams {
                now: 0,
                wall: 0,
                data: Vec::with_capacity(size),
                ends: Vec::with_capacity(n),
            })
        }) else {
            return;
        };
        d.data.clear();
        d.ends.clear();
        let mut flags = 0;
        let mut failed = None;
        while d.ends.len() < n {
            if d.data.capacity() - d.data.len() < DATAGRAM_ROOM {
                if !d.ends.is_empty() {
                    break;
                }
                d.data.reserve(DATAGRAM_ROOM);
            }
            let room = d.data.capacity() - d.data.len();
            let r = unsafe {
                recv(
                    fd,
                    d.data.as_mut_ptr().add(d.data.len()) as *mut c_void,
                    room,
                    flags,
                )
            };
            if r >= 0 {
                unsafe { d.data.set_len(d.data.len() + r as usize) };
                d.ends.push(d.data.len());
                flags = MSG_DONTWAIT;
                continue;
            }
            match errno() {
                EINTR => continue,
                EAGAIN => break,
                ENOBUFS => {
                    if tx
                        .send(if events {
                            Msg::EventOverrun
                        } else {
                            Msg::LogOverrun
                        })
                        .is_err()
                    {
                        return;
                    }
                }
                e => {
                    failed = Some(e);
                    break;
                }
            }
        }
        d.now = mono_nanos();
        d.wall = now_nanos();
        if d.ends.is_empty() {
            spare = Some(d); // nothing read: kept for the next read, as the pool counts it
        } else {
            free.sent(d.data.len());
            // A full channel is the join behind, as a full pool is: counted as waiting
            let t = Instant::now();
            if tx
                .send(if events { Msg::Events(d) } else { Msg::Log(d) })
                .is_err()
            {
                return;
            }
            free.waited_for(t.elapsed().as_nanos() as u64);
        }
        if let Some(e) = failed {
            let _ = tx.send(if events {
                Msg::EventsFailed(e)
            } else {
                Msg::LogFailed(e)
            });
            return;
        }
    }
}

const F_GETFD: c_int = 1;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0o4000;

/// The core's socket as fd n, its receive buffer as the kernel gave it, and made to block.
fn given_socket(fd: c_int) -> Option<u64> {
    unsafe {
        if fcntl(fd, F_GETFD) < 0 {
            return None;
        }
        let fl = fcntl(fd, F_GETFL);
        if fl >= 0 && fl & O_NONBLOCK != 0 {
            fcntl(fd, F_SETFL, fl & !O_NONBLOCK);
        }
        let mut got: c_int = 0;
        let mut l: u32 = 4;
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVBUF,
            &mut got as *mut _ as *mut c_void,
            &mut l,
        );
        Some(got.max(0) as u64)
    }
}

/// One socket: read by a reader thread, from the core (fd 4 or 5) or opened here.
struct Sock {
    up: bool,
    given: bool,
    retry: i64,
    free: Option<Giver<Datagrams>>,
}

impl Sock {
    fn new() -> Sock {
        Sock {
            up: false,
            given: false,
            retry: 0,
            free: None,
        }
    }
    fn start(&mut self, fd: c_int, events: bool, tx: &std::sync::mpsc::SyncSender<Msg>) {
        let (frx, ftx) = pool(
            KEEP,
            MAX_BATCHES,
            if events {
                EVENT_LIMIT_BYTES
            } else {
                LOG_LIMIT_BYTES
            },
        );
        self.free = Some(ftx);
        self.up = true;
        let tx = tx.clone();
        std::thread::spawn(move || {
            reader(fd, events, tx, frx);
        });
    }
    fn waited(&self) -> u64 {
        self.free.as_ref().map_or(0, |f| f.waited())
    }
    fn give_back(&self, d: Datagrams) {
        if let Some(f) = &self.free {
            let n = d.data.len();
            f.give(d, n);
        }
    }
}

/// What the helper counts beyond the join's own.
#[derive(Default)]
struct Extra {
    lost_restart: u64,
    /// Nanoseconds the join spent writing records to the core
    writing: u64,
    geo_locked: u64,
    geo_lock_failures: u64,
    /// The live table being built for the core, a slice a turn of the join's loop
    dump: Option<crate::connlog::JoinDump>,
}

/// The helper's exit status when it could not install its system call filter or memory limit.
pub const EXIT_CONFINE: i32 = 4;

/// The most address space the helper may map. Its honest peak is the readers' pools (about 370 MiB),
/// the two IP databases while one replaces the other, the frame that carried them, the tables of
/// 200,000 connections and 200,000 denied attempts, and the stacks of its threads; measured at
/// the figures below (S-4). Measured in a lab flood with databases of the largest size swapped every two
/// seconds (CT-LAB-CHECKS-2): a swap alone peaks at three times the files, the flood alone at 0.7 GiB,
/// and files of 511 MiB under the flood ended the helper at this limit.
const ADDRESS_SPACE: u64 = 4 << 30;

/// The largest IP database file the core may send, and the core's own cap on the file it unpacks and
/// maps (maxDatabaseBytes in internal/recon/fw/ipdb.go; a Go test holds the two equal). While a frame is
/// handled the helper holds, for each of the two files, the frame, the copy for its locked buffer and
/// the files being replaced: three times the size.
pub const MAX_DATABASE_FILE: u64 = 384 << 20;

/// Everything else in the helper's peak: the readers' pools (about 370 MiB), the tables of 200,000
/// connections and 200,000 denied attempts (0.7 GiB together, measured in a flood of 35,000 new
/// connections a second), the stacks, and the allocator's slack. A swap of two files of 384 MiB
/// under that flood peaked at 3,590 MiB in the lab, which is 1.3 GiB over six times the cap.
const OTHER_PEAK: u64 = 1408 << 20;

// The build fails if the two caps and the rest of the peak outgrow the limit.
const _: () = assert!(3 * 2 * MAX_DATABASE_FILE + OTHER_PEAK <= ADDRESS_SPACE);

fn confine(passed: bool) -> Result<(), String> {
    crate::seccomp::limit_address_space(ADDRESS_SPACE)?;
    crate::seccomp::install(&crate::seccomp::allowed(passed))
}

/// The helper's life: until the core sends 'X' or goes away. With --sockets, fds 4 and 5 are the
/// log group's socket and the events socket, which the core opened and keeps (A-765): the helper
/// needs no privilege to read them, and a helper started again reads on where the last stopped, with
/// the group's sequence numbers unbroken. A passed socket that fails ends the helper (exit 3), and
/// the core opens new ones. Without it, the helper opens its own, which needs CAP_NET_ADMIN.
pub fn run() -> ! {
    let passed = std::env::args().any(|a| a == "--sockets");
    let ctl_fd: c_int = 3;
    let mut ctl = unsafe { UnixStream::from_raw_fd(ctl_fd) };
    // It never runs anything, nothing it could run would gain privilege (A-765), and what it may call
    // and map is limited, before it reads a byte of anything hostile and before any thread is made
    // (S-4). It does not run unconfined: if this fails it says so to the core, which raises the
    // alarm for a helper that stops, and ends.
    if let Err(e) = confine(passed) {
        warn(
            &mut ctl,
            &format!("the helper could not confine itself, so it does not run: {e}"),
        );
        std::process::exit(EXIT_CONFINE);
    }
    // Bounded: a join that falls behind stops the readers, the kernel's queue fills, and what it
    // drops is counted, rather than the helper's memory growing without end. What bounds the bytes
    // is each reader's pool (A-814): this only has to hold every batch both can have out, and the
    // core's frames.
    let (tx, rx) = std::sync::mpsc::sync_channel::<Msg>(1024);
    {
        let mut r = ctl.try_clone().unwrap_or_else(|_| std::process::exit(1));
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 1 << 20];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(Msg::CtlClosed);
                        return;
                    }
                    Ok(n) => {
                        if tx.send(Msg::Ctl(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
    let mut c = ConnLog::new();
    let mut names = Names { m: HashMap::new() };
    let ship = Shipper::new();
    let mut ship_started = false;
    let mut said_error = String::new();
    let mut x = Extra::default();
    let mut log = Sock::new();
    let mut ev = Sock::new();
    let mut seq = SeqGap::fresh();
    let mut cbuf: Vec<u8> = Vec::with_capacity(1 << 16);
    let mut ticker = Ticker::new(&Sys, TICK);
    if passed {
        match (given_socket(4), given_socket(5)) {
            (Some(lb), Some(eb)) => {
                c.c.log_buffer = lb;
                c.c.event_buffer = eb;
                c.c.listening = true;
                log.given = true;
                ev.given = true;
                log.start(4, false, &tx);
                ev.start(5, true, &tx);
            }
            _ => {
                warn(&mut ctl, "--sockets, and fd 4 or 5 isn't open");
                std::process::exit(3);
            }
        }
    }
    loop {
        let now = mono_nanos();
        if !log.up && now >= log.retry {
            match open_log_group() {
                Ok((fd, rcv)) => {
                    c.c.log_buffer = rcv;
                    seq = SeqGap::fresh(); // A fresh socket is a fresh instance
                    log.start(fd, false, &tx);
                }
                Err(e) => {
                    warn(&mut ctl, &format!("connection log messages: {e}"));
                    log.retry = now + 2_000_000_000;
                }
            }
        }
        if !ev.up && now >= ev.retry {
            match netfilter_socket(1 | 1 << 2) {
                Ok((fd, rcv)) => {
                    c.c.event_buffer = rcv;
                    c.c.listening = true;
                    ev.start(fd, true, &tx);
                }
                Err(e) => {
                    warn(&mut ctl, &format!("connection events: {e}"));
                    ev.retry = now + 2_000_000_000;
                }
            }
        }
        let wait = if x.dump.is_some() {
            Duration::ZERO
        } else {
            Duration::from_nanos(ticker.wait(&Sys) as u64)
        };
        match rx.recv_timeout(wait) {
            Ok(Msg::Log(d)) => {
                c.set_wall(d.wall, d.now);
                d.each(|b| c.log_datagram(d.now, b, &mut seq, &mut |i| names.get(i)));
                log.give_back(d);
            }
            Ok(Msg::Events(d)) => {
                c.set_wall(d.wall, d.now);
                d.each(|b| c.event_datagram(d.now, b));
                ev.give_back(d);
            }
            Ok(Msg::LogOverrun) => c.c.log_overruns += 1,
            Ok(Msg::EventOverrun) => c.c.event_overruns += 1,
            Ok(Msg::LogFailed(e)) => {
                warn(
                    &mut ctl,
                    &format!("connection log messages: recv errno {e}"),
                );
                if log.given {
                    finish(&mut c, &mut ctl);
                    std::process::exit(3);
                }
                log.up = false;
                log.retry = mono_nanos() + 2_000_000_000;
            }
            Ok(Msg::EventsFailed(e)) => {
                warn(&mut ctl, &format!("connection events: recv errno {e}"));
                if ev.given {
                    finish(&mut c, &mut ctl);
                    std::process::exit(3);
                }
                ev.up = false;
                c.c.listening = false;
                ev.retry = mono_nanos() + 2_000_000_000;
            }
            Ok(Msg::CtlClosed) => std::process::exit(0), // The core is gone
            Ok(Msg::Ctl(b)) => {
                take_chunk(&mut cbuf, &b);
                // Each frame is handled where it lies in the buffer: the IP databases' frame is
                // hundreds of megabytes, and copying it first is a second copy of it
                let (used, bad) = wire::frames_checked(&cbuf, |t, body| {
                    control(
                        &mut c,
                        &mut ctl,
                        &ship,
                        &mut ship_started,
                        &mut seq,
                        &mut x,
                        t,
                        body,
                    );
                });
                cbuf.drain(..used);
                shrink_after_frame(&mut cbuf);
                if bad {
                    warn(
                        &mut ctl,
                        "the core sent a frame of length zero, which no frame is",
                    );
                    finish(&mut c, &mut ctl);
                    std::process::exit(3);
                }
            }
            Err(_) => {}
        }
        if let Some(d) = x.dump.as_mut() {
            if c.join_dump_step(d, crate::connlog::JOIN_SLICE) {
                let body = x.dump.take().unwrap().finish();
                send_frame(&mut ctl, b'j', &body);
            }
        }
        if ticker.due(&Sys) {
            let m = mono_nanos();
            c.set_wall(now_nanos(), m);
            c.tick(m);
            if !c.disk.is_empty() {
                let t = Instant::now();
                send_frame(&mut ctl, b'R', &c.disk);
                x.writing += t.elapsed().as_nanos() as u64;
                c.disk.clear();
                if c.disk.capacity() > 8 << 20 {
                    c.disk = Vec::with_capacity(1 << 16);
                }
            }
            if !c.held.is_empty() {
                // After the disk's lines, so an attempt written this tick is gone from what's held
                // before anything new is (A-803)
                send_frame(&mut ctl, b'H', &c.held);
                c.held.clear();
            }
            if c.ship {
                ship.send(&mut c.entries);
                let e = ship.error();
                if e != said_error {
                    if !e.is_empty() {
                        warn(&mut ctl, &format!("sending to logd: {e}"));
                    }
                    said_error = e;
                }
            } else {
                c.entries.clear();
            }
            send_frame(
                &mut ctl,
                b'S',
                &stats_frame(&c, &ship, &seq, &x, [&log, &ev].map(Sock::waited)),
            );
        }
    }
}

/// What's held, written, before the helper goes.
fn finish(c: &mut ConnLog, ctl: &mut UnixStream) {
    c.shutdown();
    send_frame(ctl, b'R', &c.disk);
    c.disk.clear();
}

fn stats_frame(c: &ConnLog, ship: &Shipper, seq: &SeqGap, x: &Extra, waited: [u64; 2]) -> Vec<u8> {
    let mut s = Vec::with_capacity(1024);
    let mut st = c.stats();
    let (sent, dropped, queued) = ship.counts();
    st.push(("logd-sent", sent));
    st.push(("logd-dropped", dropped));
    st.push(("logd-queued", queued));
    st.push(("held-denied", c.held_denied() as u64));
    st.push(("log-sequence", seq.last as u64));
    st.push(("log-sequence-known", seq.have as u64));
    st.push(("lost-at-helper-restart", x.lost_restart));
    st.push(("log-reader-waited-ms", waited[0] / 1_000_000));
    st.push(("event-reader-waited-ms", waited[1] / 1_000_000));
    st.push(("writing-records-ms", x.writing / 1_000_000));
    let (hits, misses, cached) = c
        .geo
        .as_ref()
        .map_or((0, 0, 0), |g| (g.hits, g.misses, g.cached() as u64));
    st.push(("geo-cache-hits", hits));
    st.push(("geo-cache-misses", misses));
    st.push(("geo-cache-held", cached));
    st.push((
        "ip-database-errors",
        c.geo.as_ref().map_or(0, |g| g.errors()),
    ));
    st.push(("ip-database-locked", x.geo_locked));
    st.push(("ip-database-lock-failures", x.geo_lock_failures));
    s.extend_from_slice(&(st.len() as u32).to_le_bytes());
    for (k, v) in &st {
        put_str(&mut s, k.as_bytes());
        s.extend_from_slice(&v.to_le_bytes());
    }
    s.extend_from_slice(&(c.ports_changed.len() as u32).to_le_bytes());
    for (k, v) in &c.ports_changed {
        put_str(&mut s, k.as_bytes());
        s.extend_from_slice(&v.to_le_bytes());
    }
    s
}

/// The largest frame the core sends that the helper makes room for at once: the IP databases', up to
/// about 400 MiB. A header that says more is read as it comes, growing as a Vec does.
const MAX_RESERVE: usize = 1 << 29;

/// Adds what the core sent to the frame being gathered. A frame whose length is known is given its
/// room at once, not by doubling, which holds the old and the new space together (P-4).
fn take_chunk(cbuf: &mut Vec<u8>, b: &[u8]) {
    if cbuf.len() >= 4 {
        let n = u32::from_le_bytes([cbuf[0], cbuf[1], cbuf[2], cbuf[3]]) as usize + 4;
        if n > cbuf.capacity() && n <= MAX_RESERVE {
            cbuf.reserve_exact(n - cbuf.len());
        }
    }
    cbuf.extend_from_slice(b);
}

/// Gives back the room a large frame took: it is not wanted again for hours, and the helper lives for
/// as long as the core does (P-4).
fn shrink_after_frame(cbuf: &mut Vec<u8>) {
    if cbuf.capacity() > 1 << 20 && cbuf.len() < cbuf.capacity() / 4 {
        cbuf.shrink_to(cbuf.len().max(1 << 16));
    }
}

/// One frame from the core.
#[allow(clippy::too_many_arguments)]
fn control(
    c: &mut ConnLog,
    ctl: &mut UnixStream,
    ship: &Arc<Shipper>,
    ship_started: &mut bool,
    seq: &mut SeqGap,
    x: &mut Extra,
    t: u8,
    body: &[u8],
) {
    let mut b = Body::new(body);
    match t {
        b'M' => match wire::read_meta(body) {
            Some(m) => c.set_meta(m),
            None => warn(ctl, "a meta frame cut short"),
        },
        b'C' => {
            c.commit = b.i64().unwrap_or(0);
            c.seq = c.seq.max(b.u64().unwrap_or(0));
        }
        b'g' => {
            // The IP database's files themselves, so the helper needs no access to them: read in
            // whole and locked before they replace what's loaded, the cache empty from then on.
            // A file that won't open keeps the one loaded before (A-814).
            let (cb, ab, mo) = (
                b.bytes().unwrap_or_default(),
                b.bytes().unwrap_or_default(),
                b.string().unwrap_or_default(),
            );
            let mut fails = 0;
            let (old_c, old_a) = c
                .geo
                .as_ref()
                .map_or((None, None), |g| (g.country.clone(), g.asn.clone()));
            let mut open = |name: &str, old: Option<&Arc<Db>>, v: &[u8]| -> Option<Arc<Db>> {
                match open_db(old, v) {
                    Opened::Off => None,
                    Opened::New(mut d) => {
                        if let Err(e) = d.lock() {
                            fails += 1;
                            warn(
                                ctl,
                                &format!("ip database {name}: not locked in memory, errno {e}"),
                            );
                        }
                        Some(Arc::new(d))
                    }
                    Opened::Kept(o, e) => {
                        let kept = if o.is_some() {
                            "the one loaded before is kept"
                        } else {
                            "none was loaded before"
                        };
                        warn(ctl, &format!("ip database {name}: {e}: {kept}"));
                        o
                    }
                }
            };
            let (cd, ad) = (
                open("country", old_c.as_ref(), cb),
                open("asn", old_a.as_ref(), ab),
            );
            x.geo_lock_failures += fails;
            x.geo_locked = [&cd, &ad]
                .iter()
                .filter_map(|d| d.as_ref())
                .filter(|d| d.is_locked())
                .map(|d| d.size() as u64)
                .sum();
            c.geo = Some(Geo::shared(cd, ad, mo));
        }
        b'Q' => {
            // A helper before this one stopped: where its sequence numbers had got to, and what it
            // held and never wrote, which the records say as lost (A-765).
            let last = b.u32().unwrap_or(0);
            let have = b.u8().unwrap_or(0) != 0;
            let lost = b.u64().unwrap_or(0);
            *seq = SeqGap { last, have };
            c.say_lost(lost);
            x.lost_restart += lost;
        }
        b'D' => {
            let p = b.string().unwrap_or_default();
            let lost = b.u64().unwrap_or(0);
            c.ship = !p.is_empty();
            ship.set_path(p, lost);
            if c.ship && !*ship_started {
                *ship_started = true;
                let s = ship.clone();
                std::thread::spawn(move || s.run());
            }
        }
        b'J' => {
            // Built a slice at a time between the join's other work (C-4); one already being built
            // answers this ask too
            if x.dump.is_none() {
                x.dump = Some(c.join_dump());
            }
        }
        b'X' => {
            finish(c, ctl);
            std::process::exit(0);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    // The sequence flags straight after the bind; every other step once.
    #[test]
    fn the_log_group_sets_sequence_numbers_before_anything_arrives() {
        let plan = super::nflog_log_plan(&[0, 0, 0, 0, 2, 0]);
        let kinds: Vec<u16> = plan
            .iter()
            .map(|a| u16::from_ne_bytes([a[2], a[3]]))
            .collect();
        assert_eq!(kinds, vec![1, 6, 2, 3, 5, 4]);
    }

    use super::*;
    use crate::connlog::Entries;
    use crate::ship::BATCH_ENTRIES;
    use std::io::Write;
    use std::os::unix::net::UnixDatagram;

    fn some(n: usize) -> Entries {
        let mut e = Entries::default();
        for i in 0..n {
            e.push(format!("{{\"id\":0,\"time\":\"2026-11-12T00:00:00Z\",\"n\":{i}}}").as_bytes());
        }
        e
    }

    /// P-4: a 20 MB frame arriving a megabyte at a time is given its room once, not by doubling (which
    /// ends at 32 MiB and held the old and new space together while it grew), and the room goes back
    /// after the frame: it was held for the helper's life. The control: a small frame leaves the
    /// buffer as it was.
    #[test]
    fn the_control_buffer_is_not_left_at_a_frames_size() {
        let mut cbuf: Vec<u8> = Vec::with_capacity(1 << 16);
        let body = 20 << 20;
        let mut frame = ((body + 1) as u32).to_le_bytes().to_vec();
        frame.push(b'g');
        frame.resize(frame.len() + body, 7);
        let mut worst = 0;
        for chunk in frame.chunks(1 << 20) {
            take_chunk(&mut cbuf, chunk);
            worst = worst.max(cbuf.capacity());
        }
        assert!(
            worst <= frame.len() + (1 << 20),
            "grew to {worst} for a frame of {}",
            frame.len()
        );
        let (used, bad) =
            wire::frames_checked(&cbuf, |t, b| assert_eq!((t, b.len()), (b'g', body)));
        assert!(!bad);
        cbuf.drain(..used);
        shrink_after_frame(&mut cbuf);
        assert!(cbuf.capacity() <= 1 << 20, "kept {}", cbuf.capacity());
        let mut small: Vec<u8> = Vec::with_capacity(1 << 16);
        take_chunk(&mut small, &[2, 0, 0, 0, b'X', 0]);
        small.drain(..6);
        shrink_after_frame(&mut small);
        assert_eq!(
            small.capacity(),
            1 << 16,
            "a small frame leaves the buffer alone"
        );
    }

    /// An error from logd for a submit with its id drops that submit, counted, and the
    /// connection stays for the next; an error with no id (logd couldn't read the request) ends the
    /// connection and its reason is kept. The control is an ordinary answer, which sends.
    #[test]
    fn a_refused_submit_is_dropped_and_the_connection_stays() {
        let ship = Shipper::new();
        let mut req = Vec::new();
        let n = BATCH_ENTRIES as u64;
        {
            let mut q = ship.m.lock().unwrap();
            for _ in 0..3 {
                let e = some(BATCH_ENTRIES);
                q.queued += e.len();
                q.bytes += e.data.len();
                q.q.push_back(e);
            }
            q.gen = 1;
            for id in 1..=3 {
                ship::request(&mut q, id, &mut req);
            }
        }
        let (mut theirs, mine) = UnixStream::pair().unwrap();
        let s2 = ship.clone();
        let h = std::thread::spawn(move || s2.replies(mine, 1));
        // 1 is refused, 2 answered, 3 answered with no id: logd hangs up
        theirs
            .write_all(b"{\"id\":1,\"error\":\"refused: an entry logd will not take\"}\n")
            .unwrap();
        theirs.write_all(b"{\"id\":2,\"accepted\":10}\n").unwrap();
        let t = Instant::now();
        while ship.counts().0 < n && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let q = ship.m.lock().unwrap();
            assert!(!q.broken, "a refusal is not a broken connection");
            assert_eq!((q.sent, q.dropped, q.refused), (n, n, n));
            assert_eq!(q.flight.len(), 1);
            assert_eq!(q.why, "refused: an entry logd will not take");
        }
        theirs
            .write_all(b"{\"id\":0,\"error\":\"refused: over logd's limit: a request over 16777216 bytes\"}\n")
            .unwrap();
        h.join().unwrap();
        let q = ship.m.lock().unwrap();
        assert!(q.broken);
        assert!(
            q.error.contains("a request over 16777216 bytes"),
            "{}",
            q.error
        );
    }

    /// A logd that takes a submit and never answers must not hold the
    /// helper's reader for ever. With a submit on its way and no answer in two waits, the connection
    /// is broken and the reason kept, so the sender reconnects. The control: a logd that answers
    /// late, after one wait, is taken, and an idle connection (nothing on its way) is not broken
    /// by the waits.
    #[test]
    fn a_logd_that_never_answers_breaks_the_connection() {
        let make = || {
            let ship = Shipper::new();
            let mut req = Vec::new();
            {
                let mut q = ship.m.lock().unwrap();
                let e = some(BATCH_ENTRIES);
                q.queued += e.len();
                q.bytes += e.data.len();
                q.q.push_back(e);
                q.gen = 1;
                ship::request(&mut q, 1, &mut req);
            }
            ship
        };
        // Silent
        let ship = make();
        let (_theirs, mine) = UnixStream::pair().unwrap();
        let s2 = ship.clone();
        let h = std::thread::spawn(move || s2.replies_waiting(mine, 1, Duration::from_millis(150)));
        h.join().unwrap();
        {
            let q = ship.m.lock().unwrap();
            assert!(q.broken, "a silent logd did not break the connection");
            assert!(q.error.contains("did not answer"), "{}", q.error);
        }
        // Late, after one wait: taken
        let ship = make();
        let (mut theirs, mine) = UnixStream::pair().unwrap();
        let s2 = ship.clone();
        let h = std::thread::spawn(move || s2.replies_waiting(mine, 1, Duration::from_millis(150)));
        std::thread::sleep(Duration::from_millis(200));
        theirs
            .write_all(
                b"{\"id\":1,\"accepted\":10}
",
            )
            .unwrap();
        let t = Instant::now();
        while ship.counts().0 == 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!ship.m.lock().unwrap().broken, "a late answer broke it");
        drop(theirs);
        h.join().unwrap();
        // Idle: nothing on its way, any number of waits
        let ship = Shipper::new();
        ship.m.lock().unwrap().gen = 1;
        let (theirs, mine) = UnixStream::pair().unwrap();
        let s2 = ship.clone();
        let h = std::thread::spawn(move || s2.replies_waiting(mine, 1, Duration::from_millis(50)));
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            !ship.m.lock().unwrap().broken,
            "an idle connection was broken"
        );
        drop(theirs);
        h.join().unwrap();
    }

    /// A reader that ends because its socket failed has closed it. The stand-in is a file,
    /// which recv fails on; the control is a socket that reads, which stays open while it does.
    #[test]
    fn a_reader_that_fails_closes_its_socket() {
        use std::os::unix::io::IntoRawFd;
        let is_open = |fd: c_int| unsafe { fcntl(fd, F_GETFD) } >= 0;
        // control: a datagram socket with nothing sent is read, not failed, and stays open
        let (a, b) = UnixDatagram::pair().unwrap();
        let (frx, _ftx) = pool(KEEP, MAX_BATCHES, LOG_LIMIT_BYTES);
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let fd = a.into_raw_fd();
        let h = std::thread::spawn(move || reader(fd, false, tx, frx));
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        assert!(is_open(fd), "a reader that is reading closed its socket");
        b.send(b"x").unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Msg::Log(_))
        ));
        drop(rx); // the join is gone: the next datagram ends the reader, which closes the socket
        b.send(b"y").unwrap();
        h.join().unwrap();
        let t = Instant::now();
        while is_open(fd) && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!is_open(fd), "a reader that ended left its socket open");
        // a socket that fails
        let f = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
        let (frx, _ftx) = pool(KEEP, MAX_BATCHES, LOG_LIMIT_BYTES);
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let h = std::thread::spawn(move || reader(f, false, tx, frx));
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Msg::LogFailed(_))
        ));
        h.join().unwrap();
        assert!(!is_open(f), "a reader whose socket failed left it open");
    }
}

#[cfg(test)]
mod address_space_tests {
    use super::*;

    /// Two databases of the largest size the core may send, three times over, and the rest of
    /// the peak, fit the address-space limit. Changing one without the other breaks this, or the Go
    /// test that holds the core's cap equal to MAX_DATABASE_FILE.
    #[test]
    #[allow(clippy::assertions_on_constants)] // the point is that the constants are checked at all
    fn the_largest_databases_fit_the_address_space_limit() {
        assert!(3 * 2 * MAX_DATABASE_FILE + OTHER_PEAK <= ADDRESS_SPACE);
        // The control: the cap the core had before (1 GiB a file) did not fit
        assert!(3 * 2 * (1u64 << 30) + OTHER_PEAK > ADDRESS_SPACE);
    }
}
