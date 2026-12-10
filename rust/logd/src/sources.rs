//! Where messages come in on Linux: /dev/log, /dev/kmsg and the firewall's NFLOG group.

use std::collections::HashMap;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::budget::Budget;
use crate::entry::WARNING;
use crate::logd::Logd;
use crate::net::{poll_fds, PollFd, POLLIN};
use crate::parse::{
    ct_state, firewall_entry, kernel_entry, packet_fields, parse_kmsg, parse_syslog, topic_for,
    KmsgPending,
};
use crate::time::Time;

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

extern "C" {
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, n: usize, flags: c_int) -> isize;
    fn if_indextoname(idx: u32, buf: *mut c_char) -> *mut c_char;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn lseek(fd: c_int, off: i64, whence: c_int) -> i64;
}

const SOL_SOCKET: c_int = 1;
const SO_PASSCRED: c_int = 16;
const SO_RCVBUF: c_int = 8;
const SO_RCVBUFFORCE: c_int = 33;
const EPIPE: i32 = 32;
const EAGAIN: i32 = 11;
const ENOBUFS: i32 = 105;
const EINTR: i32 = 4;
const MSG_TRUNC: c_int = 0x20;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_nonblock(fd: RawFd, on: bool) {
    unsafe {
        let fl = fcntl(fd, 3);
        fcntl(fd, 4, if on { fl | 0o4000 } else { fl & !0o4000 });
    }
}

/// Turns on credentials and sizes the receive buffer. SO_RCVBUFFORCE needs CAP_NET_ADMIN, so
/// without it the ordinary limit is what it gets.
pub fn prepare_dev_log(fd: RawFd, rcvbuf: i32) -> Result<(), String> {
    let one: c_int = 1;
    if unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_PASSCRED,
            &one as *const _ as *const c_void,
            4,
        )
    } < 0
    {
        return Err(format!("SO_PASSCRED: {}", std::io::Error::last_os_error()));
    }
    if rcvbuf > 0
        && unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUFFORCE,
                &rcvbuf as *const _ as *const c_void,
                4,
            )
        } < 0
    {
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &rcvbuf as *const _ as *const c_void,
                4,
            )
        };
    }
    Ok(())
}

/// Binds a syslog socket as syslog(3) writes to it: a datagram socket anyone can write to, which
/// passes each sender's credentials. A socket left by a crash is replaced.
pub fn listen_dev_log(path: &str, rcvbuf: i32) -> Result<UnixDatagram, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
    let s = UnixDatagram::bind(path).map_err(|e| format!("{path}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| e.to_string())?;
    prepare_dev_log(s.as_raw_fd(), rcvbuf)?;
    Ok(s)
}

struct Raw {
    b: Vec<u8>,
    pid: i64,
    uid: i64,
    at: Time,
    /// The kernel had more than the buffer held.
    cut: bool,
}

/// The most datagrams read for one poll, so the stop flag is looked at between.
const BATCH: usize = 256;

/// The buffer a datagram is read into. A Unix datagram is at most about the sender's send buffer,
/// 208 KiB by default; a longer one (a raised limit) is cut and counted.
const DEVLOG_BUF: usize = 256 << 10;

/// What the parser's mark on a cut datagram's message is.
pub const CUT_MARK: &str = " [cut: longer than flintwall-logd reads]";

/// Reads the syslog socket until logd stops. The reader does nothing but copy into a bounded queue,
/// and never waits: when it's full, by count or by bytes, the datagram is dropped and counted, so a
/// writer on /dev/log is held up by nothing but the copy (A-433). Parsing is another thread's. With
/// block, the reader waits for room instead, which is what a pipeline that holds up writers does:
/// only the tests' control sets it.
pub fn serve_dev_log(l: Arc<Logd>, s: UnixDatagram, block: bool) {
    serve_dev_log_sized(l, s, block, DEVLOG_BUF)
}

pub fn serve_dev_log_sized(l: Arc<Logd>, s: UnixDatagram, block: bool, bufsize: usize) {
    let (tx, rx): (SyncSender<Raw>, Receiver<Raw>) = sync_channel(16384);
    let held = Arc::new(Budget::new(l.devlog_bytes()));
    let lp = l.clone();
    let hp = held.clone();
    std::thread::Builder::new()
        .name("devlog-parse".into())
        .spawn(move || {
            for m in rx {
                let n = m.b.len();
                let mut e = parse_syslog(&m.b, m.at, m.pid, m.uid);
                if m.cut {
                    e.message.push_str(CUT_MARK);
                }
                e.topic = lp.with_config(|c| topic_for(c, &e.program, e.facility));
                if block {
                    lp.offer_wait(e);
                } else {
                    lp.offer(e);
                }
                hp.give(n);
            }
        })
        .expect("a parser thread");
    let fd = s.as_raw_fd();
    let mut buf = vec![0u8; bufsize];
    let mut ctl = [0u8; 64];
    while !l.stop.load(SeqCst) {
        let mut p = [PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        }];
        if poll_fds(&mut p, 500).unwrap_or(0) == 0 {
            continue;
        }
        // Everything waiting is read before polling again: one syscall a datagram, not two.
        for _ in 0..BATCH {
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
            // MSG_DONTWAIT, and close-on-exec for anything a sender attached until it's closed below
            let n = unsafe { recvmsg(fd, &mut h, 0x40 | crate::cmsg::MSG_CMSG_CLOEXEC) };
            if n < 0 {
                let e = errno();
                if e == EAGAIN {
                    break;
                }
                if e != EINTR {
                    crate::say_slowly(
                        "WARN",
                        "reading the syslog socket",
                        &[("error", &std::io::Error::from_raw_os_error(e).to_string())],
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                break;
            }
            // The kernel writes the sender's credentials first. A sender can attach descriptors as well
            // (SCM_RIGHTS), which the kernel installs here as it fits them: every one is closed, or any
            // local process could use up logd's (L-2). Those that didn't fit (MSG_CTRUNC) were never
            // installed.
            let cl = (h.controllen as usize).min(ctl.len());
            let (pid, uid) = crate::cmsg::credentials(&ctl[..cl]);
            for f in crate::cmsg::descriptors(&ctl[..cl]) {
                unsafe { libc_close(f) };
            }
            let cut = h.flags & MSG_TRUNC != 0;
            if cut {
                l.truncated();
            }
            let n = n as usize;
            if !held.take(n) {
                l.lost("syslog", 1);
                continue;
            }
            let m = Raw {
                b: buf[..n].to_vec(),
                pid,
                uid,
                at: Time::now(),
                cut,
            };
            if block {
                let _ = tx.send(m);
                continue;
            }
            match tx.try_send(m) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    held.give(n);
                    l.lost("syslog", 1)
                }
            }
        }
    }
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Reads /dev/kmsg until logd stops. A gap in the kernel's numbers, from its ring overrunning before
/// logd read it (EPIPE), is counted against kernel. Where reading got to is kept, so a restart in
/// the same boot doesn't send the boot's messages again. wanted says whether kernel messages are
/// wanted at all: the firewall's own kernel-log lines are kept either way.
pub fn serve_kmsg(l: Arc<Logd>, fd: RawFd, wanted: Arc<AtomicBool>) {
    serve_kmsg_every(l, fd, wanted, Duration::from_secs(1))
}

pub fn serve_kmsg_every(l: Arc<Logd>, fd: RawFd, wanted: Arc<AtomicBool>, every: Duration) {
    let state = l.state_dir().join("kmsg.json");
    let boot = boot_id();
    let (mut kept_boot, mut kept_seq) = (String::new(), 0u64);
    if let Ok(b) = std::fs::read(&state) {
        let _ = crate::jread::P::new(&b).object(|p, k| {
            if k == "boot" {
                kept_boot = p.string()?;
            } else if k == "seq" {
                kept_seq = p.u64()?;
            } else {
                p.skip()?;
            }
            Ok(())
        });
    }
    let same_boot = kept_boot == boot;
    let skip_to = if same_boot { kept_seq } else { 0 };
    // Where the file says reading had got to in this boot; none when it is another boot's (its number
    // means nothing here) or there is none, so the first save is always made
    let mut saved: Option<u64> = same_boot.then_some(kept_seq);
    let (mut last, mut have) = (0u64, false);
    let mut last_save = Instant::now();
    // What is saved is where reading got to that the pipeline has written, not where it has read to:
    // killed, logd would otherwise skip on restart what only its memory held.
    let mut pending = KmsgPending::default();
    let save = |at: u64, saved: &mut Option<u64>| {
        if Some(at) != *saved {
            let b = format!("{{\"boot\":\"{boot}\",\"seq\":{at}}}");
            if crate::config::write_atomic(&state, b.as_bytes()).is_ok() {
                *saved = Some(at);
            }
        }
    };
    // The descriptor is the parent's, opened once and handed to every worker, and it keeps its own
    // place. A worker that died had read past what it wrote, so reading starts again from the ring's
    // oldest record and skips to the saved number, as a fresh open does. Not a seekable
    // file (a test's socket): nothing to do.
    unsafe { lseek(fd, 0, 0) };
    set_nonblock(fd, true);
    let mut buf = vec![0u8; 16 << 10];
    while !l.stop.load(SeqCst) {
        let mut p = [PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        }];
        if poll_fds(&mut p, 500).unwrap_or(0) > 0 {
            read_kmsg_record(&l, fd, &mut buf, &wanted, same_boot.then_some(skip_to), &mut last, &mut have, &mut pending);
        }
        // On the clock, whether or not a record came: on a quiet kernel the last burst is saved once
        // it is written, not when the next record comes.
        if last_save.elapsed() >= every {
            if let Some(at) = pending.settled(l.written()) {
                save(at, &mut saved);
            }
            last_save = Instant::now();
        }
    }
    // A clean stop: the pipeline writes what it holds, and then everything read is as safe as it gets.
    let end = Instant::now() + Duration::from_secs(5);
    while !l.closed() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    if l.closed() {
        if have && saved.is_none_or(|s| last > s) {
            save(last, &mut saved);
        }
    } else if let Some(at) = pending.settled(l.written()) {
        save(at, &mut saved);
    }
}

/// One read of /dev/kmsg, which is one record: offered, or skipped as already seen, or counted.
#[allow(clippy::too_many_arguments)]
fn read_kmsg_record(
    l: &Arc<Logd>,
    fd: RawFd,
    buf: &mut [u8],
    wanted: &AtomicBool,
    skip_to: Option<u64>,
    last: &mut u64,
    have: &mut bool,
    pending: &mut KmsgPending,
) {
    let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if n < 0 {
        match errno() {
            // The ring moved past us. The next read is the oldest left, and the gap is what was lost.
            EPIPE | EAGAIN | EINTR => {}
            e => {
                crate::say(
                    "WARN",
                    "reading the kernel's log",
                    &[("error", &std::io::Error::from_raw_os_error(e).to_string())],
                );
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        return;
    }
    let Some(r) = parse_kmsg(&buf[..n as usize]) else {
        // A record that will not parse is a message lost, counted against kernel (L-15)
        l.lost("kernel", 1);
        return;
    };
    if *have && r.seq > *last + 1 {
        l.drop_count("kernel", r.seq - *last - 1);
    } else if !*have {
        // The first record read in this boot after a position was saved: the ones between that
        // position and it were overwritten before anyone read them. The ring can hold
        // records older than the position, which are the ones skipped below, and then nothing is lost.
        if let Some(at) = skip_to {
            if r.seq > at + 1 {
                l.drop_count("kernel", r.seq - at - 1);
            }
        }
    }
    *have = true;
    *last = r.seq;
    if skip_to.is_some_and(|at| r.seq <= at) {
        return;
    }
    if !wanted.load(SeqCst) && !r.message.starts_with("fw:") {
        pending.push(l.accepted(), r.seq);
    } else {
        let seq = r.seq;
        let e = l.with_config(|c| kernel_entry(c, r, Time::now()));
        l.offer(e);
        pending.push(l.accepted(), seq);
    }
}

// ---- NFLOG ----

const NFNL_SUBSYS_ULOG: u16 = 4;

/// What one packet message says.
#[derive(Default, Debug)]
pub struct NflogMsg<'a> {
    pub prefix: String,
    pub in_: u32,
    pub out: u32,
    pub payload: &'a [u8],
    pub seq: Option<u32>,
    pub ctinfo: Option<u32>,
}

pub fn parse_nflog(typ: u16, data: &[u8]) -> Option<NflogMsg<'_>> {
    if typ != NFNL_SUBSYS_ULOG << 8 || data.len() < 4 {
        return None;
    }
    let mut m = NflogMsg::default();
    flintwall_connlog::nl::attrs(&data[4..], |t, v| {
        let be32 = |v: &[u8]| {
            if v.len() >= 4 {
                Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
            } else {
                None
            }
        };
        match t & 0x3fff {
            10 => {
                m.prefix = String::from_utf8_lossy(v)
                    .trim_end_matches('\0')
                    .to_string()
            }
            4 => m.in_ = be32(v).unwrap_or(0),
            5 => m.out = be32(v).unwrap_or(0),
            9 => m.payload = v,
            12 => m.seq = be32(v),
            19 => m.ctinfo = be32(v),
            _ => {}
        }
    });
    Some(m)
}

/// Interface names by index, kept a few seconds, as a PPP interface's index changes on reconnect.
struct Names(HashMap<u32, (String, Instant)>);

impl Names {
    fn get(&mut self, i: u32) -> String {
        if i == 0 {
            return String::new();
        }
        if let Some((n, at)) = self.0.get(&i) {
            if at.elapsed() < Duration::from_secs(5) {
                return n.clone();
            }
        }
        let mut buf = [0u8; 16];
        let p = unsafe { if_indextoname(i, buf.as_mut_ptr() as *mut c_char) };
        let n = if p.is_null() {
            format!("if{i}")
        } else {
            let l = buf.iter().position(|&c| c == 0).unwrap_or(16);
            String::from_utf8_lossy(&buf[..l]).into_owned()
        };
        if self.0.len() > 4096 {
            self.0.clear();
        }
        self.0.insert(i, (n.clone(), Instant::now()));
        n
    }
}

/// Reads an NFLOG socket until it fails or cancel is set. A gap in the group's sequence numbers is
/// what the kernel couldn't hand over, counted against nflog: ENOBUFS says only that some went, the
/// gap how many. A fresh socket's first message is numbered 0, so what was lost before it counts.
pub fn serve_nflog(l: &Arc<Logd>, fd: RawFd, cancel: &AtomicBool) {
    let mut buf = vec![0u8; 1 << 20];
    let mut want: u32 = 0;
    let mut names = Names(HashMap::new());
    while !cancel.load(SeqCst) && !l.stop.load(SeqCst) {
        let mut p = [PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        }];
        if poll_fds(&mut p, 500).unwrap_or(0) == 0 {
            continue;
        }
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0x40) };
        if n < 0 {
            match errno() {
                ENOBUFS | EAGAIN | EINTR => continue,
                e => {
                    crate::say(
                        "WARN",
                        "reading nflog",
                        &[("error", &std::io::Error::from_raw_os_error(e).to_string())],
                    );
                    return;
                }
            }
        }
        let now = Time::now();
        flintwall_connlog::nl::messages(&buf[..n as usize], |typ, _, data| {
            let Some(m) = parse_nflog(typ, data) else {
                return;
            };
            if let Some(seq) = m.seq {
                let gap = seq.wrapping_sub(want);
                if gap > 0 && gap < 1 << 31 {
                    l.drop_count("nflog", gap as u64);
                }
                want = seq.wrapping_add(1);
            }
            let mut pkt = packet_fields(m.payload);
            pkt.in_ = names.get(m.in_);
            pkt.out = names.get(m.out);
            if let Some(ct) = m.ctinfo {
                pkt.ct = ct_state(ct);
            }
            let e = l.with_config(|c| firewall_entry(c, &m.prefix, pkt, now, WARNING));
            l.offer(e);
        });
    }
}

pub type Opener = Box<dyn Fn(u16) -> Result<RawFd, String> + Send + Sync>;

/// Keeps the firewall's group bound, rebinding when the config moves it. A failure is retried every
/// few seconds, and said.
pub struct NflogRunner {
    l: Mutex<Option<Arc<Logd>>>,
    open: Opener,
    st: Mutex<(i64, i64, Option<Arc<AtomicBool>>)>, // bound, wanted, the reader's cancel
}

impl NflogRunner {
    pub fn new(open: Opener) -> Arc<NflogRunner> {
        Arc::new(NflogRunner {
            l: Mutex::new(None),
            open,
            st: Mutex::new((-2, -1, None)),
        })
    }

    pub fn start(self: &Arc<Self>, l: Arc<Logd>) {
        *self.l.lock().unwrap() = Some(l);
        let want = self.st.lock().unwrap().1;
        self.set(want);
    }

    pub fn set(self: &Arc<Self>, group: i64) {
        let mut st = self.st.lock().unwrap();
        st.1 = group;
        let Some(l) = self.l.lock().unwrap().clone() else {
            return;
        };
        if group == st.0 {
            return;
        }
        if let Some(c) = st.2.take() {
            c.store(true, SeqCst);
        }
        st.0 = group;
        if group < 0 {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        st.2 = Some(cancel.clone());
        let me = self.clone();
        std::thread::Builder::new()
            .name("nflog".into())
            .spawn(move || {
                while !cancel.load(SeqCst) && !l.stop.load(SeqCst) {
                    match (me.open)(group as u16) {
                        Err(e) => {
                            crate::say_slowly(
                                "WARN",
                                "binding the firewall's log group",
                                &[("group", &group.to_string()), ("error", &e)],
                            );
                            sleep_unless(&cancel, Duration::from_secs(3));
                        }
                        Ok(fd) => {
                            set_nonblock(fd, true);
                            serve_nflog(&l, fd, &cancel);
                            unsafe { libc_close(fd) };
                            sleep_unless(&cancel, Duration::from_secs(1));
                        }
                    }
                }
            })
            .expect("an nflog thread");
    }
}

fn sleep_unless(c: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while !c.load(SeqCst) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
}

extern "C" {
    #[link_name = "close"]
    fn libc_close(fd: c_int) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logd::Options;
    use std::sync::atomic::AtomicU64;

    /// T-LOGD-3: a flood on a real syslog socket doesn't hold up its writers while the pipeline
    /// behind it is stalled (nothing runs it), and every datagram is either kept or counted. The
    /// control is a reader that waits for the pipeline, which does hold them up, so the check can tell.
    #[test]
    fn a_flood_on_dev_log_doesnt_hold_up_writers() {
        for block in [false, true] {
            let d = crate::testutil::tempdir("devlog");
            let mut o = Options::new(&d.join("s"), &d.join("l"));
            o.intake_size = 1000;
            let l = Logd::new(o).unwrap();
            let path = d.join("log");
            let s = listen_dev_log(path.to_str().unwrap(), 0).unwrap();
            let lr = l.clone();
            std::thread::spawn(move || serve_dev_log(lr, s, block));
            const WRITERS: u64 = 8;
            const EACH: u64 = 20000;
            let sent = Arc::new(AtomicU64::new(0));
            let worst = Arc::new(AtomicU64::new(0));
            let hs: Vec<_> = (0..WRITERS)
                .map(|w| {
                    let (path, sent, worst) = (path.clone(), sent.clone(), worst.clone());
                    std::thread::spawn(move || {
                        let c = UnixDatagram::unbound().unwrap();
                        c.connect(&path).unwrap();
                        c.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                        for i in 0..EACH {
                            let t0 = Instant::now();
                            if c.send(
                                format!("<14>Nov  6 12:00:00 flood[{w}]: line {i}").as_bytes(),
                            )
                            .is_err()
                            {
                                return; // the control's writers time out here
                            }
                            sent.fetch_add(1, SeqCst);
                            worst.fetch_max(t0.elapsed().as_nanos() as u64, SeqCst);
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            let n = sent.load(SeqCst);
            if block {
                assert!(
                    n < WRITERS * EACH,
                    "the control's writers were never held up, so this can't tell"
                );
                l.stop.store(true, SeqCst);
                continue;
            }
            assert_eq!(n, WRITERS * EACH);
            assert!(
                worst.load(SeqCst) < 500_000_000,
                "a send took {} ns",
                worst.load(SeqCst)
            );
            let t = Instant::now();
            while l.received("syslog") < WRITERS * EACH && t.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(l.received("syslog"), WRITERS * EACH);
            assert_eq!(
                l.dropped("syslog"),
                WRITERS * EACH - 1000,
                "with 1000 in the intake, the rest are dropped and counted"
            );
            l.stop.store(true, SeqCst);
        }
    }

    fn send_all(path: &std::path::Path, size: usize, count: usize) {
        let c = UnixDatagram::unbound().unwrap();
        c.connect(path).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut d = b"<14>Nov  6 12:00:00 big[1]: ".to_vec();
        d.resize(size, b'x');
        for _ in 0..count {
            c.send(&d).unwrap();
        }
    }

    fn wait_for(what: &str, f: impl Fn() -> bool) {
        let t = Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(10), "waited for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// While the parser is stalled (a config change holds the lock it needs), the datagrams
    /// held for it are bounded by bytes, not only by count. The control is a datagram size and count
    /// the bound lets through whole.
    #[test]
    fn a_stalled_parser_holds_bytes_to_the_bound() {
        const SIZE: usize = 60 << 10;
        const LIMIT: usize = 1 << 20;
        // the policy: a datagram is kept while the bytes held plus its own fit in the limit
        let kept = LIMIT / SIZE;
        for count in [kept, kept + 23] {
            let d = crate::testutil::tempdir("devlogbytes");
            let mut o = Options::new(&d.join("s"), &d.join("l"));
            o.devlog_bytes = LIMIT;
            let l = Logd::new(o).unwrap();
            let path = d.join("log");
            let s = listen_dev_log(path.to_str().unwrap(), 0).unwrap();
            let held = l.hold_config();
            let lr = l.clone();
            std::thread::spawn(move || serve_dev_log(lr, s, false));
            send_all(&path, SIZE, count);
            let lost = (count - kept) as u64;
            wait_for("every datagram to be read", || l.dropped("syslog") >= lost);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(
                l.dropped("syslog"),
                lost,
                "{count} datagrams of {SIZE} against a {LIMIT} bound"
            );
            drop(held);
            wait_for("the held datagrams to be parsed", || {
                l.received("syslog") == count as u64
            });
            l.stop.store(true, SeqCst);
        }
    }

    /// A datagram longer than the buffer is counted and its entry marked; one that fits
    /// is neither.
    #[test]
    fn a_datagram_longer_than_the_buffer_is_counted_and_marked() {
        let d = crate::testutil::tempdir("devlogcut");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let path = d.join("log");
        let s = listen_dev_log(path.to_str().unwrap(), 0).unwrap();
        let lr = l.clone();
        std::thread::spawn(move || serve_dev_log_sized(lr, s, false, 4096));
        let lp = l.clone();
        let run = std::thread::spawn(move || lp.run());
        send_all(&path, 1000, 1);
        wait_for("the short one", || l.received("syslog") == 1);
        assert_eq!(l.truncated_count(), 0, "a datagram that fits isn't cut");
        send_all(&path, 10_000, 1);
        wait_for("the long one", || l.received("syslog") == 2);
        assert_eq!(l.truncated_count(), 1);
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        assert!(st.contains(r#""syslog-truncated":1"#), "{st}");
        wait_for("both to reach memory", || {
            l.read(&Default::default()).map(|v| v.len()).unwrap_or(0) == 2
        });
        let es = l.read(&Default::default()).unwrap();
        let marked: Vec<bool> = es.iter().map(|e| e.message.ends_with(CUT_MARK)).collect();
        assert_eq!(es.len(), 2);
        assert_eq!(
            marked.iter().filter(|m| **m).count(),
            1,
            "only the long one is marked: {marked:?}"
        );
        assert!(es.iter().all(|e| e.message.len() <= 4096 + CUT_MARK.len()));
        l.stop.store(true, SeqCst);
        run.join().unwrap();
    }

    /// Not a check: how fast the reader empties the socket, for the writers' sake.
    /// cargo test --release -- --ignored bench_dev_log_reader --nocapture
    #[test]
    #[ignore]
    fn bench_dev_log_reader() {
        const WRITERS: u64 = 4;
        const EACH: u64 = 150_000;
        for round in 0..3 {
            let d = crate::testutil::tempdir("devlogbench");
            let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
            let path = d.join("log");
            let s = listen_dev_log(path.to_str().unwrap(), 0).unwrap();
            let lr = l.clone();
            std::thread::spawn(move || serve_dev_log(lr, s, false));
            let t0 = Instant::now();
            let hs: Vec<_> = (0..WRITERS)
                .map(|_| {
                    let path = path.clone();
                    std::thread::spawn(move || {
                        let c = UnixDatagram::unbound().unwrap();
                        c.connect(&path).unwrap();
                        for i in 0..EACH {
                            let m = format!("<14>Nov  6 12:00:00 bench[1]: line {i}");
                            while c.send(m.as_bytes()).is_err() {
                                std::thread::yield_now();
                            }
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            while l.received("syslog") < WRITERS * EACH {
                std::thread::sleep(Duration::from_millis(1));
            }
            let dt = t0.elapsed().as_secs_f64();
            println!(
                "round {round}: {} datagrams in {dt:.3} s = {:.0}/s",
                WRITERS * EACH,
                (WRITERS * EACH) as f64 / dt
            );
            l.stop.store(true, SeqCst);
        }
    }

    /// L-15: a kernel record that will not parse is counted as lost, not skipped silent. The control: a
    /// record that parses is received and not lost.
    #[test]
    fn a_kernel_record_that_will_not_parse_is_counted() {
        let d = crate::testutil::tempdir("kmsgbad");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let (r, w) = UnixDatagram::pair().unwrap();
        let fd = r.as_raw_fd();
        let (lk, wanted) = (l.clone(), Arc::new(AtomicBool::new(true)));
        let reader = std::thread::spawn(move || serve_kmsg_every(lk, fd, wanted, Duration::from_secs(1)));
        w.send(b"6,1,1000,-;a good line
").unwrap();
        wait_for("the good one taken", || l.accepted() == 1);
        assert_eq!((l.received("kernel"), l.dropped("kernel")), (1, 0));
        w.send(b"this has no head at all").unwrap();
        w.send(b"x,y;also not a record").unwrap();
        wait_for("both counted", || l.dropped("kernel") == 2);
        assert_eq!(l.received("kernel"), 3);
        l.stop.store(true, SeqCst);
        reader.join().unwrap();
    }

    /// /dev/kmsg's saved position stays behind what the pipeline hasn't written, and catches
    /// up once it has, on the clock, and at a clean stop. A datagram socket stands in for /dev/kmsg: one record a read.
    #[test]
    fn kmsg_position_saved_is_only_what_has_been_written() {
        let d = crate::testutil::tempdir("kmsgpos");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let (r, w) = UnixDatagram::pair().unwrap();
        let fd = r.as_raw_fd();
        let (lk, wanted) = (l.clone(), Arc::new(AtomicBool::new(true)));
        let reader = std::thread::spawn(move || {
            serve_kmsg_every(lk, fd, wanted, Duration::ZERO);
        });
        let rec = |n: u64| {
            format!(
                "6,{n},{},-;kernel line {n}
",
                n * 1000
            )
            .into_bytes()
        };
        let saved = || std::fs::read_to_string(d.join("s").join("kmsg.json")).unwrap_or_default();
        for n in 1..=5 {
            w.send(&rec(n)).unwrap();
        }
        wait_for("5 taken", || l.accepted() == 5);
        // the next record is where a save would be made, if the pipeline had written anything
        w.send(&rec(6)).unwrap();
        wait_for("6 taken", || l.accepted() == 6);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            saved(),
            "",
            "nothing is written yet, so no position is saved"
        );
        // the pipeline runs and flushes, and the save follows on the clock with no later record
        // (it waited for one, so a quiet kernel's last burst stayed unsaved)
        let lp = l.clone();
        let run = std::thread::spawn(move || lp.run());
        wait_for("the pipeline to write 6", || l.written() >= 6);
        wait_for("a save with no later record", || saved().contains("\"seq\":6"));
        w.send(&rec(7)).unwrap();
        wait_for("7 taken", || l.accepted() == 7);
        // a clean stop saves where reading got to
        l.stop.store(true, SeqCst);
        run.join().unwrap();
        reader.join().unwrap();
        assert!(saved().contains("\"seq\":7"), "{}", saved());
    }

    /// Starts a kernel reader on a datagram stand-in with kmsg.json as given (None: no file), sends
    /// the records, waits for them to be taken and the pipeline to write them, stops it cleanly and
    /// returns the logd and the file's text afterwards.
    fn kmsg_run(file: Option<String>, seqs: &[u64], offered: u64, every: Duration) -> (Arc<Logd>, String) {
        let d = crate::testutil::tempdir("kmsggap");
        std::fs::create_dir_all(d.join("s")).unwrap();
        if let Some(f) = file {
            std::fs::write(d.join("s").join("kmsg.json"), f).unwrap();
        }
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let (r, w) = UnixDatagram::pair().unwrap();
        let fd = r.as_raw_fd();
        let (lk, wanted) = (l.clone(), Arc::new(AtomicBool::new(true)));
        let lp = l.clone();
        let run = std::thread::spawn(move || lp.run());
        let reader = std::thread::spawn(move || serve_kmsg_every(lk, fd, wanted, every));
        for n in seqs {
            w.send(format!("6,{n},{},-;kernel line {n}\n", n * 1000).as_bytes()).unwrap();
        }
        wait_for("the records taken", || l.received("kernel") == offered);
        wait_for("written", || l.written() >= offered);
        // the ones before the saved position are read and skipped, which nothing counts: let them be
        std::thread::sleep(Duration::from_millis(200));
        l.stop.store(true, SeqCst);
        run.join().unwrap();
        reader.join().unwrap();
        let text = std::fs::read_to_string(d.join("s").join("kmsg.json")).unwrap_or_default();
        (l, text)
    }

    /// (a): the records between the saved position and the first one the ring still holds are
    /// counted as lost, in the same boot. Saved at 10 and the oldest left 15: 11 to 14, four. The
    /// controls: the oldest left is the next one (11), or older than the saved position (8 to 11:
    /// the ring still held them), which counts nothing; and another boot's file counts nothing, as
    /// its number means nothing here.
    #[test]
    fn records_lost_while_no_reader_ran_are_counted() {
        let here = format!("{{\"boot\":\"{}\",\"seq\":10}}", boot_id());
        let (l, _) = kmsg_run(Some(here.clone()), &[15, 16], 2, Duration::from_secs(60));
        assert_eq!(l.dropped("kernel"), 4, "11 to 14 are gone");
        let (l, _) = kmsg_run(Some(here.clone()), &[11, 12], 2, Duration::from_secs(60));
        assert_eq!(l.dropped("kernel"), 0, "control: the next one is the first");
        let (l, _) = kmsg_run(Some(here), &[8, 9, 10, 11], 1, Duration::from_secs(60));
        assert_eq!(l.dropped("kernel"), 0, "control: the first record is older than the saved position, so nothing is counted");
        let other = "{\"boot\":\"another-boot\",\"seq\":10}".to_string();
        let (l, _) = kmsg_run(Some(other), &[15, 16], 2, Duration::from_secs(60));
        assert_eq!(l.dropped("kernel"), 0, "control: the file is another boot's");
        let (l, _) = kmsg_run(None, &[15, 16], 2, Duration::from_secs(60));
        assert_eq!(l.dropped("kernel"), 0, "control: no file");
    }

    /// (b): the file left by another boot holds a large number. A clean stop early in this boot
    /// (no clocked save yet) must still write this boot's position, whatever the old number was. The
    /// control: the same stop with this boot's file already at a larger number than the records saves
    /// nothing new, as it should.
    #[test]
    fn a_clean_stop_early_in_a_new_boot_saves_the_position() {
        let other = "{\"boot\":\"another-boot\",\"seq\":50000}".to_string();
        let (_, text) = kmsg_run(Some(other), &[1, 2, 3], 3, Duration::from_secs(60));
        assert!(text.contains(&boot_id()) && text.contains("\"seq\":3"), "the file now: {text}");
        let (_, text) = kmsg_run(None, &[1, 2, 3], 3, Duration::from_secs(60));
        assert!(text.contains(&boot_id()) && text.contains("\"seq\":3"), "no file before: {text}");
        let here = format!("{{\"boot\":\"{}\",\"seq\":50000}}", boot_id());
        let (_, text) = kmsg_run(Some(here.clone()), &[1, 2, 3], 0, Duration::from_secs(60));
        assert_eq!(text, here, "control: this boot's own larger number is kept");
    }

    /// A worker started again reads the kernel's records its dead predecessor took and the
    /// saved position doesn't cover. The descriptor is shared and keeps its place, so here it is read
    /// past a marker first, as the dead worker would have, with the position saved just before the
    /// marker: the reader must offer it. The control: saved at the marker, it is not offered, and a
    /// marker written after the start is, so the reader is known to be reading. Needs /dev/kmsg, so
    /// root: the lab runs these as root; elsewhere it says so and does nothing.
    #[test]
    fn a_new_worker_reads_again_what_the_dead_one_took() {
        use std::io::Write;
        use std::os::unix::io::IntoRawFd;
        let open_r = || {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags_nonblock()
                .open("/dev/kmsg")
        };
        let Ok(probe) = open_r() else {
            eprintln!("a_new_worker_reads_again_what_the_dead_one_took: /dev/kmsg can't be read here");
            return;
        };
        drop(probe);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for saved_at_marker in [false, true] {
            let mark = format!("p5-rust-kmsg-rewind-{}-{stamp}-{saved_at_marker}", std::process::id());
            let r = open_r().unwrap();
            let fd = r.into_raw_fd();
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/kmsg")
                .unwrap()
                .write_all(format!("<6>{mark}
").as_bytes())
                .unwrap();
            // read to the end, as the dead worker did: the marker is behind the descriptor's place
            let mut seq = None;
            let mut buf = vec![0u8; 16 << 10];
            loop {
                let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                if n < 0 {
                    if errno() == EPIPE {
                        continue;
                    }
                    break;
                }
                if let Some(k) = parse_kmsg(&buf[..n as usize]) {
                    if k.message == mark {
                        seq = Some(k.seq);
                    }
                }
            }
            let seq = seq.expect("the marker was read");
            let d = crate::testutil::tempdir("kmsgrewind");
            std::fs::create_dir_all(d.join("s")).unwrap();
            let at = if saved_at_marker { seq } else { seq - 1 };
            std::fs::write(
                d.join("s").join("kmsg.json"),
                format!("{{\"boot\":\"{}\",\"seq\":{at}}}", boot_id()),
            )
            .unwrap();
            let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
            let lp = l.clone();
            let run = std::thread::spawn(move || lp.run());
            let (lk, wanted) = (l.clone(), Arc::new(AtomicBool::new(true)));
            let reader = std::thread::spawn(move || serve_kmsg_every(lk, fd, wanted, Duration::from_millis(200)));
            let found = |m: &str| {
                l.read(&crate::filter::Filter {
                    text: m.to_string(),
                    ..Default::default()
                })
                .map(|v| v.iter().filter(|e| e.message == m).count())
                .unwrap_or(0)
            };
            let after = format!("{mark}-after");
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/kmsg")
                .unwrap()
                .write_all(format!("<6>{after}
").as_bytes())
                .unwrap();
            wait_for("the marker written after the start", || found(&after) == 1);
            std::thread::sleep(Duration::from_millis(300));
            let got = found(&mark);
            l.stop.store(true, SeqCst);
            run.join().unwrap();
            reader.join().unwrap();
            unsafe { libc_close(fd) };
            if saved_at_marker {
                assert_eq!(got, 0, "control: saved at the marker, it is not offered again");
            } else {
                assert_eq!(got, 1, "the marker the dead worker took and nobody saved is offered once");
            }
        }
    }

    extern "C" {
        #[link_name = "close"]
        fn libc_close(fd: c_int) -> c_int;
    }

    trait NonBlock {
        fn custom_flags_nonblock(&mut self) -> &mut Self;
    }

    impl NonBlock for std::fs::OpenOptions {
        fn custom_flags_nonblock(&mut self) -> &mut Self {
            std::os::unix::fs::OpenOptionsExt::custom_flags(self, 0o4000)
        }
    }
}
