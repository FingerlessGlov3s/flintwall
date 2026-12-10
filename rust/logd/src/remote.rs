//! A remote action: deliver only queues, and a sender thread of its own does the network, so a dead
//! collector holds up nothing but itself. Delivery over TCP and TLS is at least once: a record is
//! acknowledged once the far end's TCP has acknowledged its last byte, read from the socket's send
//! queue, and what's sent and not acknowledged when a connection breaks is sent again.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::config::Action;
use crate::entry::Entry;
use crate::format::{drop_notice, frame, Formatter, Record};
use crate::net::{connect_tcp, interface_addrs, outq, poll_fds, EventFd, PollFd, POLLIN};
use crate::queue::{weigh, MemQueue, Queue};
use crate::seq::SeqKeeper;
use crate::spool::Spool;
use crate::status::V;
use crate::time::Time;

pub fn spool_dir(log_dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    log_dir.join("spool").join(name)
}

/// For a test: what the sender saw of the queue's lock while it formatted a batch (1 free, 2 held).
#[cfg(test)]
static FORMATTING: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// A test resolver in place of the system one.
type Resolver = fn(&str) -> Result<Vec<IpAddr>, String>;


struct Shared {
    cfg: Action,
    fmt: Formatter,
    src: String,
    q: Mutex<Queue>,
    /// Entries on their way to a spool (L-16): the pipeline's thread puts them here and a thread of
    /// the spool's own writes them, so the pipeline never waits for the spool's files.
    stage: Stage,
    efd: EventFd,
    sleeping: AtomicBool,
    cv: Condvar,
    cvm: Mutex<()>,
    stop: AtomicBool,
    sent: AtomicU64,
    queue_full: AtomicU64,
    send_errors: AtomicU64,
    /// Connection attempts that failed (a dial, a lookup, a handshake), counted apart from write errors.
    connect_errors: AtomicU64,
    /// When the connection was last lost, or the action started: the monotonic clock, so a stepped
    /// wall clock cannot make a collector look away for longer (or shorter) than it was.
    unconnected_since: Mutex<Instant>,
    /// Connection attempts, a test's to count (not in the status).
    dials: AtomicU64,
    tls: Mutex<Option<(Arc<rustls::ClientConfig>, rustls::pki_types::ServerName<'static>)>>,
    truncated: AtomicU64,
    connected: AtomicBool,
    last_sent: AtomicI64,
    info: Mutex<(String, String)>, // last error with its time, remote address
    /// For tests: a resolver in place of the system's.
    resolve: Option<Resolver>,
}

/// What an action has counted, carried to its remake under the same name for the same collector, so
/// a change of its queue or of the host name does not make the counts of lines vanish (the lines
/// are still accounted for in the spool, their counts must be too).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Carried {
    pub sent: u64,
    pub queue_full: u64,
    pub send_errors: u64,
    pub truncated: u64,
    pub connect_errors: u64,
}

/// What an action's queue held when it was closed, for its remake under the same name: a
/// memory queue's records go to the new queue, as a spool's stay in its files for the spool reopened;
/// what a spool held when the remake has no spool is counted lost. And how long it had been away
/// from its collector, for the collector alarm.
#[derive(Debug, Default)]
pub struct HandOver {
    pub records: Vec<Record>,
    /// Drops after the last record, still to be said
    pub gap: u64,
    /// What a spool held: its lines stay on disk only if the remake has a spool too
    pub spooled: u64,
    pub unconnected_since: Option<Instant>,
}

pub struct Remote {
    sh: Arc<Shared>,
    seqs: Arc<SeqKeeper>,
    seq: Mutex<u64>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// The most records waiting for a spool's writer. Past it the oldest go, counted, and the gap is said
/// in the next record as a full memory queue says it.
const STAGE_MAX: usize = 16384;
/// And the most they may weigh, by the memory queue's own measure: a line from /dev/log can be about
/// 200 KiB, and a count alone would let a flood stage gigabytes while the spool's writer is slow
/// 1 KiB a record, which is what W-LOG-7 counts a staged record at, so its estimate is a
/// bound here.
pub const STAGE_MAX_BYTES: usize = STAGE_MAX * 1024;
/// Records the writer puts in the spool under one hold of the queue's lock.
const STAGE_SLICE: usize = 256;

/// A flush asked for: whether it is durable, and where the answer goes.
type FlushAsk = (bool, std::sync::mpsc::Sender<std::io::Result<()>>);

struct StageInner {
    on: bool,
    stop: bool,
    items: std::collections::VecDeque<Record>,
    /// What `items` weigh
    bytes: usize,
    gap: u64,
    /// Flushes asked for, answered once what is staged before them is in the spool
    flushes: Vec<FlushAsk>,
    /// The highest sequence number staged
    seq: u64,
}

struct Stage {
    m: Mutex<StageInner>,
    cv: Condvar,
}

impl Stage {
    fn new() -> Stage {
        Stage {
            m: Mutex::new(StageInner {
                on: false,
                stop: false,
                items: Default::default(),
                bytes: 0,
                gap: 0,
                flushes: Vec::new(),
                seq: 0,
            }),
            cv: Condvar::new(),
        }
    }
}

impl Remote {
    pub fn new(
        a: &Action,
        fmt: Formatter,
        log_dir: &std::path::Path,
        src: &str,
        seqs: Arc<SeqKeeper>,
    ) -> Result<Remote, String> {
        let start = seqs.start(&a.name);
        let q = if a.queue_to_disk {
            Queue::Spool(Box::new(
                Spool::open(&spool_dir(log_dir, &a.name), a.queue_disk_max, start)
                    .map_err(|e| e.to_string())?,
            ))
        } else {
            Queue::Mem(MemQueue::new(a.queue_size as usize, start))
        };
        let seq = q.last_seq().max(start);
        let sh = Arc::new(Shared {
            cfg: a.clone(),
            fmt,
            src: src.to_owned(),
            q: Mutex::new(q),
            stage: Stage::new(),
            efd: EventFd::new().map_err(|e| e.to_string())?,
            sleeping: AtomicBool::new(false),
            cv: Condvar::new(),
            cvm: Mutex::new(()),
            stop: AtomicBool::new(false),
            sent: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            dials: AtomicU64::new(0),
            tls: Mutex::new(None),
            truncated: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            connect_errors: AtomicU64::new(0),
            unconnected_since: Mutex::new(Instant::now()),
            last_sent: AtomicI64::new(0),
            info: Mutex::new((String::new(), String::new())),
            resolve: None,
        });
        Ok(Remote {
            sh,
            seqs,
            seq: Mutex::new(seq),
            thread: Mutex::new(None),
            writer: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub fn with_resolver(mut self, f: fn(&str) -> Result<Vec<IpAddr>, String>) -> Remote {
        Arc::get_mut(&mut self.sh).unwrap().resolve = Some(f);
        self
    }

    pub fn start(&self) {
        let sh = self.sh.clone();
        let t = std::thread::Builder::new()
            .name(format!("remote-{}", sh.cfg.name))
            .spawn(move || sh.run())
            .expect("a sender thread");
        *self.thread.lock().unwrap() = Some(t);
        if self.sh.cfg.queue_to_disk {
            self.sh.stage.m.lock().unwrap().on = true;
            let sh = self.sh.clone();
            let w = std::thread::Builder::new()
                .name(format!("spool-{}", sh.cfg.name))
                .spawn(move || sh.write_staged())
                .expect("a spool writer thread");
            *self.writer.lock().unwrap() = Some(w);
        }
    }

    /// The counts so far; read after `close` they are final.
    pub fn counts(&self) -> Carried {
        let sh = &self.sh;
        let q = sh.q.lock().unwrap().take_lost();
        sh.queue_full.fetch_add(q, SeqCst);
        Carried {
            sent: sh.sent.load(SeqCst),
            queue_full: sh.queue_full.load(SeqCst),
            send_errors: sh.send_errors.load(SeqCst),
            truncated: sh.truncated.load(SeqCst),
            connect_errors: sh.connect_errors.load(SeqCst),
        }
    }

    /// What the queue holds, taken for the remake of this action. Read after `close`.
    pub fn hand_over(&self) -> HandOver {
        let sh = &self.sh;
        let mut q = sh.q.lock().unwrap();
        let spooled = if matches!(&*q, Queue::Spool(_)) {
            q.depth().0 as u64
        } else {
            0
        };
        let (records, gap) = q.take_all();
        drop(q);
        HandOver {
            records,
            gap,
            spooled,
            unconnected_since: if sh.connected.load(SeqCst) {
                None
            } else {
                Some(*sh.unconnected_since.lock().unwrap())
            },
        }
    }

    /// Takes what the action this one replaces held, before anything is delivered to it:
    /// a memory queue's records go first, in their order, and what this queue can't hold is counted
    /// dropped; a spool's lines are lost, and counted, unless this one has a spool, which is the same
    /// files reopened. For the same collector, the time away from it goes on.
    pub fn take_over(&self, h: HandOver, same_collector: bool) {
        let sh = &self.sh;
        let mut dropped = 0;
        {
            let mut q = sh.q.lock().unwrap();
            let has_spool = matches!(&*q, Queue::Spool(_));
            for r in h.records {
                dropped += q.push(r);
            }
            q.add_gap(h.gap);
            if !has_spool {
                dropped += h.spooled;
            }
        }
        if dropped > 0 {
            sh.queue_full.fetch_add(dropped, SeqCst);
        }
        if same_collector {
            if let Some(t) = h.unconnected_since {
                if !sh.connected.load(SeqCst) {
                    let mut u = sh.unconnected_since.lock().unwrap();
                    if t < *u {
                        *u = t;
                    }
                }
            }
        }
        sh.wake();
    }

    /// Adds the counts of the action this one replaces.
    pub fn carry(&self, c: &Carried) {
        let sh = &self.sh;
        sh.sent.fetch_add(c.sent, SeqCst);
        sh.queue_full.fetch_add(c.queue_full, SeqCst);
        sh.send_errors.fetch_add(c.send_errors, SeqCst);
        sh.truncated.fetch_add(c.truncated, SeqCst);
        sh.connect_errors.fetch_add(c.connect_errors, SeqCst);
    }

    pub fn seq(&self) -> u64 {
        *self.seq.lock().unwrap()
    }

    pub fn deliver(&self, e: &Entry, fac: i64) {
        let seq = {
            let mut s = self.seq.lock().unwrap();
            *s += 1;
            *s
        };
        self.seqs.used(&self.sh.cfg.name, seq);
        let mut rec = Record {
            seq,
            gap: 0,
            fac,
            e: e.clone(),
        };
        {
            let mut st = self.sh.stage.m.lock().unwrap();
            // Not once the writer is told to stop: what it would stage it may never write
            if st.on && !st.stop {
                let mut dropped = 0;
                let w = weigh(&rec);
                while !st.items.is_empty()
                    && (st.items.len() >= STAGE_MAX || st.bytes + w > STAGE_MAX_BYTES)
                {
                    let first = st.items.pop_front().unwrap();
                    st.bytes -= weigh(&first);
                    let g = first.gap + 1;
                    match st.items.front_mut() {
                        Some(f) => f.gap += g,
                        None => st.gap += g,
                    }
                    dropped += 1;
                }
                rec.gap += st.gap;
                st.gap = 0;
                st.seq = st.seq.max(seq);
                st.bytes += w;
                st.items.push_back(rec);
                drop(st);
                self.sh.stage.cv.notify_one();
                if dropped > 0 {
                    self.sh.queue_full.fetch_add(dropped, SeqCst);
                }
                return;
            }
        }
        let n = self.sh.q.lock().unwrap().push(rec);
        if n > 0 {
            self.sh.queue_full.fetch_add(n, SeqCst);
        }
        self.sh.wake();
    }

    pub fn flush(&self, durable: bool) -> std::io::Result<()> {
        {
            let mut st = self.sh.stage.m.lock().unwrap();
            if st.on && !st.stop {
                let (tx, rx) = std::sync::mpsc::channel();
                st.flushes.push((durable, tx));
                drop(st);
                self.sh.stage.cv.notify_one();
                // The writer answers when what was staged before is in the spool and flushed
                return rx.recv().unwrap_or_else(|_| {
                    Err(std::io::Error::other("the spool's writer has stopped"))
                });
            }
        }
        self.sh.q.lock().unwrap().flush(durable)
    }

    /// Stops the sender, giving what's in flight a moment to be acknowledged so it isn't sent again
    /// after a restart, and keeps the queue.
    pub fn close(&self) {
        self.sh.stop.store(true, SeqCst);
        self.sh.wake();
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
        // The writer puts what it has in the spool before it goes
        {
            self.sh.stage.m.lock().unwrap().stop = true;
            self.sh.stage.cv.notify_all();
        }
        if let Some(t) = self.writer.lock().unwrap().take() {
            let _ = t.join();
        }
        self.sh.q.lock().unwrap().close();
    }

    pub fn status(&self) -> BTreeMap<String, V> {
        let sh = &self.sh;
        let (n, on_disk, oldest, last) = {
            let mut q = sh.q.lock().unwrap();
            let (n, d, o) = q.depth();
            // What the spool lost writing since the last push is counted now, not at the next one
            sh.queue_full.fetch_add(q.take_lost(), SeqCst);
            (n, d, o, q.last_seq())
        };
        let (staged, staged_seq) = {
            let st = sh.stage.m.lock().unwrap();
            (st.items.len(), st.seq)
        };
        let (n, last) = (n + staged, last.max(staged_seq));
        let mut m = BTreeMap::new();
        m.insert("messages-sent".into(), V::U(sh.sent.load(SeqCst)));
        m.insert(
            "dropped-queue-full".into(),
            V::U(sh.queue_full.load(SeqCst)),
        );
        m.insert("send-errors".into(), V::U(sh.send_errors.load(SeqCst)));
        m.insert("truncated".into(), V::U(sh.truncated.load(SeqCst)));
        m.insert("queued".into(), V::U(n as u64));
        m.insert("queue-depth".into(), V::U(n as u64));
        m.insert("queued-on-disk".into(), V::I(on_disk));
        let up = sh.connected.load(SeqCst);
        m.insert("connected".into(), V::B(up));
        m.insert("connect-errors".into(), V::U(sh.connect_errors.load(SeqCst)));
        // How long a tcp or tls action has been away from its collector with lines waiting: what the
        // core's alarm for a collector that cannot be reached reads. A udp action cannot know.
        if sh.cfg.protocol != "udp" && !up && n > 0 {
            let secs = sh.unconnected_since.lock().unwrap().elapsed().as_secs();
            m.insert("unconnected-seconds".into(), V::U(secs));
        }
        m.insert("sequence".into(), V::U(last));
        if let Some(o) = oldest {
            m.insert("oldest-queued".into(), V::S(o.to_utc().rfc3339nano()));
        }
        let ls = sh.last_sent.load(SeqCst);
        if ls != 0 {
            m.insert(
                "last-sent".into(),
                V::S(Time::from_unix_nanos(ls).rfc3339nano()),
            );
        }
        let info = sh.info.lock().unwrap();
        if !info.0.is_empty() {
            m.insert("last-error".into(), V::S(info.0.clone()));
        }
        if !info.1.is_empty() {
            m.insert("remote-address".into(), V::S(info.1.clone()));
        }
        m
    }
}

fn now_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Go's net.JoinHostPort form.
fn host_port(a: &SocketAddr) -> String {
    a.to_string()
}

impl Shared {
    fn wake(&self) {
        if self.sleeping.swap(false, SeqCst) {
            self.efd.notify();
        }
        let _g = self.cvm.lock().unwrap();
        self.cv.notify_all();
    }

    /// Waits up to d, or until woken, or until stopped.
    fn sleep(&self, d: Duration) {
        let g = self.cvm.lock().unwrap();
        if self.stop.load(SeqCst) {
            return;
        }
        let _ = self.cv.wait_timeout(g, d);
    }

    /// Waits d out, whatever is delivered meanwhile: only stop ends it early. sleep
    /// alone ends at any wake, and every entry delivered wakes, so a collector that was down was
    /// dialled once an entry.
    fn sleep_for(&self, d: Duration) {
        let end = Instant::now() + d;
        while !self.stop.load(SeqCst) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            self.sleep(left);
        }
    }

    /// The spool's writer: what the pipeline staged goes into the spool, a slice to a hold of the
    /// queue's lock, and a flush asked for is done after the records staged before it (L-16).
    fn write_staged(&self) {
        loop {
            let (batch, flushes, stop) = {
                let mut st = self.stage.m.lock().unwrap();
                while st.items.is_empty() && st.flushes.is_empty() && !st.stop {
                    st = self.stage.cv.wait(st).unwrap();
                }
                st.bytes = 0;
                (
                    std::mem::take(&mut st.items),
                    std::mem::take(&mut st.flushes),
                    st.stop,
                )
            };
            let mut batch = batch;
            while !batch.is_empty() {
                let n = batch.len().min(STAGE_SLICE);
                let mut dropped = 0;
                {
                    let mut q = self.q.lock().unwrap();
                    for r in batch.drain(..n) {
                        dropped += q.push(r);
                    }
                }
                if dropped > 0 {
                    self.queue_full.fetch_add(dropped, SeqCst);
                }
                self.wake();
            }
            for (durable, tx) in flushes {
                let r = self.q.lock().unwrap().flush(durable);
                let _ = tx.send(r);
            }
            if stop {
                // Nothing is left to write: staging is closed under the same lock, so an ask that
                // came in after the last look is answered, not left to wait for a writer that has
                // gone.
                let late = {
                    let mut st = self.stage.m.lock().unwrap();
                    if st.items.is_empty() {
                        st.on = false;
                        Some(std::mem::take(&mut st.flushes))
                    } else {
                        None
                    }
                };
                if let Some(late) = late {
                    for (_, tx) in late {
                        let _ = tx.send(Err(std::io::Error::other("the spool's writer has stopped")));
                    }
                    return;
                }
            }
        }
    }

    fn fail(&self, err: &str) {
        let mut s = Vec::new();
        Time::now().to_utc().append_rfc3339(&mut s, 0);
        self.info.lock().unwrap().0 = format!("{}: {err}", String::from_utf8_lossy(&s));
    }

    fn run(&self) {
        let mut backoff = Duration::from_secs(1);
        while !self.stop.load(SeqCst) {
            let r = if self.cfg.protocol == "udp" {
                self.run_udp()
            } else {
                self.run_stream()
            };
            if self.connected.swap(false, SeqCst) {
                *self.unconnected_since.lock().unwrap() = Instant::now();
            }
            self.q.lock().unwrap().rewind();
            if self.stop.load(SeqCst) {
                return;
            }
            if let Err(e) = &r {
                self.fail(e);
            }
            self.sleep_for(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
            if r.is_ok() {
                backoff = Duration::from_secs(1);
            }
        }
    }

    /// The collector's addresses now, both families: a name is looked up at each connect.
    fn resolve(&self) -> Result<Vec<IpAddr>, String> {
        if let Ok(a) = self.cfg.remote.parse::<IpAddr>() {
            return Ok(vec![unmap(a)]);
        }
        if let Some(f) = self.resolve {
            return f(&self.cfg.remote);
        }
        let addrs: Vec<IpAddr> = (self.cfg.remote.as_str(), 0u16)
            .to_socket_addrs()
            .map_err(|e| format!("lookup {}: {e}", self.cfg.remote))?
            .map(|a| unmap(a.ip()))
            .collect();
        let mut out = Vec::new();
        for a in addrs {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        if out.is_empty() {
            return Err(format!("{} has no address", self.cfg.remote));
        }
        Ok(out)
    }

    /// The source address for a connection to dst: the action's or the settings' src-address, an
    /// address or an interface's, of dst's family. None is the route's own.
    /// Whether the source address is an interface's, which can change (L-15): a literal one is the
    /// operator's and stays.
    fn src_is_interface(&self) -> bool {
        let src = if self.cfg.src_address.is_empty() {
            &self.src
        } else {
            &self.cfg.src_address
        };
        !src.is_empty() && src.parse::<IpAddr>().is_err()
    }

    fn local_addr(&self, dst: IpAddr) -> Result<Option<IpAddr>, String> {
        let src = if self.cfg.src_address.is_empty() {
            &self.src
        } else {
            &self.cfg.src_address
        };
        if src.is_empty() {
            return Ok(None);
        }
        if let Ok(a) = src.parse::<IpAddr>() {
            if unmap(a).is_ipv4() != dst.is_ipv4() {
                return Err(format!("src-address {a} is not the same family as {dst}"));
            }
            return Ok(Some(a));
        }
        let addrs = interface_addrs(src)
            .map_err(|e| format!("src-address {src}: {e}"))?
            .ok_or_else(|| format!("src-address {src}: route ip+net: no such network interface"))?;
        for a in addrs {
            let link_local = match a {
                IpAddr::V4(v) => v.octets()[0] == 169 && v.octets()[1] == 254,
                IpAddr::V6(v) => v.segments()[0] & 0xffc0 == 0xfe80,
            };
            if a.is_ipv4() == dst.is_ipv4() && !link_local {
                return Ok(Some(a));
            }
        }
        Err(format!(
            "src-address {src} has no address of the family of {dst}"
        ))
    }

    /// The TLS client's config and the name it checks, made once for the action: making it reads and
    /// parses the system's CA bundle, which each attempt did again. Only a success is kept.
    fn tls_config(&self) -> Result<(Arc<rustls::ClientConfig>, rustls::pki_types::ServerName<'static>), String> {
        let mut g = self.tls.lock().unwrap();
        if let Some(c) = &*g {
            return Ok(c.clone());
        }
        let c = crate::tls::client_config(&self.cfg)?;
        *g = Some(c.clone());
        Ok(c)
    }

    fn dial(&self) -> Result<(std::net::TcpStream, Option<rustls::ClientConnection>), String> {
        self.dials.fetch_add(1, SeqCst);
        let addrs = self.resolve()?;
        let mut errs: Vec<String> = Vec::new();
        for a in addrs {
            let local = match self.local_addr(a) {
                Ok(l) => l,
                Err(e) => {
                    errs.push(e);
                    continue;
                }
            };
            let target = SocketAddr::new(a, self.cfg.remote_port as u16);
            let mut s = match connect_tcp(target, local, Duration::from_secs(10), &|| {
                self.stop.load(SeqCst)
            }) {
                Ok(s) => s,
                Err(e) => {
                    errs.push(format!("dial tcp {target}: {e}"));
                    continue;
                }
            };
            let mut tls = None;
            if self.cfg.protocol == "tls" {
                let (cfg, name) = self.tls_config()?;
                let mut c = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
                // In slices, so a sender being stopped doesn't wait out a silent collector (N-11)
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                let end = Instant::now() + Duration::from_secs(15);
                let mut ok = Ok(());
                while c.is_handshaking() {
                    match c.complete_io(&mut s) {
                        Ok(_) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            if self.stop.load(SeqCst) {
                                ok = Err(std::io::Error::new(
                                    std::io::ErrorKind::Interrupted,
                                    "stopped",
                                ));
                                break;
                            }
                            if Instant::now() >= end {
                                ok = Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "tls handshake: i/o timeout",
                                ));
                                break;
                            }
                        }
                        Err(e) => {
                            ok = Err(e);
                            break;
                        }
                    }
                }
                if let Err(e) = ok {
                    errs.push(format!("{target}: {e}"));
                    continue;
                }
                tls = Some(c);
            }
            let _ = s.set_read_timeout(None);
            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
            self.info.lock().unwrap().1 = host_port(&target);
            return Ok((s, tls));
        }
        Err(errs.join("\n"))
    }

    /// Sends over TCP or TLS until the connection breaks.
    fn run_stream(&self) -> Result<(), String> {
        let (mut sock, mut tls) = self.dial().inspect_err(|_| {
            self.connect_errors.fetch_add(1, SeqCst);
        })?;
        self.connected.store(true, SeqCst);
        let fd = sock.as_raw_fd();
        let mut written: i64 = 0;
        let mut pending: VecDeque<(u64, i64)> = VecDeque::new();
        let mut out: Vec<u8> = Vec::with_capacity(64 << 10);
        let mut batch: Vec<u64> = Vec::new();
        let mut rbuf = vec![0u8; 16 << 10];
        let closed = || Err("the collector closed the connection".to_string());
        let poll_acks = |pending: &mut VecDeque<(u64, i64)>, written: i64| {
            if pending.is_empty() {
                return;
            }
            let acked = written - outq(fd).unwrap_or(0);
            let mut last = None;
            let mut k = 0;
            while let Some(&(seq, end)) = pending.front() {
                if end > acked {
                    break;
                }
                last = Some(seq);
                pending.pop_front();
                k += 1;
            }
            if let Some(seq) = last {
                self.q.lock().unwrap().ack(seq);
                self.sent.fetch_add(k, SeqCst);
                self.last_sent.store(now_nanos(), SeqCst);
            }
        };
        loop {
            poll_acks(&mut pending, written);
            if self.stop.load(SeqCst) {
                // What's in flight gets a moment, so it isn't sent again after a restart.
                for _ in 0..50 {
                    if pending.is_empty() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    poll_acks(&mut pending, written);
                }
                if let Some(c) = tls.as_mut() {
                    c.send_close_notify();
                    let _ = c.write_tls(&mut sock);
                }
                return Ok(());
            }
            // A collector sends nothing: its closing is how a dead one shows, before a write would.
            let mut p = [PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            }];
            if poll_fds(&mut p, 0).map_err(|e| e.to_string())? > 0 {
                match tls.as_mut() {
                    None => match sock.read(&mut rbuf) {
                        Ok(0) => return closed(),
                        Ok(_) => {}
                        Err(e) => return Err(e.to_string()),
                    },
                    Some(c) => {
                        match c.read_tls(&mut sock) {
                            Ok(0) => return closed(),
                            Ok(_) => {}
                            Err(e) => return Err(e.to_string()),
                        }
                        let st = c.process_new_packets().map_err(|e| e.to_string())?;
                        if st.peer_has_closed() {
                            return closed();
                        }
                        while let Ok(n) = c.reader().read(&mut rbuf) {
                            if n == 0 {
                                return closed();
                            }
                        }
                        if c.wants_write() {
                            while c.wants_write() {
                                written +=
                                    c.write_tls(&mut sock).map_err(|e| e.to_string())? as i64;
                            }
                        }
                    }
                }
            }
            out.clear();
            batch.clear();
            // The records are taken under the queue's lock and put in their wire form after it is
            // let go: formatting a batch took the lock for about a millisecond, and the pipeline's
            // push waited for it, so a second remote action halved what the pipeline could hand on
            // (LOGD-PIPE-1). A batch is the records that weigh about 64 KiB, as it was by their form.
            let (recs, seen) = {
                let mut q = self.q.lock().unwrap();
                let mut recs = Vec::new();
                let mut weight = 0usize;
                while weight < 48 << 10 && recs.len() < 512 {
                    let Some(rec) = q.next() else { break };
                    weight += rec.e.message.len() + 192;
                    recs.push(rec);
                }
                (recs, q.last_seq())
            };
            #[cfg(test)]
            FORMATTING.fetch_or(if self.q.try_lock().is_ok() { 1 } else { 2 }, SeqCst);
            for rec in recs {
                if rec.gap > 0 {
                    let n = self.notice(&rec, "queue-full");
                    frame(
                        &self.cfg.format,
                        &self.cfg.protocol,
                        self.fmt.format(&n),
                        &mut out,
                    );
                }
                frame(
                    &self.cfg.format,
                    &self.cfg.protocol,
                    self.fmt.format(&rec),
                    &mut out,
                );
                batch.push(rec.seq);
            }
            if !out.is_empty() {
                let r = match tls.as_mut() {
                    None => sock.write_all(&out).map(|_| written += out.len() as i64),
                    // The TLS library takes at most 64 KiB of plaintext before what it holds is
                    // written out, and a batch is a little over that, so it's given in pieces, each
                    // drained before the next (L-1).
                    Some(c) => (|| {
                        let mut at = 0;
                        while at < out.len() {
                            let n = c.writer().write(&out[at..])?;
                            at += n;
                            let mut drained = false;
                            while c.wants_write() {
                                written += c.write_tls(&mut sock)? as i64;
                                drained = true;
                            }
                            if n == 0 && !drained {
                                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
                            }
                        }
                        Ok(())
                    })(),
                };
                if let Err(e) = r {
                    self.send_errors.fetch_add(1, SeqCst);
                    return Err(e.to_string());
                }
                for &s in &batch {
                    pending.push_back((s, written));
                }
                continue;
            }
            // Nothing to send: wait for a record, the collector, or the next look at what's acknowledged.
            // Only a record queued since the batch was made skips the wait. A queue that counts more
            // than it can give (a spool segment that won't open for now) is looked at again after the
            // wait, not at once, so the sender never spins (L-5).
            self.sleeping.store(true, SeqCst);
            if self.q.lock().unwrap().last_seq() != seen || self.stop.load(SeqCst) {
                self.sleeping.store(false, SeqCst);
                continue;
            }
            let mut p = [
                PollFd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: self.efd.0,
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let _ = poll_fds(&mut p, 20);
            self.sleeping.store(false, SeqCst);
            if p[1].revents != 0 {
                self.efd.drain();
            }
        }
    }

    /// How many messages were lost before a record, in its place.
    fn notice(&self, before: &Record, reason: &str) -> Record {
        Record {
            seq: 0,
            gap: 0,
            fac: before.fac,
            e: drop_notice(&self.cfg.name, before.gap, reason, before.e.time),
        }
    }

    /// Datagrams. UDP has no queue through an outage: a message that can't be sent is counted in
    /// send-errors and goes. A name is looked up again each minute.
    fn run_udp(&self) -> Result<(), String> {
        let addrs = self.resolve()?;
        let dst = addrs[0];
        let local = self.local_addr(dst)?;
        let bind: IpAddr = local.unwrap_or(if dst.is_ipv4() {
            IpAddr::from([0u8; 4])
        } else {
            IpAddr::from([0u16; 8])
        });
        let raddr = SocketAddr::new(dst, self.cfg.remote_port as u16);
        let sock = UdpSocket::bind(SocketAddr::new(bind, 0)).map_err(|e| e.to_string())?;
        sock.connect(raddr).map_err(|e| e.to_string())?;
        self.info.lock().unwrap().1 = host_port(&raddr);
        self.connected.store(true, SeqCst);
        let again = Instant::now() + Duration::from_secs(60);
        // A send that fails from an interface's address may be an address that has gone: the socket is
        // made again, with the interface's address now (L-15)
        let stale = std::cell::Cell::new(false);
        let from_iface = local.is_some() && self.src_is_interface();
        let send = |rec: &Record| {
            let ds = self.datagrams(rec);
            if ds.is_empty() {
                return;
            }
            for d in ds {
                if let Err(e) = sock.send(&d) {
                    self.send_errors.fetch_add(1, SeqCst);
                    self.fail(&e.to_string());
                    stale.set(from_iface);
                    return;
                }
            }
            self.sent.fetch_add(1, SeqCst);
            self.last_sent.store(now_nanos(), SeqCst);
        };
        loop {
            if self.stop.load(SeqCst) {
                return Ok(());
            }
            let rec = self.q.lock().unwrap().next();
            let Some(rec) = rec else {
                self.sleep(Duration::from_secs(1));
                if Instant::now() > again && self.cfg.remote.parse::<IpAddr>().is_err() {
                    return Ok(()); // look the name up again
                }
                continue;
            };
            if rec.gap > 0 {
                send(&self.notice(&rec, "queue-full"));
            }
            send(&rec);
            self.q.lock().unwrap().ack(rec.seq);
            if stale.get() {
                return Ok(());
            }
        }
    }

    /// A record as UDP sends it: syslog cut at udp-max-size and counted, as RFC 5426 says a receiver
    /// need take no more; GELF chunked, up to 128 chunks.
    fn datagrams(&self, rec: &Record) -> Vec<Vec<u8>> {
        let b = self.fmt.format(rec);
        let max = self.cfg.udp_max_size as usize;
        if b.len() <= max {
            return vec![b];
        }
        if self.cfg.format != "gelf" {
            self.truncated.fetch_add(1, SeqCst);
            return vec![b[..max].to_vec()];
        }
        let size = max - 12;
        let n = b.len().div_ceil(size);
        if n > 128 {
            self.truncated.fetch_add(1, SeqCst);
            return vec![];
        }
        let id = message_id();
        (0..n)
            .map(|i| {
                let mut c = vec![0x1e, 0x0f];
                c.extend_from_slice(&id);
                c.push(i as u8);
                c.push(n as u8);
                c.extend_from_slice(&b[i * size..((i + 1) * size).min(b.len())]);
                c
            })
            .collect()
    }
}

fn unmap(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(a),
        a => a,
    }
}

/// A GELF message id: from the kernel's random numbers, unique enough to tell messages apart.
fn message_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut id))
        .is_err()
    {
        id = (now_nanos() as u64).to_ne_bytes();
    }
    id
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::entry::INFO;
    use std::io::BufRead;
    use std::net::TcpListener;

    pub fn entry(i: u64) -> Entry {
        Entry {
            id: i,
            time: Time::utc(1_794_398_400 + i as i64, 0),
            source: "core".into(),
            topic: "system".into(),
            severity: INFO,
            program: "t".into(),
            message: format!("message {i}"),
            ..Entry::new()
        }
    }

    fn action(port: u16, proto: &str) -> Action {
        let mut c = crate::config::Config {
            actions: Some(vec![Action {
                name: "r".into(),
                target: "remote".into(),
                remote: "127.0.0.1".into(),
                remote_port: port as i64,
                protocol: proto.into(),
                format: "rfc5424".into(),
                ..Default::default()
            }]),
            ..Default::default()
        };
        c.normalize();
        c.actions.unwrap().remove(0)
    }

    fn fmt() -> Formatter {
        Formatter {
            format: "rfc5424".into(),
            host: "fw1".into(),
            precision: "milliseconds".into(),
            version: "t".into(),
        }
    }

    /// Octet-counted frames off a stream.
    pub fn read_frames(r: &mut impl BufRead, n: usize) -> Vec<String> {
        let mut out = Vec::new();
        while out.len() < n {
            let mut len = Vec::new();
            if r.read_until(b' ', &mut len).unwrap_or(0) == 0 {
                break;
            }
            let l: usize = String::from_utf8_lossy(&len[..len.len() - 1])
                .parse()
                .unwrap();
            let mut m = vec![0u8; l];
            r.read_exact(&mut m).unwrap();
            out.push(String::from_utf8(m).unwrap());
        }
        out
    }

    /// L-16's measurement: a logged flood to a collector, with its queue in memory and on disk. The
    /// pipeline's thread calls `deliver`; what it is held up by is the sender's use of the same queue.
    /// For each: entries a second the producer gets in, the longest single deliver, and the time until
    /// the collector has them all. Run by hand:
    ///   cargo test --release -p flintwall-logd --lib -- --ignored bench_deliver --nocapture
    #[test]
    #[ignore]
    fn bench_deliver() {
        const N: u64 = 300_000;
        for round in 0..2 {
            for disk in [false, true] {
                let d = crate::testutil::tempdir("remote-bench");
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = l.local_addr().unwrap().port();
                let mut a = action(port, "tcp");
                a.queue_to_disk = disk;
                a.queue_size = N as i64 + 10;
                a.queue_disk_max = 1 << 30;
                let col = std::thread::spawn(move || {
                    let (c, _) = l.accept().unwrap();
                    let mut br = std::io::BufReader::with_capacity(1 << 20, c);
                    let mut n = 0u64;
                    let mut len = Vec::new();
                    while n < N {
                        len.clear();
                        if br.read_until(b' ', &mut len).unwrap_or(0) == 0 {
                            break;
                        }
                        let l: usize = String::from_utf8_lossy(&len[..len.len() - 1]).parse().unwrap();
                        let mut m = vec![0u8; l];
                        br.read_exact(&mut m).unwrap();
                        n += 1;
                    }
                    n
                });
                let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
                r.start();
                let (mut worst, t0) = (Duration::ZERO, Instant::now());
                for i in 1..=N {
                    let t = Instant::now();
                    r.deliver(&entry(i), 3);
                    worst = worst.max(t.elapsed());
                }
                let fed = t0.elapsed();
                let got = col.join().unwrap();
                let all = t0.elapsed();
                println!(
                    "round {round} queue {}: {N} entries fed in {fed:?} = {:.0}/s, longest deliver {worst:?}, collector had {got} after {all:?}",
                    if disk { "on disk" } else { "in memory" },
                    N as f64 / fed.as_secs_f64()
                );
                r.close();
            }
        }
    }

    /// L-16: the pipeline's thread, which calls `deliver`, does not wait for the spool's files. With the
    /// queue's lock held (as the sender's reads and the spool's writes hold it) a spooled action takes
    /// 1,000 entries at once; every one is in the spool once the lock is let go, in order, and a flush
    /// after them waits for them. The control: the memory queue is under the same lock, and a deliver
    /// waits for it, so the detector can tell.
    /// LOGD-PIPE-1: the sender formats a batch with the queue's lock let go, so the pipeline's push never
    /// waits for the formatting. A hook in the sender records whether the lock was free then (and, the
    /// control, that it ran at all): 1000 records through a collector, and it never saw the lock held.
    #[test]
    fn the_sender_formats_with_the_queues_lock_let_go() {
        let d = crate::testutil::tempdir("remote-format-lock");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let a = action(port, "tcp");
        let r = Arc::new(Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap());
        // queued before the sender starts, so nothing else takes the lock while it formats
        for i in 1..=1000 {
            r.deliver(&entry(i), 3);
        }
        r.start();
        let (c, _) = l.accept().unwrap();
        let got = read_frames(&mut std::io::BufReader::new(c), 1000);
        assert_eq!(got.len(), 1000);
        let saw = FORMATTING.load(SeqCst);
        assert!(saw & 1 != 0, "control: the hook ran and saw the lock free");
        assert!(saw & 2 == 0, "the lock was held while a batch was formatted");
        r.close();
    }

    #[test]
    fn deliver_does_not_wait_for_the_spools_files() {
        for disk in [true, false] {
            let d = crate::testutil::tempdir("remote-stage");
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            drop(l); // down: nothing is sent, all stay queued
            let mut a = action(port, "tcp");
            a.queue_to_disk = disk;
            let r = Arc::new(Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap());
            r.start();
            let guard = r.sh.q.lock().unwrap();
            let r2 = r.clone();
            let t = Instant::now();
            let h = std::thread::spawn(move || {
                for i in 1..=1000 {
                    r2.deliver(&entry(i), 3);
                }
                Instant::now()
            });
            std::thread::sleep(Duration::from_millis(400));
            let finished = h.is_finished();
            assert_eq!(finished, disk, "disk={disk}: 1,000 delivers with the queue's lock held");
            drop(guard);
            let done = h.join().unwrap();
            if disk {
                assert!(done.duration_since(t) < Duration::from_millis(300), "{:?}", done.duration_since(t));
            }
            // a flush returns when what was staged before it is in the spool: no waiting after it
            r.flush(true).unwrap();
            assert_eq!(r.status()["queued"], V::U(1000), "disk={disk}");
            assert_eq!(r.status()["sequence"], V::U(1000));
            if disk {
                // in the spool, in order, once a collector is there
                let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
                let (c, _) = l.accept().unwrap();
                let got = read_frames(&mut std::io::BufReader::new(c), 1000);
                for (i, m) in got.iter().enumerate() {
                    assert!(m.ends_with(&format!("message {}", i + 1)), "{m}");
                }
            }
            r.close();
        }
    }

    /// After the spool's writer has stopped, a flush and a deliver do not wait for it: the
    /// flush is answered (here by the queue itself, which the close kept), and an ask the writer was
    /// left holding is answered with an error. The control is a flush before the stop, which succeeds.
    #[test]
    fn a_flush_after_the_writer_stopped_returns() {
        let d = crate::testutil::tempdir("remote-late-flush");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let mut a = action(port, "tcp");
        a.queue_to_disk = true;
        let r = Arc::new(Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap());
        r.start();
        r.deliver(&entry(1), 3);
        r.flush(true).unwrap();
        r.close();
        let r2 = r.clone();
        let h = std::thread::spawn(move || {
            r2.deliver(&entry(2), 3);
            let _ = r2.flush(true);
        });
        let t = Instant::now();
        while !h.is_finished() {
            assert!(t.elapsed() < Duration::from_secs(5), "a flush after the writer stopped waits for ever");
            std::thread::sleep(Duration::from_millis(20));
        }
        h.join().unwrap();
        // An ask already waiting when the writer ends is answered with an error, not dropped
        let d2 = crate::testutil::tempdir("remote-late-flush2");
        let r = Arc::new(Remote::new(&a, fmt(), &d2, "", Arc::new(SeqKeeper::new(&d2))).unwrap());
        r.start();
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let mut st = r.sh.stage.m.lock().unwrap();
            st.stop = true;
            st.flushes.push((true, tx));
        }
        r.sh.stage.cv.notify_all();
        let got = rx.recv_timeout(Duration::from_secs(5)).expect("the ask was never answered");
        let _ = got;
        r.close();
    }

    #[test]
    fn an_outage_queues_then_delivers_in_order() {
        let d = crate::testutil::tempdir("remote-outage");
        // A port nothing listens on yet
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let seqs = Arc::new(SeqKeeper::new(&d));
        let r = Remote::new(&action(port, "tcp"), fmt(), &d, "", seqs).unwrap();
        r.start();
        for i in 1..=20 {
            r.deliver(&entry(i), 3);
        }
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            r.status()["queued"],
            V::U(20),
            "held while the collector is down"
        );
        let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (c, _) = l.accept().unwrap();
        let mut br = std::io::BufReader::new(c);
        let got = read_frames(&mut br, 20);
        for (i, m) in got.iter().enumerate() {
            assert!(m.ends_with(&format!("message {}", i + 1)), "{m}");
            assert!(m.contains(&format!("sequenceId=\"{}\"", i + 1)));
        }
        let t = Instant::now();
        while r.status()["messages-sent"] != V::U(20) && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(r.status()["messages-sent"], V::U(20));
        assert_eq!(r.status()["queued"], V::U(0));
        r.close();
    }

    /// While a collector is down, entries keep coming, and each used to end the wait for
    /// the next attempt: a lookup and a connect an entry. The attempts must keep to the backoff
    /// whatever is delivered. The control: with nothing delivered the same attempts are made, and
    /// once the collector is up, the entries are sent.
    #[test]
    fn entries_arriving_do_not_end_the_wait_between_attempts() {
        for v6 in [false, true] {
            let d = crate::testutil::tempdir("remote-backoff");
            let host = if v6 { "::1" } else { "127.0.0.1" };
            let Ok(l) = TcpListener::bind((host, 0)) else {
                continue; // no IPv6 here
            };
            let port = l.local_addr().unwrap().port();
            drop(l);
            let mut a = action(port, "tcp");
            a.remote = host.into();
            let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
            r.start();
            for i in 1..=300 {
                r.deliver(&entry(i), 3);
                std::thread::sleep(Duration::from_millis(5));
            }
            // 1.5 s: the first attempt at once, the next after the 1 s backoff, the one after
            // that 2 s later
            let n = r.sh.dials.load(SeqCst);
            assert!((1..=3).contains(&n), "{host}: {n} connection attempts in 1.5 s");
            let l = TcpListener::bind((host, port)).unwrap();
            let (c, _) = l.accept().unwrap();
            let got = read_frames(&mut std::io::BufReader::new(c), 300);
            assert_eq!(got.len(), 300, "{host}: sent once it was up");
            r.close();
        }
    }

    #[test]
    fn a_collector_that_cannot_be_reached_is_counted_and_timed() {
        // IPv4 and IPv6 loopback, a closed port each; the control is a UDP action and an empty queue
        for host in ["127.0.0.1", "::1"] {
            if TcpListener::bind((host, 0)).is_err() {
                continue; // no IPv6 here; the lab covers it
            }
            let d = crate::testutil::tempdir("remote-away");
            let l = TcpListener::bind((host, 0)).unwrap();
            let port = l.local_addr().unwrap().port();
            drop(l);
            let mut a = action(port, "tcp");
            a.remote = host.into();
            let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
            r.start();
            // Nothing queued: no time is said, though the dials fail
            std::thread::sleep(Duration::from_millis(300));
            let st = r.status();
            assert!(!st.contains_key("unconnected-seconds"), "{host}: nothing waits");
            assert!(matches!(st["connect-errors"], V::U(n) if n > 0), "{host}: failed dials counted");
            assert_eq!(st["send-errors"], V::U(0), "{host}: not a write error");
            r.deliver(&entry(1), 3);
            let st = r.status();
            assert!(matches!(st["unconnected-seconds"], V::U(_)), "{host}: lines wait, collector away");
            r.close();
        }
        let d = crate::testutil::tempdir("remote-away-udp");
        let r = Remote::new(&action(9, "udp"), fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
        r.deliver(&entry(1), 3);
        assert!(!r.status().contains_key("unconnected-seconds"), "udp cannot know");
    }

    #[test]
    fn a_full_queue_is_a_counted_gap_said_where_it_is() {
        let d = crate::testutil::tempdir("remote-gap");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let mut a = action(port, "tcp");
        a.queue_size = 5;
        let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
        r.start();
        for i in 1..=12 {
            r.deliver(&entry(i), 3);
        }
        assert_eq!(r.status()["dropped-queue-full"], V::U(7));
        let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (c, _) = l.accept().unwrap();
        let got = read_frames(&mut std::io::BufReader::new(c), 6);
        assert!(
            got[0].contains("logging: action=r dropped=7 reason=queue-full"),
            "{}",
            got[0]
        );
        assert!(got[1].ends_with("message 8"));
        r.close();
    }

    #[test]
    fn udp_cuts_and_counts() {
        let d = crate::testutil::tempdir("remote-udp");
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut a = action(srv.local_addr().unwrap().port(), "udp");
        a.udp_max_size = 480;
        let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
        r.start();
        let mut big = entry(1);
        big.message = "z".repeat(2000);
        r.deliver(&entry(2), 3);
        r.deliver(&big, 3);
        let mut buf = [0u8; 4096];
        let n = srv.recv(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).ends_with("message 2"));
        let n = srv.recv(&mut buf).unwrap();
        assert_eq!(n, 480);
        let t = Instant::now();
        while r.status()["truncated"] != V::U(1) && t.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(r.status()["truncated"], V::U(1));
        r.close();
        // GELF is chunked instead
        let d2 = crate::testutil::tempdir("remote-gelf");
        let mut a = action(srv.local_addr().unwrap().port(), "udp");
        a.udp_max_size = 480;
        a.format = "gelf".into();
        let mut f = fmt();
        f.format = "gelf".into();
        let r = Remote::new(&a, f, &d2, "", Arc::new(SeqKeeper::new(&d2))).unwrap();
        r.start();
        r.deliver(&big, 3);
        let n = srv.recv(&mut buf).unwrap();
        assert_eq!(&buf[..2], &[0x1e, 0x0f]);
        assert_eq!(buf[10], 0);
        assert!(buf[11] >= 5 && n <= 480);
        r.close();
    }

    // L-15: a UDP send that fails from an interface's address makes the socket again (the connection
    // drops and the run restarts, so the interface's address is read anew). The control: the same
    // failure from a literal source address keeps the socket.
    #[test]
    fn a_udp_send_from_an_interface_address_that_fails_binds_again() {
        for (src, rebinds) in [("lo", true), ("127.0.0.1", false)] {
            let d = crate::testutil::tempdir("remote-udp-stale");
            let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            drop(srv); // nothing listens: the second send gets ICMP's refusal
            let mut a = action(port, "udp");
            a.src_address = src.into();
            let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
            r.start();
            let t = Instant::now();
            let mut left = false;
            let mut i = 0;
            while t.elapsed() < Duration::from_secs(3) && !left {
                i += 1;
                r.deliver(&entry(i), 3);
                std::thread::sleep(Duration::from_millis(20));
                let st = r.status();
                left = st["send-errors"] != V::U(0) && st["connected"] == V::B(false);
            }
            let errors = r.status()["send-errors"] != V::U(0);
            assert!(errors, "the failure happened ({src})");
            assert_eq!(left, rebinds, "source {src}");
            r.close();
        }
    }

    #[test]
    fn a_name_is_looked_up_and_the_family_followed() {
        let d = crate::testutil::tempdir("remote-v6");
        let l = match TcpListener::bind("[::1]:0") {
            Ok(l) => l,
            Err(_) => return, // no IPv6 loopback here; the lab's net tests cover it
        };
        let port = l.local_addr().unwrap().port();
        let mut a = action(port, "tcp");
        a.remote = "collector.example".into();
        let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d)))
            .unwrap()
            .with_resolver(|_| Ok(vec!["::1".parse().unwrap()]));
        r.start();
        r.deliver(&entry(1), 3);
        let (c, _) = l.accept().unwrap();
        assert!(read_frames(&mut std::io::BufReader::new(c), 1)[0].ends_with("message 1"));
        assert_eq!(r.status()["remote-address"], V::S(format!("[::1]:{port}")));
        r.close();
        // The control: a src-address of the other family is refused, not used
        let mut a = action(port, "tcp");
        a.remote = "::1".into();
        a.src_address = "127.0.0.1".into();
        let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
        assert!(r
            .sh
            .local_addr("::1".parse().unwrap())
            .unwrap_err()
            .contains("same family"));
    }

    /// What waits for a spool's writer is bounded by weight as well as by count: 200 records
    /// of 200 KiB, with no writer to take them, hold no more than STAGE_MAX_BYTES, and what is not held
    /// is counted dropped. Control: small records are held to the count alone, as before.
    #[test]
    fn the_spools_stage_is_bounded_by_weight() {
        let d = crate::testutil::tempdir("stage-weight");
        let mut a = action(9, "tcp");
        a.queue_to_disk = true;
        let r = Remote::new(&a, fmt(), &d, "", Arc::new(SeqKeeper::new(&d))).unwrap();
        // staging on, and no writer: what is delivered stays staged
        r.sh.stage.m.lock().unwrap().on = true;
        let big = Entry { message: "x".repeat(200 << 10), ..Entry::new() };
        for _ in 0..200 {
            r.deliver(&big, 3);
        }
        let (n, bytes) = {
            let st = r.sh.stage.m.lock().unwrap();
            (st.items.len() as u64, st.bytes)
        };
        let dropped = r.sh.queue_full.load(SeqCst);
        assert!(bytes <= STAGE_MAX_BYTES, "{bytes} bytes staged");
        assert!(n < 200 && n > 0, "{n} staged");
        assert_eq!(n + dropped, 200, "what is not staged is counted");
        // control: small records fill to the count
        let d2 = crate::testutil::tempdir("stage-count");
        let r = Remote::new(&a, fmt(), &d2, "", Arc::new(SeqKeeper::new(&d2))).unwrap();
        r.sh.stage.m.lock().unwrap().on = true;
        let small = Entry { message: "m".into(), ..Entry::new() };
        for _ in 0..STAGE_MAX + 10 {
            r.deliver(&small, 3);
        }
        assert_eq!(r.sh.stage.m.lock().unwrap().items.len(), STAGE_MAX, "control: small records, the count");
        assert_eq!(r.sh.queue_full.load(SeqCst), 10);
    }
}
