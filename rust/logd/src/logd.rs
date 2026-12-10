//! The pipeline: sources in, rules, actions out.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::budget::Budget;
use crate::config::{self, Action, Config};
use crate::entry::{source_index, Entry, INFO, SOURCES};
use crate::filter::{keep_newest, Filter};
use crate::format::drop_notice;
#[cfg(target_os = "linux")]
use crate::format::Formatter;
use crate::seq::SeqKeeper;
use crate::sinks::{Disk, Memory};
use crate::status::V;
use crate::time::Time;

pub struct Options {
    /// The kept config and sequence numbers, on the state dataset.
    pub state_dir: PathBuf,
    /// Disk actions' files and remote actions' spools, on the log dataset.
    pub log_dir: PathBuf,
    /// What the sources can hand over before it's processed. Past it, a source drops and counts.
    pub intake_size: usize,
    /// And the bytes they may hold between them: a source drops and counts past it, whatever the
    /// count.
    pub intake_bytes: usize,
    /// The bytes /dev/log's reader may hold for the parser, apart from the intake.
    pub devlog_bytes: usize,
    /// Told the firewall's NFLOG group whenever a config changes it, -1 for none.
    pub on_group: Option<Box<dyn Fn(i64) + Send + Sync>>,
    /// Told whether kernel messages are wanted.
    pub on_kernel: Option<Box<dyn Fn(bool) + Send + Sync>>,
    /// How many workers stopped before this one, and how the last did, as the parent says (A-3044).
    pub worker_restarts: u64,
    pub worker_last_exit: String,
    /// The address space limit the parent put on this worker, in bytes, as it told the worker (the
    /// worker can't read its own limit under its filter); 0 when none was said.
    pub worker_memory: u64,
}

impl Options {
    pub fn new(state_dir: &Path, log_dir: &Path) -> Options {
        Options {
            state_dir: state_dir.into(),
            log_dir: log_dir.into(),
            intake_size: 16384,
            intake_bytes: 32 << 20,
            devlog_bytes: 16 << 20,
            on_group: None,
            on_kernel: None,
            worker_restarts: 0,
            worker_last_exit: String::new(),
            worker_memory: 0,
        }
    }
}

/// What an entry in the intake holds, near enough: its text, and a fixed share for the rest.
fn weight(e: &Entry) -> usize {
    e.weight()
}

#[allow(clippy::large_enum_variant)] // a handful of sinks, made once each; boxing would add an indirection on every entry
pub enum Sink {
    Memory(Mutex<Memory>),
    Disk(Mutex<Disk>),
    #[cfg(target_os = "linux")]
    Remote(crate::remote::Remote),
    /// An action whose sink could not be made (a spool that can't be opened, say). It keeps nothing
    /// and sends nothing, and says so: what is routed to it is counted, a forward is refused, a
    /// durable flush after something was routed to it fails, status carries the reason, and the sink
    /// is made again on a timer.
    Broken(Broken),
}

pub struct Broken {
    reason: String,
    /// Entries routed here, and how many of them a durable flush has already reported.
    taken: AtomicU64,
    reported: AtomicU64,
    tried: Mutex<Instant>,
}

impl Broken {
    fn new(reason: String) -> Broken {
        Broken {
            reason,
            taken: AtomicU64::new(0),
            reported: AtomicU64::new(0),
            tried: Mutex::new(Instant::now()),
        }
    }
}

impl Sink {
    fn deliver(&self, e: &Entry, fac: i64) {
        match self {
            Sink::Memory(m) => m.lock().unwrap().deliver(e),
            Sink::Disk(d) => d.lock().unwrap().deliver(e),
            #[cfg(target_os = "linux")]
            Sink::Remote(r) => r.deliver(e, fac),
            Sink::Broken(b) => {
                b.taken.fetch_add(1, SeqCst);
            }
        }
        let _ = fac;
    }

    fn flush(&self, durable: bool) -> std::io::Result<()> {
        match self {
            Sink::Memory(_) => Ok(()),
            Sink::Disk(d) => d.lock().unwrap().flush(durable),
            #[cfg(target_os = "linux")]
            Sink::Remote(r) => r.flush(durable),
            Sink::Broken(b) => {
                // Said once for what was routed here, to the flush that would have acknowledged it
                let t = b.taken.load(SeqCst);
                if durable && b.reported.swap(t, SeqCst) != t {
                    return Err(std::io::Error::other(format!(
                        "could not be made, so what was sent to it was not kept: {}",
                        b.reason
                    )));
                }
                Ok(())
            }
        }
    }

    fn close(&self) {
        match self {
            Sink::Memory(_) => {}
            Sink::Disk(d) => d.lock().unwrap().close(),
            #[cfg(target_os = "linux")]
            Sink::Remote(r) => r.close(),
            Sink::Broken(_) => {}
        }
    }

    fn status(&self) -> BTreeMap<String, V> {
        match self {
            Sink::Memory(m) => m.lock().unwrap().status(),
            Sink::Disk(d) => d.lock().unwrap().status(),
            #[cfg(target_os = "linux")]
            Sink::Remote(r) => r.status(),
            Sink::Broken(b) => {
                let mut m = BTreeMap::new();
                let mut at = Vec::new();
                Time::now().to_utc().append_rfc3339(&mut at, 0);
                m.insert(
                    "last-error".into(),
                    V::S(format!(
                        "{}: could not be made: {}",
                        String::from_utf8_lossy(&at),
                        b.reason
                    )),
                );
                m.insert("setup-error".into(), V::S(b.reason.clone()));
                m.insert("messages-sent".into(), V::U(0));
                m
            }
        }
    }

    fn readable(&self) -> bool {
        matches!(self, Sink::Memory(_) | Sink::Disk(_))
    }
}

/// One action's part of a read: a memory action's lines, read at once, or a disk action's files, to
/// be searched.
enum Part {
    Read(Vec<Entry>),
    Files(Vec<PathBuf>),
}

/// Counters an action keeps across a change that keeps its sink.
#[derive(Default)]
struct Counters {
    rate_dropped: AtomicU64,
    pending: AtomicU64,
    errors: AtomicU64,
    last_notice: Mutex<Option<Instant>>,
}

/// A token bucket: rate a second, up to burst.
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: i64, burst: i64) -> Option<Mutex<Bucket>> {
        if rate <= 0 {
            return None;
        }
        let burst = if burst <= 0 { 10 * rate } else { burst } as f64;
        Some(Mutex::new(Bucket {
            rate: rate as f64,
            burst,
            tokens: burst,
            at: Instant::now(),
        }))
    }

    fn take(&mut self, now: Instant) -> bool {
        self.tokens = self
            .burst
            .min(self.tokens + now.saturating_duration_since(self.at).as_secs_f64() * self.rate);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// The box-wide settings an action is built with: a change remakes it.
#[derive(Clone, PartialEq, Default)]
struct Settings {
    host: String,
    precision: String,
    version: String,
    src: String,
    retention: i64,
}

impl Settings {
    /// The part of them a target's sink is made with, so a change to the rest does not remake it
    /// The retention is a disk action's, the host name, precision, version and source
    /// address a remote action's, and a memory action uses none.
    fn for_target(&self, target: &str) -> Settings {
        match target {
            "disk" => Settings { retention: self.retention, ..Default::default() },
            "remote" => Settings { retention: 0, ..self.clone() },
            _ => Settings::default(),
        }
    }
}

struct ActionRt {
    cfg: Action,
    settings: Settings,
    sink: Arc<Sink>,
    bucket: Option<Mutex<Bucket>>,
    c: Arc<Counters>,
}

struct State {
    cfg: Config,
    kept: bool,
    config_err: String,
    actions: BTreeMap<String, Arc<ActionRt>>,
    matched: HashMap<String, Arc<AtomicU64>>,
    applied: bool,
}

struct Follower {
    f: Filter,
    tx: SyncSender<Entry>,
    lost: Arc<AtomicU64>,
}

/// Which entries a follow has already sent from the look back, so the same entry arriving live (it
/// reached the sinks before the follower was added and its delivery to followers came after) is sent
/// once. By the set of ids, not by the highest: ids are taken before delivery, on several threads,
/// so an entry with a lower id than one already in the look back can still arrive live, and is not
/// in it.
#[derive(Default)]
pub struct Sent {
    ids: std::collections::HashSet<u64>,
    after: u64,
}

impl Sent {
    pub fn new(after: u64) -> Sent {
        Sent {
            ids: Default::default(),
            after,
        }
    }

    /// The look back sent this entry.
    pub fn past(&mut self, id: u64) {
        self.ids.insert(id);
    }

    /// Whether a live entry is to be sent: not one the look back sent, not at or before the point
    /// the follower asked to follow from.
    pub fn live(&mut self, id: u64) -> bool {
        id > self.after && !self.ids.remove(&id)
    }
}

/// What is kept for the actions being remade, with a bound on its memory: past it an entry is counted
/// as it always was (no-action), so a change that takes long can't take the memory.
#[derive(Default)]
struct Held {
    by_action: BTreeMap<String, Vec<(Entry, i64)>>,
    bytes: usize,
}

/// The most the entries held for actions being remade may weigh.
const HELD_MAX_BYTES: usize = 32 << 20;

pub struct Logd {
    o: Options,
    st: RwLock<State>,
    /// One config change at a time: a change is made in steps, and the lock is let go between them.
    applying: Mutex<()>,
    /// Entries for actions being remade by a config change, kept from the moment the old sink is let
    /// go until the new one is in: delivered to it in order, so a change doesn't lose the lines of
    /// the time it takes to reopen a spool (LOGD-REMAKE-LOSS-1). None outside a change. The lock
    /// comes after `st` in every path that takes both.
    held: Mutex<Option<Held>>,
    next_id: Mutex<u64>,
    seqs: Arc<SeqKeeper>,
    intake_tx: SyncSender<Entry>,
    intake_rx: Mutex<Receiver<Entry>>,
    intake_len: AtomicUsize,
    intake_budget: Budget,
    /// Entries taken into the intake, taken out and processed by the pipeline, and the number
    /// processed when the last flush to the files finished: a source that saves where it got to
    /// saves only what is at least this far. closed is set when the last flush is done.
    accepted: AtomicU64,
    processed: AtomicU64,
    written: AtomicU64,
    closed: AtomicBool,
    /// /dev/log datagrams the kernel cut short, and when that was last said.
    syslog_truncated: AtomicU64,
    truncated_said: Mutex<Option<Instant>>,
    received: [AtomicU64; 4],
    dropped: [AtomicU64; 4],
    unmatched: AtomicU64,
    /// Entries a rule routed to an action that was not in the pipeline: one being remade by a config
    /// change. Counted, so the drop is seen in status.
    no_action: AtomicU64,
    /// Requests refused unserved (L-3), and when the last was said.
    refused: AtomicU64,
    refused_said: Mutex<Option<Instant>>,
    /// Disk searches: one at a time, at the lowest priority.
    pub searches: crate::search::Searches,
    started: Time,
    /// The same moment on the monotonic clock: what the restart alarm is timed by.
    started_mono: Instant,
    followers: Mutex<HashMap<u64, Arc<Follower>>>,
    next_f: AtomicU64,
    pub stop: AtomicBool,
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

impl Logd {
    /// Opens logd with its kept config, or its defaults if the core has never given it one. A kept
    /// config that can't be read is said, and the defaults used, rather than logging nothing.
    pub fn new(o: Options) -> std::io::Result<Arc<Logd>> {
        mkdir(&o.state_dir, 0o700)?;
        mkdir(&o.log_dir, 0o750)?;
        let (tx, rx) = sync_channel(o.intake_size.max(1));
        let intake_bytes = o.intake_bytes;
        let seqs = Arc::new(SeqKeeper::new(&o.state_dir));
        let next_id = seqs.start("entry");
        let (cfg, kept, err) = config::load(&o.state_dir);
        if let Some(e) = &err {
            crate::say(
                "ERROR",
                "the kept config can't be used, so logd's defaults are",
                &[("error", e)],
            );
        }
        let l = Arc::new(Logd {
            o,
            applying: Mutex::new(()),
            held: Mutex::new(None),
            st: RwLock::new(State {
                cfg: Config::default(),
                kept: false,
                config_err: err.unwrap_or_default(),
                actions: BTreeMap::new(),
                matched: HashMap::new(),
                applied: false,
            }),
            next_id: Mutex::new(next_id),
            seqs,
            intake_tx: tx,
            intake_rx: Mutex::new(rx),
            intake_len: AtomicUsize::new(0),
            intake_budget: Budget::new(intake_bytes),
            accepted: AtomicU64::new(0),
            processed: AtomicU64::new(0),
            written: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            syslog_truncated: AtomicU64::new(0),
            truncated_said: Mutex::new(None),
            received: Default::default(),
            dropped: Default::default(),
            unmatched: AtomicU64::new(0),
            no_action: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            refused_said: Mutex::new(None),
            searches: Default::default(),
            started: Time::now(),
            started_mono: Instant::now(),
            followers: Mutex::new(HashMap::new()),
            next_f: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });
        if let Err(e) = l.apply(cfg) {
            crate::say("WARN", "making the kept config's actions", &[("error", &e)]);
        }
        l.st.write().unwrap().kept = kept;
        // Remakes the sinks that could not be made, off the pipeline's thread: opening a
        // spool scans it whole. It holds the logd weakly and ends with it.
        let weak = Arc::downgrade(&l);
        let _ = std::thread::Builder::new()
            .name("remake".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(l) = weak.upgrade() else {
                    return;
                };
                if l.stop.load(SeqCst) || l.closed.load(SeqCst) {
                    return;
                }
                l.retry_broken(Duration::from_secs(5));
            });
        Ok(l)
    }

    pub fn config(&self) -> (Config, bool) {
        let s = self.st.read().unwrap();
        (s.cfg.clone(), s.kept)
    }

    /// The config's hash and revision, without copying it.
    pub fn config_id(&self) -> (String, i64, bool) {
        let s = self.st.read().unwrap();
        (s.cfg.hash(), s.cfg.revision, s.kept)
    }

    /// Validates, keeps and applies a config from the core. One that fails is refused whole, and the
    /// one in use stays. It's kept before it's used.
    pub fn set_config(&self, mut c: Config) -> Result<(), String> {
        c.normalize();
        c.validate()?;
        config::save(&self.o.state_dir, &c).map_err(|e| format!("keeping the config: {e}"))?;
        self.apply(c)?;
        let mut s = self.st.write().unwrap();
        s.kept = true;
        s.config_err.clear();
        Ok(())
    }

    /// Makes the actions the config asks for. One whose settings are the same is left alone, so a
    /// change to one action doesn't disturb another's connection or queue.
    fn apply(&self, c: Config) -> Result<(), String> {
        let host = if c.hostname.is_empty() {
            hostname()
        } else {
            c.hostname.clone()
        };
        let set = Settings {
            host,
            precision: c.precision.clone(),
            version: c.version.clone(),
            src: c.src_address.clone(),
            retention: c.retention,
        };
        let _applying = self.applying.lock().unwrap();
        let mut errs = Vec::new();
        let (old_group, old_kernel, first);
        // Step 1, under the write lock and quick: what stays, and what's going. What's going is out
        // of the pipeline's sight from here, so nothing is delivered to a sink being closed.
        let mut made: Vec<Action> = Vec::new();
        let mut going: Vec<(String, Arc<ActionRt>)> = Vec::new();
        {
            let mut s = self.st.write().unwrap();
            let old = std::mem::take(&mut s.actions);
            let mut next: BTreeMap<String, Arc<ActionRt>> = BTreeMap::new();
            for a in c.actions() {
                if let Some(o) = old.get(&a.name) {
                    if o.cfg == *a && o.settings == set.for_target(&a.target) {
                        next.insert(a.name.clone(), o.clone());
                        continue;
                    }
                    if o.cfg.target == "memory" && a.target == "memory" {
                        if let Sink::Memory(m) = &*o.sink {
                            m.lock().unwrap().resize(a.memory_lines as usize);
                        }
                        next.insert(
                            a.name.clone(),
                            Arc::new(ActionRt {
                                cfg: a.clone(),
                                settings: set.for_target(&a.target),
                                sink: o.sink.clone(),
                                bucket: Bucket::new(a.rate_limit, a.rate_limit_burst),
                                c: o.c.clone(),
                            }),
                        );
                        continue;
                    }
                }
                made.push(a.clone());
            }
            for (n, o) in old {
                if !next
                    .get(&n)
                    .map(|x| Arc::ptr_eq(&x.sink, &o.sink))
                    .unwrap_or(false)
                {
                    going.push((n, o));
                }
            }
            s.actions = next;
            // From here until step 4, an entry for an action that is being made again is kept, not
            // lost: only the names in `made` are, as a name only in `going` has no action to come back
            // (its rules are gone with the config that removed it)
            let mut h = self.held.lock().unwrap();
            *h = Some(Held {
                by_action: made.iter().map(|a| (a.name.clone(), Vec::new())).collect(),
                bytes: 0,
            });
        }
        // Step 2, with no lock: what's going is closed first, so a remote action remade under the
        // same name reopens its spool after the old one has let go of it. A sender stuck on a
        // collector that doesn't answer can take half a minute to stop, and the pipeline's
        // readers go on meanwhile. An entry for an action being replaced in that time isn't
        // delivered to it.
        for (_, o) in &going {
            o.sink.close();
        }
        // What a remote action counted goes to its remake for the same collector under the same name:
        // its queue carries over, so its counts must (the lines are still in the spool). What its
        // queue held goes to the remake under the same name, whatever its collector, as a spool's
        // lines do: a memory queue's records are handed over, not dropped uncounted.
        #[cfg(target_os = "linux")]
        type Kept = (Action, crate::remote::Carried, crate::remote::HandOver);
        #[cfg(target_os = "linux")]
        let mut carried: HashMap<String, Kept> = going
            .iter()
            .filter_map(|(n, o)| match &*o.sink {
                Sink::Remote(r) => Some((n.clone(), (o.cfg.clone(), r.counts(), r.hand_over()))),
                _ => None,
            })
            .collect();
        #[cfg(test)]
        if let Some(f) = tests::IN_REMAKE.with(|h| h.borrow_mut().take()) {
            f();
        }
        // Step 3: the new sinks are made with no lock on the pipeline, as a spool is scanned whole
        // when it is opened and that is long when its collector has been away; they are
        // only inserted under the write lock. `applying` keeps another apply out meanwhile.
        let mut built: Vec<(Action, Arc<Counters>, Sink)> = Vec::with_capacity(made.len());
        for a in made {
            let c2 = Arc::new(Counters::default());
            let sink = match self.make_sink(&a, &set) {
                Ok(s) => {
                    #[cfg(target_os = "linux")]
                    if let Sink::Remote(r) = &s {
                        if let Some((oa, c, h)) = carried.remove(&a.name) {
                            let same = oa.remote == a.remote
                                && oa.remote_port == a.remote_port
                                && oa.protocol == a.protocol;
                            if same {
                                r.carry(&c);
                            }
                            r.take_over(h, same);
                        }
                    }
                    s
                }
                Err(e) => {
                    errs.push(format!("action {}: {e}", a.name));
                    c2.errors.fetch_add(1, SeqCst);
                    Sink::Broken(Broken::new(e))
                }
            };
            built.push((a, c2, sink));
        }
        // Under the write lock again: the new sinks, and the new config.
        {
            let mut s = self.st.write().unwrap();
            let mut next = std::mem::take(&mut s.actions);
            for (a, c2, sink) in built {
                next.insert(
                    a.name.clone(),
                    Arc::new(ActionRt {
                        bucket: Bucket::new(a.rate_limit, a.rate_limit_burst),
                        settings: set.for_target(&a.target),
                        cfg: a,
                        sink: Arc::new(sink),
                        c: c2,
                    }),
                );
            }
            for (n, o) in &going {
                // Gone, or kept without a spool (queue-to-disk turned off, or the target changed): its
                // spool is not left behind (L-15)
                let still_spooled = next
                    .get(n)
                    .is_some_and(|x| x.cfg.target == "remote" && x.cfg.queue_to_disk);
                if !still_spooled && o.cfg.target == "remote" && o.cfg.queue_to_disk {
                    #[cfg(target_os = "linux")]
                    let _ = std::fs::remove_dir_all(crate::remote::spool_dir(&self.o.log_dir, n));
                }
            }
            let mut matched = HashMap::new();
            for r in c.rules() {
                matched.insert(
                    r.id.clone(),
                    s.matched.get(&r.id).cloned().unwrap_or_default(),
                );
            }
            old_group = s.cfg.nflog_group;
            old_kernel = s.cfg.kernel;
            first = !s.applied;
            s.applied = true;
            s.actions = next;
            s.matched = matched;
            s.cfg = c;
            self.release_held(&s);
        }
        let (group, kernel) = {
            let s = self.st.read().unwrap();
            (s.cfg.nflog_group, s.cfg.kernel)
        };
        if let Some(f) = &self.o.on_group {
            if first || old_group != group {
                f(group);
            }
        }
        if let Some(f) = &self.o.on_kernel {
            if first || old_kernel != kernel {
                f(kernel);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    /// An entry for an action that is out of the pipeline: kept if the action is being made again and
    /// there is room, or counted as lost. `fac` is the rule's facility, or -1.
    fn hold_or_count(&self, name: &str, e: &Entry, fac: i64, _s: &State) {
        let mut h = self.held.lock().unwrap();
        if let Some(h) = h.as_mut() {
            let w = weight(e);
            if h.bytes + w <= HELD_MAX_BYTES {
                if let Some(v) = h.by_action.get_mut(name) {
                    v.push((e.clone(), fac));
                    h.bytes += w;
                    return;
                }
            }
        }
        self.no_action.fetch_add(1, SeqCst);
    }

    /// Step 4 of a change, under the write lock that put the new actions in: what was kept for them goes
    /// in, in the order it came, before anything newer can (the pipeline waits on the lock).
    fn release_held(&self, s: &State) {
        let Some(held) = self.held.lock().unwrap().take() else {
            return;
        };
        let now = Instant::now();
        for (name, entries) in held.by_action {
            let Some(a) = s.actions.get(&name) else {
                self.no_action.fetch_add(entries.len() as u64, SeqCst);
                continue;
            };
            for (e, rule_fac) in entries {
                if a.cfg.disabled {
                    continue;
                }
                let fac = if rule_fac >= 0 { rule_fac } else { a.cfg.facility };
                if let Some(b) = &a.bucket {
                    if !b.lock().unwrap().take(now) {
                        a.c.rate_dropped.fetch_add(1, SeqCst);
                        a.c.pending.fetch_add(1, SeqCst);
                        continue;
                    }
                }
                a.sink.deliver(&e, fac);
            }
        }
    }

    /// Makes again the sink of each action that could not be made, when it was last tried at least
    /// min_age ago. The sink is made with no lock on the pipeline and put in place under the
    /// write lock if the action is still the one that failed; one made for an action a change has
    /// replaced in the meantime is closed.
    fn retry_broken(&self, min_age: Duration) {
        let _applying = self.applying.lock().unwrap();
        let todo: Vec<(String, Arc<ActionRt>)> = {
            let s = self.st.read().unwrap();
            s.actions
                .iter()
                .filter(|(_, a)| match &*a.sink {
                    Sink::Broken(b) => {
                        let mut t = b.tried.lock().unwrap();
                        let due = t.elapsed() >= min_age;
                        if due {
                            *t = Instant::now();
                        }
                        due
                    }
                    _ => false,
                })
                .map(|(n, a)| (n.clone(), a.clone()))
                .collect()
        };
        for (n, a) in todo {
            let Ok(sink) = self.make_sink(&a.cfg, &a.settings) else {
                continue;
            };
            let mut s = self.st.write().unwrap();
            if !s.actions.get(&n).is_some_and(|c| Arc::ptr_eq(c, &a)) {
                drop(s);
                sink.close();
                continue;
            }
            a.c.errors.store(0, SeqCst);
            s.actions.insert(
                n,
                Arc::new(ActionRt {
                    cfg: a.cfg.clone(),
                    settings: a.settings.clone(),
                    sink: Arc::new(sink),
                    bucket: Bucket::new(a.cfg.rate_limit, a.cfg.rate_limit_burst),
                    c: a.c.clone(),
                }),
            );
        }
    }

    fn make_sink(&self, a: &Action, set: &Settings) -> Result<Sink, String> {
        #[cfg(test)]
        if self.st.try_read().is_err() {
            tests::MADE_UNDER_LOCK.with(|c| c.set(true));
        }
        match a.target.as_str() {
            "memory" => Ok(Sink::Memory(Mutex::new(Memory::new(
                a.memory_lines as usize,
            )))),
            "disk" => Ok(Sink::Disk(Mutex::new(Disk::new(
                &self.o.log_dir,
                &a.disk_file_name,
                a.disk_max_size,
                a.disk_file_count,
                set.retention,
            )
            .with_hold_file(crate::sinks::CLOCK_HELD_FILE)))),
            #[cfg(target_os = "linux")]
            "remote" => {
                let f = Formatter {
                    format: a.format.clone(),
                    host: set.host.clone(),
                    precision: set.precision.clone(),
                    version: set.version.clone(),
                };
                let r =
                    crate::remote::Remote::new(a, f, &self.o.log_dir, &set.src, self.seqs.clone())?;
                r.start();
                Ok(Sink::Remote(r))
            }
            t => Err(format!("target {t:?}")),
        }
    }

    fn take_id(&self) -> u64 {
        let mut n = self.next_id.lock().unwrap();
        *n = n.saturating_add(1);
        self.seqs.used("entry", *n);
        *n
    }

    /// Hands a source's entry over without waiting: if the intake is full it's dropped and counted
    /// against that source, so a slow action never holds up a writer.
    pub fn offer(&self, e: Entry) -> bool {
        let i = source_index(&e.source).unwrap_or(0);
        self.received[i].fetch_add(1, SeqCst);
        let w = weight(&e);
        if !self.intake_budget.take(w) {
            self.dropped[i].fetch_add(1, SeqCst);
            return false;
        }
        match self.intake_tx.try_send(e) {
            Ok(()) => {
                self.intake_len.fetch_add(1, SeqCst);
                self.accepted.fetch_add(1, SeqCst);
                true
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.intake_budget.give(w);
                self.dropped[i].fetch_add(1, SeqCst);
                false
            }
        }
    }

    /// A message a source lost before it could offer it, such as a gap in NFLOG's numbers.
    pub fn drop_count(&self, source: &str, n: u64) {
        if let Some(i) = source_index(source) {
            self.dropped[i].fetch_add(n, SeqCst);
        }
    }

    /// A message that arrived and couldn't be kept, before it reached the pipeline.
    pub fn lost(&self, source: &str, n: u64) {
        if let Some(i) = source_index(source) {
            self.received[i].fetch_add(n, SeqCst);
            self.dropped[i].fetch_add(n, SeqCst);
        }
    }

    /// offer, waiting for room: what a pipeline that holds up its writers does. Only the tests'
    /// control uses it, to show the check can tell the difference.
    pub fn offer_wait(&self, e: Entry) {
        let i = source_index(&e.source).unwrap_or(0);
        self.received[i].fetch_add(1, SeqCst);
        let w = weight(&e);
        self.intake_budget.take_always(w);
        if self.intake_tx.send(e).is_ok() {
            self.intake_len.fetch_add(1, SeqCst);
            self.accepted.fetch_add(1, SeqCst);
        } else {
            self.intake_budget.give(w);
        }
    }

    /// The core's entries, now, in order; with durable, returns once they're on disk in every disk
    /// action and spool they went to. That's the acknowledgement.
    pub fn submit(&self, es: &mut [Entry], durable: bool) -> Result<(), String> {
        for e in es.iter_mut() {
            e.source.clear();
            e.source.push_str("core");
            self.received[3].fetch_add(1, SeqCst);
            self.process(e);
        }
        if durable {
            return self.flush(true);
        }
        Ok(())
    }

    /// The core's entries to one action, straight to it and by no rule (A-1494): the audit log's copy
    /// must not depend on a rule that could be changed, and it is not offered to /log or its followers.
    /// An action that isn't there, or is disabled, is an error, so the core knows nothing was taken.
    pub fn forward(&self, action: &str, es: &mut [Entry], durable: bool) -> Result<(), String> {
        {
            let s = self.st.read().unwrap();
            let Some(a) = s.actions.get(action) else {
                return Err(format!("no action {action:?}"));
            };
            if a.cfg.disabled {
                return Err(format!("action {action:?} is disabled"));
            }
            if let Sink::Broken(b) = &*a.sink {
                b.taken.fetch_add(es.len() as u64, SeqCst);
                b.reported.fetch_add(es.len() as u64, SeqCst);
                return Err(format!(
                    "action {action:?} could not be made, so nothing was kept or sent: {}",
                    b.reason
                ));
            }
            for e in es.iter_mut() {
                e.source.clear();
                e.source.push_str("core");
                self.received[3].fetch_add(1, SeqCst);
                if e.id == 0 {
                    e.id = self.take_id();
                }
                if e.time.is_zero() {
                    e.time = Time::now();
                }
                if e.topic.is_empty() {
                    e.topic = "audit".into();
                }
                a.sink.deliver(e, a.cfg.facility);
            }
        }
        if durable {
            return self.flush(true);
        }
        Ok(())
    }

    pub fn flush(&self, durable: bool) -> Result<(), String> {
        let s = self.st.read().unwrap();
        let errs: Vec<String> = s
            .actions
            .values()
            .filter_map(|a| {
                a.sink
                    .flush(durable)
                    .err()
                    .map(|e| format!("action {}: {e}", a.cfg.name))
            })
            .collect();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    /// Routes one entry. Every matching rule fires, and an action gets an entry once however many
    /// rules send it there, with the first rule's facility.
    pub fn process(&self, e: &mut Entry) {
        if e.id == 0 {
            e.id = self.take_id();
        }
        if e.time.is_zero() {
            e.time = Time::now();
        }
        if e.topic.is_empty() {
            e.topic = "system".into();
        }
        let mut hit = false;
        {
            let s = self.st.read().unwrap();
            let mut done: Vec<&str> = Vec::with_capacity(8);
            let now = Instant::now();
            for r in s.cfg.rules() {
                if !r.matches(e.severity, &e.topic) {
                    continue;
                }
                hit = true;
                if let Some(m) = s.matched.get(&r.id) {
                    m.fetch_add(1, SeqCst);
                }
                if done.contains(&r.action.as_str()) {
                    continue;
                }
                done.push(&r.action);
                let Some(a) = s.actions.get(&r.action) else {
                    let fac = r.facility;
                    self.hold_or_count(&r.action, e, fac, &s);
                    continue;
                };
                if a.cfg.disabled {
                    continue;
                }
                let fac = if r.facility >= 0 {
                    r.facility
                } else {
                    a.cfg.facility
                };
                if let Some(b) = &a.bucket {
                    if !b.lock().unwrap().take(now) {
                        a.c.rate_dropped.fetch_add(1, SeqCst);
                        a.c.pending.fetch_add(1, SeqCst);
                        continue;
                    }
                }
                a.sink.deliver(e, fac);
            }
        }
        if !hit {
            self.unmatched.fetch_add(1, SeqCst);
        }
        let fl = self.followers.lock().unwrap();
        for f in fl.values() {
            if f.f.matches(e) && f.tx.try_send(e.clone()).is_err() {
                f.lost.fetch_add(1, SeqCst);
            }
        }
    }

    /// Processes what the sources offer, and keeps time: buffered writes flushed each second, drop
    /// notices once a minute, old files pruned each hour. When stop is set, what's held is written
    /// and synced, so a clean stop loses nothing.
    pub fn run(&self) {
        let rx = self.intake_rx.lock().unwrap();
        let mut sec = Instant::now() + Duration::from_secs(1);
        let mut hour = Instant::now() + Duration::from_secs(3600);
        self.prune();
        loop {
            if self.stop.load(SeqCst) {
                while let Ok(mut e) = rx.try_recv() {
                    self.intake_len.fetch_sub(1, SeqCst);
                    self.intake_budget.give(weight(&e));
                    self.process(&mut e);
                    self.processed.fetch_add(1, SeqCst);
                }
                self.close();
                self.written.store(self.processed.load(SeqCst), SeqCst);
                self.closed.store(true, SeqCst);
                return;
            }
            let now = Instant::now();
            match rx.recv_timeout(
                sec.saturating_duration_since(now)
                    .min(Duration::from_millis(200)),
            ) {
                Ok(mut e) => {
                    self.intake_len.fetch_sub(1, SeqCst);
                    self.intake_budget.give(weight(&e));
                    self.process(&mut e);
                    self.processed.fetch_add(1, SeqCst);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let now = Instant::now();
            if now >= sec {
                sec = now + Duration::from_secs(1);
                self.notices();
                let upto = self.processed.load(SeqCst);
                match self.flush(false) {
                    Ok(()) => self.written.store(upto, SeqCst),
                    Err(e) => crate::say_slowly("WARN", "writing logs", &[("error", &e)]),
                }
            }
            if now >= hour {
                hour = now + Duration::from_secs(3600);
                self.prune();
            }
        }
    }

    /// Writes and syncs everything, stops the senders, and settles the sequence numbers.
    pub fn close(&self) {
        let _ = self.flush(true);
        // Out of the lock first, so a sender that is slow to stop doesn't hold the pipeline
        let actions = std::mem::take(&mut self.st.write().unwrap().actions);
        let mut at = BTreeMap::new();
        at.insert("entry".to_string(), *self.next_id.lock().unwrap());
        for a in actions.values() {
            a.sink.close();
            #[cfg(target_os = "linux")]
            if let Sink::Remote(r) = &*a.sink {
                at.insert(a.cfg.name.clone(), r.seq());
            }
        }
        if let Err(e) = self.seqs.settle(&at) {
            crate::say(
                "WARN",
                "keeping sequence numbers",
                &[("error", &e.to_string())],
            );
        }
    }

    /// Each action that's dropped messages to its rate limit gets one line a minute saying how many,
    /// past its limit, so the gap is visible where the messages went.
    fn notices(&self) {
        let now = Instant::now();
        let s = self.st.read().unwrap();
        for a in s.actions.values() {
            if a.c.pending.load(SeqCst) == 0 {
                continue;
            }
            let mut last = a.c.last_notice.lock().unwrap();
            if let Some(l) = *last {
                if now.duration_since(l) < Duration::from_secs(60) {
                    continue;
                }
            }
            let n = a.c.pending.swap(0, SeqCst);
            *last = Some(now);
            let mut e = drop_notice(&a.cfg.name, n, "rate-limit", Time::now());
            e.id = self.take_id();
            a.sink.deliver(&e, a.cfg.facility);
        }
    }

    fn prune(&self) {
        let s = self.st.read().unwrap();
        let now = std::time::SystemTime::now();
        for a in s.actions.values() {
            if let Sink::Disk(d) = &*a.sink {
                d.lock().unwrap().prune(now);
            }
        }
    }

    /// Reads memory and disk actions. With none named, every one, and an entry in two of them is
    /// given once. Oldest first.
    pub fn read(&self, f: &Filter) -> Result<Vec<Entry>, String> {
        self.search(f, &AtomicBool::new(false), true)
    }

    /// read, for an asker who can go: stop ends a disk search early. Disk actions' files are
    /// searched on a search thread at the lowest priority (crate::search); with one_at_a_time, after
    /// any other such search, waiting a bounded time for it, which is what reads do. A follow's look
    /// back doesn't wait: the live lines after it are the point, and it's never refused.
    pub fn search(
        &self,
        f: &Filter,
        stop: &AtomicBool,
        one_at_a_time: bool,
    ) -> Result<Vec<Entry>, String> {
        self.search_held(f, stop, one_at_a_time, "").map(|r| r.0)
    }

    /// search, and with what it found the disk search's turn, when it took one: kept by the asker
    /// while it writes the reply, so one search's entries are held at a time (A-837). No lock is
    /// held with it.
    pub fn search_held(
        &self,
        f: &Filter,
        stop: &AtomicBool,
        one_at_a_time: bool,
        asker: &str,
    ) -> Result<(Vec<Entry>, Option<crate::search::Slot<'_>>), String> {
        let mut turn = None;
        let srcs: Vec<Arc<Sink>> = {
            let s = self.st.read().unwrap();
            if f.actions.is_empty() {
                s.actions
                    .values()
                    .filter(|a| a.sink.readable())
                    .map(|a| a.sink.clone())
                    .collect()
            } else {
                let mut v = Vec::new();
                for n in &f.actions {
                    let a = s.actions.get(n).ok_or_else(|| format!("no action {n:?}"))?;
                    if !a.sink.readable() {
                        return Err(format!(
                            "action {n} is {}, which can't be read back",
                            a.cfg.target
                        ));
                    }
                    v.push(a.sink.clone());
                }
                v
            }
        };
        // Memory read and disk buffers flushed here, at the asker's priority, under their locks
        let mut parts: Vec<Part> = Vec::with_capacity(srcs.len());
        for s in &srcs {
            match &**s {
                Sink::Memory(m) => parts.push(Part::Read(m.lock().unwrap().read(f))),
                Sink::Disk(d) => parts.push(Part::Files(d.lock().unwrap().prepare_read())),
                #[cfg(target_os = "linux")]
                Sink::Remote(_) => {}
                Sink::Broken(_) => {}
            }
        }
        if parts.iter().any(|p| matches!(p, Part::Files(_))) {
            turn = if one_at_a_time {
                Some(self.searches.take(stop, asker)?)
            } else {
                None
            };
            let found = self.searches.run(|| {
                let mut found = Vec::new();
                for p in &parts {
                    if let Part::Files(files) = p {
                        found.push(Disk::search(files, f, crate::sinks::SEARCH_LINE_MAX, stop));
                    }
                }
                found
            })?;
            let mut found = found.into_iter();
            for p in parts.iter_mut() {
                if let Part::Files(_) = p {
                    let (es, scan) = found.next().unwrap()?;
                    self.searches.count_lines_over(scan.lines_over);
                    *p = Part::Read(es);
                }
            }
        }
        // One action's entries are kept where they are, and several are put together in a list
        // made to size: the entries found are what's held, not a copy of them beside the first
        let mut lists: Vec<Vec<Entry>> = parts
            .into_iter()
            .filter_map(|p| match p {
                Part::Read(es) => Some(es),
                Part::Files(_) => None,
            })
            .collect();
        let mut out = if lists.len() == 1 {
            lists.pop().unwrap()
        } else {
            let mut out = Vec::with_capacity(lists.iter().map(Vec::len).sum());
            for es in lists {
                out.extend(es);
            }
            out
        };
        // An entry in two of them is given once, the first of it
        let mut seen = std::collections::HashSet::<u64>::with_capacity(out.len());
        out.retain(|e| seen.insert(e.id));
        drop(seen);
        // Ids are unique by now, so the order is total and a sort that needs no room of its own
        // gives the one a stable sort would
        out.sort_unstable_by(|a, b| {
            (a.time.secs, a.time.nanos, a.id).cmp(&(b.time.secs, b.time.nanos, b.id))
        });
        Ok((keep_newest(out, f.limit()), turn))
    }

    /// Entries matching f as they're processed, until cancelled. A follower that falls behind loses
    /// entries, and the count says how many.
    pub fn follow(&self, f: Filter) -> (u64, Receiver<Entry>, Arc<AtomicU64>) {
        let (tx, rx) = sync_channel(4096);
        let lost = Arc::new(AtomicU64::new(0));
        let fl = Arc::new(Follower {
            f,
            tx,
            lost: lost.clone(),
        });
        let id = self.next_f.fetch_add(1, SeqCst);
        self.followers.lock().unwrap().insert(id, fl);
        (id, rx, lost)
    }

    pub fn unfollow(&self, id: u64) {
        self.followers.lock().unwrap().remove(&id);
    }

    /// An action's test or clear.
    pub fn act(&self, name: &str, verb: &str) -> Result<(), String> {
        let a = self
            .st
            .read()
            .unwrap()
            .actions
            .get(name)
            .cloned()
            .ok_or_else(|| format!("no action {name:?}"))?;
        match verb {
            "test" => {
                let e = Entry {
                    id: self.take_id(),
                    time: Time::now(),
                    source: "logd".into(),
                    topic: "logging".into(),
                    severity: INFO,
                    program: "flintwall-logd".into(),
                    event: "test".into(),
                    object: name.into(),
                    message: format!("logging: test message for action {name}"),
                    ..Entry::new()
                };
                a.sink.deliver(&e, a.cfg.facility);
                a.sink.flush(true).map_err(|e| e.to_string())
            }
            "clear" => match &*a.sink {
                Sink::Memory(m) => {
                    m.lock().unwrap().clear();
                    Ok(())
                }
                Sink::Disk(d) => {
                    d.lock().unwrap().clear();
                    Ok(())
                }
                #[allow(unreachable_patterns)]
                _ => Err(format!(
                    "action {name} is {}, which has nothing to clear",
                    a.cfg.target
                )),
            },
            v => Err(format!("unknown action verb {v:?}")),
        }
    }

    /// A /dev/log datagram the kernel cut short because it was longer than the buffer it was read
    /// into. Counted, and said at most once a minute with the count so far.
    pub fn truncated(&self) {
        let n = self.syslog_truncated.fetch_add(1, SeqCst) + 1;
        if !say_due(&mut self.truncated_said.lock().unwrap(), Instant::now(), SAY_EVERY) {
            return;
        }
        crate::say(
            "WARN",
            "a syslog datagram was longer than logd reads and was cut",
            &[("truncated", &n.to_string())],
        );
    }

    pub fn truncated_count(&self) -> u64 {
        self.syslog_truncated.load(SeqCst)
    }

    /// How many entries the intake has taken so far.
    pub fn accepted(&self) -> u64 {
        self.accepted.load(SeqCst)
    }

    /// How many of the entries taken are known to have been written to the files by a flush that
    /// followed their processing: the first this many are as safe as the files are.
    pub fn written(&self) -> u64 {
        self.written.load(SeqCst)
    }

    /// The pipeline has stopped and written everything it held.
    pub fn closed(&self) -> bool {
        self.closed.load(SeqCst)
    }

    /// The bytes /dev/log's reader may hold for its parser.
    pub fn devlog_bytes(&self) -> usize {
        self.o.devlog_bytes
    }

    /// Holds the config for writing, as a change in progress does: what reads it waits.
    #[cfg(test)]
    pub fn hold_config(&self) -> impl Sized + '_ {
        self.st.write().unwrap()
    }

    /// A request refused before it was served: over a limit, unreadable, or from a sender who may
    /// not make it. Counted, and said at most once a minute with the count so far, so a sender
    /// can't fill logd's own log with them (L-3).
    pub fn refused(&self, uid: Option<u32>, why: &str) {
        let n = self.refused.fetch_add(1, SeqCst) + 1;
        if !say_due(&mut self.refused_said.lock().unwrap(), Instant::now(), SAY_EVERY) {
            return;
        }
        let uid = uid
            .map(|u| u.to_string())
            .unwrap_or_else(|| "unknown".into());
        crate::say(
            "WARN",
            "a request was refused",
            &[("uid", &uid), ("error", why), ("refused", &n.to_string())],
        );
    }

    /// Everything logd counts, as JSON: Go's Status.
    pub fn status_json(&self, b: &mut Vec<u8>) {
        use flintwall_connlog::json::{append_i64, append_str, append_u64};
        let s = self.st.read().unwrap();
        b.extend_from_slice(b"{\"revision\":");
        append_i64(b, s.cfg.revision);
        b.extend_from_slice(b",\"config-hash\":");
        append_str(b, s.cfg.hash().as_bytes());
        b.extend_from_slice(if s.kept {
            b",\"from-core\":true"
        } else {
            b",\"from-core\":false"
        });
        if !s.config_err.is_empty() {
            b.extend_from_slice(b",\"config-error\":");
            append_str(b, s.config_err.as_bytes());
        }
        b.extend_from_slice(b",\"started\":\"");
        self.started.append_rfc3339nano(b);
        b.push(b'"');
        b.extend_from_slice(format!(",\"uptime-ms\":{}", self.started_mono.elapsed().as_millis()).as_bytes());
        for (k, arr) in [("received", &self.received), ("dropped", &self.dropped)] {
            b.extend_from_slice(format!(",\"{k}\":{{").as_bytes());
            // json.Marshal sorts a map's keys
            let mut names: Vec<(usize, &str)> = SOURCES.iter().copied().enumerate().collect();
            names.sort_by_key(|x| x.1);
            for (n, (i, src)) in names.iter().enumerate() {
                if n > 0 {
                    b.push(b',');
                }
                append_str(b, src.as_bytes());
                b.push(b':');
                append_u64(b, arr[*i].load(SeqCst));
            }
            b.push(b'}');
        }
        b.extend_from_slice(b",\"unmatched\":");
        append_u64(b, self.unmatched.load(SeqCst));
        b.extend_from_slice(b",\"no-action\":");
        append_u64(b, self.no_action.load(SeqCst));
        b.extend_from_slice(b",\"intake\":");
        append_u64(b, self.intake_len.load(SeqCst) as u64);
        b.extend_from_slice(b",\"refused\":");
        append_u64(b, self.refused.load(SeqCst));
        b.extend_from_slice(b",\"sequence-write-errors\":");
        append_u64(b, self.seqs.write_errors());
        b.extend_from_slice(b",\"sequence-read-errors\":");
        append_u64(b, self.seqs.read_errors());
        b.extend_from_slice(b",\"syslog-truncated\":");
        append_u64(b, self.syslog_truncated.load(SeqCst));
        b.extend_from_slice(b",\"read-replies-cut\":");
        append_u64(b, self.searches.cut());
        b.extend_from_slice(b",\"searches-refused\":");
        append_u64(b, self.searches.refused());
        b.extend_from_slice(b",\"search-lines-skipped\":");
        append_u64(b, self.searches.lines_over());
        let p = self.searches.priority();
        if !p.is_empty() {
            b.extend_from_slice(b",\"search-priority\":");
            append_str(b, p.as_bytes());
        }
        b.extend_from_slice(b",\"worker-memory-limit\":");
        append_u64(b, self.o.worker_memory);
        b.extend_from_slice(b",\"worker-restarts\":");
        append_u64(b, self.o.worker_restarts);
        if !self.o.worker_last_exit.is_empty() {
            b.extend_from_slice(b",\"worker-last-exit\":");
            append_str(b, self.o.worker_last_exit.as_bytes());
        }
        b.extend_from_slice(b",\"actions\":{");
        for (n, (name, a)) in s.actions.iter().enumerate() {
            if n > 0 {
                b.push(b',');
            }
            let mut st = a.sink.status();
            st.insert(
                "dropped-rate-limit".into(),
                V::U(a.c.rate_dropped.load(SeqCst)),
            );
            st.insert("target".into(), V::S(a.cfg.target.clone()));
            let errs = a.c.errors.load(SeqCst);
            if errs > 0 {
                st.insert("setup-errors".into(), V::U(errs));
            }
            append_str(b, name.as_bytes());
            b.push(b':');
            crate::status::append_map(b, &st);
        }
        b.extend_from_slice(b"},\"rules\":{");
        let mut ids: Vec<&String> = s.matched.keys().collect();
        ids.sort();
        for (n, id) in ids.iter().enumerate() {
            if n > 0 {
                b.push(b',');
            }
            append_str(b, id.as_bytes());
            b.push(b':');
            append_u64(b, s.matched[*id].load(SeqCst));
        }
        b.extend_from_slice(b"}}");
    }

    pub fn received(&self, source: &str) -> u64 {
        source_index(source)
            .map(|i| self.received[i].load(SeqCst))
            .unwrap_or(0)
    }

    pub fn dropped(&self, source: &str) -> u64 {
        source_index(source)
            .map(|i| self.dropped[i].load(SeqCst))
            .unwrap_or(0)
    }

    pub fn state_dir(&self) -> &Path {
        &self.o.state_dir
    }

    pub fn with_config<T>(&self, f: impl FnOnce(&Config) -> T) -> T {
        f(&self.st.read().unwrap().cfg)
    }
}

fn mkdir(p: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(p)?.permissions().mode() & 0o7777;
        if m & !mode != 0 {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
        }
    }
    let _ = mode;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{defaults, Rule};
    use crate::entry::{DEBUG, WARNING};

    thread_local! {
        /// Set by make_sink when it ran with the state's write lock held by this thread.
        pub static MADE_UNDER_LOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn e(topic: &str, sev: u8, msg: &str) -> Entry {
        Entry {
            topic: topic.into(),
            severity: sev,
            message: msg.into(),
            ..Entry::new()
        }
    }

    fn open(name: &str) -> (Arc<Logd>, crate::testutil::TempDir) {
        let d = crate::testutil::tempdir(name);
        (
            Logd::new(Options::new(&d.join("state"), &d.join("log"))).unwrap(),
            d,
        )
    }

    /// The measurement, run by hand:
    ///   cargo test --release -p flintwall-logd --lib -- --ignored bench_process --nocapture
    /// The pipeline thread's own cost: a firewall entry of fifteen fields routed to nothing, to one
    /// memory action, to one remote action (a collector on loopback that reads and discards), to
    /// both, and to both with a follower whose text filter matches nothing. Entries a second through process(), and the
    /// allocations each makes. The rate a source can offer is what it must keep up with.
    #[test]
    #[ignore]
    fn bench_process() {
        use crate::config::Action;
        use std::io::Read;
        const N: u64 = 500_000;
        let fw = |i: u64| Entry {
            topic: "firewall".into(),
            severity: INFO,
            source: "nflog".into(),
            program: "kernel".into(),
            object: "lan-web".into(),
            event: "drop".into(),
            message: format!("drop lan-web in=eth1 out=eth2 src=192.0.2.{} dst=2001:db8::{i:x}", i % 250),
            fields: crate::entry::Fields::of(&[
                ("rule", "lan-web"),
                ("action", "drop"),
                ("zone-pair", "LAN->WAN"),
                ("in", "eth1"),
                ("out", "eth2"),
                ("proto", "tcp"),
                ("src", "192.0.2.10"),
                ("dst", "2001:db8::10"),
                ("sport", "40000"),
                ("dport", "443"),
                ("len", "60"),
                ("ttl", "64"),
                ("flags", "SYN"),
                ("mark", "0"),
                ("ct", "new"),
            ]),
            ..Entry::new()
        };
        // P6 (LOGD-PIPE-1): two remote actions as well, on the box's own hardware
        let cases: [(&[&str], bool); 7] = [
            (&[], false),
            (&["m"], false),
            (&["r"], false),
            (&["m", "r"], false),
            (&["m", "r"], true),
            (&["r", "r2"], false),
            (&["m", "r", "r2"], false),
        ];
        for round in 0..2 {
            for (routes, follow) in cases {
                let (l, _d) = open("bench-process");
                let collector = || {
                    let col = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let port = col.local_addr().unwrap().port();
                    std::thread::spawn(move || {
                        if let Ok((mut c, _)) = col.accept() {
                            let mut b = vec![0u8; 1 << 20];
                            while c.read(&mut b).unwrap_or(0) > 0 {}
                        }
                    });
                    port
                };
                let (port, port2) = (collector(), collector());
                let (mut c, _) = l.config();
                c.actions = Some(vec![
                    Action {
                        name: "m".into(),
                        target: "memory".into(),
                        memory_lines: 65535,
                        ..Default::default()
                    },
                    Action {
                        name: "r".into(),
                        target: "remote".into(),
                        remote: "127.0.0.1".into(),
                        remote_port: port as i64,
                        protocol: "tcp".into(),
                        format: "rfc5424".into(),
                        queue_size: 1_000_000,
                        ..Default::default()
                    },
                    Action {
                        name: "r2".into(),
                        target: "remote".into(),
                        remote: "127.0.0.1".into(),
                        remote_port: port2 as i64,
                        protocol: "tcp".into(),
                        format: "rfc5424".into(),
                        queue_size: 1_000_000,
                        ..Default::default()
                    },
                ]);
                c.rules = Some(
                    routes
                        .iter()
                        .map(|a| Rule {
                            id: format!("all-{a}"),
                            topics: vec![],
                            severity: DEBUG,
                            action: a.to_string(),
                            facility: -1,
                            disabled: false,
                        })
                        .collect(),
                );
                l.set_config(c).unwrap();
                let _f = follow.then(|| {
                    l.follow(Filter {
                        text: "matches nothing at all".into(),
                        ..Default::default()
                    })
                });
                let es: Vec<Entry> = (0..N).map(fw).collect();
                let t = Instant::now();
                let (n_alloc, _) = crate::testutil::count_allocs(|| {
                    for mut e in es {
                        l.process(&mut e);
                    }
                });
                let dt = t.elapsed();
                println!(
                    "round {round}, to {routes:?}, follower with a text filter {follow}: {N} entries in {dt:?} = {:.0} a second, {:.1} allocations an entry",
                    N as f64 / dt.as_secs_f64(),
                    n_alloc as f64 / N as f64
                );
                l.stop.store(true, SeqCst);
            }
        }
    }

    /// A-1494: forward reaches the named action with no rule, and not the others. Controls: the same
    /// entry submitted by rule goes nowhere, and an action that isn't there is an error.
    #[test]
    fn forward_goes_to_the_named_action_without_a_rule() {
        let (l, _dir) = open("forward");
        let mut audit = e("connection", INFO, "an audit record");
        l.submit(std::slice::from_mut(&mut audit), false).unwrap();
        let none = l.read(&Filter { actions: vec!["memory".into()], ..Default::default() }).unwrap();
        assert!(none.is_empty(), "control: a rule-routed audit entry reached memory");
        let mut f = e("connection", INFO, "forwarded");
        l.forward("memory", std::slice::from_mut(&mut f), false).unwrap();
        let got = l.read(&Filter { actions: vec!["memory".into()], ..Default::default() }).unwrap();
        assert_eq!(got.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), vec!["forwarded"]);
        let fw = l.read(&Filter { actions: vec!["firewall".into()], ..Default::default() }).unwrap();
        assert!(fw.is_empty(), "forward reached an action it wasn't sent to");
        assert!(l.forward("nope", &mut [e("connection", INFO, "x")], false).is_err());
    }

    /// A remote action whose spool can't be made (here a file stands where its directory
    /// goes) took entries into a one-line ring and acknowledged an audit forward for them. It must
    /// refuse what it can't keep, say why in status, and be made again when the fault is gone. The
    /// controls: the same action with a usable spool, and the memory action, both take a forward.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_action_that_could_not_be_made_refuses_what_it_cannot_keep_and_says_why() {
        for usable in [true, false] {
            let d = crate::testutil::tempdir("broken-action");
            let (state, log) = (d.join("state"), d.join("log"));
            std::fs::create_dir_all(&state).unwrap();
            std::fs::create_dir_all(&log).unwrap();
            if !usable {
                std::fs::write(log.join("spool"), b"a file where the spool's directory goes").unwrap();
            }
            let mut c = defaults();
            c.actions.as_mut().unwrap().push(Action {
                name: "col".into(),
                target: "remote".into(),
                remote: "127.0.0.1".into(),
                remote_port: 9,
                protocol: "tcp".into(),
                queue_to_disk: true,
                ..Default::default()
            });
            c.rules.as_mut().unwrap().push(Rule {
                id: "to-col".into(),
                action: "col".into(),
                severity: DEBUG,
                facility: -1,
                ..Default::default()
            });
            c.normalize();
            c.validate().unwrap();
            config::save(&state, &c).unwrap();
            let l = Logd::new(Options::new(&state, &log)).unwrap();
            let mut f = e("audit", INFO, "an audit record");
            let r = l.forward("col", std::slice::from_mut(&mut f), true);
            let mut st = Vec::new();
            l.status_json(&mut st);
            let st = String::from_utf8(st).unwrap();
            if usable {
                r.expect("control: an action that was made takes a forward");
                assert!(!st.contains("setup-error"), "{st}");
            } else {
                let err = r.expect_err("a forward to an action that could not be made was acknowledged");
                assert!(err.contains("could not be made"), "{err}");
                assert!(st.contains(r#""setup-error":"#), "status says nothing: {st}");
                // A durable submit that a rule sends there fails too, and one it does not reach does not
                let r = l.submit(&mut [e("system", WARNING, "routed to col")], true);
                assert!(r.is_err(), "a durable submit was acknowledged into nothing");
                // The fault goes: the sink is made again, the forward is taken, the status clears
                std::fs::remove_file(log.join("spool")).unwrap();
                l.retry_broken(Duration::from_secs(3600));
                let mut st = Vec::new();
                l.status_json(&mut st);
                assert!(
                    String::from_utf8(st).unwrap().contains("setup-error"),
                    "made again before its time"
                );
                l.retry_broken(Duration::ZERO);
                l.forward("col", std::slice::from_mut(&mut f), true)
                    .expect("the action was not made again");
                let mut st = Vec::new();
                l.status_json(&mut st);
                let st = String::from_utf8(st).unwrap();
                assert!(!st.contains("setup-error"), "{st}");
            }
            let mut m = e("audit", INFO, "to memory");
            l.forward("memory", std::slice::from_mut(&mut m), true)
                .expect("control: the memory action takes a forward");
            l.close();
        }
    }

    /// L-15: turning queue-to-disk off removes the action's spool, as removing the action does. The
    /// control: with it left on, the spool stays across a change of another setting.
    #[cfg(target_os = "linux")]
    #[test]
    fn turning_queue_to_disk_off_does_not_leave_a_spool_behind() {
        for off in [false, true] {
            let d = crate::testutil::tempdir("spool-off");
            let (state, log) = (d.join("state"), d.join("log"));
            std::fs::create_dir_all(&state).unwrap();
            std::fs::create_dir_all(&log).unwrap();
            let mut c = defaults();
            c.actions.as_mut().unwrap().push(Action {
                name: "col".into(),
                target: "remote".into(),
                remote: "127.0.0.1".into(),
                remote_port: 9,
                protocol: "tcp".into(),
                queue_to_disk: true,
                ..Default::default()
            });
            c.normalize();
            c.validate().unwrap();
            config::save(&state, &c).unwrap();
            let l = Logd::new(Options::new(&state, &log)).unwrap();
            let spool = log.join("spool").join("col");
            assert!(spool.is_dir(), "the spool was made");
            let mut c2 = c.clone();
            for a in c2.actions.as_mut().unwrap() {
                if a.name == "col" {
                    if off {
                        a.queue_to_disk = false;
                    } else {
                        a.remote_port = 10;
                    }
                }
            }
            c2.normalize();
            l.set_config(c2).unwrap();
            assert_eq!(spool.exists(), !off, "queue-to-disk off = {off}");
            l.close();
        }
    }

    /// An action remade under its name for the same collector keeps what it counted (its queue
    /// carries over, so the count of lines it dropped from a full queue must), and one for another
    /// collector starts again. The flood test of the lab adds the counters up and found 2,000 to
    /// 3,500 lines of 450,000 in none of them after six remakes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_remade_action_keeps_its_counts_for_the_same_collector() {
        for port in [9, 10] {
            let d = crate::testutil::tempdir("carry-counts");
            let (state, log) = (d.join("state"), d.join("log"));
            std::fs::create_dir_all(&state).unwrap();
            std::fs::create_dir_all(&log).unwrap();
            let mut c = defaults();
            c.actions.as_mut().unwrap().push(Action {
                name: "col".into(),
                target: "remote".into(),
                remote: "127.0.0.1".into(),
                remote_port: 9,
                protocol: "tcp".into(),
                queue_size: 2,
                ..Default::default()
            });
            c.rules.as_mut().unwrap().push(Rule {
                id: "to-col".into(),
                action: "col".into(),
                severity: DEBUG,
                facility: -1,
                ..Default::default()
            });
            c.normalize();
            c.validate().unwrap();
            config::save(&state, &c).unwrap();
            let l = Logd::new(Options::new(&state, &log)).unwrap();
            let read = |l: &Logd| field(l, "dropped-queue-full").expect("dropped-queue-full");
            for i in 0..8 {
                l.submit(&mut [e("system", WARNING, &format!("line {i}"))], false).unwrap();
            }
            let before = (0..100)
                .map(|_| {
                    std::thread::sleep(Duration::from_millis(50));
                    read(&l)
                })
                .find(|n| *n > 0)
                .expect("control: a full queue counts what it dropped");
            // What the queue holds is waiting, and is still accounted for after the remake
            let queued = field(&l, "queued").expect("queued");
            assert!(queued > 0, "control: lines wait for the collector");
            // The time away goes on across a remake for the same collector
            std::thread::sleep(Duration::from_millis(1100));
            let away = field(&l, "unconnected-seconds").expect("control: the time away is said");
            assert!(away >= 1, "control: away {away} s");
            let mut c2 = c.clone();
            for a in c2.actions.as_mut().unwrap() {
                if a.name == "col" {
                    a.queue_size = 3;
                    a.remote_port = port;
                }
            }
            c2.normalize();
            l.set_config(c2).unwrap();
            let after = read(&l);
            let queued_after = field(&l, "queued").unwrap_or(0);
            if port == 9 {
                assert!(after >= before, "the same collector: {before} dropped, then {after}");
                assert_eq!(
                    queued_after + (after - before),
                    queued,
                    "the same collector: {queued} waiting before, {queued_after} waiting and {} more dropped after",
                    after - before
                );
                let away_after = field(&l, "unconnected-seconds").unwrap_or(0);
                assert!(away_after >= away, "the time away started again: {away} s, then {away_after} s");
            } else {
                assert_eq!(after, 0, "another collector starts again: {after}");
                assert_eq!(queued_after, queued, "another collector is given what was waiting");
                assert!(field(&l, "unconnected-seconds").unwrap_or(0) < away, "another collector's time away starts again");
            }
            l.close();
        }
    }

    /// A number in a remote action's status, by its name (the first action that has it).
    #[cfg(target_os = "linux")]
    fn field(l: &Logd, name: &str) -> Option<u64> {
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        let key = format!("\"{name}\":");
        let at = st.find(&key)? + key.len();
        st[at..]
            .trim_start_matches([' ', '"'])
            .split(|ch: char| !ch.is_ascii_digit())
            .next()?
            .parse::<u64>()
            .ok()
    }

    /// A change of the settings a remote action does not use (the retention, a disk
    /// action's) does not remake it: what it holds and its time away are as they were. Control: a
    /// change it uses (the host name) remakes it, and the time away, for the same collector, goes on.
    /// And when a spooled action's remake has no spool, the lines the spool held are counted dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_settings_change_a_remote_action_does_not_use_leaves_it() {
        let d = crate::testutil::tempdir("settings-remake");
        let (state, log) = (d.join("state"), d.join("log"));
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&log).unwrap();
        let mut c = defaults();
        c.actions.as_mut().unwrap().push(Action {
            name: "col".into(),
            target: "remote".into(),
            remote: "127.0.0.1".into(),
            remote_port: 9,
            protocol: "tcp".into(),
            queue_size: 100,
            queue_to_disk: true,
            ..Default::default()
        });
        c.rules.as_mut().unwrap().push(Rule {
            id: "to-col".into(),
            action: "col".into(),
            severity: DEBUG,
            facility: -1,
            ..Default::default()
        });
        c.normalize();
        c.validate().unwrap();
        config::save(&state, &c).unwrap();
        let l = Logd::new(Options::new(&state, &log)).unwrap();
        for i in 0..5 {
            l.submit(&mut [e("system", WARNING, &format!("line {i}"))], false).unwrap();
        }
        assert!(
            (0..100).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                field(&l, "queued") == Some(5)
            }),
            "control: five lines wait"
        );
        let sink = |l: &Logd| l.st.read().unwrap().actions.get("col").map(|a| Arc::as_ptr(&a.sink) as usize);
        let first = sink(&l);
        let mut c2 = c.clone();
        c2.retention += 3_600_000_000_000;
        c2.normalize();
        l.set_config(c2.clone()).unwrap();
        assert_eq!(sink(&l), first, "the retention remade a remote action");
        let mut c3 = c2.clone();
        c3.hostname = "other-name".into();
        c3.normalize();
        l.set_config(c3.clone()).unwrap();
        assert_ne!(sink(&l), first, "control: the host name remakes it");
        assert_eq!(field(&l, "queued"), Some(5), "control: the spool reopened holds the five");
        // the spool turned off: its five lines go with it, counted
        let before = field(&l, "dropped-queue-full").unwrap();
        let mut c4 = c3.clone();
        for a in c4.actions.as_mut().unwrap() {
            if a.name == "col" {
                a.queue_to_disk = false;
            }
        }
        c4.normalize();
        l.set_config(c4).unwrap();
        assert_eq!(field(&l, "dropped-queue-full").unwrap(), before + 5, "a spool's lines lost with it are counted");
        l.close();
    }

    /// A spooled action is made with no lock on the pipeline, as its spool is scanned whole.
    /// The detector's own control: make_sink run with the write lock held is seen.
    #[cfg(target_os = "linux")]
    #[test]
    fn new_sinks_are_made_with_no_lock_on_the_pipeline() {
        let (l, _dir) = open("make-no-lock");
        let mut c = defaults();
        c.actions.as_mut().unwrap().push(Action {
            name: "col".into(),
            target: "remote".into(),
            remote: "127.0.0.1".into(),
            remote_port: 9,
            protocol: "tcp".into(),
            queue_to_disk: true,
            ..Default::default()
        });
        c.normalize();
        MADE_UNDER_LOCK.with(|c| c.set(false));
        {
            let _w = l.st.write().unwrap();
            let a = c.actions()[3].clone();
            let _ = l.make_sink(&a, &Settings::default());
        }
        assert!(
            MADE_UNDER_LOCK.with(|c| c.get()),
            "control: the detector can't see a lock"
        );
        MADE_UNDER_LOCK.with(|c| c.set(false));
        l.set_config(c).unwrap();
        assert!(
            !MADE_UNDER_LOCK.with(|c| c.get()),
            "a sink was made under the state's write lock"
        );
        l.close();
    }

    /// An entry a rule sends to an action that is out of the pipeline (being remade) is
    /// counted, not lost unseen. The control is the same entry with the action in place: no count.
    #[test]
    fn an_entry_for_an_action_being_remade_is_counted() {
        let (l, _dir) = open("noaction");
        l.submit(&mut [e("auth", WARNING, "a")], false).unwrap();
        assert_eq!(l.no_action.load(SeqCst), 0, "control: every action in place");
        let gone = l.st.write().unwrap().actions.remove("memory").unwrap();
        l.submit(&mut [e("auth", WARNING, "b")], false).unwrap();
        assert_eq!(l.no_action.load(SeqCst), 1);
        let mut b = Vec::new();
        l.status_json(&mut b);
        assert!(String::from_utf8_lossy(&b).contains("\"no-action\":1"));
        l.st.write().unwrap().actions.insert("memory".into(), gone);
        l.close();
    }

    thread_local! {
        /// Run by apply between closing what is going and putting the new sinks in: what a line that
        /// arrives in that window sees.
        pub(super) static IN_REMAKE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// LOGD-REMAKE-LOSS-1: lines that arrive while an action is being remade go to the new one, in
    /// order, and are not lost. The control: with no change going on a line to a missing action is
    /// counted as before (the test above), and a line for an action the change removes is counted.
    #[test]
    fn lines_during_a_remake_reach_the_new_action_in_order() {
        let (l, _dir) = open("remake-keep");
        let mut c = defaults();
        l.set_config(c.clone()).unwrap();
        l.submit(&mut [e("auth", WARNING, "before")], false).unwrap();
        for a in c.actions.as_mut().unwrap() {
            if a.name == "disk" {
                a.disk_file_count += 1;
            }
        }
        c.normalize();
        let l2 = l.clone();
        IN_REMAKE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                l2.submit(&mut [e("auth", WARNING, "during 1"), e("auth", WARNING, "during 2")], false).unwrap();
            }))
        });
        l.set_config(c).unwrap();
        l.submit(&mut [e("auth", WARNING, "after")], false).unwrap();
        assert_eq!(l.no_action.load(SeqCst), 0, "nothing was lost to a missing action");
        let got = l
            .read(&Filter { actions: vec!["disk".into()], ..Default::default() })
            .unwrap();
        let msgs: Vec<&str> = got.iter().map(|e| e.message.as_str()).collect();
        assert_eq!(msgs, ["before", "during 1", "during 2", "after"], "the disk action's lines, in order");
        // control: the memory action, which was not remade, has the same four
        let mem = l.read(&Filter { actions: vec!["memory".into()], ..Default::default() }).unwrap();
        assert_eq!(mem.len(), 4);
        l.close();
    }

    /// The bound: past what the hold may weigh the line is counted as lost, as it was.
    #[test]
    fn lines_past_the_hold_are_counted() {
        let (l, _dir) = open("remake-bound");
        let h = Held { by_action: [("disk".to_string(), Vec::new())].into(), bytes: HELD_MAX_BYTES };
        *l.held.lock().unwrap() = Some(h);
        let s = l.st.read().unwrap();
        l.hold_or_count("disk", &e("auth", WARNING, "x"), -1, &s);
        l.hold_or_count("nowhere", &e("auth", WARNING, "y"), -1, &s);
        drop(s);
        assert_eq!(l.no_action.load(SeqCst), 2, "full, and not being remade");
        *l.held.lock().unwrap() = Some(Held { by_action: [("disk".to_string(), Vec::new())].into(), bytes: 0 });
        let s = l.st.read().unwrap();
        l.hold_or_count("disk", &e("auth", WARNING, "z"), -1, &s);
        drop(s);
        assert_eq!(l.no_action.load(SeqCst), 2, "control: room, so kept");
        l.close();
    }

    /// Status carries how long the worker has run by its monotonic clock, and the
    /// memory limit the parent put on it. Controls: a worker that has run a while says more than one that
    /// has not, and the limit is what was set, not a default.
    #[test]
    fn status_says_the_workers_uptime_and_memory_limit() {
        let d = crate::testutil::tempdir("status-uptime");
        let mut o = Options::new(&d.join("state"), &d.join("log"));
        o.worker_memory = 3 << 30;
        let l = Logd::new(o).unwrap();
        let get = |l: &Logd, key: &str| -> u64 {
            let mut b = Vec::new();
            l.status_json(&mut b);
            let t = String::from_utf8(b).unwrap();
            let at = t.find(&format!("\"{key}\":")).unwrap_or_else(|| panic!("no {key} in {t}")) + key.len() + 3;
            t[at..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap()
        };
        assert_eq!(get(&l, "worker-memory-limit"), 3 << 30);
        let first = get(&l, "uptime-ms");
        std::thread::sleep(Duration::from_millis(150));
        let second = get(&l, "uptime-ms");
        assert!(second >= first + 100, "{first} then {second}");
        assert!(second < 60_000, "a worker just started has run seconds, not a wall-clock epoch: {second}");
        l.close();
    }

    #[test]
    fn defaults_route_by_topic_and_severity() {
        let (l, _dir) = open("route");
        l.submit(
            &mut [e("auth", WARNING, "a"),
                e("firewall", DEBUG, "f"),
                e("system", DEBUG, "too low"),
                e("connection", INFO, "c")],
            false,
        )
        .unwrap();
        let mem = l
            .read(&Filter {
                actions: vec!["memory".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            mem.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(),
            vec!["a"]
        );
        let fw = l
            .read(&Filter {
                actions: vec!["firewall".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(fw.len(), 1);
        // Read from every action, an entry in memory and on disk is given once
        let all = l.read(&Filter::default()).unwrap();
        assert_eq!(
            all.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(),
            vec!["a", "f"]
        );
        assert_eq!(l.unmatched.load(SeqCst), 2, "debug system and connection");
        assert!(l
            .read(&Filter {
                actions: vec!["nope".into()],
                ..Default::default()
            })
            .is_err());
        // Two rules to one action: it gets the entry once, and both rules count it
        let mut c = defaults();
        c.rules.as_mut().unwrap().push(Rule {
            id: "again".into(),
            severity: DEBUG,
            action: "memory".into(),
            facility: -1,
            ..Default::default()
        });
        l.set_config(c).unwrap();
        l.submit(&mut [e("auth", WARNING, "twice?")], false)
            .unwrap();
        let mem = l
            .read(&Filter {
                actions: vec!["memory".into()],
                text: "twice".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(mem.len(), 1);
        // Read back gives an id once anyway: what the ring took is the count
        let before = l.st.read().unwrap().actions["memory"].sink.status()["messages-sent"].clone();
        l.submit(&mut [e("auth", WARNING, "once")], false)
            .unwrap();
        let after = l.st.read().unwrap().actions["memory"].sink.status()["messages-sent"].clone();
        match (before, after) {
            (V::U(b), V::U(a)) => {
                assert_eq!(a, b + 1, "one entry, two rules, the ring takes it once")
            }
            x => panic!("{x:?}"),
        }
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        assert!(
            st.contains(r#""again":2"#) && st.contains(r#""default-memory":3"#),
            "{st}"
        );
    }

    /// An action that is going winds down outside the pipeline's lock. The disk action's
    /// mutex is held by the test, so closing it blocks like a sender stuck on a dead collector.
    /// Whatever the pipeline does meanwhile has to finish, and must not wait for the close.
    #[test]
    fn a_slow_wind_down_does_not_hold_the_pipeline() {
        use std::sync::mpsc::channel;
        let (l, _dir) = open("slowclose");
        let going = l.st.read().unwrap().actions["disk"].clone();
        let Sink::Disk(d) = &*going.sink else {
            panic!("the default disk action isn't a disk")
        };
        let hold = d.lock().unwrap();
        let mut c = defaults();
        c.actions.as_mut().unwrap().retain(|a| a.name != "disk");
        c.rules.as_mut().unwrap().retain(|r| r.action != "disk");
        let (done_tx, done_rx) = channel();
        let l2 = l.clone();
        let applier = std::thread::spawn(move || {
            let r = l2.set_config(c);
            let _ = done_tx.send(());
            r
        });
        // The change is under way, stuck closing the disk action
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            done_rx.try_recv().is_err(),
            "the change finished while the close was held: the test holds nothing"
        );
        // The pipeline: a process() to an action that stays, and a reader of the config
        let (tx, rx) = channel();
        let l3 = l.clone();
        std::thread::spawn(move || {
            l3.process(&mut e("firewall", DEBUG, "during the change"));
            l3.with_config(|c| c.actions().len());
            let _ = tx.send(());
        });
        let waited = rx.recv_timeout(Duration::from_secs(2));
        drop(hold); // let the close finish, pass or fail
        applier.join().unwrap().unwrap();
        assert!(
            waited.is_ok(),
            "process() and with_config() waited for a wind-down"
        );
        // The control: the change did apply, and the action that stayed took the entry
        assert!(!l.st.read().unwrap().actions.contains_key("disk"));
        let fw = l
            .read(&Filter {
                actions: vec!["firewall".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(fw.len(), 1);
    }

    #[test]
    fn acknowledged_survives_a_crash() {
        let (l, d) = open("ack");
        l.submit(&mut [e("commit", WARNING, "committed")], true)
            .unwrap();
        // No close: the file is read as a fresh logd would after a kill
        let data = std::fs::read_to_string(d.join("log").join("log")).unwrap();
        assert!(data.contains("committed"));
        // The control: without durable, nothing has been written yet
        let (l2, d2) = open("ack-control");
        l2.submit(&mut [e("commit", WARNING, "buffered")], false)
            .unwrap();
        assert!(!std::fs::read_to_string(d2.join("log").join("log"))
            .unwrap_or_default()
            .contains("buffered"));
    }

    #[test]
    fn rate_limits_drop_count_and_say_so() {
        let (l, _dir) = open("rate");
        let mut c = defaults();
        c.actions.as_mut().unwrap()[0].rate_limit = 2;
        c.actions.as_mut().unwrap()[0].rate_limit_burst = 2;
        l.set_config(c).unwrap();
        l.submit(
            &mut (0..10)
                .map(|i| e("system", WARNING, &format!("m{i}")))
                .collect::<Vec<_>>(),
            false,
        )
        .unwrap();
        let mem = l
            .read(&Filter {
                actions: vec!["memory".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(mem.len(), 2);
        l.notices();
        let mem = l
            .read(&Filter {
                actions: vec!["memory".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            mem.last().unwrap().text(),
            "logging: action=memory dropped=8 reason=rate-limit"
        );
        let mut st = Vec::new();
        l.status_json(&mut st);
        assert!(String::from_utf8(st)
            .unwrap()
            .contains(r#""dropped-rate-limit":8"#));
    }

    #[test]
    fn a_change_leaves_other_actions_alone() {
        let (l, _dir) = open("change");
        l.submit(&mut [e("system", WARNING, "kept")], false)
            .unwrap();
        let before = l.st.read().unwrap().actions["memory"].sink.clone();
        let disk = l.st.read().unwrap().actions["disk"].sink.clone();
        let mut c = defaults();
        c.actions.as_mut().unwrap()[1].memory_lines = 5; // firewall's ring
        c.revision = 3;
        l.set_config(c).unwrap();
        assert!(Arc::ptr_eq(
            &before,
            &l.st.read().unwrap().actions["memory"].sink
        ));
        assert!(
            Arc::ptr_eq(&disk, &l.st.read().unwrap().actions["disk"].sink),
            "an action that didn't change is the same one"
        );
        assert_eq!(
            l.read(&Filter {
                actions: vec!["memory".into()],
                ..Default::default()
            })
            .unwrap()[0]
                .message,
            "kept"
        );
        // Refused whole: the one in use stays
        let mut bad = defaults();
        bad.rules.as_mut().unwrap().push(Rule {
            id: "x".into(),
            action: "missing".into(),
            ..Default::default()
        });
        assert!(l.set_config(bad).is_err());
        assert_eq!(l.config().0.revision, 3);
        // And kept: a new logd starts with it
        drop(l);
    }

    /// One disk search at a time: a read of a disk action while another search runs waits, and past
    /// the bound is refused with the reason, counted in status. The controls: a memory action's read
    /// beside it, and a follow's look back, aren't held up; a read once it ends is served. A line
    /// over the bound in a disk file is counted in status.
    #[test]
    fn a_disk_search_waits_for_the_one_running_and_is_refused_past_the_bound() {
        let (l, d) = open("one-search");
        l.searches.set_wait(Duration::from_millis(200));
        l.submit(&mut [e("system", WARNING, "on disk")], true)
            .unwrap();
        let disk = Filter {
            actions: vec!["disk".into()],
            ..Default::default()
        };
        let no = AtomicBool::new(false);
        let running = l.searches.take(&no, "").unwrap();
        let err = l.read(&disk).unwrap_err();
        assert!(err.starts_with("busy: another log search"), "{err}");
        assert!(l
            .read(&Filter {
                actions: vec!["memory".into()],
                ..Default::default()
            })
            .is_ok_and(|v| v.len() == 1));
        assert_eq!(l.search(&disk, &no, false).unwrap().len(), 1, "a follow's");
        drop(running);
        assert_eq!(l.read(&disk).unwrap()[0].message, "on disk");
        // A line past the bound
        let mut b = Entry {
            message: "x".repeat(crate::sinks::SEARCH_LINE_MAX),
            ..e("system", WARNING, "")
        }
        .to_json();
        b.push(b'\n');
        std::io::Write::write_all(
            &mut std::fs::OpenOptions::new()
                .append(true)
                .open(d.join("log").join("log"))
                .unwrap(),
            &b,
        )
        .unwrap();
        assert_eq!(l.read(&disk).unwrap().len(), 1);
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        assert!(
            st.contains(r#""searches-refused":1,"search-lines-skipped":1,"search-priority":""#),
            "{st}"
        );
    }

    /// A read's reply is written as it's encoded (A-837): writing it holds no more than finding its
    /// entries did, give or take the buffer, where putting the whole reply together held the reply
    /// beside the entries. 20,000 entries of about 330 bytes, a reply of about 7 MB. The control:
    /// the whole reply put together, as before, measured the same way, is seen. A reply cut off is
    /// counted in status.
    #[test]
    fn a_reply_written_holds_its_entries_not_the_whole_reply() {
        let (l, _dir) = open("reply-held");
        let mut c = defaults();
        for a in c.actions.as_mut().unwrap() {
            if a.name == "memory" {
                a.memory_lines = 20_000;
            }
        }
        l.set_config(c).unwrap();
        let mut es: Vec<Entry> = (0..20_000)
            .map(|i| e("auth", WARNING, &format!("{i} {}", "m".repeat(200))))
            .collect();
        l.submit(&mut es, false).unwrap();
        drop(es);
        let f = Filter {
            actions: vec!["memory".into()],
            limit: 100_000,
            ..Default::default()
        };
        struct Count(u64);
        impl std::io::Write for Count {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0 += b.len() as u64;
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let no = AtomicBool::new(false);
        let ((found, held), finding) = crate::testutil::peak_during(|| {
            crate::testutil::held_by(|| l.search(&f, &no, true).unwrap())
        });
        assert_eq!(found.len(), 20_000);
        drop(found);
        // Finding them holds them, and little beside: no copy of the list, nor room to sort it in
        assert!(
            finding <= held as usize + (1 << 20),
            "finding 20,000 entries held {finding} bytes at most, and they hold {held}"
        );
        let (size, writing) = crate::testutil::peak_during(|| {
            let (es, turn) = l.search_held(&f, &no, true, "").unwrap();
            let mut w = Count(0);
            crate::protocol::write_entries(&mut w, 1, es).unwrap();
            drop(turn);
            w.0 as usize
        });
        let (whole, control) = crate::testutil::peak_during(|| {
            let es = l.search(&f, &no, true).unwrap();
            let mut b = Vec::new();
            crate::protocol::Reply {
                id: 1,
                entries: es,
                ..Default::default()
            }
            .encode(&mut b);
            let mut w = Count(0);
            std::io::Write::write_all(&mut w, &b).unwrap();
            w.0 as usize
        });
        assert_eq!(size, whole);
        assert!(size > 6_000_000, "a reply of {size} bytes");
        assert!(
            writing <= finding + (256 << 10),
            "writing the reply held {writing} bytes, finding its entries {finding}, the reply {size}"
        );
        assert!(
            control >= finding + size * 3 / 4,
            "the control: the whole reply held only {control} bytes, finding {finding}, the reply {size}, so the count can't tell"
        );
        l.searches.count_cut(1, 2);
        l.searches.count_cut(1, 2);
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        assert!(st.contains(r#""read-replies-cut":2,"#), "{st}");
    }

    #[test]
    fn the_intake_drops_and_counts_when_full() {
        let d = crate::testutil::tempdir("intake");
        let mut o = Options::new(&d.join("s"), &d.join("l"));
        o.intake_size = 4;
        let l = Logd::new(o).unwrap();
        let mut ok = 0;
        for _ in 0..10 {
            if l.offer(Entry {
                source: "syslog".into(),
                ..e("system", INFO, "x")
            }) {
                ok += 1;
            }
        }
        assert_eq!(ok, 4);
        assert_eq!((l.received("syslog"), l.dropped("syslog")), (10, 6));
    }

    /// The intake is bounded by bytes as well as count, and what the pipeline takes frees room.
    #[test]
    fn the_intake_drops_and_counts_past_its_bytes() {
        let d = crate::testutil::tempdir("intakebytes");
        let mut o = Options::new(&d.join("s"), &d.join("l"));
        o.intake_bytes = 10_000;
        let l = Logd::new(o).unwrap();
        let big = || Entry {
            source: "syslog".into(),
            ..e("system", INFO, &"x".repeat(3000))
        };
        // each holds 3000 bytes of text and a fixed share: three fit in 10,000, a fourth doesn't
        let ok: Vec<bool> = (0..5).map(|_| l.offer(big())).collect();
        assert_eq!(ok, [true, true, true, false, false]);
        assert_eq!((l.received("syslog"), l.dropped("syslog")), (5, 2));
        // the pipeline taking them frees the room
        let lp = l.clone();
        let run = std::thread::spawn(move || lp.run());
        let t = Instant::now();
        while l.intake_len.load(SeqCst) > 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(l.offer(big()), "room again once the intake is drained");
        l.stop.store(true, SeqCst);
        run.join().unwrap();
    }

    /// Ids are taken on several threads before delivery, so an entry numbered below one the
    /// look back already holds can arrive live, not in the look back, and must be sent; one the look
    /// back did send arrives live too and must not be sent twice.
    #[test]
    fn a_follow_sends_a_live_entry_numbered_below_its_look_back() {
        let mut s = Sent::new(5);
        s.past(11); // the look back found 11, and not 10, which was taken first but delivered later
        assert!(s.live(10), "10 was never sent");
        assert!(!s.live(11), "11 was, and now arrives live as well");
        assert!(s.live(12));
        assert!(!s.live(5), "at or before where the follower asked to start");
    }
}

/// How often a fault that goes on is said in logd's own log: with nothing rotating that file between
/// service starts, a line a second is 13 MiB a day from one client. The count in the line
/// says how many there have been.
pub const SAY_EVERY: Duration = Duration::from_secs(60);

/// Whether a line is due now: the first always, then one each `every`. Records the time when it is.
pub fn say_due(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < every) {
        return false;
    }
    *last = Some(now);
    true
}

#[cfg(test)]
mod say_tests {
    use super::*;

    /// The first is said, a second a moment later is not, and one is said again each minute.
    /// The control is the first, which must be said, so a function that never says would fail.
    #[test]
    fn a_repeating_fault_is_said_once_a_minute() {
        let t0 = Instant::now();
        let mut last = None;
        assert!(say_due(&mut last, t0, SAY_EVERY), "the first is said");
        for s in [1, 2, 30, 59] {
            assert!(!say_due(&mut last, t0 + Duration::from_secs(s), SAY_EVERY), "{s} s after");
        }
        assert!(say_due(&mut last, t0 + Duration::from_secs(61), SAY_EVERY), "a minute on");
        assert!(!say_due(&mut last, t0 + Duration::from_secs(62), SAY_EVERY));
    }
}
