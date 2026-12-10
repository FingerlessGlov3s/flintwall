//! Disk searches: one at a time, each on a thread of its own at the lowest CPU and I/O priority, so a
//! search over a disk action's files takes what the box has spare and never time from forwarding,
//! the pipeline or a reply. Only the reading of files runs there: taking the files' list (which
//! flushes the action's buffer under its lock) and reading memory actions (a ring, under its lock)
//! stay at the asker's priority, as a lock held by a thread at the lowest priority could keep the
//! pipeline waiting for as long as the box is busy.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::MutexGuard;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long a search waits for the one running before it's refused: under the core's client's 10 s,
/// so the refusal reaches it.
pub const WAIT: Duration = Duration::from_secs(5);

/// How long a read's reply may take to write, from its first byte. A disk search's turn is held
/// until its reply is written, so only one search's entries are held at a time; a reader that
/// stalls, or takes them slower than this, is cut off, and the turn is free again. The core's
/// client gives up on the whole call at 10 s, so past this nobody it sent is waiting.
pub const REPLY_WAIT: Duration = Duration::from_secs(10);

/// The disk search's turn: who holds it and since when, who waits for it, in the order they came, and who had it
/// last. A free turn goes to the first waiting asker who isn't the one that had it last, and to the first of all
/// when every waiter is that one: one asker's reads in a loop can't keep it from another's (A-3974, A-4280).
#[derive(Default)]
struct Turn {
    /// When the running search started, if one is.
    busy: Option<Instant>,
    waiting: Vec<(u64, String)>,
    next: u64,
    last: Option<String>,
}

impl Turn {
    /// The waiter the turn goes to now, if it is free.
    fn chosen(&self) -> Option<u64> {
        if self.busy.is_some() {
            return None;
        }
        let other = self
            .waiting
            .iter()
            .find(|(_, a)| Some(a) != self.last.as_ref());
        other.or(self.waiting.first()).map(|(t, _)| *t)
    }

    fn leave(&mut self, ticket: u64) {
        self.waiting.retain(|(t, _)| *t != ticket);
    }
}

pub struct Searches {
    turn: Mutex<Turn>,
    freed: Condvar,
    wait: Mutex<Duration>,
    refused: AtomicU64,
    refused_said: Mutex<Option<Instant>>,
    lines_over: AtomicU64,
    reply_wait: Mutex<Duration>,
    cut: AtomicU64,
    cut_said: Mutex<Option<Instant>>,
    /// What the last search thread ran at, said in status; empty before the first.
    priority: Mutex<String>,
    said: AtomicBool,
}

impl Default for Searches {
    fn default() -> Self {
        Searches {
            turn: Mutex::new(Turn::default()),
            freed: Condvar::new(),
            wait: Mutex::new(WAIT),
            refused: AtomicU64::new(0),
            refused_said: Mutex::new(None),
            lines_over: AtomicU64::new(0),
            reply_wait: Mutex::new(REPLY_WAIT),
            cut: AtomicU64::new(0),
            cut_said: Mutex::new(None),
            priority: Mutex::new(String::new()),
            said: AtomicBool::new(false),
        }
    }
}

/// The one search's turn, given back when dropped.
pub struct Slot<'a>(&'a Searches);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        // Never a panic here: the turn is given back even after one elsewhere poisoned the lock. Every waiter is
        // woken, as the turn goes to the one it is chosen for, not to whoever wakes first.
        self.0.turn.lock().unwrap_or_else(|e| e.into_inner()).busy = None;
        self.0.freed.notify_all();
    }
}

impl Searches {
    pub fn set_wait(&self, d: Duration) {
        *self.wait.lock().unwrap() = d;
    }

    /// The turn to search for an asker, waiting up to the wait for the one running and for the waiters the turn
    /// goes to first: another asker's before this asker's second (Turn). Refused past the wait, counted and
    /// said, with how long the running one has taken; given up at once if the asker has gone.
    pub fn take(&self, stop: &AtomicBool, asker: &str) -> Result<Slot<'_>, String> {
        let wait = *self.wait.lock().unwrap();
        let from = Instant::now();
        let mut t = self.turn.lock().unwrap();
        let ticket = t.next;
        t.next += 1;
        t.waiting.push((ticket, asker.to_string()));
        loop {
            if t.chosen() == Some(ticket) {
                t.leave(ticket);
                t.busy = Some(Instant::now());
                t.last = Some(asker.to_string());
                return Ok(Slot(self));
            }
            if stop.load(SeqCst) {
                self.give_up(t, ticket);
                return Err("the search was stopped: its asker went".into());
            }
            let waited = from.elapsed();
            if waited >= wait {
                let running = t.busy.map(|s| s.elapsed()).unwrap_or_default();
                self.give_up(t, ticket);
                return Err(self.refuse(running, waited));
            }
            t = self
                .freed
                .wait_timeout(t, (wait - waited).min(Duration::from_millis(200)))
                .unwrap()
                .0;
        }
    }

    /// A waiter leaves the queue: the turn, if free, may now be another's, who is woken to take it.
    fn give_up(&self, mut t: MutexGuard<'_, Turn>, ticket: u64) {
        t.leave(ticket);
        drop(t);
        self.freed.notify_all();
    }

    fn refuse(&self, running: Duration, waited: Duration) -> String {
        let n = self.refused.fetch_add(1, SeqCst) + 1;
        let why = format!(
            "busy: another log search has been running for {:.1} s, and this one waited {:.1} s for it; try again when it ends",
            running.as_secs_f64(),
            waited.as_secs_f64()
        );
        let mut last = self.refused_said.lock().unwrap();
        if !last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            *last = Some(Instant::now());
            crate::say(
                "WARN",
                "a log search was refused: another was running",
                &[("searches-refused", &n.to_string())],
            );
        }
        why
    }

    /// Runs job on a search thread of its own, at the lowest priority, and waits for what it gives.
    pub fn run<T: Send>(&self, job: impl FnOnce() -> T + Send) -> Result<T, String> {
        std::thread::scope(|s| {
            let h = std::thread::Builder::new()
                .name("log-search".into())
                .spawn_scoped(s, || {
                    self.lowered(prio::lower());
                    job()
                })
                .map_err(|e| format!("starting the search: {e}"))?;
            h.join().map_err(|_| "the search failed".to_string())
        })
    }

    /// What the search thread runs at, kept for status, and said in logd's log the first time,
    /// and again whenever it changes.
    fn lowered(&self, r: (Result<(), String>, Result<(), String>)) {
        let s = match &r {
            (Ok(()), Ok(())) => "idle".to_string(),
            (Ok(()), Err(e)) => format!("idle, I/O at normal priority: {e}"),
            (Err(e), _) => format!("normal: {e}"),
        };
        let mut p = self.priority.lock().unwrap();
        if *p != s || !self.said.swap(true, SeqCst) {
            let level = if r.0.is_ok() { "INFO" } else { "WARN" };
            crate::say(level, "log searches run at", &[("priority", &s)]);
            *p = s;
        }
    }

    pub fn set_reply_wait(&self, d: Duration) {
        *self.reply_wait.lock().unwrap() = d;
    }

    pub fn reply_wait(&self) -> Duration {
        *self.reply_wait.lock().unwrap()
    }

    /// A read's reply cut off as its reader took longer than the reply wait: counted, and said at
    /// most once a second with the count and how much of it was written.
    pub fn count_cut(&self, written: u64, entries: usize) {
        let n = self.cut.fetch_add(1, SeqCst) + 1;
        let mut last = self.cut_said.lock().unwrap();
        if !last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            *last = Some(Instant::now());
            crate::say(
                "WARN",
                "a read's reply was cut off: its reader didn't take it in time",
                &[
                    ("read-replies-cut", &n.to_string()),
                    ("wait", &format!("{:?}", self.reply_wait())),
                    ("bytes-written", &written.to_string()),
                    ("entries", &entries.to_string()),
                ],
            );
        }
    }

    pub fn cut(&self) -> u64 {
        self.cut.load(SeqCst)
    }

    pub fn count_lines_over(&self, n: u64) {
        self.lines_over.fetch_add(n, SeqCst);
    }

    pub fn refused(&self) -> u64 {
        self.refused.load(SeqCst)
    }

    pub fn lines_over(&self) -> u64 {
        self.lines_over.load(SeqCst)
    }

    pub fn priority(&self) -> String {
        self.priority.lock().unwrap().clone()
    }
}

#[cfg(target_os = "linux")]
mod prio {
    use std::os::raw::{c_int, c_long};

    extern "C" {
        fn pthread_self() -> usize;
        fn pthread_setschedparam(t: usize, policy: c_int, p: *const SchedParam) -> c_int;
        fn syscall(n: c_long, ...) -> c_long;
    }

    const SCHED_IDLE: c_int = 5;
    const IOPRIO_WHO_PROCESS: c_long = 1;
    const IOPRIO_CLASS_IDLE: c_long = 3;
    const IOPRIO_CLASS_SHIFT: c_long = 13;
    #[cfg(target_arch = "x86_64")]
    const SYS_IOPRIO_SET: c_long = 251;
    #[cfg(target_arch = "aarch64")]
    const SYS_IOPRIO_SET: c_long = 30;

    /// musl's is larger than glibc's; the kernel reads only the first int, which is 0 for SCHED_IDLE.
    #[repr(C)]
    struct SchedParam {
        priority: c_int,
        _rest: [c_int; 15],
    }

    /// SCHED_IDLE on the calling thread only: pthread_setschedparam is the thread's, where
    /// sched_setscheduler would be the process's in POSIX and is a stub in musl. An unprivileged
    /// thread may always lower itself to it, but not come back (without CAP_SYS_NICE or
    /// RLIMIT_NICE), which is why each search has a thread of its own that ends with it. Then idle
    /// I/O priority (ioprio_set, who 0 is the calling thread), which an unprivileged thread may also
    /// take. It changes the order a scheduler that honours it (BFQ, mq-deadline) dispatches in; ZFS
    /// orders its own I/O and doesn't read it, so on the box it's what the CPU class does that counts.
    pub fn lower() -> (Result<(), String>, Result<(), String>) {
        let p = SchedParam {
            priority: 0,
            _rest: [0; 15],
        };
        let cpu = match unsafe { pthread_setschedparam(pthread_self(), SCHED_IDLE, &p) } {
            0 => Ok(()),
            e => Err(format!(
                "SCHED_IDLE: {}",
                std::io::Error::from_raw_os_error(e)
            )),
        };
        (cpu, io())
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn io() -> Result<(), String> {
        let v = IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT;
        if unsafe { syscall(SYS_IOPRIO_SET, IOPRIO_WHO_PROCESS, 0 as c_long, v) } < 0 {
            return Err(format!(
                "ioprio_set idle: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn io() -> Result<(), String> {
        Err("ioprio_set: no system call number for this architecture".into())
    }
}

#[cfg(not(target_os = "linux"))]
mod prio {
    pub fn lower() -> (Result<(), String>, Result<(), String>) {
        (Err("not Linux".into()), Err("not Linux".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// One search at a time: a second waits for the first and runs after it, and one that would
    /// wait past the bound is refused with a clear error, counted. The control: a search after the
    /// first ends takes its turn at once. An asker gone while waiting gives up without a count.
    #[test]
    fn one_search_at_a_time() {
        let s = Arc::new(Searches::default());
        s.set_wait(Duration::from_millis(300));
        let no = AtomicBool::new(false);
        let first = s.take(&no, "").unwrap();
        // Waits, and gets its turn when the first ends inside the bound
        let s2 = s.clone();
        let waiter = std::thread::spawn(move || {
            let t = Instant::now();
            let r = s2.take(&AtomicBool::new(false), "").map(|_| ());
            (r, t.elapsed())
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(first);
        let (r, waited) = waiter.join().unwrap();
        assert!(r.is_ok(), "{r:?}");
        assert!(
            waited >= Duration::from_millis(80),
            "it didn't wait: {waited:?}"
        );
        assert_eq!(s.refused(), 0);
        // Past the bound: refused, said why, counted
        let held = s.take(&no, "").unwrap();
        let t = Instant::now();
        let e = s
            .take(&no, "")
            .err()
            .expect("a second search ran beside the first");
        let took = t.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(2),
            "refused after {took:?}"
        );
        assert!(e.starts_with("busy: another log search"), "{e}");
        assert_eq!(s.refused(), 1);
        // Gone while waiting: given up, not counted
        let gone = AtomicBool::new(true);
        assert!(s.take(&gone, "").err().unwrap().contains("asker went"));
        assert_eq!(s.refused(), 1);
        drop(held);
        // The control: free again, taken at once
        let t = Instant::now();
        let _ok = s.take(&no, "").unwrap();
        assert!(t.elapsed() < Duration::from_millis(100));
    }

    /// The job runs on a thread of its own named log-search, and what it gives comes back.
    #[test]
    fn a_search_runs_on_its_own_thread() {
        let s = Searches::default();
        let here = std::thread::current().id();
        let (name, id) = s
            .run(|| {
                let t = std::thread::current();
                (t.name().map(String::from), t.id())
            })
            .unwrap();
        assert_eq!(name.as_deref(), Some("log-search"));
        assert_ne!(id, here);
        assert!(!s.priority().is_empty(), "the priority isn't said");
    }

    /// The turn goes by asker (A-3974): while alice holds it and her second read waits, bob's read, which came
    /// after hers, goes first, and hers after his. The control: two waiting reads of one asker go in the order
    /// they came, so the order seen is the policy's and not the threads' chance.
    #[test]
    fn the_turn_goes_to_another_asker_before_a_second_of_the_last() {
        use std::sync::mpsc;
        let order = |second: &'static str, third: &'static str| {
            let s = Arc::new(Searches::default());
            s.set_wait(Duration::from_secs(5));
            let no = AtomicBool::new(false);
            let first = s.take(&no, "alice").unwrap();
            let (tx, rx) = mpsc::channel();
            let mut hs = Vec::new();
            for (i, who) in [(0, second), (1, third)] {
                let (s, tx) = (s.clone(), tx.clone());
                std::thread::sleep(Duration::from_millis(60));
                hs.push(std::thread::spawn(move || {
                    let slot = s.take(&AtomicBool::new(false), who).unwrap();
                    tx.send((i, who)).unwrap();
                    std::thread::sleep(Duration::from_millis(80));
                    drop(slot);
                }));
            }
            std::thread::sleep(Duration::from_millis(120));
            drop(first);
            let got: Vec<_> = (0..2)
                .map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap())
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            assert_eq!(s.refused(), 0);
            got
        };
        // alice's second read waited first, bob's after it: bob's goes first
        assert_eq!(order("alice", "bob"), vec![(1, "bob"), (0, "alice")]);
        // the control: two of alice's, or two of bob's, go in the order they came
        assert_eq!(order("alice", "alice"), vec![(0, "alice"), (1, "alice")]);
        assert_eq!(order("bob", "carol"), vec![(0, "bob"), (1, "carol")]);
    }

    /// A waiter that gives up does not hold the turn's choice: the next waiter takes it at once.
    #[test]
    fn a_waiter_that_goes_leaves_the_turn_to_the_next() {
        let s = Arc::new(Searches::default());
        s.set_wait(Duration::from_secs(5));
        let no = AtomicBool::new(false);
        let first = s.take(&no, "alice").unwrap();
        let gone = Arc::new(AtomicBool::new(false));
        let (s2, g2) = (s.clone(), gone.clone());
        let bob = std::thread::spawn(move || s2.take(&g2, "bob").map(|_| ()));
        std::thread::sleep(Duration::from_millis(60));
        let s3 = s.clone();
        let carol = std::thread::spawn(move || {
            let t = Instant::now();
            s3.take(&AtomicBool::new(false), "carol")
                .map(|_| t.elapsed())
        });
        std::thread::sleep(Duration::from_millis(60));
        gone.store(true, SeqCst);
        assert!(bob.join().unwrap().is_err());
        drop(first);
        let took = carol.join().unwrap().unwrap();
        assert!(took < Duration::from_secs(2), "carol waited {took:?}");
    }
}
