//! Numbers that go up across restarts: logd's entry ids, and each remote action's sequence. They're
//! reserved in blocks, written before a number in the block is used, so a crash never reuses one; a
//! crash can skip what's left of a block, which a collector sees as a gap.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::write_atomic;
use crate::jread::P;
use flintwall_connlog::json::{append_str, append_u64};

pub struct SeqKeeper {
    path: PathBuf,
    /// The least a reservation takes. A name used faster takes what it used in the last RATE_SPAN,
    /// so a reservation is written about once a second at any rate.
    block: u64,
    have: Mutex<BTreeMap<String, u64>>,
    /// For each name, the number and the time of its last reservation, to size the next by its rate.
    /// Taken only under have.
    last: Mutex<BTreeMap<String, (u64, Instant)>>,
    /// Reservations that couldn't be written, and when one last failed: a number past the reservation
    /// on disk is one a crash could give out again, so the write is tried again, but not for every
    /// number.
    failed: AtomicU64,
    /// What the kept file held that could not be used: a file that isn't JSON, or a number so near the
    /// type's end that a block past it would overflow.
    read_errors: u64,
    failed_at: Mutex<Option<Instant>>,
    retry: Duration,
}

fn encode(m: &BTreeMap<String, u64>) -> Vec<u8> {
    let mut b = vec![b'{'];
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        append_str(&mut b, k.as_bytes());
        b.push(b':');
        append_u64(&mut b, *v);
    }
    b.push(b'}');
    b
}

/// A reservation lasts about this long at the rate the numbers were last used: written on the thread
/// that takes the number, with a file sync, a rename and a directory sync, it was 489 writes for two
/// million numbers at 1.2 ms each on a lab VM's disk, 3 % of the pipeline's thread at 100,000 entries
/// a second and more on a slow disk. A crash skips at most what is left of one, which a collector sees
/// as a gap.
const RATE_SPAN: f64 = 2.0;
/// And at most this many, whatever the rate: a gap after a crash stays bounded.
const BLOCK_MAX: u64 = 1 << 24;
/// The largest number carried on from. Far above anything given out (a century at a million a
/// second is under 2^52), and far enough from the type's end that a block added to it cannot overflow.
const SEQ_MAX: u64 = 1 << 62;

impl SeqKeeper {
    pub fn new(state_dir: &std::path::Path) -> SeqKeeper {
        let path = state_dir.join("sequence.json");
        let mut have = BTreeMap::new();
        let mut read_errors = 0;
        match std::fs::read(&path) {
            Ok(b) => {
                let r = P::new(&b).object(|p, k| {
                    let v = p.u64()?;
                    if v > SEQ_MAX {
                        read_errors += 1;
                        crate::say(
                            "ERROR",
                            "a sequence number in the kept file is too large to carry on from, so that name starts again",
                            &[("name", k), ("value", &v.to_string())],
                        );
                    } else {
                        have.insert(k.to_owned(), v);
                    }
                    Ok(())
                });
                if r.is_err() {
                    read_errors += 1;
                    crate::say(
                        "ERROR",
                        "the kept sequence file can't be read, so the names it didn't give start again from 0",
                        &[("path", &path.display().to_string())],
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                read_errors += 1;
                crate::say(
                    "ERROR",
                    "the kept sequence file can't be read, so every name starts again from 0",
                    &[("error", &e.to_string())],
                );
            }
        }
        SeqKeeper {
            path,
            read_errors,
            block: 4096,
            have: Mutex::new(have),
            last: Mutex::new(BTreeMap::new()),
            failed: AtomicU64::new(0),
            failed_at: Mutex::new(None),
            retry: Duration::from_secs(1),
        }
    }

    /// Where a name's numbers carry on from: past everything reserved before.
    pub fn start(&self, name: &str) -> u64 {
        *self.have.lock().unwrap().get(name).unwrap_or(&0)
    }

    /// n has been given out. Past the reservation, the next block is reserved first. If that can't
    /// be written (the state dataset is full or read-only), the old reservation stays, so the next
    /// number past it tries again, once a second at most, and each failure is counted and said: the
    /// numbers given out meanwhile could be given again after a crash.
    pub fn used(&self, name: &str, n: u64) {
        let mut h = self.have.lock().unwrap();
        if n <= *h.get(name).unwrap_or(&0) {
            return;
        }
        {
            let last = self.failed_at.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < self.retry) {
                return;
            }
        }
        let mut last = self.last.lock().unwrap();
        let mut block = self.block;
        if let Some(&(n0, t0)) = last.get(name) {
            let dt = t0.elapsed().as_secs_f64();
            if dt > 0.0 && n > n0 {
                let by_rate = ((n - n0) as f64 / dt * RATE_SPAN) as u64;
                block = block.max(by_rate.min(BLOCK_MAX));
            }
        }
        let mut next = h.clone();
        next.insert(name.to_owned(), n.saturating_add(block));
        match write_atomic(&self.path, &encode(&next)) {
            Ok(()) => {
                *h = next;
                last.insert(name.to_owned(), (n, Instant::now()));
                *self.failed_at.lock().unwrap() = None;
            }
            Err(e) => {
                let c = self.failed.fetch_add(1, SeqCst) + 1;
                *self.failed_at.lock().unwrap() = Some(Instant::now());
                crate::say_slowly(
                    "ERROR",
                    "can't reserve sequence numbers, so after a crash some may be given again",
                    &[
                        ("name", name),
                        ("at", &n.to_string()),
                        ("error", &e.to_string()),
                        ("failures", &c.to_string()),
                    ],
                );
            }
        }
    }

    /// How many things in the kept file couldn't be used.
    pub fn read_errors(&self) -> u64 {
        self.read_errors
    }

    /// How many reservations couldn't be written.
    pub fn write_errors(&self) -> u64 {
        self.failed.load(SeqCst)
    }

    /// Where each name really got to, at a clean stop, so a restart leaves no gap.
    pub fn settle(&self, at: &BTreeMap<String, u64>) -> std::io::Result<()> {
        let mut h = self.have.lock().unwrap();
        for (k, v) in at {
            h.insert(k.clone(), *v);
        }
        write_atomic(&self.path, &encode(&h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_ahead_and_settles() {
        let d = crate::testutil::tempdir("seq");
        let k = SeqKeeper::new(&d);
        assert_eq!(k.start("entry"), 0);
        k.used("entry", 1);
        // A crash now: the next start is past the block, so nothing's reused
        assert_eq!(SeqKeeper::new(&d).start("entry"), 4097);
        let mut at = BTreeMap::new();
        at.insert("entry".to_string(), 10);
        k.settle(&at).unwrap();
        assert_eq!(SeqKeeper::new(&d).start("entry"), 10);
    }

    /// A sequence file that isn't JSON, or holds a number near the type's end, is
    /// counted and said, and does not end the process (with overflow checks a plain add would).
    /// Controls: a good file is carried on from without an error, and a missing one is a new box.
    #[test]
    fn a_kept_file_that_cannot_be_used_is_counted() {
        let d = crate::testutil::tempdir("seqbad");
        let w = |s: &str| std::fs::write(d.join("sequence.json"), s).unwrap();
        assert_eq!((SeqKeeper::new(&d).read_errors(), SeqKeeper::new(&d).start("entry")), (0, 0), "control: a new box");
        w("{\"entry\":5000,\"x\":");
        let k = SeqKeeper::new(&d);
        assert_eq!((k.read_errors(), k.start("entry")), (1, 5000), "damaged part way: the names before it are kept, and it is said");
        w("not json");
        assert_eq!(SeqKeeper::new(&d).read_errors(), 1);
        w("{\"entry\":18446744073709551615,\"b\":9000}");
        let k = SeqKeeper::new(&d);
        assert_eq!((k.read_errors(), k.start("entry"), k.start("b")), (1, 0, 9000), "a number at the end is refused, the rest kept");
        k.used("entry", 1); // no overflow
        w("{\"entry\":4096}");
        let k = SeqKeeper::new(&d);
        assert_eq!((k.read_errors(), k.start("entry")), (0, 4096), "control: a good file");
    }

    /// Numbers used fast are reserved about once a second, not every 4,096. A million used
    /// as fast as the loop goes took 244 reservations, each a synced write; now a few, and fewer than
    /// two a second of the run. The control: what a crash leaves still starts past every number
    /// given out, and a slow name still reserves at least a block.
    #[test]
    fn a_fast_stream_reserves_about_once_a_second() {
        let d = crate::testutil::tempdir("seqrate");
        let k = SeqKeeper::new(&d);
        let (mut writes, t0) = (0u64, Instant::now());
        for n in 1..=1_000_000u64 {
            let before = k.start("entry");
            k.used("entry", n);
            if k.start("entry") != before {
                writes += 1;
            }
        }
        let secs = t0.elapsed().as_secs_f64();
        assert!(
            (writes as f64) <= 3.0 + 2.0 * secs,
            "{writes} reservations in {secs:.2} s"
        );
        assert!(
            SeqKeeper::new(&d).start("entry") > 1_000_000,
            "a crash now starts past every number given out"
        );
        k.used("slow", 1);
        assert_eq!(SeqKeeper::new(&d).start("slow"), 4097, "control: a slow name's block");
    }

    /// The measurement, run by hand on the dataset to measure (BENCH_DIR, else the temporary
    /// directory):
    ///   cargo test --release -p flintwall-logd --lib -- --ignored bench_reservations --nocapture
    /// Two million numbers, as entry ids at 100,000 a second would be in 20 s: the time all the calls
    /// took, how many reservations were written, and the longest single call, which is how long the
    /// pipeline's thread waits at a reservation.
    #[test]
    #[ignore]
    fn bench_reservations() {
        let base = std::env::var("BENCH_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        for round in 0..3 {
            let d = base.join(format!("seq-bench-{}-{round}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            let k = SeqKeeper::new(&d);
            const N: u64 = 2_000_000;
            let (mut worst, mut writes, t0) = (Duration::ZERO, 0u64, Instant::now());
            let mut in_writes = Duration::ZERO;
            for n in 1..=N {
                let before = k.start("entry");
                let t = Instant::now();
                k.used("entry", n);
                let dt = t.elapsed();
                if k.start("entry") != before {
                    writes += 1;
                    in_writes += dt;
                }
                worst = worst.max(dt);
            }
            let all = t0.elapsed();
            println!(
                "round {round}: {N} numbers in {all:?}; {writes} reservations taking {in_writes:?} ({:?} each), the longest call {worst:?}; at 100,000 a second that is {:.2} % of the thread",
                in_writes / writes.max(1) as u32,
                in_writes.as_secs_f64() / (N as f64 / 100_000.0) * 100.0
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A reservation that can't be written is counted and tried again, and the old one stays
    /// as the limit; once it can be written, a restart starts past the numbers given out.
    #[test]
    fn a_reservation_that_fails_is_counted_and_retried() {
        let d = crate::testutil::tempdir("seqfail");
        let state = d.join("state");
        std::fs::create_dir(&state).unwrap();
        let mut k = SeqKeeper::new(&state);
        k.retry = Duration::from_millis(50);
        k.used("entry", 1);
        assert_eq!(
            (k.write_errors(), SeqKeeper::new(&state).start("entry")),
            (0, 4097)
        );
        // the state dataset goes away: the next block can't be written
        std::fs::remove_dir_all(&state).unwrap();
        k.used("entry", 4098);
        assert_eq!(k.write_errors(), 1);
        k.used("entry", 4099);
        assert_eq!(k.write_errors(), 1, "not tried again for every number");
        // it comes back: the next number past the old reservation reserves again
        std::fs::create_dir(&state).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        k.used("entry", 4100);
        assert_eq!(k.write_errors(), 1);
        // past every number given out, by a block at least (more when the numbers came fast)
        assert!(
            SeqKeeper::new(&state).start("entry") >= 4100 + 4096,
            "a crash now starts past every number given out"
        );
    }
}
