//! A reader's buffers, bounded in bytes (A-814). A reader fills a batch and hands it
//! to the join, which gives it back empty. What's waiting for the join is counted in bytes, and past
//! `limit` the reader waits for a batch back rather than reading more, so a join that falls behind
//! leaves the backlog in the kernel's socket queue, where an overflow is counted. Between bursts at
//! most `keep` batches are kept for reuse; the rest are freed as they come back.
//!
//! A batch given back is used again whenever the reader needs one, however many exist: it was freed
//! whenever more than `keep` existed, so in a flood's backlog every batch was freed and a new one
//! made at once, the address space mapped and unmapped and its pages faulted in again, half a MiB a
//! batch (RUST-1's samples, RUST-2). What's freed now is what comes back while `keep` already wait
//! unused: the backlog has gone.
//!
//! It used to make a new batch whenever none had come back, bounded only by the channel's 1,024
//! messages: about 0.5 GiB of batches, for both sockets together. The limits are what the lab's
//! overloaded `connflood mangle` needed to lose no more log messages than that did (A-814): it
//! backs up for seconds, and the join catches up after. 64 batches, 32, 64 and 128 MiB all lost
//! more (128 MiB 1.5 to 1.8 times as many at 50,000 a second); 256 MiB lost the same as no limit.
//! A batch is sent as soon as the socket is empty and is often nearly empty: the count isn't the
//! memory, the bytes are.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;

/// Batches kept for reuse, at most as many as could be waiting at once, and the bytes that may wait
/// for the join: the log's, which is what backs up in a flood, and conntrack's events', a quarter of
/// that.
pub const KEEP: usize = 64;
pub const MAX_BATCHES: usize = 1024;
pub const LOG_LIMIT_BYTES: usize = 256 << 20;
pub const EVENT_LIMIT_BYTES: usize = 64 << 20;
pub const LOG_BATCH_BYTES: usize = 512 << 10;
pub const EVENT_BATCH_BYTES: usize = 256 << 10;

pub struct Pool<T> {
    made: usize,
    keep: usize,
    max: usize,
    limit: usize,
    out: Arc<AtomicUsize>,
    idle: Vec<T>,
    back: Receiver<T>,
    waited: Arc<AtomicU64>,
}

/// The join's side: gives a batch back, with the bytes it held.
pub struct Giver<T> {
    tx: SyncSender<T>,
    out: Arc<AtomicUsize>,
    waited: Arc<AtomicU64>,
}

impl<T> Giver<T> {
    pub fn give(&self, b: T, bytes: usize) {
        // Saturating: a batch of a reader that stopped can come back to its successor's pool
        let _ = self
            .out
            .try_update(Ordering::AcqRel, Ordering::Acquire, |o| {
                Some(o.saturating_sub(bytes))
            });
        // The channel holds max, as many batches as exist, so this never has to drop one
        let _ = self.tx.try_send(b);
    }

    /// How long the reader has waited for a batch back, in nanoseconds, all told: the time the
    /// backlog stayed in the kernel's queue because the join was behind.
    pub fn waited(&self) -> u64 {
        self.waited.load(Ordering::Relaxed)
    }
}

pub fn pool<T>(keep: usize, max: usize, limit: usize) -> (Pool<T>, Giver<T>) {
    let max = max.max(1);
    let (tx, rx) = sync_channel(max);
    let out = Arc::new(AtomicUsize::new(0));
    let waited = Arc::new(AtomicU64::new(0));
    (
        Pool {
            made: 0,
            keep,
            max,
            limit,
            out: out.clone(),
            idle: Vec::new(),
            back: rx,
            waited: waited.clone(),
        },
        Giver { tx, out, waited },
    )
}

impl<T> Pool<T> {
    /// A batch to fill: one kept or given back, or a new one, while fewer than `limit` bytes wait
    /// for the join and fewer than `max` batches exist; or else, waiting, the next one given back.
    /// None when nothing can give one back any more.
    pub fn take(&mut self, new: impl FnOnce() -> T) -> Option<T> {
        loop {
            if self.out.load(Ordering::Acquire) < self.limit {
                // Everything given back so far, so what's past keep unused is freed
                let mut gone = false;
                loop {
                    match self.back.try_recv() {
                        Ok(b) => self.returned(b),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            gone = true;
                            break;
                        }
                    }
                }
                if let Some(b) = self.idle.pop() {
                    return Some(b);
                }
                if gone {
                    return None;
                }
                if self.made < self.max {
                    self.made += 1;
                    return Some(new());
                }
            }
            let t = std::time::Instant::now();
            let b = self.back.recv();
            self.waited
                .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
            self.returned(b.ok()?);
        }
    }

    /// Time the reader spent waiting for the join some other way (its channel full), in nanoseconds.
    pub fn waited_for(&self, ns: u64) {
        self.waited.fetch_add(ns, Ordering::Relaxed);
    }

    /// A batch handed to the join, with the bytes it holds: counted before it's sent.
    pub fn sent(&self, bytes: usize) {
        self.out.fetch_add(bytes, Ordering::AcqRel);
    }

    fn returned(&mut self, b: T) {
        if self.idle.len() >= self.keep {
            self.made -= 1; // freed: keep wait unused already, so the burst is over
        } else {
            self.idle.push(b);
        }
    }

    /// How many batches exist now.
    pub fn made(&self) -> usize {
        self.made
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    // Past the byte limit, a reader waits for a batch to come back instead of making another, and
    // goes on once the join has given one back. The control: below the limit, a batch at once,
    // however many are out. And a burst's extra batches are freed as they come back.
    #[test]
    fn a_reader_waits_past_its_bytes() {
        let (mut p, g) = pool::<Vec<u8>>(2, 100, 1000);
        let mut out = Vec::new();
        for i in 0..10u8 {
            let t = Instant::now();
            let b = p.take(|| vec![i; 100]).unwrap();
            assert!(
                t.elapsed() < Duration::from_millis(100),
                "the control: below the limit, a batch at once"
            );
            p.sent(b.len());
            out.push(b);
        }
        // 1,000 bytes out, the limit
        let given = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let b = out.remove(0);
            let n = b.len();
            g.give(b, n);
            (g, out)
        });
        let t = Instant::now();
        let b = p.take(|| vec![7; 100]).unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(250),
            "a batch past the byte limit came at once"
        );
        assert!(p.made() <= 10, "{} made", p.made());
        let (g, out) = given.join().unwrap();
        // Ten were made, more than kept: each one given back is freed until two are left
        for b in out {
            let n = b.len();
            g.give(b, n);
        }
        drop(b);
        let _ = p.take(|| vec![8]); // takes in what came back
        assert!(p.made() <= 3, "{} batches kept after the burst", p.made());
    }

    // RUST-1: how long a reader waited for the join is counted, from a full pool and from a full
    // channel (waited_for), so the status says whether a loss was the join behind. The control: taking
    // below the limit adds nothing that shows.
    #[test]
    fn a_readers_wait_for_the_join_is_counted() {
        let (mut p, g) = pool::<Vec<u8>>(2, 100, 1000);
        let mut out = Vec::new();
        for i in 0..10u8 {
            let b = p.take(|| vec![i; 100]).unwrap();
            p.sent(b.len());
            out.push(b);
        }
        assert!(
            g.waited() < 50_000_000,
            "the control: {} ns counted below the limit",
            g.waited()
        );
        let given = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let b = out.remove(0);
            let n = b.len();
            g.give(b, n);
            g
        });
        let _b = p.take(|| vec![7; 100]).unwrap();
        let g = given.join().unwrap();
        assert!(
            g.waited() >= 250_000_000,
            "a wait of 300 ms counted as {} ns",
            g.waited()
        );
        let before = g.waited();
        p.waited_for(40_000_000);
        assert_eq!(
            g.waited(),
            before + 40_000_000,
            "a channel's wait isn't added"
        );
    }

    // RUST-2: in a backlog, more than keep batches out, a batch given back is filled again, not freed
    // and another made, on and on. The control: once keep wait unused, what comes back is freed.
    #[test]
    fn a_batch_given_back_in_a_backlog_is_used_again() {
        let (mut p, g) = pool::<Vec<u8>>(2, 100, usize::MAX);
        let mut made = 0;
        let mut out: Vec<Vec<u8>> = (0..10u8)
            .map(|i| {
                p.take(|| {
                    made += 1;
                    vec![i]
                })
                .unwrap()
            })
            .collect();
        assert_eq!((made, p.made()), (10, 10));
        // The join gives one back at a time and the reader takes one each time, 50 times over
        for _ in 0..50 {
            let b = out.remove(0);
            g.give(b, 0);
            let b = p
                .take(|| {
                    made += 1;
                    vec![0]
                })
                .unwrap();
            out.push(b);
        }
        assert_eq!(
            (made, p.made()),
            (10, 10),
            "batches given back in a backlog were freed and made again"
        );
        // The control: all of them given back, then a take: two are kept, one of them taken
        for b in out {
            g.give(b, 0);
        }
        let _b = p.take(Vec::new).unwrap();
        assert_eq!(
            p.made(),
            2,
            "the batches past keep stayed after the backlog"
        );
    }

    // At most max batches exist, whatever their bytes: with all of them out, take waits.
    #[test]
    fn a_reader_makes_at_most_max_batches() {
        let (mut p, g) = pool::<Vec<u8>>(4, 4, usize::MAX);
        let out: Vec<_> = (0..4u8).map(|i| p.take(|| vec![i]).unwrap()).collect();
        assert_eq!(p.made(), 4);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            for b in out {
                g.give(b, 0);
            }
        });
        let start = Instant::now();
        assert!(p.take(|| vec![9]).is_some());
        assert!(
            start.elapsed() >= Duration::from_millis(150) && p.made() == 4,
            "a fifth batch was made"
        );
        t.join().unwrap();
        // With nothing left to give one back, take ends
        let (mut p, g) = pool::<Vec<u8>>(1, 1, usize::MAX);
        let _b = p.take(Vec::new).unwrap();
        drop(g);
        assert!(p.take(Vec::new).is_none());
    }

    // What can wait for the join, both readers at once: the limits, a batch being filled past each,
    // and the batches kept, against about 0.5 GiB before.
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn the_bound_is_below_the_count_it_replaced() {
        let log = LOG_LIMIT_BYTES + LOG_BATCH_BYTES + KEEP * LOG_BATCH_BYTES;
        let events = EVENT_LIMIT_BYTES + EVENT_BATCH_BYTES + KEEP * EVENT_BATCH_BYTES;
        let before = MAX_BATCHES * LOG_BATCH_BYTES;
        assert!(log + events <= 370 << 20, "{} MiB", (log + events) >> 20);
        assert!(
            log + events < before,
            "{} MiB, more than the {} MiB before",
            (log + events) >> 20,
            before >> 20
        );
    }
}
