//! What a remote action hasn't delivered yet: in memory, bounded, or spooled on disk. A record stays
//! until it's acknowledged, so a connection that breaks sends again what it may not have delivered.

use std::collections::VecDeque;

use crate::format::Record;
use crate::spool::Spool;
use crate::time::Time;

pub enum Queue {
    Mem(MemQueue),
    Spool(Box<Spool>),
}

impl Queue {
    /// Adds a record, and says how many went: old ones to make room, and on disk any the spool
    /// couldn't write, this one or earlier ones, not yet said.
    pub fn push(&mut self, r: Record) -> u64 {
        match self {
            Queue::Mem(q) => q.push(r),
            Queue::Spool(s) => s.push(r),
        }
    }
    /// Records lost since the last push or take, which a write or a read found: a spool only.
    pub fn take_lost(&mut self) -> u64 {
        match self {
            Queue::Mem(_) => 0,
            Queue::Spool(s) => s.take_lost(),
        }
    }
    /// The oldest record not yet sent.
    #[allow(clippy::should_implement_trait)] // not an iterator: it takes the next record, and may refuse
    pub fn next(&mut self) -> Option<Record> {
        match self {
            Queue::Mem(q) => q.next(),
            Queue::Spool(s) => s.next(),
        }
    }
    /// Every record up to and including seq has been delivered.
    pub fn ack(&mut self, seq: u64) {
        match self {
            Queue::Mem(q) => q.ack(seq),
            Queue::Spool(s) => s.ack(seq),
        }
    }
    /// What's been sent and not acknowledged goes back to be sent again.
    pub fn rewind(&mut self) {
        match self {
            Queue::Mem(q) => q.sent = 0,
            Queue::Spool(s) => s.rewind(),
        }
    }
    /// How many are held, their size on disk, and the oldest one's time.
    pub fn depth(&mut self) -> (usize, i64, Option<Time>) {
        match self {
            Queue::Mem(q) => (q.items.len(), 0, q.items.front().map(|r| r.e.time)),
            Queue::Spool(s) => s.depth(),
        }
    }
    pub fn last_seq(&self) -> u64 {
        match self {
            Queue::Mem(q) => q.seq,
            Queue::Spool(s) => s.seq,
        }
    }
    pub fn flush(&mut self, durable: bool) -> std::io::Result<()> {
        match self {
            Queue::Mem(_) => Ok(()),
            Queue::Spool(s) => s.flush(durable),
        }
    }
    pub fn close(&mut self) {
        if let Queue::Spool(s) = self {
            s.close();
        }
    }
    /// A memory queue's records, in order and all as not yet sent, and the gap still to be said after
    /// them; the queue is left empty. A spool gives nothing: its records stay in its files.
    pub fn take_all(&mut self) -> (Vec<Record>, u64) {
        match self {
            Queue::Mem(q) => {
                q.sent = 0;
                q.bytes = 0;
                let g = std::mem::take(&mut q.gap);
                (q.items.drain(..).collect(), g)
            }
            Queue::Spool(_) => (Vec::new(), 0),
        }
    }
    /// Records dropped after the last one held, said on the next record pushed (a memory queue's; a
    /// spool has counted them and says nothing of where).
    pub fn add_gap(&mut self, g: u64) {
        if let Queue::Mem(q) = self {
            q.gap += g;
        }
    }
}

/// A bounded queue in memory. The oldest is dropped when it's full, and the next one carries the
/// count, so the gap is said where it is.
pub struct MemQueue {
    items: VecDeque<Record>,
    sent: usize,
    max: usize,
    /// What the queue holds by weight, and the most it may: a line from /dev/log can be 200 KiB,
    /// and a count of lines alone would let a writer fill the worker's memory.
    bytes: usize,
    max_bytes: usize,
    gap: u64,
    seq: u64,
}

/// The most one remote action's memory queue holds by weight.
pub const MEM_QUEUE_BYTES: usize = 128 << 20;

pub fn weigh(r: &Record) -> usize {
    r.e.weight() + 32
}

impl MemQueue {
    pub fn new(max: usize, seq: u64) -> MemQueue {
        MemQueue {
            items: VecDeque::new(),
            sent: 0,
            max: max.max(1),
            bytes: 0,
            max_bytes: MEM_QUEUE_BYTES,
            gap: 0,
            seq,
        }
    }

    fn push(&mut self, mut r: Record) -> u64 {
        let mut dropped = 0;
        let w = weigh(&r);
        while !self.items.is_empty() && (self.items.len() >= self.max || self.bytes + w > self.max_bytes) {
            let first = self.items.pop_front().unwrap();
            self.bytes -= weigh(&first);
            let g = first.gap + 1;
            if self.sent > 0 {
                self.sent -= 1;
            }
            // The gap goes on the first record not yet taken by the sender: a record already on the
            // wire cannot carry a notice, and the collector would never be told
            match self.items.get_mut(self.sent) {
                Some(f) => f.gap += g,
                None => self.gap += g,
            }
            dropped += 1;
        }
        r.gap += self.gap;
        self.gap = 0;
        if r.seq > self.seq {
            self.seq = r.seq;
        }
        self.bytes += w;
        self.items.push_back(r);
        dropped
    }

    fn next(&mut self) -> Option<Record> {
        let r = self.items.get(self.sent)?.clone();
        self.sent += 1;
        Some(r)
    }

    fn ack(&mut self, seq: u64) {
        let mut n = 0;
        while n < self.items.len() && n < self.sent && self.items[n].seq <= seq {
            n += 1;
        }
        for r in self.items.drain(..n) {
            self.bytes -= weigh(&r);
        }
        self.sent -= n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Entry;

    pub fn rec(seq: u64) -> Record {
        Record {
            seq,
            gap: 0,
            fac: 3,
            e: Entry {
                message: format!("m{seq}"),
                time: Time::utc(1_794_398_400 + seq as i64, 0),
                ..Entry::new()
            },
        }
    }

    /// With records already taken by the sender, a drop's gap is put on the first record
    /// not yet taken, so it is sent. Control: with nothing taken the gap is on the first left, as it was.
    /// A queue is bounded by weight as well as by lines: 2,000 lines of 200 KiB in a queue of
    /// 10,000 hold no more than the byte bound, the rest are counted dropped. Control: small lines
    /// fill to the line count and no further, as before.
    #[test]
    fn a_queue_is_bounded_by_bytes_too() {
        let big = |seq| Record { e: Entry { message: "x".repeat(200 << 10), ..rec(seq).e }, ..rec(seq) };
        let mut q = MemQueue::new(10_000, 0);
        let mut dropped = 0;
        for i in 1..=2000 {
            dropped += q.push(big(i));
        }
        assert!(q.bytes <= MEM_QUEUE_BYTES, "{} bytes held", q.bytes);
        assert_eq!(q.items.len() as u64 + dropped, 2000, "what is not held is counted");
        assert!(dropped > 1000, "{dropped} dropped");
        let mut q = MemQueue::new(100, 0);
        let mut dropped = 0;
        for i in 1..=150 {
            dropped += q.push(rec(i));
        }
        assert_eq!((q.items.len(), dropped), (100, 50), "control: small lines, the line count");
        for _ in 0..100 {
            q.next();
        }
        q.ack(150);
        assert_eq!(q.bytes, 0, "what is acknowledged is no longer counted");
    }

    #[test]
    fn a_gap_is_put_where_it_will_still_be_sent() {
        let mut q = Queue::Mem(MemQueue::new(3, 0));
        for i in 1..=3 {
            q.push(rec(i));
        }
        assert_eq!((q.next().unwrap().seq, q.next().unwrap().seq), (1, 2), "two taken");
        let dropped = q.push(rec(4));
        assert_eq!(dropped, 1);
        // 1 was dropped while on the wire; 2 is the only record left that is taken
        let r = q.next().unwrap();
        assert_eq!((r.seq, r.gap), (3, 1), "the gap is on the first record not yet taken");
        assert_eq!(q.next().unwrap().gap, 0);
    }

    #[test]
    fn drops_oldest_and_says_where() {
        let mut q = Queue::Mem(MemQueue::new(3, 0));
        let mut dropped = 0;
        for i in 1..=5 {
            dropped += q.push(rec(i));
        }
        assert_eq!(dropped, 2);
        let r = q.next().unwrap();
        assert_eq!((r.seq, r.gap), (3, 2), "the first left carries the gap");
        assert_eq!(q.next().unwrap().gap, 0);
        q.rewind();
        assert_eq!(
            q.next().unwrap().seq,
            3,
            "what wasn't acknowledged is sent again"
        );
        q.ack(3);
        assert_eq!(q.depth().0, 2);
        assert_eq!(q.last_seq(), 5);
    }
}
