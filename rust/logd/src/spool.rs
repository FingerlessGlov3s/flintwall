//! A remote action's queue on disk: segment files of records, and a cursor saying what's been
//! delivered. It holds messages through a collector outage, a WAN outage or a restart, and sends them
//! later with their original times, in order. Over its limit, the oldest segment goes, and what was
//! in it is counted and carried by the next record, so the gap is visible (queue-disk-max).
//!
//! A record is a 4-byte length, a 4-byte CRC-32 of the payload, and the payload, the record in
//! JSON, all as the Go logd wrote them, so a spool it left is read. A record torn by a crash fails
//! its CRC, and the segment is cut there.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::config::{write_atomic, write_atomic_unsynced};
use crate::format::{parse_record, record_json, Record};
use crate::jread::{key, P};
use crate::time::Time;

const HEADER: usize = 8;

pub fn crc32(b: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xedb88320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    let mut c = !0u32;
    for &x in b {
        c = t[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

fn seg_name(id: u64) -> String {
    format!("{id:016}.seg")
}

/// A note left beside a segment whose torn tail could not be cut back at run time: the offset its
/// last whole record ended at. The records past it were counted lost when the write failed; the
/// scan at the next start finds the same bytes and must not count them again.
fn cut_name(id: u64) -> String {
    format!("{id:016}.cut")
}

fn read_cut_note(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

struct Pos {
    seq: u64,
    id: u64,
    end: i64,
}

pub struct Spool {
    dir: PathBuf,
    max: i64,
    seg_max: i64,
    segs: Vec<u64>,
    sizes: BTreeMap<u64, i64>,
    /// The sum of sizes, kept as they change: trim looks at it on every push, and adding it up was
    /// a term a segment, 262,000 at the 1 TiB queue-disk-max allows.
    total: i64,
    counts: BTreeMap<u64, i64>,
    firsts: BTreeMap<u64, Time>,
    wid: u64,
    /// The segment being written, and what's waiting to go into it: whole records, each one's end
    /// in wbuf. Written by write_out, which knows how much reached the file when a write fails.
    w: Option<File>,
    wbuf: Vec<u8>,
    wrecs: Vec<usize>,
    dirty: bool,
    rid: u64,
    roff: i64,
    r: Option<BufReader<File>>,
    aid: u64,
    aoff: u64,
    aseq: u64,
    acked: BTreeMap<u64, i64>,
    inflight: Vec<Pos>,
    gap_before: u64,
    gap_count: u64,
    moved: bool,
    /// The cursor on disk was written without a sync, and a durable flush writes it again with one.
    cursor_unsynced: bool,
    pub seq: u64,
    pub dropped: u64,
    /// Lost to a write or a read since the last push or take_lost: counted by the caller.
    unreported: u64,
    /// A segment made since the directory was last synced (L-11).
    dir_dirty: bool,
    /// A finished segment whose sync failed: the next durable flush fails with it (L-11).
    sync_err: Option<std::io::ErrorKind>,
    /// For tests: how many bytes the disk has room for, a write past it failing as a full one does.
    #[cfg(test)]
    room: Option<usize>,
    /// For tests: the cut back of a torn tail fails, as it does on a failing disk.
    #[cfg(test)]
    no_cut: bool,
    /// For tests: what happened to which segment, in order: 'o' made, 'w' a record pushed to it,
    /// 's' synced, 'd' the directory synced.
    #[cfg(test)]
    events: Vec<(char, u64)>,
}

fn read_record(r: &mut impl Read) -> Option<(Record, i64)> {
    let mut h = [0u8; HEADER];
    r.read_exact(&mut h).ok()?;
    let l = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
    if l > 16 << 20 {
        return None;
    }
    let mut p = vec![0u8; l];
    r.read_exact(&mut p).ok()?;
    if crc32(&p) != u32::from_le_bytes([h[4], h[5], h[6], h[7]]) {
        return None;
    }
    let rec = parse_record(&p).ok()?;
    Some((rec, (HEADER + l) as i64))
}

/// A segment as it's found at start: its records up to the first that can't be read, and where
/// each record after that starts, framed by the lengths in their headers, with a piece that can't be
/// framed as one more (L-12).
struct Scan {
    n: i64,
    size: i64,
    first: Time,
    last: u64,
    lost: Vec<i64>,
    len: i64,
}

/// A segment's records, cut after the last whole one, and what was after it.
fn scan_segment(path: &Path) -> std::io::Result<Scan> {
    let note = path.with_extension("cut");
    let counted_from = read_cut_note(&note);
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    let len = f.metadata()?.len() as i64;
    let mut r = BufReader::new(&f);
    let (mut n, mut off, mut first, mut last) = (0, 0i64, Time::ZERO, 0);
    while let Some((rec, l)) = read_record(&mut r) {
        if n == 0 {
            first = rec.e.time;
        }
        n += 1;
        off += l;
        last = rec.seq;
    }
    drop(r);
    // What's after the first record that can't be read: a torn tail after a power cut, or a record
    // damaged in place with whole ones after it. Either way it's lost, so it's counted. A header
    // that can't be right (its length past the file) leaves the rest as one: counted, but at least
    let mut lost = vec![];
    let mut at = off;
    let mut h = [0u8; HEADER];
    let mut g = &f;
    while at < len {
        lost.push(at);
        if len - at < HEADER as i64
            || g.seek(SeekFrom::Start(at as u64)).is_err()
            || g.read_exact(&mut h).is_err()
        {
            break;
        }
        let l = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as i64;
        if l > 16 << 20 || at + HEADER as i64 + l > len {
            break;
        }
        at += HEADER as i64 + l;
    }
    // What was counted when the write failed is not counted again
    if let Some(from) = counted_from {
        lost.retain(|&at| at < from);
    }
    if len != off && f.set_len(off as u64).is_ok() {
        let _ = std::fs::remove_file(&note);
    }
    Ok(Scan {
        n,
        size: off,
        first,
        last,
        lost,
        len,
    })
}

fn count_before(path: &Path, off: i64) -> i64 {
    let Ok(f) = File::open(path) else { return 0 };
    let mut r = BufReader::new(f);
    let (mut at, mut n) = (0, 0);
    while at < off {
        match read_record(&mut r) {
            Some((_, l)) => {
                at += l;
                n += 1;
            }
            None => break,
        }
    }
    n
}

impl Spool {
    /// Opens or makes a spool. seq is where numbering starts if it holds nothing.
    pub fn open(dir: &Path, max: i64, seq: u64) -> std::io::Result<Spool> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        }
        let seg_max = (max / 8).clamp(64 << 10, 4 << 20);
        let mut s = Spool {
            dir: dir.to_path_buf(),
            max,
            seg_max,
            segs: vec![],
            sizes: BTreeMap::new(),
            total: 0,
            counts: BTreeMap::new(),
            firsts: BTreeMap::new(),
            wid: 0,
            w: None,
            wbuf: Vec::new(),
            wrecs: Vec::new(),
            dirty: false,
            rid: 0,
            roff: 0,
            r: None,
            aid: 0,
            aoff: 0,
            aseq: 0,
            acked: BTreeMap::new(),
            inflight: vec![],
            gap_before: 0,
            gap_count: 0,
            moved: false,
            cursor_unsynced: false,
            seq,
            dropped: 0,
            unreported: 0,
            dir_dirty: false,
            sync_err: None,
            #[cfg(test)]
            room: None,
            #[cfg(test)]
            no_cut: false,
            #[cfg(test)]
            events: vec![],
        };
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            if let Some(n) = e.file_name().to_str().and_then(|n| n.strip_suffix(".seg")) {
                if let Ok(id) = n.parse::<u64>() {
                    s.segs.push(id);
                }
            }
        }
        s.segs.sort();
        let (mut cseg, mut coff, mut cseq) = (0u64, 0u64, 0u64);
        if let Ok(b) = std::fs::read(dir.join("cursor")) {
            let mut p = P::new(&b);
            let (mut a, mut o, mut q, mut gb, mut gc) = (0, 0, 0, 0, 0);
            let ok = p
                .object(|p, k| {
                    if key(k, "segment") {
                        a = p.u64()?;
                    } else if key(k, "offset") {
                        o = p.u64()?;
                    } else if key(k, "seq") {
                        q = p.u64()?;
                    } else if key(k, "gap-before") {
                        gb = p.u64()?;
                    } else if key(k, "gap-count") {
                        gc = p.u64()?;
                    } else {
                        p.skip()?;
                    }
                    Ok(())
                })
                .is_ok();
            if ok {
                (cseg, coff, cseq) = (a, o, q);
                s.gap_before = gb;
                s.gap_count = gc;
            }
        }
        // Segments wholly before the cursor are delivered.
        while !s.segs.is_empty() && s.segs[0] < cseg {
            let _ = std::fs::remove_file(dir.join(seg_name(s.segs[0])));
            s.segs.remove(0);
        }
        s.aseq = cseq;
        s.seq = s.seq.max(cseq);
        for &id in &s.segs.clone() {
            let sc = scan_segment(&dir.join(seg_name(id)))?;
            s.set_size(id, sc.size);
            s.counts.insert(id, sc.n);
            s.firsts.insert(id, sc.first);
            s.seq = s.seq.max(sc.last);
            // What was cut and not yet delivered is lost: counted, and carried as a gap by the
            // next record read, as a record that can't be read at run time is (L-5, L-12). Before
            // the cursor it was delivered already.
            let from = if id == cseg { coff as i64 } else { 0 };
            let lost = sc.lost.iter().filter(|&&at| at >= from).count() as u64;
            if lost > 0 {
                crate::say(
                    "WARN",
                    "a spool segment can't be read whole; what's after the first bad record is lost",
                    &[
                        ("spool", &dir.to_string_lossy()),
                        ("segment", &id.to_string()),
                        ("records-lost", &lost.to_string()),
                        ("bytes-cut", &(sc.len - sc.size).to_string()),
                    ],
                );
                s.lose(lost);
            }
        }
        if let (Some(&first), Some(&last)) = (s.segs.first(), s.segs.last()) {
            s.aid = first;
            s.aoff = 0;
            if first == cseg {
                s.aoff = coff.min(*s.sizes.get(&cseg).unwrap_or(&0) as u64);
                s.acked.insert(
                    s.aid,
                    count_before(&dir.join(seg_name(s.aid)), s.aoff as i64),
                );
            }
            s.wid = last;
        } else {
            s.wid = cseg + 1;
            s.aid = s.wid;
        }
        s.rid = s.aid;
        s.roff = s.aoff as i64;
        Ok(s)
    }

    fn total(&self) -> i64 {
        self.total
    }

    /// A segment's size, with the total kept with it.
    fn set_size(&mut self, id: u64, v: i64) {
        let old = self.sizes.insert(id, v).unwrap_or(0);
        self.total += v - old;
    }

    fn add_size(&mut self, id: u64, d: i64) {
        *self.sizes.entry(id).or_insert(0) += d;
        self.total += d;
    }

    fn remove_size(&mut self, id: u64) {
        self.total -= self.sizes.remove(&id).unwrap_or(0);
    }

    fn open_write(&mut self) -> std::io::Result<()> {
        if self.w.is_some() {
            return Ok(());
        }
        let mut o = OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
        let f = o.open(self.dir.join(seg_name(self.wid)))?;
        if !self.segs.contains(&self.wid) {
            self.segs.push(self.wid);
            // A new segment's name is on disk once the directory is synced
            self.dir_dirty = true;
            #[cfg(test)]
            self.events.push(('o', self.wid));
        }
        self.w = Some(f);
        Ok(())
    }

    fn close_write(&mut self) {
        let _ = self.write_out();
        self.drop_w();
    }

    /// Done with the segment being written. If anything went to it since the last durable flush
    /// it's synced first, so a durable flush after covers records that went to a segment finished
    /// part way through the batch (L-11). A sync that fails is said, and fails the next durable
    /// flush.
    fn drop_w(&mut self) {
        let Some(w) = self.w.take() else { return };
        if !self.dirty {
            return;
        }
        match w.sync_all() {
            Ok(()) => {
                #[cfg(test)]
                self.events.push(('s', self.wid));
            }
            Err(e) => {
                crate::say(
                    "WARN",
                    "syncing a spool segment",
                    &[
                        ("spool", &self.dir.to_string_lossy()),
                        ("segment", &self.wid.to_string()),
                        ("error", &e.to_string()),
                    ],
                );
                self.sync_err = Some(e.kind());
            }
        }
        self.dirty = false;
    }

    /// Records lost, counted, and carried as a gap by the next record read, as trim's are.
    fn lose(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.dropped += n;
        self.unreported += n;
        self.gap_count += n;
        self.gap_before = 0;
        self.moved = true;
    }

    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.unreported)
    }

    fn write_some(&mut self, at: usize) -> std::io::Result<usize> {
        let b = &self.wbuf[at..];
        #[cfg(test)]
        let b = match self.room.as_mut() {
            Some(0) => return Err(std::io::Error::from_raw_os_error(28)), // ENOSPC
            Some(r) => {
                let n = b.len().min(*r);
                *r -= n;
                &b[..n]
            }
            None => b,
        };
        self.w.as_mut().expect("a segment open").write(b)
    }

    /// Writes what's waiting into the segment. When a write fails (a full disk), the records that
    /// reached the file whole are kept, and the rest are lost and counted: the segment is cut back
    /// to its last whole record, or, if it can't be, finished there, so nothing is written after a
    /// torn record (L-5).
    fn write_out(&mut self) -> std::io::Result<()> {
        if self.wbuf.is_empty() || self.w.is_none() {
            return Ok(());
        }
        let mut at = 0;
        let mut err = None;
        while at < self.wbuf.len() {
            match self.write_some(at) {
                Ok(0) => {
                    err = Some(std::io::Error::from(std::io::ErrorKind::WriteZero));
                    break;
                }
                Ok(n) => at += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        let Some(e) = err else {
            self.wbuf.clear();
            self.wrecs.clear();
            return Ok(());
        };
        let whole = self.wrecs.iter().take_while(|&&end| end <= at).count();
        let keep = if whole == 0 { 0 } else { self.wrecs[whole - 1] };
        let lost = (self.wrecs.len() - whole) as u64;
        self.add_size(self.wid, -((self.wbuf.len() - keep) as i64));
        let end = *self.sizes.get(&self.wid).unwrap_or(&0) as u64;
        *self.counts.entry(self.wid).or_insert(0) -= lost as i64;
        self.wbuf.clear();
        self.wrecs.clear();
        #[cfg(test)]
        let may_cut = !self.no_cut;
        #[cfg(not(test))]
        let may_cut = true;
        let cut = may_cut
            && self.w.as_ref().is_some_and(|f| {
                f.set_len(end).is_ok() && f.metadata().is_ok_and(|m| m.len() == end)
            });
        if !cut {
            // best effort: if this can't be written either, the next start counts the tail again
            let _ = std::fs::write(self.dir.join(cut_name(self.wid)), end.to_string());
            self.drop_w();
            self.wid += 1;
        }
        self.lose(lost);
        Err(e)
    }

    pub fn push(&mut self, r: Record) -> u64 {
        let p = record_json(&r);
        let mut h = [0u8; HEADER];
        h[0..4].copy_from_slice(&(p.len() as u32).to_le_bytes());
        h[4..8].copy_from_slice(&crc32(&p).to_le_bytes());
        if *self.sizes.get(&self.wid).unwrap_or(&0) >= self.seg_max {
            self.close_write();
            self.wid += 1;
        }
        if !self.wbuf.is_empty() && self.wbuf.len() + HEADER + p.len() > 64 << 10 {
            let _ = self.write_out();
        }
        self.seq = self.seq.max(r.seq);
        if self.open_write().is_err() {
            self.lose(1);
            return self.take_lost();
        }
        self.wbuf.extend_from_slice(&h);
        self.wbuf.extend_from_slice(&p);
        self.wrecs.push(self.wbuf.len());
        if *self.counts.get(&self.wid).unwrap_or(&0) == 0 {
            self.firsts.insert(self.wid, r.e.time);
        }
        self.add_size(self.wid, (HEADER + p.len()) as i64);
        *self.counts.entry(self.wid).or_insert(0) += 1;
        self.dirty = true;
        #[cfg(test)]
        self.events.push(('w', self.wid));
        self.trim() + self.take_lost()
    }

    /// The segment being read can't be read on from where the reader is (a damaged record, or a
    /// file gone): what's left in it is lost, counted and carried as a gap, and reading goes on at
    /// the next segment. What's before the reader in it is acknowledged or in flight.
    fn skip_rest(&mut self) {
        let id = self.rid;
        if id == self.wid {
            // Nothing more goes after what can't be read: what's waiting is written first, and lost
            // with the rest
            let _ = self.write_out();
            self.drop_w();
            self.wid += 1;
        }
        let mut before = self.inflight.iter().filter(|p| p.id == id).count() as i64;
        if id == self.aid {
            before += *self.acked.get(&id).unwrap_or(&0);
        }
        let lost = (*self.counts.get(&id).unwrap_or(&0) - before).max(0);
        self.counts.insert(id, before);
        self.set_size(id, self.roff);
        self.r = None;
        self.lose(lost as u64);
    }

    /// Drops the oldest segments while over the limit, never the one being written. What they held
    /// that wasn't delivered is counted, and carried by the next record.
    fn trim(&mut self) -> u64 {
        let mut dropped = 0;
        while self.total() > self.max && self.segs.len() > 1 {
            let id = self.segs[0];
            let mut lost = *self.counts.get(&id).unwrap_or(&0);
            if id == self.aid {
                lost -= *self.acked.get(&id).unwrap_or(&0);
            }
            let _ = std::fs::remove_file(self.dir.join(seg_name(id)));
            let _ = std::fs::remove_file(self.dir.join(cut_name(id)));
            self.remove_size(id);
            self.counts.remove(&id);
            self.firsts.remove(&id);
            self.acked.remove(&id);
            self.segs.remove(0);
            let next = self.segs[0];
            if self.rid == id || self.rid < next {
                self.r = None;
                self.rid = next;
                self.roff = 0;
            }
            self.inflight.retain(|p| p.id != id);
            if self.aid <= id {
                self.aid = next;
                self.aoff = 0;
            }
            if lost > 0 {
                self.gap_count += lost as u64;
                self.gap_before = 0;
                dropped += lost as u64;
            }
            self.moved = true;
        }
        self.dropped += dropped;
        dropped
    }

    fn next_seg(&self, id: u64) -> u64 {
        self.segs
            .iter()
            .copied()
            .find(|&x| x > id)
            .unwrap_or(self.wid)
    }

    #[allow(clippy::should_implement_trait)] // not an iterator: it takes the next record, and may refuse
    pub fn next(&mut self) -> Option<Record> {
        loop {
            if self.rid > self.wid {
                return None;
            }
            if self.rid == self.wid {
                let _ = self.write_out();
            }
            if self.roff >= *self.sizes.get(&self.rid).unwrap_or(&0) {
                if self.rid >= self.wid {
                    return None;
                }
                self.r = None;
                self.rid = self.next_seg(self.rid);
                self.roff = 0;
                continue;
            }
            if self.r.is_none() {
                let mut f = match File::open(self.dir.join(seg_name(self.rid))) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        self.skip_rest();
                        continue;
                    }
                    // Perhaps for now (out of descriptors): the sender looks again after a wait
                    Err(_) => return None,
                };
                f.seek(SeekFrom::Start(self.roff as u64)).ok()?;
                self.r = Some(BufReader::new(f));
            }
            let Some((mut rec, l)) = read_record(self.r.as_mut().unwrap()) else {
                // Before what's counted in it ends, so it was written and isn't whole: step over the
                // rest, counted, rather than stop here for good
                self.skip_rest();
                continue;
            };
            self.roff += l;
            self.inflight.push(Pos {
                seq: rec.seq,
                id: self.rid,
                end: self.roff,
            });
            if self.gap_count > 0 && (self.gap_before == 0 || self.gap_before == rec.seq) {
                self.gap_before = rec.seq;
                rec.gap += self.gap_count;
            }
            return Some(rec);
        }
    }

    pub fn ack(&mut self, seq: u64) {
        let mut n = 0;
        while n < self.inflight.len() && self.inflight[n].seq <= seq {
            let (pid, pend, pseq) = (
                self.inflight[n].id,
                self.inflight[n].end,
                self.inflight[n].seq,
            );
            if pid != self.aid {
                while !self.segs.is_empty() && self.segs[0] < pid {
                    let id = self.segs[0];
                    if id != self.wid {
                        let _ = std::fs::remove_file(self.dir.join(seg_name(id)));
                        let _ = std::fs::remove_file(self.dir.join(cut_name(id)));
                    }
                    self.remove_size(id);
                    self.counts.remove(&id);
                    self.firsts.remove(&id);
                    self.acked.remove(&id);
                    self.segs.remove(0);
                }
                self.aid = pid;
            }
            self.aoff = pend as u64;
            *self.acked.entry(pid).or_insert(0) += 1;
            self.aseq = pseq;
            if self.gap_before != 0 && pseq >= self.gap_before {
                self.gap_before = 0;
                self.gap_count = 0;
            }
            n += 1;
        }
        if n > 0 {
            self.inflight.drain(..n);
            self.moved = true;
        }
    }

    pub fn rewind(&mut self) {
        self.r = None;
        self.inflight.clear();
        self.rid = self.aid;
        self.roff = self.aoff as i64;
        if self.gap_count > 0 {
            self.gap_before = 0;
        }
    }

    pub fn depth(&mut self) -> (usize, i64, Option<Time>) {
        let mut n = 0;
        let mut oldest = None;
        for &id in &self.segs.clone() {
            let mut c = *self.counts.get(&id).unwrap_or(&0);
            if id == self.aid {
                c -= *self.acked.get(&id).unwrap_or(&0);
            }
            if c > 0 && oldest.is_none() {
                oldest = self.firsts.get(&id).copied();
                if id == self.aid && *self.acked.get(&id).unwrap_or(&0) > 0 {
                    oldest = self.time_at(id, self.aoff as i64);
                }
            }
            n += c.max(0) as usize;
        }
        (n, self.total(), oldest)
    }

    fn time_at(&mut self, id: u64, off: i64) -> Option<Time> {
        if id == self.wid {
            let _ = self.write_out();
        }
        let mut f = File::open(self.dir.join(seg_name(id))).ok()?;
        f.seek(SeekFrom::Start(off as u64)).ok()?;
        read_record(&mut BufReader::new(f)).map(|(r, _)| r.e.time)
    }

    pub fn flush(&mut self, durable: bool) -> std::io::Result<()> {
        let mut first: Option<std::io::Error> = None;
        if self.dirty {
            if let Err(e) = self.write_out() {
                first = Some(e);
            }
            if let Some(w) = self.w.as_mut() {
                if durable {
                    if let Err(e) = w.sync_all() {
                        first.get_or_insert(e);
                    } else {
                        #[cfg(test)]
                        self.events.push(('s', self.wid));
                    }
                    self.dirty = false;
                }
            }
        }
        if durable && self.dir_dirty {
            match crate::config::sync_dir(&self.dir) {
                Ok(()) => {
                    #[cfg(test)]
                    self.events.push(('d', 0));
                    self.dir_dirty = false;
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        if durable {
            if let Some(k) = self.sync_err.take() {
                first.get_or_insert(k.into());
            }
        }
        if self.moved || (durable && self.cursor_unsynced) {
            let mut b = format!(
                "{{\"segment\":{},\"offset\":{},\"seq\":{}",
                self.aid, self.aoff, self.aseq
            );
            if self.gap_before != 0 {
                b.push_str(&format!(",\"gap-before\":{}", self.gap_before));
            }
            if self.gap_count != 0 {
                b.push_str(&format!(",\"gap-count\":{}", self.gap_count));
            }
            b.push('}');
            // Synced by a durable flush only: the once-a-second flush wrote the cursor with a file
            // sync, a rename and a directory sync whenever an acknowledgement moved it, on the
            // pipeline's thread. One that is behind after a power cut sends what was
            // acknowledged again; it cannot lose anything.
            let r = if durable {
                write_atomic(&self.dir.join("cursor"), b.as_bytes())
            } else {
                write_atomic_unsynced(&self.dir.join("cursor"), b.as_bytes())
            };
            match r {
                Ok(()) => {
                    self.cursor_unsynced = !durable;
                    #[cfg(test)]
                    if durable {
                        self.events.push(('c', 0));
                    }
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
            self.moved = false;
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn close(&mut self) {
        let _ = self.flush(true);
        self.close_write();
        self.r = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Entry;

    fn rec(seq: u64) -> Record {
        Record {
            seq,
            gap: 0,
            fac: 3,
            e: Entry {
                message: format!("message {seq} {}", "x".repeat(200)),
                time: Time::utc(1_794_398_400 + seq as i64, 0),
                ..Entry::new()
            },
        }
    }

    /// The measurement, run by hand:
    ///   cargo test --release -p flintwall-logd --lib -- --ignored bench_push_with_many_segments --nocapture
    /// A push's cost with the spool holding 0, 64 (256 MiB), 4,096 (16 GiB) and 262,000 (just under 1 TiB)
    /// segments of 4 MiB. The segments before the one written are entries in the size table only, as
    /// a spool reopened full has them, so the disk holds only what the pushes write.
    #[test]
    #[ignore]
    fn bench_push_with_many_segments() {
        const N: u64 = 200_000;
        for held in [0u64, 64, 4096, 262_000] {
            let d = crate::testutil::tempdir("spool-bench");
            let mut s = Spool::open(&d, 1 << 40, 0).unwrap();
            for id in 1..=held {
                s.set_size(id, 4 << 20);
                s.counts.insert(id, 0);
            }
            s.wid = held + 1;
            s.rid = s.wid;
            s.aid = s.wid;
            let recs: Vec<Record> = (1..=N).map(rec).collect();
            let t = std::time::Instant::now();
            for r in recs {
                s.push(r);
            }
            let dt = t.elapsed();
            println!(
                "{held} segments held: {N} pushes in {dt:?} = {:?} a push, {:.0} a second",
                dt / N as u32,
                N as f64 / dt.as_secs_f64()
            );
        }
    }

    #[test]
    fn crc_is_ieee() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
    }

    #[test]
    fn keeps_order_across_a_restart() {
        let d = crate::testutil::tempdir("spool-order");
        let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
        for i in 1..=10 {
            s.push(rec(i));
        }
        for _ in 1..=4 {
            s.next().unwrap();
        }
        s.ack(4);
        s.next().unwrap(); // sent, not acknowledged
        s.close();
        let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
        assert_eq!(s.seq, 10);
        let got: Vec<u64> = std::iter::from_fn(|| s.next()).map(|r| r.seq).collect();
        assert_eq!(
            got,
            (5..=10).collect::<Vec<_>>(),
            "what wasn't acknowledged comes again, in order"
        );
        assert_eq!(s.depth().0, 6);
    }

    #[test]
    fn a_torn_tail_is_cut() {
        let d = crate::testutil::tempdir("spool-torn");
        let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
        for i in 1..=3 {
            s.push(rec(i));
        }
        s.close();
        let seg = d.join(seg_name(1));
        let mut b = std::fs::read(&seg).unwrap();
        let whole = b.len();
        // A whole record whose checksum is wrong, as a torn write can leave, then a cut one
        let p = record_json(&rec(4));
        b.extend_from_slice(&(p.len() as u32).to_le_bytes());
        b.extend_from_slice(&(crc32(&p) ^ 1).to_le_bytes());
        b.extend_from_slice(&p);
        b.extend_from_slice(&[40, 0, 0, 0, 1, 2, 3, 4, b'{']);
        std::fs::write(&seg, &b).unwrap();
        let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
        assert_eq!(std::fs::metadata(&seg).unwrap().len() as usize, whole);
        // Both are counted (L-12), and the gap is carried
        assert_eq!(s.take_lost(), 2);
        let (got, gaps) = drain(&mut s);
        assert_eq!((got, gaps), (vec![1, 2, 3], 2));
    }

    /// Where each record of a segment file starts, by the lengths in their headers.
    fn starts(b: &[u8]) -> Vec<usize> {
        let (mut at, mut out) = (0, vec![]);
        while at + HEADER <= b.len() {
            out.push(at);
            at += HEADER + u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        }
        out
    }

    /// L-12: at start, a record damaged in the middle of a segment that isn't the last loses the
    /// rest of that segment, counted and carried as a gap, as at run time; the segments after it
    /// read whole. With its header damaged too, so the rest can't be framed, at least one is
    /// counted. The control: the same spool undamaged loses nothing.
    #[test]
    fn a_damaged_record_at_start_is_counted() {
        for damage in ["none", "payload", "header"] {
            let d = crate::testutil::tempdir("spool-start-damaged");
            let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
            for i in 1..=1000 {
                s.push(rec(i));
            }
            s.close();
            assert!(s.segs.len() >= 3, "{damage}: {} segments", s.segs.len());
            let seg = d.join(seg_name(s.segs[0]));
            let mut b = std::fs::read(&seg).unwrap();
            let at = starts(&b);
            let in_first = at.len() as u64;
            match damage {
                "payload" => b[at[9] + HEADER + 5] ^= 0xff,
                "header" => b[at[9] + 3] = 0x7f,
                _ => {}
            }
            std::fs::write(&seg, &b).unwrap();
            let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
            let lost = s.take_lost();
            let (got, gaps) = drain(&mut s);
            let after: Vec<u64> = (in_first + 1..=1000).collect();
            match damage {
                "none" => {
                    assert_eq!((lost, gaps), (0, 0));
                    assert_eq!(got, (1..=1000).collect::<Vec<_>>());
                }
                _ => {
                    assert_eq!(got[..9], (1..=9).collect::<Vec<_>>()[..], "{damage}");
                    assert_eq!(
                        got[9..],
                        after[..],
                        "{damage}: the next segments read whole"
                    );
                    assert_eq!(gaps, lost, "{damage}: what's counted is the gap");
                    if damage == "payload" {
                        assert_eq!(lost, in_first - 9, "{damage}: 10 to the segment's end");
                    } else {
                        assert!(lost >= 1, "{damage}: at least the one");
                    }
                }
            }
        }
    }

    /// Reads everything there is, acknowledging as it goes: the sequence numbers read, and the gaps
    /// they carried.
    fn drain(s: &mut Spool) -> (Vec<u64>, u64) {
        let (mut got, mut gaps) = (vec![], 0);
        while let Some(r) = s.next() {
            got.push(r.seq);
            gaps += r.gap;
            s.ack(r.seq);
        }
        (got, gaps)
    }

    /// A torn tail that could not be cut back is counted lost when the write fails, and
    /// not again by the scan at the next start. The control: with the note removed, the next start
    /// does count the tail (what it did before), so this can fail.
    #[test]
    fn a_torn_tail_that_could_not_be_cut_is_counted_once() {
        for note in [true, false] {
            let d = crate::testutil::tempdir("spool-twice");
            let mut s = Spool::open(&d, 1 << 30, 0).unwrap();
            s.no_cut = true;
            s.room = Some(3_000);
            let mut said = 0;
            for i in 1..=30 {
                said += s.push(rec(i));
            }
            let _ = s.flush(false);
            said += s.take_lost();
            assert!(said > 0, "the disk never filled, so this tests nothing");
            let notes: Vec<_> = std::fs::read_dir(&d)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "cut"))
                .map(|e| e.path())
                .collect();
            assert!(!notes.is_empty(), "a failed cut leaves its note");
            if !note {
                for n in &notes {
                    std::fs::remove_file(n).unwrap();
                }
            }
            s.close();
            let mut s = Spool::open(&d, 1 << 30, 0).unwrap();
            let again = s.take_lost();
            if note {
                assert_eq!(again, 0, "the tail was counted when the write failed");
            } else {
                assert!(again > 0, "control: with no note the tail is counted again");
            }
        }
    }

    /// L-5: on a disk that fills, every record pushed is either read back or counted, as dropped
    /// and in the gap a later record carries, and none is read twice or in the wrong order. The
    /// control: the same with room, nothing lost. Run on both the cut (Linux) and the new segment
    /// path (where a segment can't be cut, as on the host's file system).
    #[test]
    fn a_full_disk_loses_nothing_uncounted() {
        for room in [None, Some(100_000usize), Some(3_000)] {
            let d = crate::testutil::tempdir("spool-full");
            let mut s = Spool::open(&d, 1 << 30, 0).unwrap();
            s.room = room;
            let mut said = 0;
            for i in 1..=1000 {
                said += s.push(rec(i));
                if i % 97 == 0 {
                    let _ = s.flush(false);
                }
            }
            let _ = s.flush(false);
            said += s.take_lost();
            // The disk has room again, and one more comes: it's the one a gap at the end is carried by
            s.room = None;
            said += s.push(rec(1001));
            let (got, gaps) = drain(&mut s);
            let mut sorted = got.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(sorted, got, "{room:?}: in order, none twice");
            assert_eq!(
                got.len() as u64 + gaps,
                1001,
                "{room:?}: read {} and the gaps said {gaps}",
                got.len()
            );
            assert_eq!(said, gaps, "{room:?}: what push said went is the gap");
            assert_eq!(
                s.depth().0,
                0,
                "{room:?}: nothing counted that can't be read"
            );
            assert!(got.contains(&1001));
            if room.is_none() {
                assert_eq!(gaps, 0, "the control lost something");
            } else {
                assert!(
                    gaps > 0,
                    "{room:?}: the disk never filled, so this tests nothing"
                );
            }
            // After a restart, what's left reads the same: nothing torn was kept
            s.close();
            let mut s = Spool::open(&d, 1 << 30, 0).unwrap();
            assert_eq!(drain(&mut s).0, Vec::<u64>::new());
        }
    }

    /// L-5: a record that can't be read part way through a segment doesn't stop the reader for good:
    /// the rest of the segment is counted as a gap, and what comes after is read. The control: the
    /// same segment undamaged reads whole.
    #[test]
    fn a_damaged_record_is_stepped_over_and_counted() {
        for damage in [false, true] {
            let d = crate::testutil::tempdir("spool-damaged");
            let mut s = Spool::open(&d, 1 << 30, 0).unwrap();
            for i in 1..=10 {
                s.push(rec(i));
            }
            s.flush(false).unwrap();
            if damage {
                // A byte of the fifth record's payload changed on disk, after it was written whole
                let seg = d.join(seg_name(s.wid));
                let mut b = std::fs::read(&seg).unwrap();
                let mut at = 0;
                for _ in 0..4 {
                    at += HEADER + u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
                }
                b[at + HEADER + 5] ^= 0xff;
                std::fs::write(&seg, &b).unwrap();
            }
            let first: Vec<u64> = (0..4).map(|_| s.next().unwrap().seq).collect();
            assert_eq!(first, vec![1, 2, 3, 4]);
            s.ack(4);
            let (mut got, mut gaps) = drain(&mut s);
            assert_eq!(s.take_lost(), if damage { 6 } else { 0 });
            // The next record carries what was lost
            s.push(rec(11));
            let (more, g) = drain(&mut s);
            got.extend(more);
            gaps += g;
            if damage {
                assert_eq!(got, vec![11], "the rest of the segment is stepped over");
                assert_eq!(gaps, 6, "5 to 10 are said as lost");
            } else {
                assert_eq!(got, (5..=11).collect::<Vec<_>>());
                assert_eq!(gaps, 0);
            }
            assert_eq!(s.depth().0, 0);
        }
    }

    /// L-11: after a durable flush, every segment a batch's records went to was synced after its
    /// last record, and the directory after the newest segment was made, though the batch filled
    /// more than one segment. The control: after a flush that isn't durable the same check finds
    /// what isn't synced, so it can tell.
    #[test]
    fn durable_covers_every_segment_a_batch_went_to() {
        for durable in [false, true] {
            let d = crate::testutil::tempdir("spool-durable");
            let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
            s.push(rec(0));
            s.flush(true).unwrap();
            s.events.clear();
            for i in 1..=1000 {
                s.push(rec(i));
            }
            s.flush(durable).unwrap();
            let made = s.events.iter().filter(|e| e.0 == 'o').count();
            assert!(made >= 2, "the batch went to {made} new segments");
            let r = crate::testutil::synced_after_writes(&s.events);
            if durable {
                r.unwrap();
            } else {
                assert!(r.is_err(), "the check can't tell: {:?}", s.events.len());
            }
        }
    }

    /// The total trim looks at is kept as the segments change, not added up; it must be the
    /// sum of the segments' sizes after pushes, a trim, deliveries and acknowledgements, a write cut
    /// short by a full disk, a segment gone from under the reader, and a reopen.
    #[test]
    fn the_kept_total_is_the_sum_of_the_segments() {
        let d = crate::testutil::tempdir("spool-total");
        let mut s = Spool::open(&d, 256 << 10, 0).unwrap();
        let check = |s: &Spool, when: &str| {
            assert_eq!(s.total(), s.sizes.values().sum::<i64>(), "{when}");
        };
        for i in 1..=3000 {
            s.push(rec(i));
        }
        check(&s, "pushed past the limit, so trimmed");
        for _ in 0..500 {
            s.next().unwrap();
        }
        let at = s.next().unwrap().seq;
        s.ack(at);
        check(&s, "acknowledged");
        s.room = Some(3_000);
        for i in 3001..=3400 {
            s.push(rec(i));
        }
        let _ = s.write_out();
        s.room = None;
        check(&s, "a write cut short");
        let mid = s.segs[1];
        std::fs::remove_file(d.join(seg_name(mid))).unwrap();
        while s.next().is_some() {}
        check(&s, "a segment gone from under the reader");
        drop(s);
        let s = Spool::open(&d, 256 << 10, 0).unwrap();
        check(&s, "reopened");
        assert!(s.total() > 0, "control: the spool holds something");
    }

    #[test]
    fn overflow_drops_oldest_and_counts_the_gap() {
        let d = crate::testutil::tempdir("spool-over");
        // 64 KiB segments, 256 KiB at most: about a thousand of these records
        let mut s = Spool::open(&d, 256 << 10, 0).unwrap();
        let mut dropped = 0;
        for i in 1..=3000 {
            dropped += s.push(rec(i));
        }
        assert!(dropped > 0);
        assert!(s.total() <= (256 << 10) + (64 << 10));
        let first = s.next().unwrap();
        assert_eq!(first.gap, dropped, "the first record left carries the gap");
        assert_eq!(first.seq, dropped + 1);
        // The control: nothing over the limit, nothing dropped
        let d2 = crate::testutil::tempdir("spool-under");
        let mut s2 = Spool::open(&d2, 1 << 30, 0).unwrap();
        let mut none = 0;
        for i in 1..=3000 {
            none += s2.push(rec(i));
        }
        assert_eq!(none, 0);
        assert_eq!(s2.next().unwrap().gap, 0);
    }

    /// The once-a-second flush writes the cursor without syncing (a cursor that is behind
    /// after a power cut only sends what was acknowledged again), and a durable flush writes it
    /// synced. The controls: the cursor does move on the plain flush, and is written synced by the
    /// durable one even when nothing moved since.
    #[test]
    fn the_cursor_is_synced_only_by_a_durable_flush() {
        let d = crate::testutil::tempdir("spool-cursor");
        let mut s = Spool::open(&d, 1 << 20, 0).unwrap();
        for i in 1..=10 {
            s.push(rec(i));
        }
        s.flush(true).unwrap();
        for _ in 1..=4 {
            s.next().unwrap();
        }
        s.ack(4);
        s.events.clear();
        s.flush(false).unwrap();
        assert_eq!(
            s.events.iter().filter(|e| e.0 == 'c').count(),
            0,
            "the plain flush synced the cursor: {:?}",
            s.events
        );
        let cur = std::fs::read_to_string(d.join("cursor")).unwrap();
        assert!(
            cur.contains("\"seq\":4"),
            "control: the cursor moved: {cur}"
        );
        s.flush(true).unwrap();
        assert_eq!(
            s.events.iter().filter(|e| e.0 == 'c').count(),
            1,
            "the durable flush left the cursor unsynced: {:?}",
            s.events
        );
    }
}
