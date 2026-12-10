//! Memory and disk actions. Neither waits on anything outside logd.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::entry::Entry;
use crate::filter::{keep_newest, Filter};
use crate::status::V;
use crate::time::Time;

/// The longest line a disk search reads. Every entry logd writes came in on a request line of at
/// most 16 MiB (protocol::MAX_LINE), a datagram or a kernel record, all shorter; a longer line is a
/// damaged file, and is skipped and counted rather than read into memory whole.
pub const SEARCH_LINE_MAX: usize = crate::protocol::MAX_LINE;

/// How far a rotated file's mtime may trail the newest entry in it and still be skipped by a search
/// whose since is later. A file's times come from the kernel's coarse clock, a tick (at most 10 ms)
/// behind the clock an entry's time is read from; a second is many ticks. Anything later than that
/// (an entry stamped ahead of the clock, or a clock stepped back) is carried into the mtime by
/// Disk::stamp, so the slack isn't what covers it.
pub const SKIP_SLACK: Duration = Duration::from_secs(1);

/// What a disk search did beside what it found.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Scan {
    /// Files read, and rotated files skipped as last written before the filter's since.
    pub files_read: u64,
    pub files_skipped: u64,
    /// Lines over SEARCH_LINE_MAX, skipped.
    pub lines_over: u64,
    /// Bytes read from files, and bytes not read because a file's start was already known to hold
    /// no entry after the filter's after.
    pub bytes_read: u64,
    pub bytes_skipped: u64,
}

/// What an earlier search learned of the start of a file: its first `offset` bytes (whole lines)
/// held no entry with an id above `max_id`. A later search with an after at or above that does not
/// read them again. A log file is only appended to, so the start of it does not change; the last
/// bytes before the offset are kept to tell a file of the same inode that is a different file (a
/// number reused after a file was removed). A poll with an after parsed every file whole,
/// for ever, because the id is tested after the parse.
#[derive(Clone, Copy)]
struct Known {
    offset: u64,
    max_id: u64,
    tail: [u8; KNOWN_TAIL],
}

const KNOWN_TAIL: usize = 32;
/// Files remembered. A box has a few actions of a handful of files each.
const KNOWN_MAX: usize = 256;

static KNOWN: std::sync::Mutex<Option<std::collections::HashMap<(u64, u64), Known>>> =
    std::sync::Mutex::new(None);

#[cfg(unix)]
fn file_key(f: &File) -> Option<((u64, u64), u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata().ok()?;
    Some(((m.dev(), m.ino()), m.len()))
}

#[cfg(not(unix))]
fn file_key(_: &File) -> Option<((u64, u64), u64)> {
    None
}

#[cfg(unix)]
fn read_tail(f: &File, end: u64) -> Option<[u8; KNOWN_TAIL]> {
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; KNOWN_TAIL];
    f.read_exact_at(&mut b, end.checked_sub(KNOWN_TAIL as u64)?)
        .ok()?;
    Some(b)
}

#[cfg(not(unix))]
fn read_tail(_: &File, _: u64) -> Option<[u8; KNOWN_TAIL]> {
    None
}

/// Where in file to start reading for a filter with this after, and the highest id in the part
/// before it (0 when it is read whole).
fn known_start(file: &File, key: Option<((u64, u64), u64)>, after: u64) -> (u64, u64) {
    let Some((k, len)) = key else {
        return (0, 0);
    };
    if after == 0 {
        return (0, 0);
    }
    let known = KNOWN
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&k).copied());
    match known {
        Some(kn)
            if kn.offset <= len && kn.max_id <= after && read_tail(file, kn.offset) == Some(kn.tail) =>
        {
            (kn.offset, kn.max_id)
        }
        _ => (0, 0),
    }
}

fn remember(key: Option<((u64, u64), u64)>, offset: u64, max_id: u64, file: &File) {
    let Some((k, _)) = key else {
        return;
    };
    let Some(tail) = read_tail(file, offset) else {
        return;
    };
    let mut g = KNOWN.lock().unwrap();
    let m = g.get_or_insert_with(Default::default);
    if m.len() >= KNOWN_MAX && !m.contains_key(&k) {
        let drop_one = m.keys().next().copied();
        if let Some(d) = drop_one {
            m.remove(&d);
        }
    }
    m.insert(
        k,
        Known {
            offset,
            max_id,
            tail,
        },
    );
}

/// The newest n of what's pushed, in the order pushed: the end of the list keep_newest would trim to,
/// without holding the rest.
pub struct Newest<T> {
    keep: VecDeque<T>,
    n: usize,
}

impl<T> Newest<T> {
    pub fn new(n: usize) -> Newest<T> {
        Newest {
            keep: VecDeque::with_capacity(n.min(4096)),
            n,
        }
    }

    pub fn push(&mut self, v: T) {
        if self.n == 0 {
            return;
        }
        if self.keep.len() == self.n {
            self.keep.pop_front();
        } else if self.keep.len() == self.keep.capacity() {
            // Grown by doubling, but never past n: a ring that wraps uses all its room
            let to = (self.keep.capacity() * 2).min(self.n);
            self.keep.reserve_exact(to - self.keep.len());
        }
        self.keep.push_back(v);
    }

    pub fn into_vec(self) -> Vec<T> {
        self.keep.into()
    }
}

/// Past the rest of a line, to just after its newline or the end, holding none of it.
fn skip_line(r: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let b = r.fill_buf()?;
        if b.is_empty() {
            return Ok(());
        }
        match b.iter().position(|&c| c == b'\n') {
            Some(i) => {
                r.consume(i + 1);
                return Ok(());
            }
            None => {
                let n = b.len();
                r.consume(n);
            }
        }
    }
}

fn to_system(t: &Time) -> Option<SystemTime> {
    if t.secs < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::new(t.secs as u64, t.nanos))
}

/// Whether a rotated file can't hold an entry at or after since. The rule: every entry in a file
/// has a time at or before its mtime, give or take SKIP_SLACK. A file is written in time order of
/// writes, not of entries' times, so the mtime, the time of the last write, is at or after the time
/// each entry was stamped with, by the same clock; Disk::stamp carries an entry stamped later than
/// its write (a core's or helper's clock ahead, or the box's stepped back) into the mtime. A later
/// mtime, from a file touched after rotation or copied in, only means it's read when it needn't be.
/// The file being written is never skipped: it's still being added to. A file whose mtime can't be
/// read, or is before 1970, is read.
pub fn skippable(path: &Path, since: &Time) -> bool {
    let Some(since) = to_system(since).and_then(|s| s.checked_sub(SKIP_SLACK)) else {
        return false;
    };
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(m) => m.duration_since(UNIX_EPOCH).is_ok() && m < since,
        Err(_) => false,
    }
}

/// A ring of the newest lines.
pub struct Memory {
    ring: Vec<Option<Entry>>,
    next: usize,
    full: bool,
    total: u64,
    bytes: usize,
}

/// The most one memory action holds by weight.
pub const MEMORY_BYTES: usize = 64 << 20;

impl Memory {
    /// Empties the oldest line. False when only the newest is left.
    fn drop_oldest(&mut self) -> bool {
        let n = self.ring.len();
        let start = if self.full { self.next } else { 0 };
        let newest = (self.next + n - 1) % n;
        for i in 0..n {
            let at = (start + i) % n;
            if at == newest {
                return false;
            }
            if let Some(old) = self.ring[at].take() {
                self.bytes -= old.weight();
                return true;
            }
        }
        false
    }

    pub fn new(lines: usize) -> Memory {
        Memory {
            ring: vec![None; lines.max(1)],
            next: 0,
            full: false,
            total: 0,
            bytes: 0,
        }
    }

    pub fn deliver(&mut self, e: &Entry) {
        if let Some(old) = &self.ring[self.next] {
            self.bytes -= old.weight();
        }
        self.bytes += e.weight();
        self.ring[self.next] = Some(e.clone());
        self.next += 1;
        if self.next == self.ring.len() {
            self.next = 0;
            self.full = true;
        }
        self.total += 1;
        // Past the byte bound the oldest lines go too, so the ring holds fewer than its size
        while self.bytes > MEMORY_BYTES && self.drop_oldest() {}
    }

    fn ordered(&self) -> Vec<&Entry> {
        let (a, b) = if self.full {
            (&self.ring[self.next..], &self.ring[..self.next])
        } else {
            (&self.ring[..self.next], &self.ring[..0])
        };
        a.iter().chain(b.iter()).flatten().collect()
    }

    /// A new size keeps the newest lines.
    pub fn resize(&mut self, lines: usize) {
        let lines = lines.max(1);
        let old: Vec<Entry> = self.ordered().into_iter().cloned().collect();
        let old = keep_newest(old, lines);
        let n = old.len();
        let mut ring: Vec<Option<Entry>> = old.into_iter().map(Some).collect();
        ring.resize(lines, None);
        self.bytes = ring.iter().flatten().map(|e| e.weight()).sum();
        self.ring = ring;
        self.next = n % lines;
        self.full = n == lines;
    }

    /// The newest limit lines that match, oldest first: read from the newest back, so only what's
    /// given is copied.
    pub fn read(&self, f: &Filter) -> Vec<Entry> {
        let mut out: Vec<Entry> = self
            .ordered()
            .into_iter()
            .rev()
            .filter(|e| f.matches(e))
            .take(f.limit())
            .cloned()
            .collect();
        out.reverse();
        out
    }

    pub fn clear(&mut self) {
        self.ring.iter_mut().for_each(|e| *e = None);
        self.bytes = 0;
        self.next = 0;
        self.full = false;
    }

    pub fn status(&self) -> BTreeMap<String, V> {
        let n = self.ring.iter().flatten().count();
        let mut m = BTreeMap::new();
        m.insert("messages-sent".into(), V::U(self.total));
        m.insert("lines".into(), V::U(n as u64));
        m
    }
}

/// The file being written. In tests it can say the disk is full past a number of bytes, as the
/// spool's can.
pub struct Out {
    f: File,
    #[cfg(test)]
    room: Option<usize>,
}

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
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
        self.f.write(b)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The file the core keeps while its clock guard holds every age cut (A-4080).
pub const CLOCK_HELD_FILE: &str = "/run/flintwall/clock-held";

/// JSON lines, one entry each, so a file is read back whole into /log after a reboot and still read
/// with ordinary tools. Writes are buffered and flushed about once a second; a message the core
/// asked to be acknowledged is synced first, and so is every file it went to: one rotated part way
/// through the batch is synced before it's renamed, and the directory after (L-11).
pub struct Disk {
    path: PathBuf,
    max_size: i64,
    count: usize,
    retention: i64,
    w: Option<BufWriter<Out>>,
    size: i64,
    written: u64,
    errors: u64,
    last_err: String,
    dirty: bool,
    /// A file made, or renamed, since the directory was last synced.
    dir_dirty: bool,
    /// A rotated file whose sync failed: the next durable flush fails with it, so what it held
    /// isn't acknowledged as on disk.
    sync_err: Option<std::io::ErrorKind>,
    /// The latest entry time in the file being written, for its mtime (skippable). Taken from the
    /// mtime when an existing file is opened, which carries it across a restart.
    newest: Option<Time>,
    /// The wall clock and the clock that does not step, as read at the last prune, and how far the wall clock is
    /// ahead of the other since a step was seen: a wall clock that has moved on by more than the other, by a
    /// quarter of an hour, was stepped forward. Read again at each pass, so a clock that came up
    /// wrong and was then set right is a step once and not for the worker's life.
    clock_last: Option<(std::time::SystemTime, std::time::Instant)>,
    clock_ahead: Duration,
    /// When the wall clock was first seen ahead: the step holds the cuts for a day of the other clock from then,
    /// and after it the new time is the time.
    step_since: Option<std::time::Instant>,
    /// A file the core keeps while its clock guard holds the age cuts (a step it saw, or a clock found far ahead
    /// of the last time it was right at its start, and not yet checked against a time source): while it is there
    /// nothing is cut by age.
    hold_file: Option<PathBuf>,
    /// Since when a prune has been held back, by a forward step or by a pass that would have removed
    /// more than half of the rotated files by age, and how many passes were held and files removed.
    held_since: Option<std::time::Instant>,
    held_passes: u64,
    pruned: u64,
    /// For tests: what happened to which file, in order: 'o' opened, 'w' a line written, 's'
    /// synced, 'd' the directory synced. Files are numbered as they're opened.
    #[cfg(test)]
    events: Vec<(char, u64)>,
    #[cfg(test)]
    gen: u64,
    #[cfg(test)]
    room: Option<usize>,
}

impl Disk {
    pub fn new(dir: &Path, file: &str, max_size: i64, count: i64, retention: i64) -> Disk {
        Disk {
            path: dir.join(file),
            max_size,
            count: count.max(1) as usize,
            retention,
            w: None,
            size: 0,
            written: 0,
            errors: 0,
            last_err: String::new(),
            dirty: false,
            dir_dirty: false,
            sync_err: None,
            newest: None,
            clock_last: None,
            clock_ahead: Duration::ZERO,
            step_since: None,
            hold_file: None,
            held_since: None,
            held_passes: 0,
            pruned: 0,
            #[cfg(test)]
            events: vec![],
            #[cfg(test)]
            gen: 0,
            #[cfg(test)]
            room: None,
        }
    }

    #[cfg(test)]
    fn event(&mut self, what: char) {
        let g = self.gen;
        self.events.push((what, g));
    }

    fn open(&mut self) -> std::io::Result<()> {
        if self.w.is_some() {
            return Ok(());
        }
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut o = OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
        let f = o.open(&self.path)?;
        let m = f.metadata()?;
        self.size = m.len() as i64;
        self.newest = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .filter(|_| m.len() > 0)
            .map(|d| Time::utc(d.as_secs() as i64, d.subsec_nanos()));
        self.w = Some(BufWriter::with_capacity(
            64 << 10,
            Out {
                f,
                #[cfg(test)]
                room: self.room,
            },
        ));
        // It may be new: its name is on disk once the directory is synced
        self.dir_dirty = true;
        #[cfg(test)]
        {
            self.gen += 1;
            self.event('o');
        }
        Ok(())
    }

    fn fail(&mut self, e: std::io::Error) {
        self.errors += 1;
        let mut s = Vec::new();
        Time::now().to_utc().append_rfc3339(&mut s, 0);
        self.last_err = format!("{}: {e}", String::from_utf8_lossy(&s));
    }

    pub fn deliver(&mut self, e: &Entry) {
        let mut b = e.to_json();
        b.push(b'\n');
        if let Err(err) = self.open() {
            return self.fail(err);
        }
        if self.size > 0 && self.size + b.len() as i64 > self.max_size {
            if let Err(err) = self.rotate() {
                return self.fail(err);
            }
        }
        if let Err(err) = self.w.as_mut().unwrap().write_all(&b) {
            return self.fail(err);
        }
        self.size += b.len() as i64;
        self.written += 1;
        self.dirty = true;
        if self.newest.is_none_or(|n| n.before(&e.time)) {
            self.newest = Some(e.time);
        }
        #[cfg(test)]
        self.event('w');
    }

    fn rotated(&self, n: usize) -> PathBuf {
        if n == 0 {
            return self.path.clone();
        }
        let mut s = self.path.as_os_str().to_owned();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    /// log to log.1, log.1 to log.2 and so on, keeping count files in all. What's buffered is
    /// written and synced first: if it can't be written the file stays, its lines buffered, rather
    /// than go with one error said for them all; if it can't be synced the next durable flush says
    /// so (L-11).
    fn rotate(&mut self) -> std::io::Result<()> {
        if let Some(w) = self.w.as_mut() {
            w.flush()?;
        }
        self.stamp();
        if let Some(w) = self.w.take() {
            if self.dirty {
                if let Err(e) = w.get_ref().f.sync_all() {
                    self.sync_err = Some(e.kind());
                    self.fail(e);
                } else {
                    #[cfg(test)]
                    self.event('s');
                }
                self.dirty = false;
            }
        }
        self.dir_dirty = true;
        let _ = std::fs::remove_file(self.rotated(self.count - 1));
        for i in (0..self.count.saturating_sub(1)).rev() {
            if let Err(e) = std::fs::rename(self.rotated(i), self.rotated(i + 1)) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        }
        if self.count == 1 {
            let _ = std::fs::remove_file(&self.path);
        }
        self.open()
    }

    pub fn flush(&mut self, durable: bool) -> std::io::Result<()> {
        if self.w.is_some() && self.dirty {
            let r = self.w.as_mut().unwrap().flush();
            if let Err(e) = r {
                let k = e.kind();
                self.fail(e);
                return Err(k.into());
            }
            self.stamp();
            if durable {
                if let Err(e) = self.w.as_ref().unwrap().get_ref().f.sync_all() {
                    let k = e.kind();
                    self.fail(e);
                    return Err(k.into());
                }
                #[cfg(test)]
                self.event('s');
                self.dirty = false;
            }
        }
        if durable && self.dir_dirty {
            if let Some(d) = self.path.parent() {
                if let Err(e) = crate::config::sync_dir(d) {
                    let k = e.kind();
                    self.fail(e);
                    return Err(k.into());
                }
            }
            #[cfg(test)]
            self.event('d');
            self.dir_dirty = false;
        }
        if durable {
            if let Some(k) = self.sync_err.take() {
                return Err(k.into());
            }
        }
        Ok(())
    }

    /// What was written is on the file: its mtime, which the write set to now, is moved on to the
    /// newest entry's time if that's later, so it stays at or after every entry in it (skippable).
    /// That's only when an entry was stamped ahead of the clock, as a core's or helper's entry can
    /// be, or the clock stepped back since. Before every rotation, at each second's flush and at
    /// close: a crash in the second between leaves the mtime a write's, which a search can skip on
    /// only for such an entry, in a file written to in that second.
    fn stamp(&mut self) {
        let Some(t) = self.newest.as_ref().and_then(to_system) else {
            return;
        };
        if t <= SystemTime::now() {
            return;
        }
        if let Some(Err(e)) = self.w.as_ref().map(|w| w.get_ref().f.set_modified(t)) {
            self.fail(e);
        }
    }

    /// Removes rotated files older than the retention. The file being written is never removed.
    ///
    /// The retention is read against the wall clock, which can be wrong: a hand-set time, a wrong time
    /// source, a clock that came up ahead. So a pass is held back, and said in the status, when the
    /// wall clock has moved on from the clock that does not step by more than 15 minutes since the
    /// first pass, or when it would remove more than half of the rotated files. It goes on when the
    /// clock is put back, or after 24 hours of the other clock (as the core's retention cuts).
    pub fn prune(&mut self, now: std::time::SystemTime) {
        if self.retention <= 0 {
            return;
        }
        // The wall clock against the clock that does not step, since the last pass: a step forward adds to how far
        // ahead the wall clock is, a step back takes from it, and under a quarter of an hour it is nothing.
        let mono = std::time::Instant::now();
        if let Some((wall0, mono0)) = self.clock_last {
            let wall_moved = now.duration_since(wall0).unwrap_or_default();
            let behind = wall0.duration_since(now).unwrap_or_default();
            let mono_moved = mono.duration_since(mono0);
            self.clock_ahead = (self.clock_ahead + wall_moved).saturating_sub(mono_moved + behind);
            if self.clock_ahead <= Duration::from_secs(15 * 60) {
                self.clock_ahead = Duration::ZERO;
                self.step_since = None;
            } else if self.step_since.is_none() {
                self.step_since = Some(mono);
            }
            if self.step_since.is_some_and(|s| mono.duration_since(s) >= Duration::from_secs(24 * 3600)) {
                self.clock_ahead = Duration::ZERO;
                self.step_since = None;
            }
        }
        self.clock_last = Some((now, mono));
        let stepped = self.step_since.is_some();
        let core_holds = self.hold_file.as_ref().is_some_and(|p| p.exists());
        let mut expired = Vec::new();
        let mut total = 0usize;
        for i in 1..self.count {
            if let Ok(m) = std::fs::metadata(self.rotated(i)).and_then(|m| m.modified()) {
                total += 1;
                if now
                    .duration_since(m)
                    .map(|d| d.as_nanos() > self.retention as u128)
                    .unwrap_or(false)
                {
                    expired.push(i);
                }
            }
        }
        if expired.is_empty() {
            self.held_since = None;
            return;
        }
        // More than half gone at once says more about the clock than about the files, but only of a set that
        // is big enough to say it: one or two files that outlived their retention are what a disk action that
        // rotates less often than its retention always holds (A-3973).
        let most = total >= 3 && expired.len() * 2 > total;
        if core_holds {
            // The core's guard holds, and has its own bound; it removes the file when it lets go.
            self.held_since.get_or_insert_with(std::time::Instant::now);
            self.held_passes += 1;
            return;
        }
        if stepped || most {
            let since = *self.held_since.get_or_insert_with(std::time::Instant::now);
            if since.elapsed() < Duration::from_secs(24 * 3600) {
                self.held_passes += 1;
                return;
            }
        }
        self.held_since = None;
        for i in expired {
            if std::fs::remove_file(self.rotated(i)).is_ok() {
                self.pruned += 1;
            }
        }
    }

    /// Names the file the core keeps while its clock guard holds the age cuts.
    pub fn with_hold_file(mut self, p: impl Into<PathBuf>) -> Disk {
        self.hold_file = Some(p.into());
        self
    }

    /// The action's files, oldest first.
    fn files(&self) -> Vec<PathBuf> {
        (0..self.count)
            .rev()
            .map(|i| self.rotated(i))
            .filter(|p| p.exists())
            .collect()
    }

    /// Read with the files' list taken under the lock and the files read outside it.
    pub fn read_files(files: Vec<PathBuf>, f: &Filter) -> Vec<Entry> {
        Disk::search(&files, f, SEARCH_LINE_MAX, &AtomicBool::new(false))
            .map(|r| r.0)
            .unwrap_or_default()
    }

    /// The newest limit entries in files (oldest first, the file being written last) that match f,
    /// in the order they're in the files, as keep_newest over every match would give. Each file is
    /// read a line at a time, a line at most max_line long, and only the newest limit matches are
    /// held; rotated files last written before f's since are skipped (skippable). stop ends it
    /// early, with an error: the asker has gone.
    pub fn search(
        files: &[PathBuf],
        f: &Filter,
        max_line: usize,
        stop: &AtomicBool,
    ) -> Result<(Vec<Entry>, Scan), String> {
        let mut keep = Newest::new(f.limit());
        let mut scan = Scan::default();
        let mut line = Vec::with_capacity(4096);
        for (i, name) in files.iter().enumerate() {
            let last = i + 1 == files.len();
            if !last && f.since.as_ref().is_some_and(|s| skippable(name, s)) {
                scan.files_skipped += 1;
                continue;
            }
            // A file rotated away or pruned since the list was taken is passed over, as before.
            let Ok(mut file) = File::open(name) else {
                continue;
            };
            scan.files_read += 1;
            let key = file_key(&file);
            let (start, mut max_id) = known_start(&file, key, f.after);
            if start > 0 {
                use std::io::{Seek, SeekFrom};
                if file.seek(SeekFrom::Start(start)).is_err() {
                    continue;
                }
                scan.bytes_skipped += start;
            }
            // The part of the file read so far that ends in a newline, and whether every line in
            // it was read: after a line too long to read (skipped, and not counted in pos) the file is
            // not remembered.
            let mut whole = start;
            let mut pos = start;
            let mut complete = true;
            let mut finished = false;
            let mut r = BufReader::with_capacity(256 << 10, file);
            let mut n: u64 = 0;
            loop {
                n += 1;
                if n.is_multiple_of(4096) && stop.load(SeqCst) {
                    return Err("the search was stopped: its asker went".into());
                }
                line.clear();
                if line.capacity() > 1 << 20 {
                    // Not held for the rest of the search after one long line
                    line.shrink_to(4096);
                }
                match r
                    .by_ref()
                    .take(max_line as u64 + 1)
                    .read_until(b'\n', &mut line)
                {
                    Ok(0) => {
                        finished = true;
                        break;
                    }
                    Err(_) => break,
                    Ok(k) => {
                        scan.bytes_read += k as u64;
                        pos += k as u64;
                    }
                }
                let ended = line.last() == Some(&b'\n');
                if ended {
                    line.pop();
                } else if line.len() > max_line {
                    scan.lines_over += 1;
                    complete = false;
                    if skip_line(&mut r).is_err() {
                        break;
                    }
                    continue;
                }
                if ended {
                    whole = pos;
                }
                if line.is_empty() {
                    continue;
                }
                // A torn line from a power cut doesn't parse, and is left out. It is no entry, so
                // it has no id to hold the file's start back.
                if let Ok(mut e) = Entry::parse(&line) {
                    max_id = max_id.max(e.id);
                    if f.matches(&e) {
                        // Held to the end of the search, so without the room reading left
                        e.fields.shrink_to_fit();
                        keep.push(e);
                    }
                }
            }
            if finished && complete && whole > 0 {
                remember(key, whole, max_id, r.get_ref());
            }
        }
        Ok((keep.into_vec(), scan))
    }

    pub fn prepare_read(&mut self) -> Vec<PathBuf> {
        let _ = self.flush(false);
        self.files()
    }

    pub fn clear(&mut self) {
        for i in 1..self.count {
            let _ = std::fs::remove_file(self.rotated(i));
        }
    }

    pub fn status(&self) -> BTreeMap<String, V> {
        let used: u64 = self
            .files()
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .sum();
        let mut m = BTreeMap::new();
        m.insert("messages-sent".into(), V::U(self.written));
        m.insert("disk-used".into(), V::U(used));
        m.insert("write-errors".into(), V::U(self.errors));
        m.insert("retention-removed".into(), V::U(self.pruned));
        m.insert("retention-held".into(), V::B(self.held_since.is_some()));
        m.insert(
            "file".into(),
            V::S(self.path.to_string_lossy().into_owned()),
        );
        if !self.last_err.is_empty() {
            m.insert("last-error".into(), V::S(self.last_err.clone()));
        }
        m
    }

    pub fn close(&mut self) {
        if self.w.as_mut().is_some_and(|w| w.flush().is_ok()) {
            self.stamp();
        }
        if let Some(mut w) = self.w.take() {
            let _ = w.flush();
            let _ = w.get_ref().f.sync_all();
        }
        if let Some(d) = self.path.parent() {
            let _ = crate::config::sync_dir(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(i: u64) -> Entry {
        Entry {
            id: i,
            message: format!("line {i} {}", "y".repeat(100)),
            time: Time::utc(1_794_398_400 + i as i64, 0),
            topic: "system".into(),
            ..Entry::new()
        }
    }

    /// Retention is read against a wall clock that can be wrong. A pass is held back, and
    /// said in the status, when it would remove more than half of the rotated files, or when the wall
    /// clock has moved on from the clock that does not step. Controls: the same files with a right
    /// clock and few expired are removed.
    #[test]
    fn retention_is_held_back_by_a_clock_that_stepped() {
        let hour = Duration::from_secs(3600);
        let make = |name: &str, ages_h: [i64; 5]| {
            let d = crate::testutil::tempdir(name);
            let disk = Disk::new(&d, "f", 1 << 20, 6, 3600 * 1_000_000_000);
            let now = SystemTime::now();
            for (i, a) in ages_h.iter().enumerate() {
                let f = File::create(disk.rotated(i + 1)).unwrap();
                let t = if *a >= 0 { now - hour * (*a as u32) } else { now + hour * ((-*a) as u32) };
                f.set_modified(t).unwrap();
            }
            (d, disk, now)
        };
        let left = |d: &Disk| (1..6).filter(|i| d.rotated(*i).exists()).count();
        // control: one of five expired, the clock right: removed
        let (_d, mut disk, now) = make("prune-ok", [-3, -3, -3, -3, 2]);
        disk.prune(now);
        assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (4, V::B(false)), "control");
        // the clock stepped two years ahead: every file is expired, so nothing goes
        let (_d, mut disk, now) = make("prune-half", [0, 0, 0, 0, 0]);
        disk.prune(now + hour * 24 * 730);
        assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (5, V::B(true)), "more than half expired");
        // a step seen by the clock that does not: the first pass reads the base, the second is hours on
        let (_d, mut disk, now) = make("prune-step", [-3, -3, -3, -3, 2]);
        disk.prune(now - hour * 5);
        assert_eq!(left(&disk), 5, "nothing expired at the base");
        disk.prune(now + hour * 2);
        assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (5, V::B(true)), "the clock jumped forward");
    }

    /// A-3973: a set of one or two rotated files is out of the "more than half" rule, so the one file a
    /// disk action that rotates less often than its retention holds goes when it expires, with no alarm. Controls:
    /// three of three expired are held (the rule still guards a set big enough to say something), and a stepped
    /// clock still holds the single file.
    #[test]
    fn a_set_of_one_or_two_files_is_out_of_the_half_rule() {
        let hour = Duration::from_secs(3600);
        let make = |name: &str, n: usize, age_h: u32| {
            let d = crate::testutil::tempdir(name);
            let disk = Disk::new(&d, "f", 1 << 20, 6, 3600 * 1_000_000_000);
            let now = SystemTime::now();
            for i in 0..n {
                let f = File::create(disk.rotated(i + 1)).unwrap();
                f.set_modified(now - hour * age_h).unwrap();
            }
            (d, disk, now)
        };
        let left = |d: &Disk| (1..6).filter(|i| d.rotated(*i).exists()).count();
        for n in [1usize, 2] {
            let (_d, mut disk, now) = make("half-small", n, 3);
            disk.prune(now);
            assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (0, V::B(false)), "{n} expired file(s)");
        }
        let (_d, mut disk, now) = make("half-three", 3, 3);
        disk.prune(now);
        assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (3, V::B(true)), "control: three of three");
        // the clock guard on the single file: a step seen between two passes
        let (_d, mut disk, now) = make("half-step", 1, 0);
        disk.prune(now - hour * 5);
        disk.prune(now + hour * 5);
        assert_eq!((left(&disk), disk.status()["retention-held"].clone()), (1, V::B(true)), "control: a stepped clock holds one file");
    }

    /// The clock's step is looked for between passes and held for a day from when it was seen, so a clock
    /// that came up wrong and was set right is one step and then over, and does not hold every later expiry for the
    /// worker's life. Controls: the step itself is held; a clock put back ends the hold; a day of the other clock
    /// ends it, and a file that expires after that goes.
    #[test]
    fn a_clock_set_right_once_does_not_hold_every_later_expiry() {
        let hour = Duration::from_secs(3600);
        let d = crate::testutil::tempdir("step-once");
        let mut disk = Disk::new(&d, "f", 1 << 20, 6, 3600 * 1_000_000_000);
        let w0 = SystemTime::now();
        let put = |disk: &Disk, i: usize, at: SystemTime| {
            let f = File::create(disk.rotated(i)).unwrap();
            f.set_modified(at).unwrap();
        };
        put(&disk, 1, w0 + hour * 10);
        // the worker's first pass sees a clock that came up behind
        disk.prune(w0);
        // set right: the wall clock jumps 15 hours forward, and the file is 5 hours old
        disk.prune(w0 + hour * 15);
        assert!(disk.rotated(1).exists(), "the jump itself is held");
        assert_eq!(disk.status()["retention-held"].clone(), V::B(true));
        // put back: the hold ends, and an honest expiry goes
        put(&disk, 2, w0 - hour * 5);
        disk.prune(w0);
        assert_eq!((disk.rotated(2).exists(), disk.step_since.is_some()), (false, false), "put back");
        // the jump again, and a day of the other clock on: the new time is the time
        disk.prune(w0 + hour * 15);
        assert!(disk.step_since.is_some() && disk.rotated(1).exists(), "stepped again, held");
        disk.step_since = std::time::Instant::now().checked_sub(hour * 25);
        disk.prune(w0 + hour * 15);
        assert_eq!((disk.rotated(1).exists(), disk.step_since.is_some()), (false, false), "a day on");
        // and a file that expires later is not held by the step of long ago
        put(&disk, 3, w0 + hour * 15 - hour * 5);
        disk.prune(w0 + hour * 15);
        assert!(!disk.rotated(3).exists(), "a later expiry goes");
    }

    /// A-4080: while the core's file says its clock guard holds the age cuts, nothing is cut by age, with
    /// the core's own bound. Control: the same expired file goes once the file is gone.
    #[test]
    fn the_core_hold_file_holds_the_cut() {
        let hour = Duration::from_secs(3600);
        let d = crate::testutil::tempdir("core-hold");
        let hold = d.join("clock-held");
        let mut disk = Disk::new(&d, "f", 1 << 20, 6, 3600 * 1_000_000_000).with_hold_file(&hold);
        let now = SystemTime::now();
        let f = File::create(disk.rotated(1)).unwrap();
        f.set_modified(now - hour * 3).unwrap();
        std::fs::write(&hold, "held
").unwrap();
        disk.prune(now);
        assert_eq!((disk.rotated(1).exists(), disk.status()["retention-held"].clone()), (true, V::B(true)), "held by the core");
        std::fs::remove_file(&hold).unwrap();
        disk.prune(now);
        assert_eq!((disk.rotated(1).exists(), disk.status()["retention-held"].clone()), (false, V::B(false)), "control: let go");
    }

    /// A ring is bounded by weight as well as by lines: 1,000 lines of 200 KiB hold no more
    /// than the byte bound, and the newest is always kept. Control: small lines fill the ring to its size.
    #[test]
    fn a_ring_is_bounded_by_bytes_too() {
        let mut m = Memory::new(1000);
        for i in 1..=1000 {
            m.deliver(&Entry { message: "x".repeat(200 << 10), ..e(i) });
        }
        assert!(m.bytes <= MEMORY_BYTES, "{} bytes", m.bytes);
        let got = m.read(&Filter::default());
        assert!(got.len() < 400 && !got.is_empty(), "{} lines held", got.len());
        assert_eq!(got.last().unwrap().id, 1000, "the newest is kept");
        assert_eq!(m.status()["lines"], V::U(got.len() as u64));
        let mut m = Memory::new(50);
        for i in 1..=80 {
            m.deliver(&e(i));
        }
        assert_eq!(m.read(&Filter::default()).len(), 50, "control: small lines fill the ring");
    }

    #[test]
    fn memory_keeps_the_newest() {
        let mut m = Memory::new(3);
        for i in 1..=5 {
            m.deliver(&e(i));
        }
        let ids: Vec<u64> = m.read(&Filter::default()).iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
        m.resize(2);
        assert_eq!(
            m.read(&Filter::default())
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
        m.resize(4);
        m.deliver(&e(6));
        assert_eq!(
            m.read(&Filter::default())
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
        m.clear();
        assert!(m.read(&Filter::default()).is_empty());
    }

    /// L-11: after a durable flush, every file a batch's lines went to was synced after its last
    /// line, the one rotated part way through as well as the one being written, and the directory
    /// after the newest was made. The control: after a flush that isn't durable the same check
    /// finds what isn't synced, so it can tell.
    #[test]
    fn durable_covers_every_file_a_batch_went_to() {
        for durable in [false, true] {
            let d = crate::testutil::tempdir("disk-durable");
            let mut k = Disk::new(&d, "log", 4096, 5, 0);
            k.deliver(&e(0));
            k.flush(true).unwrap();
            k.events.clear();
            for i in 1..=100 {
                k.deliver(&e(i));
            }
            k.flush(durable).unwrap();
            let made = k.events.iter().filter(|e| e.0 == 'o').count();
            assert!(made >= 2, "the batch went to {made} new files");
            let r = crate::testutil::synced_after_writes(&k.events);
            if durable {
                r.unwrap();
            } else {
                assert!(r.is_err(), "the check can't tell");
            }
        }
    }

    /// L-11: when what's buffered can't be written before a rotation (a full disk), the lines stay
    /// buffered and the file isn't rotated: every line delivered is in the files after, or counted
    /// as a write error. They went, all but one error's worth uncounted. The control: room, and
    /// every line in the files.
    #[test]
    fn a_failed_write_before_a_rotation_loses_nothing_uncounted() {
        for full in [false, true] {
            let d = crate::testutil::tempdir("disk-full");
            let mut k = Disk::new(&d, "log", 8 << 10, 20, 0);
            k.deliver(&e(0));
            k.flush(false).unwrap();
            let room = |k: &mut Disk, r: Option<usize>| k.w.as_mut().unwrap().get_mut().room = r;
            if full {
                room(&mut k, Some(0));
            }
            // About 30 KiB, under the buffer's 64: nothing is written until a rotation is tried
            for i in 1..=200 {
                k.deliver(&e(i));
            }
            let failed = k.errors;
            room(&mut k, None);
            k.deliver(&e(201));
            k.flush(true).unwrap();
            let kept = Disk::read_files(
                k.prepare_read(),
                &Filter {
                    limit: 100000,
                    ..Default::default()
                },
            )
            .len() as u64;
            assert!(
                kept + k.errors >= 202,
                "full={full}: {kept} lines kept and {} errors, of 202",
                k.errors
            );
            if full {
                assert!(failed > 0, "the disk never filled, so this tests nothing");
            } else {
                assert_eq!((kept, k.errors), (202, 0));
            }
        }
    }

    #[test]
    fn disk_rotates_and_reads_back() {
        let d = crate::testutil::tempdir("disk");
        let mut k = Disk::new(&d, "log", 64 << 10, 3, 0);
        for i in 1..=2000 {
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        assert!(d.join("log.1").exists() && d.join("log.2").exists() && !d.join("log.3").exists());
        let got = Disk::read_files(
            k.prepare_read(),
            &Filter {
                limit: 100000,
                ..Default::default()
            },
        );
        assert!(got.len() > 500 && got.len() < 2000, "{}", got.len());
        assert_eq!(got.last().unwrap().id, 2000);
        assert!(
            got.windows(2).all(|w| w[0].id + 1 == w[1].id),
            "oldest first, nothing missing in what's kept"
        );
        // A torn last line is left out, and the rest read
        std::fs::OpenOptions::new()
            .append(true)
            .open(d.join("log"))
            .unwrap()
            .write_all(b"{\"id\":99999,\"ti")
            .unwrap();
        assert_eq!(
            Disk::read_files(k.prepare_read(), &Filter::default())
                .last()
                .unwrap()
                .id,
            2000
        );
        k.clear();
        assert!(!d.join("log.1").exists() && d.join("log").exists());
    }

    fn all(limit: i64) -> Filter {
        Filter {
            limit,
            ..Default::default()
        }
    }

    fn ids(es: &[Entry]) -> Vec<u64> {
        es.iter().map(|e| e.id).collect()
    }

    fn set_mtime(p: &Path, t: SystemTime) {
        OpenOptions::new()
            .append(true)
            .open(p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    fn at(t: &Time) -> SystemTime {
        to_system(t).unwrap()
    }

    /// The independent policy: every line of every file read whole, each that parses and matches
    /// kept, then the newest limit, as keep_newest says.
    fn reference(files: &[PathBuf], f: &Filter) -> Vec<u64> {
        let mut out = Vec::new();
        for p in files {
            let data = std::fs::read(p).unwrap_or_default();
            for l in data.split(|&c| c == b'\n') {
                if let Ok(e) = Entry::parse(l) {
                    if f.matches(&e) {
                        out.push(e.id);
                    }
                }
            }
        }
        keep_newest(out, f.limit())
    }

    /// A search keeps the newest limit matches, in the files' order, exactly as keeping every
    /// match and trimming did: across rotated files, with entries whose times tie (so only the
    /// order in the files decides), and with ids that aren't in time order. Checked against the
    /// independent policy for limits from 1 to past everything, and for filters that match every
    /// line, every third, a since and an after.
    #[test]
    fn the_newest_limit_in_file_order_with_ties_across_files() {
        let d = crate::testutil::tempdir("newest-ties");
        let mut k = Disk::new(&d, "log", 8 << 10, 6, 0);
        for i in 1..=300u64 {
            k.deliver(&Entry {
                // Ids out of time order, and times tied in tens
                id: if i % 7 == 0 { 10_000 - i } else { i },
                time: Time::utc(1_794_398_400 + (i / 10) as i64, 0),
                topic: if i % 3 == 0 { "auth" } else { "system" }.into(),
                message: format!("line {i} {}", "z".repeat(60)),
                ..Entry::new()
            });
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        assert!(
            files.len() >= 4,
            "{} files: nothing across files",
            files.len()
        );
        let filters = [
            all(0),
            Filter {
                topics: vec!["auth".into()],
                ..all(0)
            },
            Filter {
                since: Some(Time::utc(1_794_398_400 + 12, 0)),
                ..all(0)
            },
            Filter {
                after: 150,
                ..all(0)
            },
        ];
        for base in &filters {
            for limit in [1, 2, 7, 33, 99, 100, 101, 250, 299, 300, 301, 5000] {
                let f = Filter {
                    limit,
                    ..base.clone()
                };
                let (got, _) =
                    Disk::search(&files, &f, SEARCH_LINE_MAX, &AtomicBool::new(false)).unwrap();
                assert_eq!(ids(&got), reference(&files, &f), "limit {limit}, {base:?}");
            }
        }
        // And memory's read, the same order and limit over the same lines
        let mut m = Memory::new(1000);
        for p in &files {
            for l in std::fs::read(p).unwrap().split(|&c| c == b'\n') {
                if let Ok(e) = Entry::parse(l) {
                    m.deliver(&e);
                }
            }
        }
        for base in &filters {
            for limit in [1, 7, 101, 301] {
                let f = Filter {
                    limit,
                    ..base.clone()
                };
                assert_eq!(
                    ids(&m.read(&f)),
                    reference(&files, &f),
                    "memory, limit {limit}"
                );
            }
        }
    }

    /// A search holds the newest limit matches and a line at a time, not a file or every match:
    /// over about 3 MB in four files, all 20,000 lines matching, a limit of 10 holds under 1 MiB.
    /// The control: a limit of 20,000 holds them all, many MiB, so the count can tell.
    #[test]
    fn a_search_holds_only_the_newest_limit() {
        let d = crate::testutil::tempdir("held");
        let mut k = Disk::new(&d, "log", 1 << 20, 4, 0);
        for i in 1..=20_000 {
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        let size: u64 = files
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        assert!(
            files.len() == 4 && size > 3_000_000,
            "{} files, {size} bytes",
            files.len()
        );
        let mut peaks = vec![];
        for limit in [10, 20_000] {
            let (got, peak) =
                crate::testutil::peak_during(|| Disk::read_files(files.clone(), &all(limit)));
            let n = got.len();
            assert_eq!(got.last().unwrap().id, 20_000);
            drop(got);
            peaks.push((limit, n, peak));
        }
        let (small, big) = (peaks[0].2, peaks[1].2);
        assert!(
            small < 1 << 20,
            "a limit of 10 held {small} bytes: {peaks:?}"
        );
        assert!(
            big > 4 << 20,
            "the control: a limit of 20,000 held only {big} bytes, so the count can't tell: {peaks:?}"
        );
    }

    /// The entries a search keeps hold what copies of them hold, not the room reading a line leaves
    /// (enough for a connection record's fields, several times a firewall line's), nor a ring
    /// grown past its limit: over 6,000 firewall-shaped lines, the newest 5,000 kept. The control: a copy of what was found, which
    /// is made to size, is what's compared with; and the room is there to be seen, as an entry just
    /// read holds more than its copy.
    #[test]
    fn a_found_entry_holds_what_its_copy_does() {
        let d = crate::testutil::tempdir("found-held");
        let mut k = Disk::new(&d, "log", 64 << 20, 2, 0);
        let fw = |i: u64| Entry {
            fields: crate::entry::Fields::of(&[
                ("action", "drop"),
                ("rule", "deny-iot-to-lan"),
                ("zone-pair", "iot->lan"),
                ("in", "vlan20"),
                ("out", "vlan10"),
                ("proto", "tcp"),
                ("src", &format!("2001:db8:10::{i:x}")),
                ("spt", &(1024 + i).to_string()),
                ("dst", "198.51.100.7"),
                ("dpt", "443"),
                ("len", "60"),
                ("hlim", "63"),
                ("flags", "SYN"),
                ("ct", "new"),
            ]),
            topic: "firewall".into(),
            message: "fw".into(),
            ..e(i)
        };
        for i in 1..=6000 {
            k.deliver(&fw(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        let (found, held) = crate::testutil::held_by(|| {
            Disk::search(&files, &all(5000), SEARCH_LINE_MAX, &AtomicBool::new(false))
                .unwrap()
                .0
        });
        assert_eq!(found.len(), 5000);
        let (copy, copied) = crate::testutil::held_by(|| found.clone());
        assert!(copy == found);
        assert!(
            held <= copied + copied / 20,
            "5,000 entries found hold {held} bytes, a copy of them {copied}"
        );
        // The control: an entry as read holds more than its copy
        let line = fw(1).to_json();
        let (read, as_read) = crate::testutil::held_by(|| Entry::parse(&line).unwrap());
        let (_, its_copy) = crate::testutil::held_by(|| read.clone());
        assert!(
            as_read > its_copy + 200,
            "the control: an entry as read holds {as_read} bytes, its copy {its_copy}, so the count can't tell"
        );
    }

    /// A search whose asker has gone ends, with an error, rather than read on for no one. The
    /// control: the same search with its asker there reads to the end.
    #[test]
    fn a_search_ends_when_its_asker_goes() {
        let d = crate::testutil::tempdir("stop");
        let mut k = Disk::new(&d, "log", 64 << 20, 2, 0);
        for i in 1..=10_000 {
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        let r = Disk::search(&files, &all(5), SEARCH_LINE_MAX, &AtomicBool::new(true));
        assert!(
            r.as_ref().is_err_and(|e| e.contains("asker went")),
            "{:?}",
            r.map(|x| x.1)
        );
        let (got, _) =
            Disk::search(&files, &all(5), SEARCH_LINE_MAX, &AtomicBool::new(false)).unwrap();
        assert_eq!(got.last().unwrap().id, 10_000);
    }

    /// A line over the bound is skipped and counted, and the lines either side read; one at the
    /// bound is read. Then the real bound: an entry of more than 16 MiB, which the search before
    /// read whole and gave back, is skipped and counted, its neighbours given.
    #[test]
    fn a_line_over_the_bound_is_skipped_and_counted() {
        let d = crate::testutil::tempdir("long-line");
        let p = d.join("log");
        let long = Entry {
            message: "w".repeat(5000),
            ..e(2)
        };
        let mut b = e(1).to_json();
        b.push(b'\n');
        let n = long.to_json().len();
        b.extend_from_slice(&long.to_json());
        b.push(b'\n');
        b.extend_from_slice(&e(3).to_json());
        b.push(b'\n');
        std::fs::write(&p, &b).unwrap();
        let no = AtomicBool::new(false);
        let (got, scan) = Disk::search(std::slice::from_ref(&p), &all(0), n, &no).unwrap();
        assert_eq!(
            (ids(&got), scan.lines_over),
            (vec![1, 2, 3], 0),
            "at the bound"
        );
        let (got, scan) = Disk::search(std::slice::from_ref(&p), &all(0), n - 1, &no).unwrap();
        assert_eq!((ids(&got), scan.lines_over), (vec![1, 3], 1), "one over");
        // The real bound, with the line last and no newline after it as well
        let huge = Entry {
            message: "h".repeat(SEARCH_LINE_MAX + 10),
            ..e(5)
        };
        let mut b = e(4).to_json();
        b.push(b'\n');
        b.extend_from_slice(&huge.to_json());
        b.push(b'\n');
        b.extend_from_slice(&e(6).to_json());
        b.push(b'\n');
        b.extend_from_slice(&huge.to_json());
        std::fs::write(&p, &b).unwrap();
        drop(b);
        let (got, scan) =
            Disk::search(std::slice::from_ref(&p), &all(0), SEARCH_LINE_MAX, &no).unwrap();
        assert_eq!((ids(&got), scan.lines_over), (vec![4, 6], 2));
        assert_eq!(ids(&Disk::read_files(vec![p], &all(0))), vec![4, 6]);
    }

    /// Rotated files last written before a search's since are skipped, and a file with an entry in
    /// range never is. Three files, 100 entries each, a minute apart, each file's mtime at its last
    /// entry, as writing them gives. The probe: an entry at 260 put in the oldest after its mtime was
    /// set, which only a search that reads that file can give: a since of 250 skips it, one of 150
    /// reads it (the control). A file touched after rotation is read; the file being written is
    /// read whatever its mtime. Then the writer's side: an entry stamped an hour ahead of the clock,
    /// rotated away, is found by a since just before it, across a restart too, as the file's mtime
    /// is carried to it.
    #[test]
    fn a_file_last_written_before_since_is_skipped_and_one_in_range_never_is() {
        let d = crate::testutil::tempdir("skip");
        let t = |i: i64| Time::utc(1_794_398_400 + i * 60, 0);
        let mut files = vec![];
        for (n, name) in ["log.2", "log.1", "log"].iter().enumerate() {
            let p = d.join(name);
            let mut b = vec![];
            for i in (n as i64 * 100 + 100)..(n as i64 * 100 + 200) {
                let mut l = Entry {
                    time: t(i),
                    ..e(i as u64)
                }
                .to_json();
                l.push(b'\n');
                b.extend_from_slice(&l);
            }
            if n == 0 {
                let mut l = Entry {
                    time: t(260),
                    ..e(7777)
                }
                .to_json();
                l.push(b'\n');
                b.extend_from_slice(&l);
            }
            std::fs::write(&p, &b).unwrap();
            set_mtime(&p, at(&t(n as i64 * 100 + 199)));
            files.push(p);
        }
        let no = AtomicBool::new(false);
        let since = |i: i64| Filter {
            since: Some(t(i)),
            ..all(100_000)
        };
        let search = |f: &Filter| Disk::search(&files, f, SEARCH_LINE_MAX, &no).unwrap();
        let (got, scan) = search(&since(250));
        assert_eq!(scan.files_skipped, 1, "{scan:?}");
        assert!(!ids(&got).contains(&7777), "the oldest file was read");
        assert_eq!(got.len(), 150, "250 to 399");
        // The control: a since before the oldest file's mtime reads it
        let (got, scan) = search(&since(150));
        assert_eq!((scan.files_skipped, scan.files_read), (0, 3));
        assert!(ids(&got).contains(&7777));
        // At the edge: its mtime plus the slack isn't before since
        let mut f = since(199);
        f.since = Some(t(199).add_nanos(SKIP_SLACK.as_nanos() as i64));
        assert_eq!(search(&f).1.files_skipped, 0, "skipped at its own mtime");
        // Touched after rotation: read
        set_mtime(&files[0], SystemTime::now() + Duration::from_secs(3600));
        let (got, scan) = search(&since(250));
        assert_eq!(scan.files_skipped, 0);
        assert!(ids(&got).contains(&7777));
        // The file being written is never skipped, whatever its mtime says
        set_mtime(&files[2], at(&t(0)));
        set_mtime(&files[0], at(&t(0)));
        set_mtime(&files[1], at(&t(0)));
        let (got, scan) = search(&since(350));
        assert_eq!((scan.files_skipped, scan.files_read), (2, 1));
        assert_eq!(got.len(), 50, "350 to 399, from the file being written");

        // The writer keeps every entry at or before its file's mtime
        for restart in [false, true] {
            let d = crate::testutil::tempdir("skip-ahead");
            let mut k = Disk::new(&d, "log", 64 << 10, 4, 0);
            let ahead = Time::now().add_nanos(3600 * 1_000_000_000);
            k.deliver(&Entry {
                time: ahead,
                ..e(1)
            });
            k.flush(true).unwrap();
            if restart {
                k.close();
                k = Disk::new(&d, "log", 64 << 10, 4, 0);
            }
            for i in 2..=700 {
                k.deliver(&Entry {
                    time: Time::now(),
                    ..e(i)
                });
            }
            k.flush(true).unwrap();
            let files = k.prepare_read();
            assert!(files.len() >= 2, "nothing rotated");
            let f = Filter {
                since: Some(ahead.add_nanos(-1)),
                ..all(10)
            };
            let (got, _) = Disk::search(&files, &f, SEARCH_LINE_MAX, &no).unwrap();
            assert_eq!(
                ids(&got),
                vec![1],
                "restart={restart}: the entry ahead was skipped"
            );
        }
    }

    /// A search with an after at or above every id in the files' start reads none of it
    /// again, the file being written to included, and finds what was added since. The control: with
    /// no after, or an after below the ids, the whole of every file is read.
    #[test]
    fn a_search_with_an_after_does_not_read_the_start_of_a_file_again() {
        let d = crate::testutil::tempdir("after-skip");
        let mut k = Disk::new(&d, "log", 32 << 10, 5, 0);
        for i in 1..=400 {
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        assert!(files.len() >= 3, "nothing rotated");
        let total: u64 = files
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        let no = AtomicBool::new(false);
        let after = |a: u64| Filter {
            after: a,
            ..all(100_000)
        };
        let (got, scan) = Disk::search(&files, &after(0), SEARCH_LINE_MAX, &no).unwrap();
        assert_eq!((got.len() > 100, scan.bytes_read), (true, total), "control");
        let newest = got.last().unwrap().id;
        let low = newest - 3;
        let (got, scan) = Disk::search(&files, &after(low), SEARCH_LINE_MAX, &no).unwrap();
        assert_eq!(ids(&got), (low + 1..=newest).collect::<Vec<_>>());
        assert!(scan.bytes_read < total, "control, an after below the head: {scan:?}");
        let (got, scan) = Disk::search(&files, &after(newest), SEARCH_LINE_MAX, &no).unwrap();
        assert!(got.is_empty());
        assert_eq!(scan.bytes_read, 0, "the whole log was read again: {scan:?}");
        assert_eq!(scan.bytes_skipped, total);
        // What is added to the file being written is found, and only that is read
        for i in 401..=405 {
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        let (got, scan) = Disk::search(&files, &after(newest), SEARCH_LINE_MAX, &no).unwrap();
        assert_eq!(ids(&got), vec![401, 402, 403, 404, 405]);
        assert!(scan.bytes_read < 2000, "{scan:?}");
        // Seen again, the entries are not given twice
        let (got, _) = Disk::search(&files, &after(405), SEARCH_LINE_MAX, &no).unwrap();
        assert!(got.is_empty());
    }

    /// A file that was replaced under the same name, or rewritten in place, is not taken for the
    /// one a search remembered (an inode number is reused after a file is removed).
    #[test]
    fn a_rewritten_file_is_read_again_whatever_was_remembered() {
        let d = crate::testutil::tempdir("after-rewrite");
        let p = d.join("log");
        let lines = |r: std::ops::RangeInclusive<u64>| {
            let mut b = vec![];
            for i in r {
                b.extend_from_slice(&e(i).to_json());
                b.push(b'\n');
            }
            b
        };
        std::fs::write(&p, lines(1..=10)).unwrap();
        let no = AtomicBool::new(false);
        let f = Filter {
            after: 10,
            ..all(100)
        };
        let files = vec![p.clone()];
        let (got, _) = Disk::search(&files, &f, SEARCH_LINE_MAX, &no).unwrap();
        assert!(got.is_empty(), "control: nothing after 10 yet");
        let (_, scan) = Disk::search(&files, &f, SEARCH_LINE_MAX, &no).unwrap();
        #[cfg(not(unix))]
        let _ = scan; // read only by the unix assert below
        #[cfg(unix)]
        assert_eq!(scan.bytes_read, 0, "control: it was remembered");
        // The same file, truncated and written again with the same inode: ids 11 to 20
        std::fs::write(&p, lines(11..=20)).unwrap();
        let (got, _) = Disk::search(&files, &f, SEARCH_LINE_MAX, &no).unwrap();
        assert_eq!(ids(&got), (11..=20).collect::<Vec<_>>());
    }

    /// Measurement of that poll (run by hand: cargo test --release -- --ignored --nocapture
    /// time_of_a_poll): five files of 10 MiB, an after at the head.
    #[test]
    #[ignore]
    fn time_of_a_poll() {
        let d = crate::testutil::tempdir("poll-time");
        let mut k = Disk::new(&d, "log", 10 << 20, 5, 0);
        let mut i = 0;
        while k.files().len() < 5 || i < 220_000 {
            i += 1;
            k.deliver(&e(i));
        }
        k.flush(true).unwrap();
        let files = k.prepare_read();
        let no = AtomicBool::new(false);
        let f = Filter {
            after: i,
            text: "Accepted publickey".into(),
            ..all(1000)
        };
        for n in 0..4 {
            let t = std::time::Instant::now();
            let (got, scan) = Disk::search(&files, &f, SEARCH_LINE_MAX, &no).unwrap();
            println!("poll {n}: {:?}, {} found, {scan:?}", t.elapsed(), got.len());
        }
    }
}
