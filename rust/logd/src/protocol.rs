//! The protocol between the core and logd: one JSON object a line each way. Requests read as Go's
//! encoding/json reads them into internal/logd's Request, replies written as it writes Reply.

use crate::config::Config;
use crate::entry::Entry;
use crate::filter::Filter;
use crate::jread::{key, MAX_ITEMS, OVER_LIMIT, P};
use crate::time::Time;
use flintwall_connlog::json::{append_i64, append_str, append_u64};
use std::io::{ErrorKind, Write};
use std::time::{Duration, Instant};

pub const PROTOCOL_VERSION: i64 = 1;

/// The ops a reader may ask for. The rest need the core's privilege.
pub const READ_OPS: [&str; 5] = ["hello", "get-config", "read", "follow", "status"];

#[derive(Default, Debug)]
pub struct Request {
    pub id: u64,
    pub op: String,
    pub config: Option<Config>,
    pub entries: Vec<Entry>,
    pub durable: bool,
    pub filter: Option<Filter>,
    pub action: String,
    pub verb: String,
    /// Whose read this is, for the disk search's turn (crate::search). Empty is one asker of its own.
    pub asker: String,
    /// Entries kept from earlier requests, to read the next into.
    pub spare: Vec<Entry>,
}

impl Request {
    /// A request line, read as encoding/json reads one into Go's Request.
    pub fn parse(line: &[u8]) -> Result<Request, String> {
        let mut r = Request::default();
        r.parse_into(line)?;
        Ok(r)
    }

    /// parse, into a request whose entries are used again, their strings' space with them.
    pub fn parse_into(&mut self, line: &[u8]) -> Result<(), String> {
        let mut pool = std::mem::take(&mut self.entries);
        pool.append(&mut self.spare);
        *self = Request {
            spare: pool,
            ..Default::default()
        };
        let r = self;
        let mut p = P::new(line);
        p.object(|p, k| {
            if p.null()? {
                if key(k, "config") {
                    r.config = None;
                } else if key(k, "filter") {
                    r.filter = None;
                }
                return Ok(());
            }
            if key(k, "id") {
                r.id = p.u64()?;
            } else if key(k, "op") {
                r.op = p.string()?;
            } else if key(k, "config") {
                r.config = Some(Config::read(p)?);
            } else if key(k, "entries") {
                r.spare.append(&mut r.entries);
                p.array(|p| {
                    if r.entries.len() >= MAX_ENTRIES {
                        return Err(format!(
                            "{OVER_LIMIT}: more than {MAX_ENTRIES} entries in one request"
                        ));
                    }
                    let mut e = r.spare.pop().unwrap_or_default();
                    e.read_into(p)?;
                    r.entries.push(e);
                    Ok(())
                })?;
            } else if key(k, "durable") {
                r.durable = p.bool()?;
            } else if key(k, "filter") {
                r.filter = Some(Filter::read(p)?);
            } else if key(k, "action") {
                r.action = p.string()?;
            } else if key(k, "verb") {
                r.verb = p.string()?;
            } else if key(k, "asker") {
                r.asker = p.string()?;
            } else {
                p.skip()?;
            }
            Ok(())
        })?;
        p.end()
    }
}

/// The most entries one request may carry: the connection log's helper sends 2,000 at most, the
/// core's shipper 500. An entry held costs about 280 bytes however few it took on the wire (L-3).
pub const MAX_ENTRIES: usize = MAX_ITEMS;

/// The longest request line read: 16 times the helper's largest batch.
pub const MAX_LINE: usize = 16 << 20;

/// A request's id and op, and nothing else of it decoded: enough to check who may ask before the
/// rest is read into memory (L-3). Keys are matched, and the last of one wins, as parse does.
pub fn head(line: &[u8]) -> Result<(u64, String), String> {
    let (mut id, mut op) = (0, String::new());
    let mut p = P::new(line);
    p.object(|p, k| {
        if p.null()? {
            return Ok(()); // leaves it as it was, as parse does
        }
        if key(k, "id") {
            id = p.u64()?;
        } else if key(k, "op") {
            op = p.string()?;
        } else {
            p.skip()?;
        }
        Ok(())
    })?;
    p.end()?;
    Ok((id, op))
}

/// Who's on the other end of the socket, from the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Cred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// The connection log helper's socket's check (A-765): it may submit connection records, and the
/// line saying how many it dropped, and nothing else, so its uid can't write other topics.
///
/// The ids its entries came with are cleared, so logd gives them its own: a reader skips an entry
/// whose id it has seen, and an id the helper chose could hide another entry (L-15).
pub fn connections_only(_: Cred, r: &mut Request) -> Result<(), String> {
    if r.op != "submit" {
        return Err(format!("only submit here, not {}", r.op));
    }
    for e in &r.entries {
        if e.topic == "connection" || (e.topic == "logging" && e.event == "dropped") {
            continue;
        }
        return Err(format!(
            "only connection records here, not topic {:?}",
            e.topic
        ));
    }
    // It does not ask for every disk action and spool to be synced for each request, and a
    // time well ahead of the clock is not kept: logd stamps the entry itself, as for an entry with
    // none, so the helper cannot move a disk file's time forward and keep it past retention.
    r.durable = false;
    let ahead = Time::now().unix_nanos() + 5 * 60 * 1_000_000_000;
    for e in &mut r.entries {
        e.id = 0;
        if !e.time.is_zero() && e.time.unix_nanos() > ahead {
            e.time = Time::ZERO;
        }
    }
    Ok(())
}

/// One line back: Go's Reply, its fields in order, empty ones left out.
#[derive(Default)]
pub struct Reply {
    pub id: u64,
    pub error: String,
    pub version: i64,
    pub hash: String,
    pub revision: i64,
    pub from_core: bool,
    pub config: Option<Config>,
    pub accepted: usize,
    pub entries: Vec<Entry>,
    pub entry: Option<Entry>,
    pub lost: u64,
    pub status: Option<Vec<u8>>,
}

impl Reply {
    pub fn err(id: u64, e: impl Into<String>) -> Reply {
        Reply {
            id,
            error: e.into(),
            ..Default::default()
        }
    }

    pub fn encode(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(b"{\"id\":");
        append_u64(b, self.id);
        if !self.error.is_empty() {
            b.extend_from_slice(b",\"error\":");
            append_str(b, self.error.as_bytes());
        }
        if self.version != 0 {
            b.extend_from_slice(b",\"version\":");
            append_i64(b, self.version);
        }
        if !self.hash.is_empty() {
            b.extend_from_slice(b",\"hash\":");
            append_str(b, self.hash.as_bytes());
        }
        if self.revision != 0 {
            b.extend_from_slice(b",\"revision\":");
            append_i64(b, self.revision);
        }
        if self.from_core {
            b.extend_from_slice(b",\"from-core\":true");
        }
        if let Some(c) = &self.config {
            b.extend_from_slice(b",\"config\":");
            c.append_json(b);
        }
        if self.accepted != 0 {
            b.extend_from_slice(b",\"accepted\":");
            append_u64(b, self.accepted as u64);
        }
        if !self.entries.is_empty() {
            b.extend_from_slice(b",\"entries\":[");
            for (i, e) in self.entries.iter().enumerate() {
                if i > 0 {
                    b.push(b',');
                }
                e.append_json(b);
            }
            b.push(b']');
        }
        if let Some(e) = &self.entry {
            b.extend_from_slice(b",\"entry\":");
            e.append_json(b);
        }
        if self.lost != 0 {
            b.extend_from_slice(b",\"lost\":");
            append_u64(b, self.lost);
        }
        if let Some(s) = &self.status {
            b.extend_from_slice(b",\"status\":");
            b.extend_from_slice(s);
        }
        b.extend_from_slice(b"}\n");
    }
}

/// How much of a reply is put together before it's written.
const REPLY_CHUNK: usize = 64 << 10;

/// A read's reply: the bytes Reply::encode gives for one with entries and nothing else, so the
/// core's client reads it as it always has, but written as it's encoded, each entry let go once
/// it's in the buffer. What's held is the entries not yet written and REPLY_CHUNK, never the whole
/// reply beside them (A-837).
pub fn write_entries(w: &mut impl Write, id: u64, es: Vec<Entry>) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(REPLY_CHUNK + 4096);
    b.extend_from_slice(b"{\"id\":");
    append_u64(&mut b, id);
    let any = !es.is_empty();
    if any {
        b.extend_from_slice(b",\"entries\":[");
    }
    for (i, e) in es.into_iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        e.append_json(&mut b);
        if b.len() >= REPLY_CHUNK {
            w.write_all(&b)?;
            b.clear();
            if b.capacity() > 4 * REPLY_CHUNK {
                // Not held for the rest of the reply after one long entry
                b.shrink_to(REPLY_CHUNK + 4096);
            }
        }
    }
    if any {
        b.push(b']');
    }
    b.extend_from_slice(b"}\n");
    w.write_all(&b)?;
    w.flush()
}

/// A writer whose next write can be told how long it may block: a socket's send timeout.
pub trait Timed: Write {
    fn set_timeout(&mut self, d: Duration) -> std::io::Result<()>;
}

/// Writes to w until a time and not after: each write may block only until then, so a reader that
/// stalls, or takes what it's sent a little at a time, can't keep the writer past it. cut says it
/// was the time that ended it, rather than the reader going.
pub struct Deadline<W: Timed> {
    w: W,
    until: Instant,
    pub written: u64,
    pub cut: bool,
}

impl<W: Timed> Deadline<W> {
    pub fn new(w: W, wait: Duration) -> Deadline<W> {
        Deadline {
            w,
            until: Instant::now() + wait,
            written: 0,
            cut: false,
        }
    }
}

impl<W: Timed> Write for Deadline<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.cut = true;
            return Err(ErrorKind::TimedOut.into());
        }
        self.w.set_timeout(left)?;
        match self.w.write(b) {
            Ok(n) => {
                self.written += n as u64;
                Ok(n)
            }
            Err(e) => {
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                    self.cut = true;
                }
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_as_both_clients_write_them() {
        // The layout appendRequest writes (internal/logd/request_json.go), and one with spaces, keys
        // in another order, a config and a filter, as encoding/json would read either
        let r = Request::parse(br#"{"id":7,"op":"submit","entries":[{"id":0,"time":"2026-11-11T12:00:00Z","source":"","topic":"connection","severity":"info","facility":16,"program":"flintwall-connlog","message":"connection-start","fields":{"src":"192.0.2.1:5000","dst":"[2001:db8::1]:443"}}],"durable":true}"#).unwrap();
        assert_eq!(
            (r.id, r.op.as_str(), r.entries.len(), r.durable),
            (7, "submit", 1, true)
        );
        assert_eq!(r.entries[0].field("dst"), "[2001:db8::1]:443");
        let r = Request::parse(br#" { "op" : "read", "filter": {"topics":["firewall"],"after":5,"limit":10}, "ID": 3 } "#).unwrap();
        assert_eq!(
            (r.id, r.op.as_str(), r.filter.as_ref().unwrap().after),
            (3, "read", 5)
        );
        let r = Request::parse(
            br#"{"id":1,"op":"set-config","config":{"revision":4,"actions":[],"rules":[]}}"#,
        )
        .unwrap();
        assert_eq!(r.config.unwrap().revision, 4);
        for bad in [
            &b"{"[..],
            b"[]",
            br#"{"id":-1}"#,
            br#"{"id":1} x"#,
            br#"{"entries":[{"time":"yesterday"}]}"#,
        ] {
            assert!(
                Request::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    use crate::jread::MAX_DEPTH;

    fn nested(depth: usize) -> Vec<u8> {
        let mut b = br#"{"id":5,"op":"read","x":"#.to_vec();
        b.extend(vec![b'['; depth]);
        b.extend(vec![b']'; depth]);
        b.push(b'}');
        b
    }

    fn empties(n: usize) -> Vec<u8> {
        let mut b = br#"{"id":6,"op":"read","entries":["#.to_vec();
        for i in 0..n {
            if i > 0 {
                b.push(b',');
            }
            b.extend_from_slice(b"{}");
        }
        b.extend_from_slice(b"]}");
        b
    }

    /// L-3: a request nested past the limit, or with more entries than the limit, is refused with
    /// an error that says so, and neither the head nor the whole request is read past it: 200,000
    /// deep ran the stack out and ended the process, on a thread's 2 MiB as on this one. The
    /// controls: nesting and entries at the limit read as before.
    #[test]
    fn requests_over_the_limits_are_refused() {
        for (line, what) in [
            // One past the limit first: without the limit, 200,000 ends this process
            (nested(MAX_DEPTH), "nested deeper than"),
            (nested(200_000), "nested deeper than"),
            (empties(MAX_ENTRIES + 1), "entries in one request"),
        ] {
            let e = Request::parse(&line).unwrap_err();
            assert!(e.starts_with(OVER_LIMIT) && e.contains(what), "{e}");
        }
        for line in [nested(MAX_DEPTH), nested(200_000)] {
            let e = head(&line).unwrap_err();
            assert!(e.starts_with(OVER_LIMIT), "{e}");
        }
        // The controls: nesting at the limit (the request's own object is one level) and the most entries
        assert_eq!(head(&nested(MAX_DEPTH - 1)).unwrap(), (5, "read".into()));
        assert_eq!(Request::parse(&nested(MAX_DEPTH - 1)).unwrap().id, 5);
        let r = Request::parse(&empties(MAX_ENTRIES)).unwrap();
        assert_eq!(r.entries.len(), MAX_ENTRIES);
        // A filter's list is bounded as entries are
        let mut f = br#"{"op":"read","filter":{"topics":["#.to_vec();
        f.extend_from_slice(b"\"\",".repeat(MAX_ITEMS).as_slice());
        f.extend_from_slice(b"\"\"]}}");
        assert!(Request::parse(&f).unwrap_err().starts_with(OVER_LIMIT));
    }

    /// L-3: the head is the op and id the whole request has, the last of a key winning in both, so
    /// what's checked before decoding is what's served.
    #[test]
    fn the_head_is_the_requests_own() {
        for line in [
            &br#"{"op":"read","id":3,"OP":"submit","entries":[]}"#[..],
            br#"{"id":3,"op":"status"}"#,
            br#"{"id":3,"op":"follow","op":null}"#,
            br#"{"op":"set-config","config":{"revision":1},"id":3}"#,
        ] {
            let r = Request::parse(line).unwrap();
            assert_eq!(head(line).unwrap(), (r.id, r.op));
        }
        assert!(head(b"{\"op\":\"read\"} x").is_err());
    }

    /// L-3: an object of many keys in a field's value reads in time linear in its keys; the duplicate
    /// key still keeps its last value, as Go's map does. Past MAX_ITEMS keys in one field it is
    /// refused, at once, where 200,000 took about 25 s when it was quadratic.
    #[test]
    fn many_keys_read_in_linear_time() {
        let mut b = br#"{"id":1,"op":"submit","entries":[{"fields":{"v":{"#.to_vec();
        for i in 0..200_000 {
            b.extend_from_slice(format!("\"k{i}\":{i},").as_bytes());
        }
        b.extend_from_slice(br#""k7":"last"}}}]}"#);
        let t = std::time::Instant::now();
        let e = Request::parse(&b).expect_err("over the budget of keys");
        assert!(e.starts_with(crate::jread::OVER_LIMIT), "{e}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        let mut b = br#"{"id":1,"op":"submit","entries":[{"fields":{"v":{"#.to_vec();
        for i in 0..9_000 {
            b.extend_from_slice(format!("\"k{i}\":{i},").as_bytes());
        }
        b.extend_from_slice(br#""k7":"last"}}}]}"#);
        let t = std::time::Instant::now();
        let r = Request::parse(&b).unwrap();
        let took = t.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
        assert!(r.entries[0].field("v").contains(r#""k7":"last""#));
        assert_eq!(
            crate::jread::remarshal(br#"{"b":1,"a":2,"b":3}"#).unwrap(),
            r#"{"a":2,"b":3}"#
        );
    }

    #[test]
    fn replies_are_gos_layout() {
        let mut b = Vec::new();
        Reply {
            id: 2,
            version: 1,
            hash: "ab".into(),
            from_core: true,
            ..Default::default()
        }
        .encode(&mut b);
        assert_eq!(
            b,
            b"{\"id\":2,\"version\":1,\"hash\":\"ab\",\"from-core\":true}\n"
        );
        b.clear();
        Reply::err(0, "no").encode(&mut b);
        assert_eq!(b, b"{\"id\":0,\"error\":\"no\"}\n");
    }

    fn entries(n: usize, size: usize) -> Vec<Entry> {
        (0..n)
            .map(|i| Entry {
                id: i as u64 + 1,
                topic: "firewall".into(),
                message: format!("{i} {}", "z".repeat(size)),
                ..Entry::new()
            })
            .collect()
    }

    /// A read's reply written as it's encoded is the bytes the whole reply was (Reply::encode, which
    /// the core's client has always read), with none, one, several, many entries over several
    /// writes, and one entry longer than the buffer and many times it.
    #[test]
    fn a_streamed_reply_is_the_bytes_of_the_whole_one() {
        let mut long = entries(3, 100);
        long[1].message = "q".repeat(5 * REPLY_CHUNK);
        for es in [
            vec![],
            entries(1, 10),
            entries(3, 50),
            entries(5000, 200),
            long,
        ] {
            let mut want = Vec::new();
            Reply {
                id: 9,
                entries: es.clone(),
                ..Default::default()
            }
            .encode(&mut want);
            let mut got = Vec::new();
            write_entries(&mut got, 9, es).unwrap();
            assert!(
                got == want,
                "{} bytes against {}: {:?}",
                got.len(),
                want.len(),
                String::from_utf8_lossy(&got[..got.len().min(200)])
            );
        }
    }

    /// A reader for Deadline's tests: takes up to `take` bytes a write, then after `stall` bytes
    /// blocks for the timeout it was given (or 3 s, if none) and says it would block, as a socket
    /// with a send timeout does; each write takes `each`. gone: the reader has closed.
    struct Reader {
        timeout: Option<Duration>,
        got: u64,
        take: usize,
        stall: u64,
        each: Duration,
        gone: bool,
    }

    impl Reader {
        fn new(take: usize, stall: u64, each: Duration) -> Reader {
            Reader {
                timeout: None,
                got: 0,
                take,
                stall,
                each,
                gone: false,
            }
        }
    }

    impl Write for Reader {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.gone {
                return Err(ErrorKind::BrokenPipe.into());
            }
            let t = self.timeout.unwrap_or(Duration::from_secs(3));
            if self.got >= self.stall {
                std::thread::sleep(t);
                return Err(ErrorKind::WouldBlock.into());
            }
            std::thread::sleep(self.each.min(t));
            let n = b.len().min(self.take).min((self.stall - self.got) as usize);
            self.got += n as u64;
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Timed for &mut Reader {
        fn set_timeout(&mut self, d: Duration) -> std::io::Result<()> {
            assert!(!d.is_zero(), "a socket refuses a timeout of 0");
            self.timeout = Some(d);
            Ok(())
        }
    }

    /// A reply's writer stops at its bound however the reader holds it up: one that stops taking
    /// it, and one that takes a little at a time (each write well inside the bound, the whole reply
    /// far past it). Both are cut, said so, near the bound, with what was written. The controls: a
    /// reader that keeps up gets the whole reply, not cut; one that goes ends the reply, not cut.
    #[test]
    fn a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader() {
        let es = entries(3000, 200); // about 700 KB
        let bound = Duration::from_millis(400);
        let run = |r: &mut Reader| {
            let t = Instant::now();
            let mut d = Deadline::new(r, bound);
            let res = write_entries(&mut d, 1, es.clone());
            (res.is_ok(), d.cut, d.written, t.elapsed())
        };
        // Stalled after 200 KB
        let mut r = Reader::new(usize::MAX, 200_000, Duration::ZERO);
        let (ok, cut, written, took) = run(&mut r);
        assert!(!ok && cut, "ok {ok}, cut {cut}");
        assert_eq!(written, 200_000);
        assert!(
            took >= bound && took < bound * 2,
            "stalled: cut after {took:?}"
        );
        // 1 KB every 10 ms: 7 s for the whole reply
        let mut r = Reader::new(1024, u64::MAX, Duration::from_millis(10));
        let (ok, cut, written, took) = run(&mut r);
        assert!(!ok && cut, "ok {ok}, cut {cut}");
        assert!(written > 0 && written < 200_000, "{written}");
        assert!(
            took >= bound && took < bound * 2,
            "trickling: cut after {took:?}"
        );
        // The controls
        let mut r = Reader::new(usize::MAX, u64::MAX, Duration::ZERO);
        let (ok, cut, written, _) = run(&mut r);
        let mut whole = Vec::new();
        write_entries(&mut whole, 1, es.clone()).unwrap();
        assert!(
            ok && !cut && written == whole.len() as u64,
            "{ok} {cut} {written}"
        );
        let mut r = Reader::new(usize::MAX, u64::MAX, Duration::ZERO);
        r.gone = true;
        let (ok, cut, _, took) = run(&mut r);
        assert!(!ok && !cut && took < bound, "gone: {ok} {cut} {took:?}");
    }

    #[test]
    fn the_helper_socket_takes_only_connections() {
        let c = Cred::default();
        let mut r = Request {
            op: "submit".into(),
            entries: vec![
                Entry {
                    topic: "connection".into(),
                    ..Entry::new()
                },
                Entry {
                    topic: "logging".into(),
                    event: "dropped".into(),
                    ..Entry::new()
                },
            ],
            ..Default::default()
        };
        r.entries[0].id = 99;
        r.entries[1].id = 100;
        assert!(connections_only(c, &mut r).is_ok());
        assert_eq!(
            r.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            [0, 0],
            "the helper's ids are cleared (L-15)"
        );
        // Durable is cleared, and a time far ahead of the clock is dropped (logd stamps it).
        // Controls: the same request on another socket's check (none here) keeps it, and a time a
        // few seconds old, as a connection's end is, is kept.
        let mut d = Request {
            op: "submit".into(),
            durable: true,
            entries: vec![
                Entry { topic: "connection".into(), time: Time::from_unix_nanos(Time::now().unix_nanos() as i64 + 3_600_000_000_000), ..Entry::new() },
                Entry { topic: "connection".into(), time: Time::from_unix_nanos(Time::now().unix_nanos() as i64 - 5_000_000_000), ..Entry::new() },
            ],
            ..Default::default()
        };
        let old = d.entries[1].time.unix_nanos();
        assert!(d.durable, "control: the request asked for it");
        assert!(connections_only(c, &mut d).is_ok());
        assert!(!d.durable, "durable is cleared");
        assert!(d.entries[0].time.is_zero(), "an hour ahead is not kept");
        assert_eq!(d.entries[1].time.unix_nanos(), old, "control: a recent time is kept");
        // Its own drop line, and no other logging line
        let mut l = Request {
            op: "submit".into(),
            entries: vec![Entry {
                topic: "logging".into(),
                event: "test".into(),
                ..Entry::new()
            }],
            ..Default::default()
        };
        assert!(connections_only(c, &mut l).is_err());
        l.entries[0].event = "dropped".into();
        assert!(connections_only(c, &mut l).is_ok());
        r.entries.push(Entry {
            topic: "auth".into(),
            ..Entry::new()
        });
        assert!(connections_only(c, &mut r).is_err());
        assert!(connections_only(
            c,
            &mut Request {
                op: "status".into(),
                ..Default::default()
            }
        )
        .is_err());
    }

    /// A read names its asker, which the disk search's turn goes by (A-4280); a request without one has none.
    #[test]
    fn a_read_names_its_asker() {
        let r = Request::parse(br#"{"id":4,"op":"read","filter":{"limit":5},"asker":"alice"}"#)
            .unwrap();
        assert_eq!((r.op.as_str(), r.asker.as_str()), ("read", "alice"));
        let r = Request::parse(br#"{"id":5,"op":"read","filter":{"limit":5}}"#).unwrap();
        assert_eq!(r.asker, "");
    }
}
