//! The protocol between the core and logd: one JSON object a line each way, over a Unix stream
//! socket. Every request has an id and an op, and every reply carries the id. A follow's replies keep
//! coming until the connection closes. Who may do what is decided by the peer's credentials, read
//! from the socket, never from anything the peer says. internal/logd's client is the other end.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use crate::jread::OVER_LIMIT;
use crate::logd::Logd;
pub use crate::protocol::{
    connections_only, head, Cred, Reply, Request, MAX_LINE, PROTOCOL_VERSION, READ_OPS,
};
use crate::protocol::{write_entries, Deadline, Timed};

/// How long one write to a connection may block, outside a read's reply (which has its own bound,
/// crate::search::REPLY_WAIT).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

impl Timed for &UnixStream {
    fn set_timeout(&mut self, d: Duration) -> std::io::Result<()> {
        self.set_write_timeout(Some(d))
    }
}

#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

extern "C" {
    fn getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        val: *mut std::os::raw::c_void,
        len: *mut u32,
    ) -> i32;
}

/// A Unix socket peer's credentials, from the kernel (SO_PEERCRED).
pub fn peer_cred(s: &UnixStream) -> Result<Cred, String> {
    use std::os::unix::io::AsRawFd;
    let mut c = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut l: u32 = std::mem::size_of::<Ucred>() as u32;
    if unsafe {
        getsockopt(
            s.as_raw_fd(),
            1,
            17,
            &mut c as *mut _ as *mut std::os::raw::c_void,
            &mut l,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(Cred {
        pid: c.pid,
        uid: c.uid,
        gid: c.gid,
    })
}

pub type Allow = Arc<dyn Fn(Cred, &str) -> bool + Send + Sync>;
pub type Check = fn(Cred, &mut Request) -> Result<(), String>;
pub type Peer = fn(&UnixStream) -> Result<Cred, String>;

#[derive(Clone)]
pub struct Server {
    pub l: Arc<Logd>,
    pub peer: Peer,
    pub allow: Allow,
    pub check: Option<Check>,
}

/// How many submits on one connection are read and decoded while the one before is served.
const DECODE_AHEAD: usize = 4;

/// A request refused before it's served, said back with its id. end closes the connection: after a
/// line that couldn't be read, or one over the length read, where the next line starts is in doubt.
pub struct Refused {
    pub id: u64,
    pub why: String,
    pub end: bool,
}

/// Connections open at once, over every socket logd serves. Each takes two threads and a megabyte of
/// stack, and a follower holds one for as long as it follows. The control socket is root's, so this
/// is for a runaway client or a reader group's member, not for the common case (L-13).
pub const MAX_CONNS: usize = 128;

static OPEN_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many connections the connection log helper's socket may hold at once. The helper is one
/// process with a few connections; its uid parses packet-derived data and is confined, so it must
/// not be able to use up the process-wide count.
pub const HELPER_MAX_CONNS: usize = 8;

/// The longest request line the connection log helper's socket reads. Its real batches are under a
/// megabyte (ship.rs); the 16 MiB every other socket reads, held on 8 connections with decode-ahead
/// and kept capacity, was up to 2 GiB from a uid that parses packet-derived data.
pub const HELPER_MAX_LINE: usize = 2 << 20;

/// How long a connection may be open before it sends its first request. A client that connects and
/// sends nothing holds two threads and a slot; past this it is closed. After the first request a
/// connection may be idle for as long as it likes, as a follower and a submitter are.
pub const FIRST_REQUEST_WAIT: Duration = Duration::from_secs(30);

/// One connection's place in OPEN_CONNS and in its listener's own count, given back when it ends.
struct ConnSlot(Arc<std::sync::atomic::AtomicUsize>);

impl ConnSlot {
    fn take(own: &Arc<std::sync::atomic::AtomicUsize>, own_max: usize) -> Option<ConnSlot> {
        if own.fetch_add(1, SeqCst) >= own_max {
            own.fetch_sub(1, SeqCst);
            return None;
        }
        if OPEN_CONNS.fetch_add(1, SeqCst) >= MAX_CONNS {
            OPEN_CONNS.fetch_sub(1, SeqCst);
            own.fetch_sub(1, SeqCst);
            return None;
        }
        Some(ConnSlot(own.clone()))
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        OPEN_CONNS.fetch_sub(1, SeqCst);
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Server {
    /// Accepts connections until the listener fails or logd stops. One past MAX_CONNS is told so and
    /// closed.
    pub fn serve(&self, ln: UnixListener) {
        self.serve_with(ln, MAX_CONNS, FIRST_REQUEST_WAIT)
    }

    /// serve with a limit of its own on this listener's connections (on top of MAX_CONNS), and a
    /// time a new connection has to send its first request.
    pub fn serve_with(&self, ln: UnixListener, own_max: usize, first_wait: Duration) {
        let own = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for c in ln.incoming() {
            if self.l.stop.load(SeqCst) {
                return;
            }
            match c {
                Ok(mut c) => {
                    let Some(slot) = ConnSlot::take(&own, own_max) else {
                        crate::say_slowly(
                            "WARN",
                            "too many connections",
                            &[
                                ("error", "a connection was refused"),
                                ("limit", &own_max.min(MAX_CONNS).to_string()),
                            ],
                        );
                        let _ = c.set_write_timeout(Some(Duration::from_millis(200)));
                        let _ = c.write_all(
                            b"{\"id\":0,\"error\":\"refused: too many connections\"}
",
                        );
                        continue;
                    };
                    let s = self.clone();
                    let _ = std::thread::Builder::new()
                        .name("logd-conn".into())
                        .spawn(move || {
                            let _slot = slot;
                            s.conn_with(c, first_wait)
                        });
                }
                Err(e) => {
                    crate::say(
                        "WARN",
                        "accepting on a socket",
                        &[("error", &e.to_string())],
                    );
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    /// One connection. Its lines are read and decoded on this thread, up to DECODE_AHEAD ahead of
    /// another that serves them, in the order they came: decoding a submit is much of logd's work
    /// for it, and a client with several on their way (the connection log's helper) needn't wait on
    /// one thread for all of it. A follow takes the connection over, and nothing past it is served.
    pub fn conn(&self, c: UnixStream) {
        self.conn_with(c, FIRST_REQUEST_WAIT)
    }

    /// conn, closing the connection if its first request has not come in first_wait.
    pub fn conn_with(&self, c: UnixStream, first_wait: Duration) {
        let cred = (self.peer)(&c);
        let _ = c.set_write_timeout(Some(WRITE_TIMEOUT));
        let _ = c.set_read_timeout(Some(first_wait));
        let mut first = true;
        let Ok(w) = c.try_clone() else { return };
        let done = Arc::new(AtomicBool::new(false));
        let (tx, rx) = sync_channel::<Result<Request, Refused>>(DECODE_AHEAD);
        // Served requests come back to be read into again, with their entries' space
        let (back_tx, back_rx) = sync_channel::<Request>(DECODE_AHEAD + 2);
        let s = self.clone();
        let d2 = done.clone();
        let handler = std::thread::Builder::new()
            .name("logd-serve".into())
            .spawn(move || {
                let mut w = w;
                for mut r in rx {
                    if !s.serve_one(&mut r, &mut w, &d2) {
                        d2.store(true, SeqCst);
                        let _ = w.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                    if let Ok(req) = r {
                        let _ = back_tx.try_send(req);
                    }
                }
            });
        let Ok(handler) = handler else { return };
        // a socket with a check is the helper's
        let max_line = if self.check.is_some() {
            HELPER_MAX_LINE
        } else {
            MAX_LINE
        };
        let mut br = BufReader::with_capacity(1 << 20, &c);
        let mut line = Vec::with_capacity(64 << 10);
        let mut following = false;
        loop {
            line.clear();
            match br
                .by_ref()
                .take(max_line as u64 + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if first {
                        first = false;
                        let _ = c.set_read_timeout(None);
                    }
                }
            }
            if done.load(SeqCst) {
                break;
            }
            if following {
                continue; // read only to see the far end go
            }
            let r = if line.len() > max_line && line.last() != Some(&b'\n') {
                Err(self.refuse(
                    &cred,
                    0,
                    format!("refused: {OVER_LIMIT}: a request over {max_line} bytes"),
                    true,
                ))
            } else {
                while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.decode(&line, &cred, &back_rx)
            };
            following = matches!(&r, Ok(q) if q.op == "follow");
            let end = matches!(&r, Err(f) if f.end);
            if tx.send(r).is_err() || end {
                break;
            }
        }
        done.store(true, SeqCst);
        drop(tx);
        let _ = handler.join();
    }

    /// A refusal, counted and said (L-3).
    fn refuse(&self, cred: &Result<Cred, String>, id: u64, why: String, end: bool) -> Refused {
        self.l.refused(cred.as_ref().ok().map(|c| c.uid), &why);
        Refused { id, why, end }
    }

    /// One line, checked and then read. Who sent it is checked on its op before anything else of
    /// it is decoded, so a reader, or the helper's uid, never has the rest of a request it may not
    /// make read into memory; and what is decoded is within the reader's limits (L-3).
    fn decode(
        &self,
        line: &[u8],
        cred: &Result<Cred, String>,
        pool: &std::sync::mpsc::Receiver<Request>,
    ) -> Result<Request, Refused> {
        let unreadable = |e: String| {
            if e.starts_with(OVER_LIMIT) {
                format!("refused: {e}")
            } else {
                format!("a request must be one JSON object: {e}")
            }
        };
        let c = match cred {
            Err(e) => return Err(self.refuse(cred, 0, format!("refused: {e}"), true)),
            Ok(c) => *c,
        };
        let (id, op) = head(line).map_err(|e| self.refuse(cred, 0, unreadable(e), true))?;
        if !(self.allow)(c, &op) {
            let why = format!("refused: uid {} may not {op}", c.uid);
            return Err(self.refuse(cred, id, why, false));
        }
        let mut req = pool.try_recv().unwrap_or_default();
        if let Err(e) = req.parse_into(line) {
            return Err(self.refuse(cred, id, unreadable(e), true));
        }
        if let Some(check) = self.check {
            if let Err(e) = check(c, &mut req) {
                return Err(self.refuse(cred, req.id, format!("refused: {e}"), false));
            }
        }
        Ok(req)
    }

    /// Answers one request; false ends the connection.
    fn serve_one(
        &self,
        r: &mut Result<Request, Refused>,
        w: &mut UnixStream,
        done: &Arc<AtomicBool>,
    ) -> bool {
        let send = |w: &mut UnixStream, rep: Reply| -> bool {
            let mut b = Vec::with_capacity(256);
            rep.encode(&mut b);
            w.write_all(&b).is_ok()
        };
        let req = match r {
            Err(f) => return send(w, Reply::err(f.id, f.why.clone())) && !f.end,
            Ok(r) => r,
        };
        if req.op == "follow" {
            self.follow(req, w, done);
            return false;
        }
        if req.op == "read" {
            return self.read(req, w, done);
        }
        let rep = self.handle(req);
        send(w, rep)
    }

    /// A read: its entries found, then written as they're encoded (A-837), the disk search's turn
    /// held until they're written so one search's entries are held at a time, and no lock. A
    /// reader that hasn't taken the reply within the reply wait is cut off, which is counted and
    /// said: the turn is free again, and its entries let go. false ends the connection, as a reply
    /// part written can't be followed by another.
    fn read(&self, req: &mut Request, w: &mut UnixStream, stop: &AtomicBool) -> bool {
        let f = req.filter.take().unwrap_or_default();
        let (es, turn) = match self.l.search_held(&f, stop, true, &req.asker) {
            Ok(r) => r,
            Err(e) => {
                let mut b = Vec::with_capacity(256);
                Reply::err(req.id, e).encode(&mut b);
                return w.write_all(&b).is_ok();
            }
        };
        let n = es.len();
        let mut d = Deadline::new(&*w, self.l.searches.reply_wait());
        let r = write_entries(&mut d, req.id, es);
        drop(turn);
        let _ = w.set_write_timeout(Some(WRITE_TIMEOUT));
        if r.is_err() && d.cut {
            self.l.searches.count_cut(d.written, n);
        }
        r.is_ok()
    }

    /// One request, its reply whole. A read isn't served here: its reply is written as it's encoded
    /// (read).
    pub fn handle(&self, req: &mut Request) -> Reply {
        let mut r = Reply {
            id: req.id,
            ..Default::default()
        };
        let id = req.id;
        match req.op.as_str() {
            "hello" | "get-config" => {
                let (cfg, kept) = self.l.config();
                r.version = PROTOCOL_VERSION;
                r.hash = cfg.hash();
                r.revision = cfg.revision;
                r.from_core = kept;
                if req.op == "get-config" {
                    r.config = Some(cfg);
                }
            }
            "set-config" => {
                let Some(c) = req.config.take() else {
                    return Reply::err(id, "set-config needs a config");
                };
                if let Err(e) = self.l.set_config(c) {
                    return Reply::err(id, e);
                }
                let (h, rev, _) = self.l.config_id();
                r.hash = h;
                r.revision = rev;
            }
            "submit" => {
                let n = req.entries.len();
                if let Err(e) = self.l.submit(&mut req.entries, req.durable) {
                    return Reply::err(id, e);
                }
                r.accepted = n;
            }
            "forward" => {
                let n = req.entries.len();
                if let Err(e) = self.l.forward(&req.action, &mut req.entries, req.durable) {
                    return Reply::err(id, e);
                }
                r.accepted = n;
            }
            "status" => {
                let mut b = Vec::with_capacity(4096);
                self.l.status_json(&mut b);
                r.status = Some(b);
            }
            "act" => {
                if let Err(e) = self.l.act(&req.action, &req.verb) {
                    return Reply::err(id, e);
                }
            }
            op => return Reply::err(id, format!("unknown op {op:?}")),
        }
        r
    }

    /// What's already there, then each new entry, and how many had to be skipped when the client
    /// reads too slowly.
    fn follow(&self, req: &mut Request, w: &mut UnixStream, done: &Arc<AtomicBool>) {
        let f = req.filter.take().unwrap_or_default();
        let (fid, rx, lost) = self.l.follow(f.clone());
        let send = |w: &mut UnixStream, rep: Reply| -> bool {
            let mut b = Vec::with_capacity(512);
            rep.encode(&mut b);
            w.write_all(&b).is_ok()
        };
        let past = match self.l.search(&f, done, false) {
            Ok(p) => p,
            Err(e) => {
                send(w, Reply::err(req.id, e));
                self.l.unfollow(fid);
                return;
            }
        };
        let mut sent = crate::logd::Sent::new(f.after);
        for e in past {
            sent.past(e.id);
            if !send(
                w,
                Reply {
                    id: req.id,
                    entry: Some(e),
                    ..Default::default()
                },
            ) {
                self.l.unfollow(fid);
                return;
            }
        }
        let mut tick = std::time::Instant::now() + Duration::from_secs(1);
        while !done.load(SeqCst) && !self.l.stop.load(SeqCst) {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(e) => {
                    if !sent.live(e.id) {
                        continue;
                    }
                    if !send(
                        w,
                        Reply {
                            id: req.id,
                            entry: Some(e),
                            ..Default::default()
                        },
                    ) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if std::time::Instant::now() >= tick {
                tick = std::time::Instant::now() + Duration::from_secs(1);
                let n = lost.swap(0, SeqCst);
                if n > 0
                    && !send(
                        w,
                        Reply {
                            id: req.id,
                            lost: n,
                            ..Default::default()
                        },
                    )
                {
                    break;
                }
            }
        }
        self.l.unfollow(fid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Entry;
    use crate::filter::Filter;
    use crate::logd::Options;

    /// A client over a real socket pair: credentials refuse, a reader may read but not write, the
    /// core may do anything, and submits are answered in order.
    #[test]
    fn served_by_peer_credentials_in_order() {
        let d = crate::testutil::tempdir("server");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let me = peer_cred(&UnixStream::pair().unwrap().0).unwrap();
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let reader_only = me.uid;
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(move |c: Cred, op: &str| {
                c.uid != reader_only || READ_OPS.contains(&op)
            }),
            check: None,
        };
        std::thread::spawn(move || srv.serve(ln));
        let c = UnixStream::connect(&path).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut r = BufReader::new(c);
        let ask = |w: &mut UnixStream, r: &mut BufReader<UnixStream>, s: &str| {
            w.write_all(s.as_bytes()).unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            line
        };
        assert!(ask(&mut w, &mut r, "{\"id\":1,\"op\":\"hello\"}\n").contains("\"version\":1"));
        let refused = ask(
            &mut w,
            &mut r,
            "{\"id\":2,\"op\":\"submit\",\"entries\":[]}\n",
        );
        assert!(
            refused.contains("refused: uid") && refused.contains("may not submit"),
            "{refused}"
        );
        // The same socket for a core: several submits on their way at once, answered in order
        let path2 = d.join("sock2");
        let ln2 = UnixListener::bind(&path2).unwrap();
        let srv2 = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv2.serve(ln2));
        let c = UnixStream::connect(&path2).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut all = String::new();
        for i in 1..=20 {
            all.push_str(&format!("{{\"id\":{i},\"op\":\"submit\",\"entries\":[{{\"id\":0,\"time\":\"2026-11-11T12:00:00Z\",\"source\":\"\",\"topic\":\"system\",\"severity\":\"warning\",\"facility\":3,\"message\":\"m{i}\"}}]}}\n"));
        }
        all.push_str("{\"id\":21,\"op\":\"read\",\"filter\":{\"actions\":[\"memory\"]}}\n");
        w.write_all(all.as_bytes()).unwrap();
        let mut r = BufReader::new(c);
        for i in 1..=20 {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert_eq!(line, format!("{{\"id\":{i},\"accepted\":1}}\n"));
        }
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let msgs: Vec<usize> = (1..=20)
            .map(|i| line.find(&format!("\"m{i}\"")).unwrap())
            .collect();
        assert!(
            msgs.windows(2).all(|w| w[0] < w[1]),
            "stored in the order sent"
        );
        // A line that isn't JSON ends the connection, after saying why
        w.write_all(b"not json\n").unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("a request must be one JSON object"));
        let mut rest = String::new();
        assert_eq!(r.read_line(&mut rest).unwrap_or(0), 0);
    }

    /// L-3: who sent a request is checked on its op before the rest of it is decoded. A reader's
    /// submit whose entries don't read is refused as a submit, and its connection stays: the
    /// entries were never read. The control: the same line from the core is decoded, and fails
    /// there. A line over the length read, and one nested past the reader's depth, are refused and
    /// counted, and logd goes on answering.
    #[test]
    fn a_sender_is_checked_before_its_request_is_read() {
        let d = crate::testutil::tempdir("server-l3");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let listen = |name: &str, reader: bool| {
            let path = d.join(name);
            let ln = UnixListener::bind(&path).unwrap();
            let srv = Server {
                l: l.clone(),
                peer: peer_cred,
                allow: Arc::new(move |_, op: &str| !reader || READ_OPS.contains(&op)),
                check: None,
            };
            std::thread::spawn(move || srv.serve(ln));
            path
        };
        let ask = |path: &std::path::Path, lines: Vec<u8>| -> Vec<String> {
            let c = UnixStream::connect(path).unwrap();
            let mut w = c.try_clone().unwrap();
            let writer = std::thread::spawn(move || {
                let _ = w.write_all(&lines);
                let _ = w.shutdown(std::net::Shutdown::Write);
            });
            let got: Vec<String> = BufReader::new(c).lines().map_while(Result::ok).collect();
            writer.join().unwrap();
            got
        };
        let bad = b"{\"id\":2,\"op\":\"submit\",\"entries\":[{\"time\":\"yesterday\"}]}\n";
        let hello = b"{\"id\":3,\"op\":\"hello\"}\n";
        let refused = |l: &Logd| {
            let mut b = Vec::new();
            l.status_json(&mut b);
            let s = String::from_utf8(b).unwrap();
            let at = s.find("\"refused\":").unwrap() + 10;
            s[at..].split(',').next().unwrap().parse::<u64>().unwrap()
        };
        let reader = listen("reader", true);
        let core = listen("core", false);
        let got = ask(&reader, [&bad[..], hello].concat());
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("may not submit"), "{got:?}");
        assert!(
            got[1].contains("\"version\":1"),
            "the connection stays: {got:?}"
        );
        assert_eq!(refused(&l), 1);
        // The control: the core's line is decoded, and what doesn't read ends the connection
        let got = ask(&core, [&bad[..], hello].concat());
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(
            got[0].contains("a request must be one JSON object"),
            "{got:?}"
        );
        assert_eq!(refused(&l), 2);
        // Over the length read
        let mut long = vec![b' '; MAX_LINE + 10];
        long.push(b'\n');
        let got = ask(&core, long);
        assert!(
            got.len() == 1 && got[0].contains("refused: over logd's limit: a request over"),
            "{got:?}"
        );
        // Nested far past the limit, on a connection's own thread's stack
        let mut deep = b"{\"id\":4,\"op\":\"read\",\"x\":".to_vec();
        deep.extend(vec![b'['; 200_000]);
        deep.extend(vec![b']'; 200_000]);
        deep.extend_from_slice(b"}\n");
        let got = ask(&reader, deep);
        assert!(
            got.len() == 1 && got[0].contains("refused: over logd's limit: nested deeper"),
            "{got:?}"
        );
        assert_eq!(refused(&l), 4);
        assert!(ask(&core, hello.to_vec())[0].contains("\"version\":1"));
    }

    /// The connection log helper's socket (the one with a check) reads lines up to 2 MiB,
    /// not 16: a line past that is refused and counted. The control: the same length on the core's
    /// socket (no check) is read.
    #[test]
    fn the_helpers_socket_reads_shorter_lines() {
        let d = crate::testutil::tempdir("server-helper-line");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let listen = |name: &str, check: Option<Check>| {
            let path = d.join(name);
            let ln = UnixListener::bind(&path).unwrap();
            let srv = Server {
                l: l.clone(),
                peer: peer_cred,
                allow: Arc::new(|_, _| true),
                check,
            };
            std::thread::spawn(move || srv.serve(ln));
            path
        };
        let ask = |path: &std::path::Path, lines: Vec<u8>| -> Vec<String> {
            let c = UnixStream::connect(path).unwrap();
            let mut w = c.try_clone().unwrap();
            let writer = std::thread::spawn(move || {
                let _ = w.write_all(&lines);
                let _ = w.shutdown(std::net::Shutdown::Write);
            });
            let got: Vec<String> = BufReader::new(c).lines().map_while(Result::ok).collect();
            writer.join().unwrap();
            got
        };
        let mut long = b"{\"id\":1,\"op\":\"hello\"}".to_vec();
        long.extend(vec![b' '; HELPER_MAX_LINE + 100]);
        long.push(b'\n');
        let helper = listen("helper", Some(connections_only));
        let core = listen("core", None);
        let got = ask(&core, long.clone());
        assert!(
            got.len() == 1 && got[0].contains("\"version\":1"),
            "{got:?}"
        );
        let got = ask(&helper, long);
        assert!(
            got.len() == 1 && got[0].contains("refused: over logd's limit: a request over 2097152"),
            "{got:?}"
        );
    }

    /// A read's reply is written with the disk search's turn held, within a bound (A-837). A reader
    /// that asks for a large reply and takes none of it is cut off at the bound, counted in status,
    /// its connection closed part way through the reply; a second reader's search waits for the
    /// turn until then, not beside it, so one search's entries are held at a time. The control: the
    /// second reader, who reads, gets the whole reply, byte for byte what a read gives put together.
    #[test]
    fn a_stalled_reader_is_cut_off_and_the_turn_freed() {
        let d = crate::testutil::tempdir("stalled");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let mut es: Vec<Entry> = (0..10_000)
            .map(|i| Entry {
                topic: "system".into(),
                severity: 4,
                message: format!("{i} {}", "s".repeat(300)),
                ..Entry::new()
            })
            .collect();
        l.submit(&mut es, true).unwrap();
        let bound = Duration::from_millis(600);
        l.searches.set_reply_wait(bound);
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv.serve(ln));
        let ask =
            b"{\"id\":1,\"op\":\"read\",\"filter\":{\"actions\":[\"disk\"],\"limit\":100000}}\n";
        let f = Filter {
            actions: vec!["disk".into()],
            limit: 100_000,
            ..Default::default()
        };
        let mut want = Vec::new();
        Reply {
            id: 1,
            entries: l.read(&f).unwrap(),
            ..Default::default()
        }
        .encode(&mut want);
        assert!(want.len() > 3_000_000, "{}", want.len());
        // A asks and reads nothing
        let mut a = UnixStream::connect(&path).unwrap();
        a.write_all(ask).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        // B asks and reads
        let b = UnixStream::connect(&path).unwrap();
        let t = std::time::Instant::now();
        (&b).write_all(ask).unwrap();
        let mut line = Vec::new();
        BufReader::new(&b).read_until(b'\n', &mut line).unwrap();
        let took = t.elapsed();
        assert!(line == want, "B got {} bytes of {}", line.len(), want.len());
        assert!(
            took >= bound / 2 && took < bound + Duration::from_secs(3),
            "B's read took {took:?}: it didn't wait for A's turn"
        );
        let mut st = Vec::new();
        l.status_json(&mut st);
        let st = String::from_utf8(st).unwrap();
        assert!(st.contains(r#""read-replies-cut":1,"#), "{st}");
        // A's connection: part of the reply, then closed
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        let r = a.read_to_end(&mut got);
        assert!(r.is_ok(), "A's connection wasn't closed: {r:?}");
        assert!(
            !got.is_empty() && got.len() < want.len() && want.starts_with(&got),
            "A got {} bytes of {}",
            got.len(),
            want.len()
        );
    }

    /// L-13: connections are limited. MAX_CONNS clients are served; one more is told "too many
    /// connections" and closed; and when they go, a new one is served again (the control).
    #[test]
    fn connections_past_the_limit_are_refused() {
        let d = crate::testutil::tempdir("conn-limit");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv.serve(ln));
        let hello = |c: &UnixStream| -> String {
            let mut w = c.try_clone().unwrap();
            w.write_all(
                b"{\"id\":1,\"op\":\"hello\"}
",
            )
            .unwrap();
            let mut line = String::new();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = BufReader::new(c.try_clone().unwrap()).read_line(&mut line);
            line
        };
        // Other tests hold a few slots in this process, so the first refusal comes at the limit
        // less what they hold
        let mut held = Vec::new();
        let mut refused_at = None;
        for i in 0..=MAX_CONNS {
            let c = UnixStream::connect(&path).unwrap();
            let r = hello(&c);
            if r.contains("too many connections") {
                refused_at = Some(i);
                break;
            }
            assert!(
                r.contains("\"version\""),
                "a connection within the limit: {r:?}"
            );
            held.push(c);
        }
        let at = refused_at.expect("no connection past the limit was refused");
        assert!(at >= MAX_CONNS - 16, "refused at {at}, far below the limit");
        drop(held);
        let t = std::time::Instant::now();
        loop {
            let c = UnixStream::connect(&path).unwrap();
            if hello(&c).contains("\"version\"") {
                break;
            }
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "control: no slot came back"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A listener's own limit holds apart from the process's: two connections to a listener
    /// limited to two are served and a third is refused, whatever else is open in the process; when
    /// one goes a new one is served (the control).
    #[test]
    fn a_listener_has_a_limit_of_its_own() {
        let d = crate::testutil::tempdir("conn-own");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv.serve_with(ln, 2, FIRST_REQUEST_WAIT));
        let hello = |c: &UnixStream| -> String {
            let mut w = c.try_clone().unwrap();
            // The listener may have refused and closed already: a failed write is no failure here, the
            // reply it sent first is read below.
            let _ = w.write_all(b"{\"id\":1,\"op\":\"hello\"}\n");
            let mut line = String::new();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = BufReader::new(c.try_clone().unwrap()).read_line(&mut line);
            line
        };
        let a = UnixStream::connect(&path).unwrap();
        let b = UnixStream::connect(&path).unwrap();
        assert!(hello(&a).contains("\"version\""), "first within the limit");
        assert!(hello(&b).contains("\"version\""), "second within the limit");
        let c = UnixStream::connect(&path).unwrap();
        assert!(hello(&c).contains("too many connections"), "third past it");
        drop(a);
        let t = std::time::Instant::now();
        loop {
            let c = UnixStream::connect(&path).unwrap();
            if hello(&c).contains("\"version\"") {
                break;
            }
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "control: no slot came back"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A connection that sends nothing is closed once its first request is overdue, and
    /// gives its slot back. The control is a connection that sends its request in time and then is
    /// idle for longer than the wait: it is still served.
    #[test]
    fn a_silent_connection_is_closed() {
        let d = crate::testutil::tempdir("conn-silent");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv.serve_with(ln, 4, Duration::from_millis(300)));
        let silent = UnixStream::connect(&path).unwrap();
        let busy = UnixStream::connect(&path).unwrap();
        let mut w = busy.try_clone().unwrap();
        let mut r = BufReader::new(busy.try_clone().unwrap());
        busy.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        w.write_all(b"{\"id\":1,\"op\":\"hello\"}\n").unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("\"version\""));
        std::thread::sleep(Duration::from_millis(900));
        // The silent one has been closed by the server: its read ends at once
        silent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = match (&silent).read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => 0,
            Err(e) => panic!("a silent connection was kept: {e}"),
        };
        assert_eq!(n, 0, "a silent connection was sent something");
        // The one that spoke is still served after the wait has passed
        w.write_all(b"{\"id\":2,\"op\":\"hello\"}\n").unwrap();
        line.clear();
        r.read_line(&mut line).unwrap();
        assert!(
            line.contains("\"version\""),
            "an idle connection that had spoken was closed: {line:?}"
        );
    }

    #[test]
    fn a_follow_gets_the_past_then_the_new() {
        let d = crate::testutil::tempdir("follow");
        let l = Logd::new(Options::new(&d.join("s"), &d.join("l"))).unwrap();
        l.submit(
            &mut [Entry {
                topic: "system".into(),
                severity: 4,
                message: "old".into(),
                ..Entry::new()
            }],
            false,
        )
        .unwrap();
        let path = d.join("sock");
        let ln = UnixListener::bind(&path).unwrap();
        let srv = Server {
            l: l.clone(),
            peer: peer_cred,
            allow: Arc::new(|_, _| true),
            check: None,
        };
        std::thread::spawn(move || srv.serve(ln));
        let c = UnixStream::connect(&path).unwrap();
        let mut w = c.try_clone().unwrap();
        w.write_all(b"{\"id\":1,\"op\":\"follow\",\"filter\":{\"actions\":[\"memory\"]}}\n")
            .unwrap();
        let mut r = BufReader::new(c);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("\"old\""));
        l.submit(
            &mut [Entry {
                topic: "system".into(),
                severity: 4,
                message: "new".into(),
                ..Entry::new()
            }],
            false,
        )
        .unwrap();
        line.clear();
        r.read_line(&mut line).unwrap();
        assert!(
            line.contains("\"new\"") && line.starts_with("{\"id\":1,\"entry\":"),
            "{line}"
        );
    }
}
