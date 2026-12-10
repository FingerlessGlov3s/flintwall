//! logd's queue for the helper's entries: what waits, what's on its way, and what was dropped,
//! with nothing about sockets, so it's tested anywhere. sys.rs sends it.

use std::collections::VecDeque;

use crate::connlog::Entries;
use crate::json::append_str;

/// At most this much waits for logd, about 45,000 records; past it the oldest go, counted, and the
/// next submit begins with a line saying how many, as the core's shipper does (A-431).
pub const SHIP_BYTES: usize = 32 << 20;
/// A submit: up to this many entries, or about this many bytes.
pub const BATCH_ENTRIES: usize = 2000;
pub const BATCH_BYTES: usize = 1 << 20;
/// Submits on their way at once. logd answers a connection's requests in order, one after another,
/// so with the next already waiting it never sits idle for a round trip (A-765): the one-at-a-time
/// shipper is what left logd taking fewer entries from the helper than from the core above 50,000
/// connections a second (A-765).
pub const IN_FLIGHT: usize = 4;

pub struct InFlight {
    pub id: u64,
    pub batch: Entries,
    pub notice: u64,
    /// Records logd refused that this submit's notice says (as notice, for the refused).
    pub refused_notice: u64,
}

pub struct ShipQ {
    pub q: VecDeque<Entries>,
    pub skip: usize, // entries of q[0] already taken
    pub queued: usize,
    pub bytes: usize,
    pub flight: VecDeque<InFlight>,
    pub lost: u64,    // dropped, and not yet said to logd
    pub saying: u64,  // of lost, in a notice on its way
    pub refused: u64, // dropped because logd refused them, not yet said to logd
    pub refused_saying: u64,
    pub why: String, // logd's reason for the last it refused
    pub dropped: u64,
    pub sent: u64,
    pub path: String,
    pub gen: u64, // the connection's number, so an old one's reader can't speak for a new one
    pub broken: bool, // the reply reader saw the connection end, an error, or an answer out of order
    pub error: String,
}

impl ShipQ {
    pub fn new() -> ShipQ {
        ShipQ {
            q: VecDeque::new(),
            skip: 0,
            queued: 0,
            bytes: 0,
            flight: VecDeque::new(),
            lost: 0,
            saying: 0,
            refused: 0,
            refused_saying: 0,
            why: String::new(),
            dropped: 0,
            sent: 0,
            path: String::new(),
            gen: 0,
            broken: false,
            error: String::new(),
        }
    }

    pub fn advance(&mut self, len: usize) {
        self.skip += 1;
        self.queued -= 1;
        self.bytes -= len;
        if self.skip == self.q[0].len() {
            self.q.pop_front();
            self.skip = 0;
        }
    }

    /// Drops the oldest waiting while over the limit, each counted.
    pub fn trim(&mut self) {
        while self.bytes > SHIP_BYTES && !self.q.is_empty() {
            let len = self.q[0].get(self.skip).len();
            self.advance(len);
            self.lost += 1;
            self.dropped += 1;
        }
    }

    /// The next submit's entries, from the front.
    pub fn take(&mut self) -> Entries {
        let mut b = Entries::default();
        b.data.reserve(BATCH_BYTES + (64 << 10));
        while b.len() < BATCH_ENTRIES && b.data.len() < BATCH_BYTES && !self.q.is_empty() {
            let e = self.q[0].get(self.skip);
            let len = e.len();
            b.push(e);
            self.advance(len);
        }
        b
    }

    /// logd answered the oldest submit on its way with an error for what it holds, not because it
    /// couldn't be reached: those records are dropped, counted and said, not sent again for ever
    /// with the whole queue waiting behind them. The notices it carried are still to be said.
    pub fn refuse(&mut self, why: &str) {
        if let Some(f) = self.flight.pop_front() {
            let n = f.batch.len() as u64;
            self.dropped += n;
            self.refused += n;
            self.refused_saying -= f.refused_notice;
            self.saying -= f.notice;
            self.why = why.to_string();
        }
    }

    /// What was on its way goes back to the front, oldest first, to be sent again: logd may have taken
    /// some of it, so it may come twice, as with the core's shipper, but it isn't lost.
    pub fn requeue(&mut self) {
        if self.skip > 0 {
            let f = self.q.pop_front().unwrap();
            let mut rest = Entries::default();
            for i in self.skip..f.len() {
                rest.push(f.get(i));
            }
            self.q.push_front(rest);
            self.skip = 0;
        }
        while let Some(f) = self.flight.pop_back() {
            self.saying -= f.notice;
            self.refused_saying -= f.refused_notice;
            self.queued += f.batch.len();
            self.bytes += f.batch.data.len();
            self.q.push_front(f.batch);
        }
        self.trim();
    }
}

impl Default for ShipQ {
    fn default() -> Self {
        Self::new()
    }
}

/// The id in logd's answer, and its error if it has one.
pub fn reply(line: &[u8]) -> (Option<u64>, Option<String>) {
    let find = |pat: &[u8]| {
        line.windows(pat.len())
            .position(|w| w == pat)
            .map(|i| i + pat.len())
    };
    let id = find(b"\"id\":").map(|i| {
        line[i..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .fold(0u64, |a, &c| a * 10 + (c - b'0') as u64)
    });
    let err = find(b"\"error\":\"")
        .map(|i| {
            let e = line[i..]
                .iter()
                .position(|&c| c == b'"')
                .map_or(line.len(), |e| i + e);
            String::from_utf8_lossy(&line[i..e]).into_owned()
        })
        .filter(|e| !e.is_empty());
    (id, err)
}

/// The start of a notice entry, up to its message: stamped with the batch's first record's time.
fn notice_head(req: &mut Vec<u8>, batch: &Entries) {
    let first = batch.get(0);
    let t = first
        .get(16..)
        .and_then(|s| s.iter().position(|&c| c == b'"').map(|e| &s[..e]))
        .unwrap_or(b"");
    req.extend_from_slice(b"{\"id\":0,\"time\":\"");
    req.extend_from_slice(t);
    req.extend_from_slice(b"\",\"source\":\"\",\"topic\":\"logging\",\"severity\":\"warning\",\"facility\":0,\"program\":\"flintwalld\",\"event\":\"dropped\",\"message\":");
}

/// The submit for the next batch, its id and notice put on the way.
pub fn request(q: &mut ShipQ, id: u64, req: &mut Vec<u8>) {
    let batch = q.take();
    let notice = q.lost - q.saying;
    q.saying += notice;
    let refused_notice = q.refused - q.refused_saying;
    q.refused_saying += refused_notice;
    req.clear();
    req.extend_from_slice(b"{\"id\":");
    req.extend_from_slice(id.to_string().as_bytes());
    req.extend_from_slice(b",\"op\":\"submit\",\"entries\":[");
    if notice > 0 {
        notice_head(req, &batch);
        append_str(req, format!("logging: the connection log dropped {notice} records while flintwall-logd wasn't taking them").as_bytes());
        req.extend_from_slice(b",\"fields\":{\"dropped\":");
        append_str(req, notice.to_string().as_bytes());
        req.extend_from_slice(b",\"reason\":\"logd-unreachable\"}},");
    }
    if refused_notice > 0 {
        notice_head(req, &batch);
        append_str(req, format!("logging: the connection log dropped {refused_notice} records that flintwall-logd refused: {}", q.why).as_bytes());
        req.extend_from_slice(b",\"fields\":{\"dropped\":");
        append_str(req, refused_notice.to_string().as_bytes());
        req.extend_from_slice(b",\"reason\":\"logd-refused\",\"error\":");
        append_str(req, q.why.as_bytes());
        req.extend_from_slice(b"}},");
    }
    for i in 0..batch.len() {
        if i > 0 {
            req.push(b',');
        }
        req.extend_from_slice(batch.get(i));
    }
    req.extend_from_slice(b"]}\n");
    q.flight.push_back(InFlight {
        id,
        batch,
        notice,
        refused_notice,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(from: usize, n: usize, size: usize) -> Entries {
        let mut e = Entries::default();
        for i in from..from + n {
            let mut v = format!("{{\"id\":0,\"time\":\"2026-11-12T00:00:00Z\",\"n\":{i}");
            while v.len() < size - 1 {
                v.push(' ');
            }
            v.push('}');
            e.push(v.as_bytes());
        }
        e
    }

    fn queue(q: &mut ShipQ, e: Entries) {
        q.queued += e.len();
        q.bytes += e.data.len();
        q.q.push_back(e);
    }

    // What's taken for a submit comes back to the front, in order, when the connection breaks, and
    // only what's over the limit is dropped, counted and said.
    #[test]
    fn a_broken_connection_loses_nothing_that_fits() {
        let mut q = ShipQ::new();
        for k in 0..3 {
            queue(&mut q, entries(k * 1500, 1500, 100));
        }
        let mut req = Vec::new();
        request(&mut q, 1, &mut req);
        request(&mut q, 2, &mut req);
        assert_eq!(q.flight.len(), 2);
        assert_eq!(q.queued, 500);
        q.requeue();
        assert_eq!((q.queued, q.flight.len(), q.dropped), (4500, 0, 0));
        let first = q.take();
        assert!(
            String::from_utf8_lossy(first.get(0)).contains("\"n\":0 "),
            "the oldest isn't first again"
        );
        assert!(
            String::from_utf8_lossy(first.get(1999)).contains("\"n\":1999 "),
            "not in order"
        );
        // The control: over the limit, the oldest go, each counted, and said in the next submit
        let mut q = ShipQ::new();
        queue(&mut q, entries(0, SHIP_BYTES / 1000 + 10, 1000));
        q.trim();
        assert!(
            q.dropped >= 10 && q.lost == q.dropped && q.bytes <= SHIP_BYTES,
            "dropped {}",
            q.dropped
        );
        request(&mut q, 1, &mut req);
        assert!(String::from_utf8_lossy(&req).contains(&format!("dropped {} records", q.dropped)));
        // A notice on its way isn't said again by the next submit, and is again once requeued
        request(&mut q, 2, &mut req);
        assert!(!String::from_utf8_lossy(&req).contains("dropped"));
        q.requeue();
        request(&mut q, 3, &mut req);
        assert!(String::from_utf8_lossy(&req).contains(&format!("dropped {} records", q.dropped)));
    }

    #[test]
    fn replies_are_read() {
        assert_eq!(reply(b"{\"id\":12,\"accepted\":500}\n"), (Some(12), None));
        assert_eq!(
            reply(b"{\"id\":3,\"error\":\"refused: uid 5 may not submit\"}\n"),
            (Some(3), Some("refused: uid 5 may not submit".into()))
        );
    }

    // A submit logd refuses for what it holds is dropped, counted and said in the next submit,
    // and what was behind it is sent: it's not put back to be refused again for ever. The control is
    // a broken connection, which does put it back.
    #[test]
    fn a_refused_submit_is_dropped_and_said_not_sent_for_ever() {
        let mut q = ShipQ::new();
        for k in 0..3 {
            queue(&mut q, entries(k * 1500, 1500, 100));
        }
        let mut req = Vec::new();
        request(&mut q, 1, &mut req);
        request(&mut q, 2, &mut req);
        assert_eq!(q.flight.len(), 2);
        q.refuse("refused: uid 5 may not submit");
        assert_eq!(q.flight.front().map(|f| f.id), Some(2), "the oldest went");
        assert_eq!(
            (q.dropped, q.refused),
            (BATCH_ENTRIES as u64, BATCH_ENTRIES as u64)
        );
        assert_eq!(q.queued, 4500 - 2 * BATCH_ENTRIES, "nothing was put back");
        request(&mut q, 3, &mut req);
        let r = String::from_utf8_lossy(&req).into_owned();
        assert!(
            r.contains(&format!(
                "dropped {BATCH_ENTRIES} records that flintwall-logd refused: refused: uid 5 may not submit"
            )) && r.contains("\"reason\":\"logd-refused\""),
            "{}",
            &r[..400.min(r.len())]
        );
        // said once, and again if that submit is lost on the way
        request(&mut q, 4, &mut req);
        assert!(!String::from_utf8_lossy(&req).contains("refused"));
        q.requeue();
        request(&mut q, 5, &mut req);
        assert!(String::from_utf8_lossy(&req).contains("records that flintwall-logd refused"));
        // the control: a broken connection puts everything back, drops nothing, says nothing
        let mut q = ShipQ::new();
        queue(&mut q, entries(0, 3000, 100));
        request(&mut q, 1, &mut req);
        q.requeue();
        assert_eq!((q.dropped, q.refused, q.queued), (0, 0, 3000));
        request(&mut q, 2, &mut req);
        assert!(!String::from_utf8_lossy(&req).contains("refused"));
    }
}
