//! Frames between the core and the helper, on the socket pair the core hands over as fd 3, and in a
//! trace file: a 4-byte little-endian length (of the type byte and the body), a type byte, the body.
//! Strings are a 4-byte little-endian length and their bytes. The same frames make a trace, so a
//! trace replays through the same code as a live run (see replay.rs).
//!
//! Core to helper:  'M' meta (u32 n, then per prefix: prefix kind row-id name from to verdict u8:both
//!                      mark mark-kind), 'C' commit (i64) and the first sequence to follow (u64),
//!                  'g' the IP database's files themselves (country bytes, asn bytes, match-on),
//!                  'Q' what the helper before this one left (u32 the log group's last sequence
//!                      number, u8 whether it's known, u64 connections it held and never wrote),
//!                  'D' logd's socket path and how many entries the last helper had waiting (u64),
//!                  'J' joins asked for, 'X' stop.
//! Helper to core:  'R' record lines for the disk, 'H' the lines of denied attempts held for their
//!                      count, new or counted again, for the history only (A-803), 'S' stats (u32 n, key u64...; u32 n, row-id u64...),
//!                  'j' joins (u32 n, then id u32, rule, src-nat, dst-nat, in, out), 'W' a warning.
//! Trace only:      'G' geo (country path, asn path, match-on, found beside the trace), 'T' now (i64 Unix nanoseconds), 'L' a log group datagram, 'E' an events
//!                  datagram, 'K' a tick, 'I' an interface's name (u32 index, name), 'S' shutdown.

use std::collections::HashMap;

use crate::connlog::Meta;

pub fn frame(out: &mut Vec<u8>, typ: u8, body: &[u8]) {
    out.extend_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    out.push(typ);
    out.extend_from_slice(body);
}

pub fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s);
}

/// Splits whole frames off the front of buf, leaving a part frame for later.
pub fn frames(buf: &[u8], f: impl FnMut(u8, &[u8])) -> usize {
    frames_checked(buf, f).0
}

/// frames, and whether it stopped at a frame whose length is zero. Every frame holds at least its
/// type byte, so none is a frame to wait for more of: it never gets whole, and everything after it
/// would sit in the buffer for ever. The reader of a live channel ends on it.
pub fn frames_checked(buf: &[u8], mut f: impl FnMut(u8, &[u8])) -> (usize, bool) {
    let mut at = 0;
    while buf.len() - at >= 4 {
        let n = u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]) as usize;
        if n == 0 {
            return (at, true);
        }
        if buf.len() - at - 4 < n {
            break;
        }
        f(buf[at + 4], &buf[at + 5..at + 4 + n]);
        at += 4 + n;
    }
    (at, false)
}

/// The least a meta entry takes: a prefix and eight strings, each a length, and the flag.
const META_MIN: usize = 4 * 9 + 1;

/// A reader over a frame's body.
pub struct Body<'a> {
    b: &'a [u8],
}

impl<'a> Body<'a> {
    pub fn new(b: &'a [u8]) -> Body<'a> {
        Body { b }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn string(&mut self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
    pub fn rest(&self) -> &'a [u8] {
        self.b
    }
}

pub fn read_meta(body: &[u8]) -> Option<HashMap<Vec<u8>, Meta>> {
    let mut b = Body::new(body);
    let n = b.u32()?;
    // A count the body can't hold is a corrupt frame, not a reason to reserve room for four billion
    if n as usize > body.len() / META_MIN {
        return None;
    }
    let mut m = HashMap::with_capacity(n as usize);
    for _ in 0..n {
        let prefix = b.bytes()?.to_vec();
        let x = Meta {
            kind: b.string()?,
            row_id: b.string()?,
            name: b.string()?,
            from: b.string()?,
            to: b.string()?,
            verdict: b.string()?,
            both: b.u8()? != 0,
            mark: b.string()?,
            mark_kind: b.string()?,
        };
        m.insert(prefix, x);
    }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_and_wait_for_the_rest() {
        let mut out = Vec::new();
        frame(&mut out, b'K', b"");
        frame(&mut out, b'L', b"abc");
        let whole = out.len();
        frame(&mut out, b'E', b"defg");
        let mut got = Vec::new();
        let used = frames(&out[..out.len() - 1], |t, b| got.push((t, b.to_vec())));
        assert_eq!(used, whole, "a part frame waits");
        assert_eq!(got, vec![(b'K', vec![]), (b'L', b"abc".to_vec())]);
    }

    #[test]
    fn meta_reads_back() {
        let mut b = Vec::new();
        b.extend(1u32.to_le_bytes());
        for s in ["rX", "rule", "01ROW", "lan-web", "LAN", "WAN", "accepted"] {
            put_str(&mut b, s.as_bytes());
        }
        b.push(1);
        put_str(&mut b, b"");
        put_str(&mut b, b"");
        let m = read_meta(&b).unwrap();
        let x = &m[&b"rX".to_vec()];
        assert_eq!(
            (x.kind.as_str(), x.name.as_str(), x.both),
            ("rule", "lan-web", true)
        );
        // The control: a body cut short is refused, not read as zeros
        assert!(read_meta(&b[..b.len() - 2]).is_none());
    }

    /// A count the body can't hold is refused before room is made for it, and a
    /// zero-length frame is reported, not left to hold up everything after it. The controls are
    /// a count the body does hold, and a frame of length one.
    #[test]
    fn a_corrupt_count_and_a_zero_length_frame_are_refused() {
        let mut b = Vec::new();
        b.extend(u32::MAX.to_le_bytes());
        b.extend([0u8; 40]);
        assert!(read_meta(&b).is_none(), "four billion entries in 44 bytes");
        let mut ok = Vec::new();
        ok.extend(0u32.to_le_bytes());
        assert_eq!(
            read_meta(&ok).map(|m| m.len()),
            Some(0),
            "an empty list is fine"
        );
        let mut out = Vec::new();
        frame(&mut out, b'K', b"");
        let good = out.len();
        out.extend(0u32.to_le_bytes());
        frame(&mut out, b'L', b"abc");
        let mut got = 0;
        let (used, bad) = frames_checked(&out, |_, _| got += 1);
        assert_eq!(
            (used, bad, got),
            (good, true, 1),
            "the frame before it is delivered"
        );
        let mut got = 0;
        let (used, bad) = frames_checked(&out[..good], |_, _| got += 1);
        assert_eq!(
            (used, bad, got),
            (good, false, 1),
            "a frame of one byte is whole"
        );
    }
}
