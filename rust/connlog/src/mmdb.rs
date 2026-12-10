//! A reader for MaxMind's database format (the published "MaxMind DB File Format Specification",
//! version 2.0), just enough for a record's country, AS number and organisation: the search tree,
//! and a decoder that follows a path of map keys. The whole file is read into memory, as the Go
//! core reads country and AS in whole (A-759).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::addr::Addr;

pub struct Db {
    buf: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    data: usize, // where the data section starts
    v4start: u32,
    locked: bool,
    errors: AtomicU64,
}

/// How deep values may nest, pointers counted as a level: real records are 4 or 5 deep. The file
/// comes from a download, so a value that points at itself, or maps nested a million deep, is an
/// error here, not a stack overflow (A-814).
const MAX_DEPTH: u32 = 32;

/// How many values one walk of a record (or the metadata) may decode: a real record is tens to a few
/// hundred, and maps of pointers to maps of pointers would otherwise make the work grow by a power at
/// each level (A-814).
const BUDGET: u32 = 20_000;

#[cfg(target_os = "linux")]
extern "C" {
    fn mlock(addr: *const std::os::raw::c_void, len: usize) -> std::os::raw::c_int;
    fn munlock(addr: *const std::os::raw::c_void, len: usize) -> std::os::raw::c_int;
}

impl Drop for Db {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.locked {
            unsafe { munlock(self.buf.as_ptr() as *const _, self.buf.len()) };
        }
    }
}

const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Str(usize, usize), // a range of buf
    Uint(u64),
    Map(usize, usize), // the offset of its first key, and its size
    Other,
}

impl Db {
    pub fn open(buf: Vec<u8>) -> Result<Db, String> {
        let from = buf.len().saturating_sub(128 * 1024);
        let at = buf[from..]
            .windows(MARKER.len())
            .rposition(|w| w == MARKER)
            .ok_or("no metadata marker: not a MaxMind database")?;
        let meta = from + at + MARKER.len();
        let mut db = Db {
            buf,
            node_count: 0,
            record_size: 0,
            ip_version: 0,
            data: 0,
            v4start: 0,
            locked: false,
            errors: AtomicU64::new(0),
        };
        let mut budget = BUDGET;
        let (v, _) = db.decode(meta, meta, 0, &mut budget)?;
        let get = |db: &Db, k: &str, max: u64, budget: &mut u32| -> Result<u64, String> {
            match db.lookup_key(&v, k.as_bytes(), meta, budget)? {
                Some(Val::Uint(n)) if n <= max => Ok(n),
                Some(Val::Uint(n)) => Err(format!("metadata's {k} {n} is too large")),
                _ => Err(format!("metadata has no {k}")),
            }
        };
        db.node_count = get(&db, "node_count", u32::MAX as u64, &mut budget)? as u32;
        db.record_size = get(&db, "record_size", u16::MAX as u64, &mut budget)? as u16;
        db.ip_version = get(&db, "ip_version", u16::MAX as u64, &mut budget)? as u16;
        if !matches!(db.record_size, 24 | 28 | 32) {
            return Err(format!(
                "record size {} isn't one this reads",
                db.record_size
            ));
        }
        let tree = db.node_count as usize * db.record_size as usize * 2 / 8;
        db.data = tree + 16;
        if db.data > meta {
            return Err("the search tree runs past the metadata".into());
        }
        // An IPv4 address in an IPv6 tree is found under ::/96
        let mut node = 0u32;
        if db.ip_version == 6 {
            for _ in 0..96 {
                if node >= db.node_count {
                    break;
                }
                node = db.read_node(node, 0);
            }
        }
        db.v4start = node;
        Ok(db)
    }

    /// The file's size in memory.
    pub fn size(&self) -> usize {
        self.buf.len()
    }

    /// Locks the file in memory (A-759): it was read in whole, so every page is there already, and
    /// this keeps them there, so a lookup never waits on a page coming back. It needs the helper's
    /// RLIMIT_MEMLOCK to cover it, which the core raises for it. Called before the Db replaces the old
    /// one, so the swap is a pointer's change. An error is the errno.
    pub fn lock(&mut self) -> Result<(), i32> {
        #[cfg(target_os = "linux")]
        {
            if self.locked {
                return Ok(());
            }
            if unsafe { mlock(self.buf.as_ptr() as *const _, self.buf.len()) } != 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            }
            self.locked = true;
        }
        Ok(())
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    fn read_node(&self, node: u32, bit: usize) -> u32 {
        let b = &self.buf;
        match self.record_size {
            24 => {
                let o = node as usize * 6 + bit * 3;
                u32::from_be_bytes([0, b[o], b[o + 1], b[o + 2]])
            }
            28 => {
                let o = node as usize * 7;
                if bit == 0 {
                    ((b[o + 3] as u32 & 0xf0) << 20)
                        | u32::from_be_bytes([0, b[o], b[o + 1], b[o + 2]])
                } else {
                    ((b[o + 3] as u32 & 0x0f) << 24)
                        | u32::from_be_bytes([0, b[o + 4], b[o + 5], b[o + 6]])
                }
            }
            _ => {
                let o = node as usize * 8 + bit * 4;
                u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
            }
        }
    }

    /// The data's offset for an address, or None when the database has nothing for it.
    pub fn find(&self, a: Addr) -> Option<usize> {
        let (bytes, mut node): (&[u8], u32) = match &a {
            Addr::V4(b) => (&b[..], self.v4start),
            Addr::V6(b) => {
                if self.ip_version == 4 {
                    return None;
                }
                (&b[..], 0)
            }
            Addr::None => return None,
        };
        for i in 0..bytes.len() * 8 {
            if node >= self.node_count {
                break;
            }
            let bit = (bytes[i / 8] >> (7 - i % 8)) & 1;
            node = self.read_node(node, bit as usize);
        }
        if node <= self.node_count {
            return None;
        }
        // A record that points inside the 16-byte separator isn't data: refused, where it used to
        // wrap and read the search tree as data (A-814)
        let off = ((node - self.node_count) as usize).checked_sub(16)? + self.data;
        if off >= self.buf.len() {
            return None;
        }
        Some(off)
    }

    /// One value at off: what it is, and where the next one starts. base is where pointers count
    /// from: the data section, or the metadata. depth is how deep this value is, and budget how many
    /// more values the walk may decode; either running out is an error, as is a value that runs past
    /// the end of the file, so a file from the download can't stop the helper (A-814).
    fn decode(
        &self,
        off: usize,
        base: usize,
        depth: u32,
        budget: &mut u32,
    ) -> Result<(Val, usize), String> {
        self.decode_at(off, base, depth, budget, false)
    }

    fn decode_at(
        &self,
        off: usize,
        base: usize,
        depth: u32,
        budget: &mut u32,
        pointed: bool,
    ) -> Result<(Val, usize), String> {
        if depth > MAX_DEPTH {
            return Err("values nested too deep".into());
        }
        if *budget == 0 {
            return Err("too many values in one record".into());
        }
        *budget -= 1;
        let b = &self.buf;
        let bad = || "a value runs past the end".to_string();
        let ctrl = *b.get(off).ok_or_else(bad)?;
        let mut p = off + 1;
        let mut typ = (ctrl >> 5) as usize;
        if typ == 1 {
            // A pointer: its value is decoded where it points, and the next is after the pointer. The
            // format says a pointer never points at a pointer.
            if pointed {
                return Err("a pointer to a pointer".into());
            }
            let ss = (ctrl >> 3) & 3;
            let vvv = (ctrl & 7) as usize;
            let rd = |n: usize| -> Result<usize, String> {
                let s = b.get(p..p + n).ok_or_else(bad)?;
                Ok(s.iter().fold(0usize, |a, &x| a << 8 | x as usize))
            };
            let (target, n) = match ss {
                0 => (vvv << 8 | rd(1)?, 1),
                1 => ((vvv << 16 | rd(2)?) + 2048, 2),
                2 => ((vvv << 24 | rd(3)?) + 526_336, 3),
                _ => (rd(4)?, 4),
            };
            let at = base.checked_add(target).ok_or_else(bad)?;
            let (v, _) = self.decode_at(at, base, depth + 1, budget, true)?;
            return Ok((v, p + n));
        }
        if typ == 0 {
            typ = 7 + *b.get(p).ok_or_else(bad)? as usize;
            p += 1;
        }
        let mut size = (ctrl & 0x1f) as usize;
        if size >= 29 {
            let n = size - 28;
            let s = b.get(p..p + n).ok_or_else(bad)?;
            let v = s.iter().fold(0usize, |a, &x| a << 8 | x as usize);
            size = match n {
                1 => 29 + v,
                2 => 285 + v,
                _ => 65_821 + v,
            };
            p += n;
        }
        // Where a value of n bytes from p ends, which must be inside the file: a string's end above
        // all, as its range is sliced later (A-814)
        let end = |n: usize| -> Result<usize, String> {
            p.checked_add(n).filter(|&e| e <= b.len()).ok_or_else(bad)
        };
        Ok(match typ {
            2 => (Val::Str(p, end(size)?), end(size)?),
            5 | 6 | 9 => {
                // No integer in the format has more than 8 bytes. One stated longer would be folded
                // byte by byte, up to 16 MiB of it, for each time it is decoded.
                if size > 8 {
                    return Err(format!("an integer of {size} bytes"));
                }
                let s = &b[p..end(size)?];
                (
                    Val::Uint(s.iter().fold(0u64, |a, &x| a << 8 | x as u64)),
                    p + size,
                )
            }
            8 | 10 | 4 => (Val::Other, end(size)?),
            3 => (Val::Other, end(8)?),
            15 => (Val::Other, end(4)?),
            14 => (Val::Other, p), // a boolean's value is its size
            7 => {
                let mut q = p;
                for _ in 0..size {
                    q = self.decode(q, base, depth + 1, budget)?.1; // key
                    q = self.decode(q, base, depth + 1, budget)?.1; // value
                }
                (Val::Map(p, size), q)
            }
            11 => {
                let mut q = p;
                for _ in 0..size {
                    q = self.decode(q, base, depth + 1, budget)?.1;
                }
                (Val::Other, q)
            }
            // 12 and 13 are the format's own markers, never data, and an extended type over 15 isn't
            // one at all
            _ => return Err(format!("a value of unknown type {typ}")),
        })
    }

    fn lookup_key(
        &self,
        m: &Val,
        key: &[u8],
        base: usize,
        budget: &mut u32,
    ) -> Result<Option<Val>, String> {
        let Val::Map(mut q, n) = *m else {
            return Ok(None);
        };
        for _ in 0..n {
            let (k, next) = self.decode(q, base, 1, budget)?;
            let (v, after) = self.decode(next, base, 1, budget)?;
            if let Val::Str(s, e) = k {
                if &self.buf[s..e] == key {
                    return Ok(Some(v));
                }
            }
            q = after;
        }
        Ok(None)
    }

    /// The value at a path of keys from the record at off. A record the decoder refuses has nothing,
    /// and is counted (`errors`).
    fn path(&self, off: usize, keys: &[&str]) -> Option<Val> {
        let mut budget = BUDGET;
        let r = (|| -> Result<Option<Val>, String> {
            let (mut v, _) = self.decode(off, self.data, 0, &mut budget)?;
            for k in keys {
                match self.lookup_key(&v, k.as_bytes(), self.data, &mut budget)? {
                    Some(x) => v = x,
                    None => return Ok(None),
                }
            }
            Ok(Some(v))
        })();
        r.unwrap_or_else(|_| {
            self.errors.fetch_add(1, Ordering::Relaxed);
            None
        })
    }

    /// Lookups whose record the decoder refused as malformed.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    fn path_str(&self, off: usize, keys: &[&str]) -> String {
        match self.path(off, keys) {
            Some(Val::Str(s, e)) => String::from_utf8_lossy(&self.buf[s..e]).into_owned(),
            _ => String::new(),
        }
    }

    /// countryOf, by match-on.
    pub fn country(&self, a: Addr, match_on: &str) -> String {
        let Some(off) = self.find(a) else {
            return String::new();
        };
        self.country_at(off, match_on)
    }

    /// The country of the data at off, which find gave.
    pub fn country_at(&self, off: usize, match_on: &str) -> String {
        match match_on {
            "registered" => self.path_str(off, &["registered_country", "iso_code"]),
            "represented" => {
                let c = self.path_str(off, &["represented_country", "iso_code"]);
                if c.is_empty() {
                    self.path_str(off, &["country", "iso_code"])
                } else {
                    c
                }
            }
            _ => {
                let c = self.path_str(off, &["country", "iso_code"]);
                if c.is_empty() {
                    self.path_str(off, &["registered_country", "iso_code"])
                } else {
                    c
                }
            }
        }
    }

    /// The AS number, and its organisation, when the number isn't 0.
    pub fn asn(&self, a: Addr) -> (u64, String) {
        let Some(off) = self.find(a) else {
            return (0, String::new());
        };
        self.asn_at(off)
    }

    /// The AS number and organisation of the data at off, which find gave.
    pub fn asn_at(&self, off: usize) -> (u64, String) {
        let n = match self.path(off, &["autonomous_system_number"]) {
            Some(Val::Uint(n)) => n,
            _ => 0,
        };
        if n == 0 {
            return (0, String::new());
        }
        (n, self.path_str(off, &["autonomous_system_organization"]))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    // A writer like the Go tests' (mmdb_test.go): 32-bit records, an IPv6 tree, IPv4 under ::/96.
    pub struct Writer {
        nodes: Vec<[i64; 2]>, // child node index, or -(data offset + 1), or 0 for none at the root's kids
        data: Vec<u8>,
        typ: String,
    }

    pub fn mstr(s: &str) -> Vec<u8> {
        let mut v = if s.len() >= 29 {
            vec![2 << 5 | 29, (s.len() - 29) as u8]
        } else {
            vec![(2 << 5 | s.len()) as u8]
        };
        v.extend_from_slice(s.as_bytes());
        v
    }
    pub fn muint(t: u8, n: u64) -> Vec<u8> {
        let b: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|&x| x == 0)
            .collect();
        if t >= 8 {
            let mut v = vec![b.len() as u8, t - 7];
            v.extend(b);
            v
        } else {
            let mut v = vec![(t << 5) | b.len() as u8];
            v.extend(b);
            v
        }
    }
    pub fn mmap(kv: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut v = vec![(7 << 5 | kv.len()) as u8];
        for (k, x) in kv {
            v.extend(mstr(k));
            v.extend(x);
        }
        v
    }

    impl Writer {
        pub fn new(typ: &str) -> Writer {
            Writer {
                nodes: vec![[0, 0]],
                data: Vec::new(),
                typ: typ.into(),
            }
        }
        pub fn add(&mut self, addr: Addr, bits: usize, value: &[u8]) {
            let off = self.data.len() as i64;
            self.data.extend_from_slice(value);
            let (a, bits) = match addr {
                Addr::V4(b) => {
                    let mut a = [0u8; 16];
                    a[12..].copy_from_slice(&b);
                    (a, bits + 96)
                }
                Addr::V6(b) => (b, bits),
                Addr::None => unreachable!(),
            };
            let mut n = 0usize;
            for i in 0..bits {
                let bit = ((a[i / 8] >> (7 - i % 8)) & 1) as usize;
                if i == bits - 1 {
                    self.nodes[n][bit] = -(off + 1);
                    break;
                }
                if self.nodes[n][bit] <= 0 {
                    self.nodes.push([0, 0]);
                    self.nodes[n][bit] = (self.nodes.len() - 1) as i64;
                }
                n = self.nodes[n][bit] as usize;
            }
        }
        pub fn bytes(&self) -> Vec<u8> {
            let count = self.nodes.len() as u32;
            let mut out = Vec::new();
            for n in &self.nodes {
                for &k in n {
                    let r = if k < 0 {
                        count + 16 + (-k - 1) as u32
                    } else if k == 0 {
                        count
                    } else {
                        k as u32
                    };
                    out.extend(r.to_be_bytes());
                }
            }
            out.extend([0u8; 16]);
            out.extend(&self.data);
            out.extend(MARKER);
            out.extend(mmap(&[
                ("node_count", muint(6, count as u64)),
                ("record_size", muint(5, 32)),
                ("ip_version", muint(5, 6)),
                ("database_type", mstr(&self.typ)),
            ]));
            out
        }
    }

    #[test]
    fn finds_what_was_written_and_nothing_else() {
        let mut c = Writer::new("GeoLite2-Country");
        let mut a = Writer::new("GeoLite2-ASN");
        c.add(
            Addr::V4([198, 51, 100, 0]),
            24,
            &mmap(&[("country", mmap(&[("iso_code", mstr("GB"))]))]),
        );
        c.add(
            Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            48,
            &mmap(&[("registered_country", mmap(&[("iso_code", mstr("FR"))]))]),
        );
        a.add(
            Addr::V4([198, 51, 100, 0]),
            24,
            &mmap(&[
                ("autonomous_system_number", muint(6, 64500)),
                ("autonomous_system_organization", mstr("Example A")),
            ]),
        );
        let c = Db::open(c.bytes()).unwrap();
        let a = Db::open(a.bytes()).unwrap();
        assert_eq!(c.country(Addr::V4([198, 51, 100, 9]), ""), "GB");
        assert_eq!(
            a.asn(Addr::V4([198, 51, 100, 9])),
            (64500, "Example A".to_string())
        );
        let v6 = Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        // Falls back to the registered country, and match-on=registered reads it directly
        assert_eq!(c.country(v6, ""), "FR");
        assert_eq!(c.country(v6, "registered"), "FR");
        // The controls: an address outside every network has nothing
        assert_eq!(c.country(Addr::V4([203, 0, 113, 1]), ""), "");
        assert_eq!(a.asn(Addr::V4([203, 0, 113, 1])), (0, String::new()));
        assert_eq!(
            c.country(
                Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]),
                ""
            ),
            ""
        );
        assert!(Db::open(b"not a database".to_vec()).is_err());
    }

    #[test]
    fn pointers_are_followed() {
        // A record whose iso_code is a pointer to a string earlier in the data section
        let mut w = Writer::new("GeoLite2-Country");
        w.data.extend(mstr("NL")); // at data offset 0
        let mut rec = mmap(&[]);
        rec[0] = 7 << 5 | 1;
        rec.extend(mstr("country"));
        rec.extend(mmap(&[]));
        let l = rec.len();
        rec[l - 1] = 7 << 5 | 1;
        rec.extend(mstr("iso_code"));
        rec.extend([1 << 5, 0]); // a pointer, ss=0, to offset 0
        w.add(Addr::V4([192, 0, 2, 0]), 24, &rec);
        let db = Db::open(w.bytes()).unwrap();
        assert_eq!(db.country(Addr::V4([192, 0, 2, 1]), ""), "NL");
    }

    // A-814. A database whose 203.0.113.0/24 and 2001:db8:bad::/48 have the record
    // `bad` (with `before` put at data offset 0, for pointers to aim at), and whose 198.51.100.0/24
    // and 2001:db8:1001::/48 have a good one: the control, looked up in the same file.
    fn with_bad(before: &[u8], bad: &[u8]) -> Db {
        let mut w = Writer::new("GeoLite2-Country");
        w.data.extend_from_slice(before);
        let good = mmap(&[("country", mmap(&[("iso_code", mstr("GB"))]))]);
        w.add(Addr::V4([198, 51, 100, 0]), 24, &good);
        w.add(
            Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            48,
            &good,
        );
        w.add(Addr::V4([203, 0, 113, 0]), 24, bad);
        w.add(
            Addr::V6([0x20, 1, 0xd, 0xb8, 0x0b, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            48,
            bad,
        );
        Db::open(w.bytes()).expect("the bad record is in the data section, which open doesn't read")
    }

    // The bad record gives nothing and is counted, on both families, and the good one, asked after
    // it, still answers.
    fn refused(db: &Db, what: &str) {
        let v6 = Addr::V6([0x20, 1, 0xd, 0xb8, 0x0b, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            db.country(Addr::V4([203, 0, 113, 1]), ""),
            "",
            "{what}, IPv4"
        );
        assert_eq!(db.country(v6, ""), "", "{what}, IPv6");
        assert!(db.errors() >= 2, "{what}: {} errors counted", db.errors());
        assert_eq!(
            db.country(Addr::V4([198, 51, 100, 1]), ""),
            "GB",
            "the control, IPv4, after {what}"
        );
        assert_eq!(
            db.country(
                Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ""
            ),
            "GB",
            "the control, IPv6, after {what}"
        );
    }

    // The review's first file: a pointer that points at itself, which was a stack overflow. And a map
    // holding a pointer to itself, which no rule about pointers catches: only the depth limit.
    #[test]
    fn a_pointer_to_itself_is_refused() {
        refused(
            &with_bad(
                &[1 << 5, 0],
                &mmap(&[("country", mmap(&[("iso_code", vec![1 << 5, 0])]))]),
            ),
            "a pointer to itself",
        );
        let looped = mmap(&[("iso_code", vec![1 << 5, 0])]); // at 0, its value a pointer to 0
        refused(
            &with_bad(&looped, &mmap(&[("country", vec![1 << 5, 0])])),
            "a map that holds itself",
        );
    }

    // The format says a pointer never points at a pointer; one that does is refused, though the
    // second points at a string. The control: the same string pointed at once is read.
    #[test]
    fn a_pointer_to_a_pointer_is_refused() {
        let mut before = mstr("NL"); // at 0
        before.extend([1 << 5, 0]); // at 3: a pointer to 0
        refused(
            &with_bad(
                &before,
                &mmap(&[("country", mmap(&[("iso_code", vec![1 << 5, 3])]))]),
            ),
            "a pointer to a pointer",
        );
        let db = with_bad(
            &before,
            &mmap(&[("country", mmap(&[("iso_code", vec![1 << 5, 0])]))]),
        );
        assert_eq!(
            db.country(Addr::V4([203, 0, 113, 1]), ""),
            "NL",
            "the control: one pointer"
        );
        assert_eq!(db.errors(), 0);
    }

    // The review's second: maps nested 2,000,000 deep, a byte a level, also a stack overflow.
    #[test]
    fn values_nested_too_deep_are_refused() {
        let mut deep = mmap(&[("country", vec![])]);
        deep.extend(std::iter::repeat_n(7u8 << 5 | 1, 2_000_000));
        refused(&with_bad(&[], &deep), "maps nested 2,000,000 deep");
    }

    // The review's third: a string whose length runs past the end of the file, reached by a pointer,
    // was sliced out of range. It's put last in the data section, so 284 bytes run past the metadata.
    // The header is at data offset 0, so its 284 bytes would run over the records, the marker and
    // the metadata, and past the end.
    #[test]
    fn a_string_past_the_end_is_refused() {
        let db = with_bad(
            &[2 << 5 | 29, 255],
            &mmap(&[("country", mmap(&[("iso_code", vec![1 << 5, 0])]))]),
        );
        assert!(
            db.data + 2 + 284 > db.buf.len(),
            "the string must run past the end: {} bytes from {}",
            db.buf.len(),
            db.data
        );
        refused(&db, "a string past the end");
        // The control: the same pointer at a string that fits
        let db = with_bad(
            &mstr("NL"),
            &mmap(&[("country", mmap(&[("iso_code", vec![1 << 5, 0])]))]),
        );
        assert_eq!(db.country(Addr::V4([203, 0, 113, 1]), ""), "NL");
    }

    // Maps of pointers to maps of pointers: 15 levels of 4 is 4^15 values to walk, which held the
    // join for hours; the budget stops it. The control: the same shape 3 levels deep is read.
    #[test]
    fn a_record_that_multiplies_is_refused() {
        for (levels, ok) in [(3usize, true), (15, false)] {
            let mut data = mstr("GB"); // level 0, at 0
            let mut prev = 0usize;
            for _ in 0..levels {
                let here = data.len();
                assert!(prev < 2048);
                let ptr = vec![1 << 5 | (prev >> 8) as u8, prev as u8];
                data.extend(mmap(&[
                    ("a", ptr.clone()),
                    ("b", ptr.clone()),
                    ("c", ptr.clone()),
                    ("iso_code", ptr),
                ]));
                prev = here;
            }
            let rec = mmap(&[("country", vec![1 << 5 | (prev >> 8) as u8, prev as u8])]);
            let db = with_bad(&data, &rec);
            let t = std::time::Instant::now();
            let got = db.country(Addr::V4([203, 0, 113, 1]), "");
            assert!(
                t.elapsed() < std::time::Duration::from_secs(1),
                "{levels} levels took {:?}",
                t.elapsed()
            );
            if ok {
                // Three levels down, iso_code is the next level's map, not a string: nothing, but
                // decoded without error
                assert_eq!(
                    (got.as_str(), db.errors()),
                    ("", 0),
                    "the control, {levels} levels"
                );
            } else {
                refused(&db, "maps of pointers 15 levels deep");
            }
        }
    }

    // an integer's stated size is folded byte by byte, and
    // a "uint32" of a megabyte, read through thousands of pointers, held the join for seconds a
    // lookup. No integer in the format has more than 8 bytes (a 128-bit one is not folded). The
    // control: a record with a 4-byte integer ahead of the country is read.
    #[test]
    fn an_integer_longer_than_eight_bytes_is_refused() {
        let rec = |int: Vec<u8>| {
            mmap(&[(
                "country",
                mmap(&[("geoname_id", int), ("iso_code", mstr("NL"))]),
            )])
        };
        let db = with_bad(&[], &rec(muint(6, 0x0102_0304)));
        assert_eq!(db.country(Addr::V4([203, 0, 113, 1]), ""), "NL", "control");
        assert_eq!(db.errors(), 0);
        for typ in [5u8, 6, 9] {
            let mut big = vec![typ << 5 | 9];
            big.extend([0xffu8; 9]);
            refused(&with_bad(&[], &rec(big)), &format!("a type {typ} integer of 9 bytes"));
        }
        // Eight bytes of a 64-bit integer are the most there is, and are read
        let mut eight = vec![0u8, 2]; // extended type 9 (uint64), size 0: patched below
        eight[0] = 8;
        eight.extend([0u8, 0, 0, 0, 0, 0, 0, 7]);
        let db = with_bad(&[], &rec(eight));
        assert_eq!(db.country(Addr::V4([203, 0, 113, 1]), ""), "NL", "8 bytes");
    }

    // A record that points inside the 16-byte separator after the tree isn't data: the subtraction
    // wrapped and read the tree as data. The control: a record at data offset 0 is found.
    #[test]
    fn a_record_inside_the_separator_is_nothing() {
        let mut w = Writer::new("GeoLite2-Country");
        w.add(
            Addr::V4([198, 51, 100, 0]),
            24,
            &mmap(&[("country", mmap(&[("iso_code", mstr("GB"))]))]),
        );
        let mut b = w.bytes();
        let db = Db::open(b.clone()).unwrap();
        let x = Addr::V4([198, 51, 100, 1]);
        assert_eq!(db.find(x), Some(db.data), "the control");
        // The leaf record that held node_count + 16 now holds node_count + 5
        let want = (db.node_count + 16).to_be_bytes();
        let at = b[..db.data].chunks(4).position(|c| c == want).unwrap() * 4;
        b[at..at + 4].copy_from_slice(&(db.node_count + 5).to_be_bytes());
        let db = Db::open(b).unwrap();
        assert_eq!(db.find(x), None);
        assert_eq!(db.country(x, ""), "");
    }

    // An extended type byte near 255 was added to 7 in a u8, which overflows (a panic in a debug
    // build), and a type the format doesn't have is refused. The control: a real extended type
    // beside it (a uint64, wire type 0 and 9 - 7) reads.
    #[test]
    fn an_extended_type_cant_overflow() {
        refused(
            &with_bad(
                &[],
                &mmap(&[
                    ("country", mmap(&[("iso_code", mstr("FR"))])),
                    ("x", vec![0, 250]),
                ]),
            ),
            "an extended type of 257",
        );
        let db = with_bad(
            &[],
            &mmap(&[
                ("country", mmap(&[("iso_code", mstr("FR"))])),
                ("x", vec![1, 2, 5]),
            ]),
        );
        assert_eq!(db.country(Addr::V4([203, 0, 113, 1]), ""), "FR");
        assert_eq!(db.errors(), 0);
    }
}
