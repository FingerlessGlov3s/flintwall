//! The connection log's join: a connection's log messages and conntrack events put together into one
//! record, as internal/recon/fw/connlog.go does it, rule for rule. Time is given, never read, so a
//! trace replays the same way every time.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use crate::addr::Addr;
use crate::json::{append_i64, append_str, append_strings, append_u64};
use crate::mmdb::Db;
use crate::nl::{self, Packet, SeqGap, Tuple};
use crate::timefmt::append_rfc3339nano;

const SEC: i64 = 1_000_000_000;
const HOLD_FOR_ACK: i64 = 2 * SEC;
const DENIED_HOLD: i64 = 2500 * 1_000_000;
const DENIED_KEEP: i64 = 12 * SEC;
const LOST_AFTER: i64 = 5 * SEC;
const BY_CONN_LIMIT: usize = 200_000;
const PENDING_LIMIT: usize = 200_000;
/// Denied attempts held for their count at once, like the joins and pendings: past it, an attempt is
/// written at once with a count of one and counted (`denied-not-held`), not held (A-814).
const DENIED_LIMIT: usize = 200_000;
const FREE_LIMIT: usize = 4096;
const RACE_WINDOW: i64 = 30 * SEC;
const GEO_CACHE: usize = 65_536;

/// A multiply-rotate hash for keys no packet can choose: the kernel's connection ids (themselves a
/// keyed hash) and the rule set's own prefixes. Maps keyed by what a sender controls, tuples and
/// addresses, keep std's keyed SipHash, so a flood can't be shaped to collide.
#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

impl Fx {
    fn add(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl std::hash::Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for c in b.chunks(8) {
            let mut v = [0u8; 8];
            v[..c.len()].copy_from_slice(c);
            self.add(u64::from_le_bytes(v));
        }
    }
    fn write_u32(&mut self, v: u32) {
        self.add(v as u64);
    }
    fn write_u64(&mut self, v: u64) {
        self.add(v);
    }
    fn write_usize(&mut self, v: usize) {
        self.add(v as u64);
    }
}

type FxMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<Fx>>;

/// What a log prefix means, from the compiled table (nft.Meta).
#[derive(Default, Debug, Clone)]
pub struct Meta {
    pub kind: String,
    pub row_id: String,
    pub name: String,
    pub from: String,
    pub to: String,
    pub verdict: String,
    pub both: bool,
    pub mark: String,
    pub mark_kind: String,
}

#[derive(Default)]
pub struct GeoAns {
    pub country: String,
    pub asn: String,
    pub org: String,
}

/// The IP database's country and AS files, shared read-only (Arc) by whatever looks up in them: the
/// join is one thread, so its lookups take no lock at all, and a benchmark's threads each have a Geo
/// of their own over the same files. A network's answer is decoded once and kept by where its data is
/// in the file, which every address in the network shares, so "AS<n>" and the organisation are made
/// once a network, never once a lookup; finding that place is a walk of the search tree, with no
/// decoding. In front, the last GEO_CACHE addresses' answers, least recently used out first (A-759's
/// cache). A new release is a new Geo, read in whole and locked in memory before it replaces this one
/// (`control`'s 'g' frame), so the cache is empty from the swap on, and an answer is never the old
/// files'. The join is the only reader, so nothing is in flight across a swap.
pub struct Geo {
    pub country: Option<Arc<Db>>,
    pub asn: Option<Arc<Db>>,
    pub match_on: String,
    answers: FxMap<(Option<usize>, Option<usize>), Rc<GeoAns>>,
    cache: Lru,
    pub hits: u64,
    pub misses: u64,
}

impl Default for Geo {
    fn default() -> Self {
        Geo::shared(None, None, String::new())
    }
}

impl Geo {
    pub fn new(country: Option<Db>, asn: Option<Db>, match_on: String) -> Geo {
        Geo::shared(country.map(Arc::new), asn.map(Arc::new), match_on)
    }

    /// A Geo over files another Geo may be reading too.
    pub fn shared(country: Option<Arc<Db>>, asn: Option<Arc<Db>>, match_on: String) -> Geo {
        Geo::sized(country, asn, match_on, GEO_CACHE)
    }

    /// With a cache of n addresses: a test's small one, or a benchmark's of 1.
    pub fn sized(
        country: Option<Arc<Db>>,
        asn: Option<Arc<Db>>,
        match_on: String,
        n: usize,
    ) -> Geo {
        Geo {
            country,
            asn,
            match_on,
            answers: FxMap::default(),
            cache: Lru::new(n),
            hits: 0,
            misses: 0,
        }
    }

    /// An address's country, AS and organisation; None for an address that isn't looked up (private,
    /// loopback, link-local and the rest, A-451) or with no database.
    pub fn lookup(&mut self, a: Addr) -> Option<Rc<GeoAns>> {
        let a = a.unmap();
        if !a.wants_lookup() || (self.country.is_none() && self.asn.is_none()) {
            return None;
        }
        if let Some(r) = self.cache.get(&a) {
            self.hits += 1;
            return Some(r);
        }
        self.misses += 1;
        let key = (
            self.country.as_ref().and_then(|d| d.find(a)),
            self.asn.as_ref().and_then(|d| d.find(a)),
        );
        if let Some(r) = self.answers.get(&key) {
            let r = r.clone();
            self.cache.put(a, r.clone());
            return Some(r);
        }
        let mut g = GeoAns::default();
        if let (Some(c), Some(off)) = (&self.country, key.0) {
            g.country = c.country_at(off, &self.match_on);
        }
        if let (Some(d), Some(off)) = (&self.asn, key.1) {
            let (n, org) = d.asn_at(off);
            if n != 0 {
                g.asn = format!("AS{n}");
                g.org = org;
            }
        }
        if self.answers.len() >= GEO_CACHE {
            self.answers.clear();
        }
        let g = Rc::new(g);
        self.answers.insert(key, g.clone());
        self.cache.put(a, g.clone());
        Some(g)
    }

    /// How many addresses the cache holds.
    pub fn cached(&self) -> usize {
        self.cache.map.len()
    }

    /// Lookups whose record either file's decoder refused as malformed (A-814).
    pub fn errors(&self) -> u64 {
        self.country.as_ref().map_or(0, |d| d.errors())
            + self.asn.as_ref().map_or(0, |d| d.errors())
    }
}

/// What one of a 'g' frame's files gives (A-814).
pub enum Opened {
    /// No file: that database is off.
    Off,
    New(Db),
    /// The file can't be read as a database: the one loaded before is kept, and this says why.
    Kept(Option<Arc<Db>>, String),
}

/// One database from a 'g' frame's bytes. A file that won't open keeps the one loaded before, where
/// it used to leave that lookup off until the next release.
pub fn open_db(old: Option<&Arc<Db>>, v: &[u8]) -> Opened {
    if v.is_empty() {
        return Opened::Off;
    }
    match Db::open(v.to_vec()) {
        Ok(d) => Opened::New(d),
        Err(e) => Opened::Kept(old.cloned(), e),
    }
}

const NIL: u32 = u32::MAX;

struct LruNode {
    key: Addr,
    val: Rc<GeoAns>,
    prev: u32,
    next: u32,
}

/// A least-recently-used cache of answers by address, in one array linked by index: a hit moves its
/// node to the front, and when full the back's node is taken for the new address. Keyed by what a
/// sender chooses, so std's keyed hash.
struct Lru {
    map: HashMap<Addr, u32>,
    nodes: Vec<LruNode>,
    head: u32,
    tail: u32,
    cap: usize,
}

impl Lru {
    fn new(cap: usize) -> Lru {
        Lru {
            map: HashMap::new(),
            nodes: Vec::new(),
            head: NIL,
            tail: NIL,
            cap: cap.max(1),
        }
    }

    fn unlink(&mut self, i: u32) {
        let (p, n) = (self.nodes[i as usize].prev, self.nodes[i as usize].next);
        if p == NIL {
            self.head = n;
        } else {
            self.nodes[p as usize].next = n;
        }
        if n == NIL {
            self.tail = p;
        } else {
            self.nodes[n as usize].prev = p;
        }
    }

    fn front(&mut self, i: u32) {
        self.nodes[i as usize].prev = NIL;
        self.nodes[i as usize].next = self.head;
        if self.head != NIL {
            self.nodes[self.head as usize].prev = i;
        }
        self.head = i;
        if self.tail == NIL {
            self.tail = i;
        }
    }

    fn get(&mut self, a: &Addr) -> Option<Rc<GeoAns>> {
        let i = *self.map.get(a)?;
        if self.head != i {
            self.unlink(i);
            self.front(i);
        }
        Some(self.nodes[i as usize].val.clone())
    }

    fn put(&mut self, a: Addr, v: Rc<GeoAns>) {
        if let Some(&i) = self.map.get(&a) {
            self.nodes[i as usize].val = v;
            self.unlink(i);
            self.front(i);
            return;
        }
        let i = if self.nodes.len() < self.cap {
            self.nodes.push(LruNode {
                key: a,
                val: v,
                prev: NIL,
                next: NIL,
            });
            (self.nodes.len() - 1) as u32
        } else {
            let i = self.tail;
            self.unlink(i);
            let old = std::mem::replace(&mut self.nodes[i as usize].key, a);
            self.map.remove(&old);
            self.nodes[i as usize].val = v;
            i
        };
        self.map.insert(a, i);
        self.front(i);
    }
}

#[derive(Default)]
struct Pending {
    id: u32,
    /// When the first message or event came, on the clock ages are measured on (C-3), and the wall
    /// clock's reading then, for the record's time
    first: i64,
    first_wall: i64,
    seen: bool,
    have_tuple: bool,
    orig: Tuple,
    reply: Tuple,
    meta: Option<Rc<Meta>>,
    in_if: IfName,
    out_if: IfName,
    snat: Option<Rc<Meta>>,
    counted: bool,
    dnat: Option<Rc<Meta>>,
    before: Before,
    mangle: Vec<String>,
    /// Passes through a mangle row past MANGLE_LIST_MAX, and marks set past it, not listed.
    mangle_over: u32,
    marks_over: u32,
    mss: u16,
    mss_was: u16,
    repl: u16,
    repl_was: u16,
    clamped: bool,
    dscp: Option<u8>,
    ttl: Option<u8>,
    marks: Vec<String>,
    syn_ack: bool,
    /// A destroy event read before the connection's log message, as a connection can end within the
    /// group's batching (A-791): what it carried and when, for the end record made once the message
    /// says which rule it was.
    ended: Option<ConnEnd>,
    /// In `touched`, for the next tick to look at: a message or event changed it (A-814).
    touched: bool,
    /// When the next tick should look at it though nothing changes it, as its age alone decides
    /// (held for the SYN-ACK, or waiting for its message or event): its entry in `due`, 0 for none.
    due: i64,
}

/// A mangle row's packet before the row, by the row's prefix, until the message after it comes. It
/// was a map with a key allocated a message; this keeps its slots, keys and all, when its pending is
/// used again, so a connection needs no allocation for it once the join has warmed (RUST-2). A key
/// put again replaces its packet, and a key taken is gone, as the map's were.
#[derive(Default)]
struct Before {
    slots: Vec<(Vec<u8>, Packet)>,
    /// The slots in use, the first n
    n: usize,
}

impl Before {
    fn put(&mut self, key: &[u8], pkt: Packet) {
        if let Some(s) = self.slots[..self.n].iter_mut().find(|s| s.0 == key) {
            s.1 = pkt;
            return;
        }
        if self.n == self.slots.len() {
            self.slots.push((key.to_vec(), pkt));
        } else {
            let s = &mut self.slots[self.n];
            s.0.clear();
            s.0.extend_from_slice(key);
            s.1 = pkt;
        }
        self.n += 1;
    }

    fn take(&mut self, key: &[u8]) -> Option<Packet> {
        let i = self.slots[..self.n].iter().position(|s| s.0 == key)?;
        self.n -= 1;
        self.slots.swap(i, self.n);
        Some(self.slots[self.n].1)
    }

    fn clear(&mut self) {
        self.n = 0;
    }
}

/// A denied attempt's key: the rule, its zones, the protocol and both ends, as the record writes
/// them (an address unmapped, ports only where the protocol has them). Retransmits of one attempt
/// share it. It was a formatted string; this needs no allocation to find an attempt again (A-814).
#[derive(Clone)]
struct DeniedKey {
    meta: Rc<Meta>,
    proto: u8,
    src: Addr,
    sp: u16,
    dst: Addr,
    dp: u16,
}

impl DeniedKey {
    fn of(p: &Pending) -> DeniedKey {
        let t = &p.orig;
        let ports = has_ports(t.proto);
        DeniedKey {
            meta: p.meta.clone().unwrap_or_default(),
            proto: t.proto,
            src: t.src.unmap(),
            sp: if ports { t.sp } else { 0 },
            dst: t.dst.unmap(),
            dp: if ports { t.dp } else { 0 },
        }
    }
}

impl PartialEq for DeniedKey {
    fn eq(&self, o: &Self) -> bool {
        let (a, b) = (&*self.meta, &*o.meta);
        (self.proto, self.src, self.sp, self.dst, self.dp) == (o.proto, o.src, o.sp, o.dst, o.dp)
            && a.name == b.name
            && a.from == b.from
            && a.to == b.to
    }
}

impl Eq for DeniedKey {}

impl Hash for DeniedKey {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (
            &self.meta.name,
            &self.meta.from,
            &self.meta.to,
            self.proto,
            self.src,
            self.sp,
            self.dst,
            self.dp,
        )
            .hash(h);
    }
}

/// What a destroy event says of a connection's end.
#[derive(Clone, Copy, Default)]
struct ConnEnd {
    orig_b: u64,
    orig_p: u64,
    reply_b: u64,
    reply_p: u64,
    start: Option<i64>,
    at: i64,
}

/// A connection's length in seconds: the helper's wall clock at the end less the kernel's wall-clock
/// stamp of the start. A clock stepped back between the two would give a negative one, which is
/// never written (zero is left out); a step forward is still in it.
fn duration_secs(end: i64, start: i64) -> i64 {
    ((end - start) / SEC).max(0)
}

/// One connection on the record (Record in connlog.go), written as Go writes it.
#[derive(Clone, Default)]
pub struct Record {
    pub sequence: u64,
    pub time: i64,
    pub event: &'static str,
    pub meta: Option<Rc<Meta>>,
    pub snat: Option<Rc<Meta>>,
    pub dnat: Option<Rc<Meta>>,
    pub nat: &'static str,
    pub mangle: Vec<String>,
    pub mss: u16,
    pub mss_before: u16,
    pub reply_mss: u16,
    pub reply_mss_was: u16,
    pub clamped: bool,
    pub dscp_set: Option<u8>,
    pub ttl_set: Option<u8>,
    pub marks_set: Vec<String>,
    pub count: i64,
    pub protocol: Option<u8>,
    pub in_if: IfName,
    pub out_if: IfName,
    pub src: HostPort,
    pub dst: HostPort,
    pub new_src: HostPort,
    pub new_dst: HostPort,
    pub src_geo: Option<Rc<GeoAns>>,
    pub dst_geo: Option<Rc<GeoAns>>,
    pub conn_id: Option<u32>,
    pub commit: i64,
    pub ended: Option<i64>,
    pub duration: i64,
    pub orig_bytes: u64,
    pub orig_packets: u64,
    pub reply_bytes: u64,
    pub reply_packets: u64,
    both: bool,
    ports_counted: bool,
    orig: Tuple,
    flush_at: i64,
    /// A held denied attempt that's new or counted again since the core was last told (`held`).
    changed: bool,
}

pub fn proto_word(p: u8) -> std::borrow::Cow<'static, str> {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        33 => "dccp".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        58 => "ipv6-icmp".into(),
        132 => "sctp".into(),
        136 => "udplite".into(),
        _ => p.to_string().into(),
    }
}

fn has_ports(p: u8) -> bool {
    matches!(p, 6 | 17 | 33 | 132 | 136)
}

/// An interface's name, shared. Its default is one empty name the thread keeps: Rc<str>'s own
/// default allocates, and a pending and a record each made two of them a connection, only to have
/// them replaced (RUST-2).
#[derive(Clone)]
pub struct IfName(pub Rc<str>);

thread_local! {
    static NO_NAME: Rc<str> = Rc::from("");
    /// each_field's space
    static FIELD: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

impl Default for IfName {
    fn default() -> IfName {
        IfName(NO_NAME.with(|n| n.clone()))
    }
}

impl std::ops::Deref for IfName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

/// An address and port as a record writes it, held in place: the longest, an IPv6 address in full
/// in brackets with a port, is 47 bytes. A record's four were strings, four allocations a
/// connection (RUST-2).
#[derive(Clone, Copy)]
pub struct HostPort {
    len: u8,
    b: [u8; HostPort::MAX],
}

impl HostPort {
    pub const MAX: usize = 47;

    fn of(v: &[u8]) -> HostPort {
        // hostPort's longest is MAX: anything longer is a bug here, and stops the helper (the core
        // starts it again and says so) rather than writing a wrong address
        assert!(v.len() <= Self::MAX, "{} bytes for an address", v.len());
        let mut h = HostPort::default();
        h.b[..v.len()].copy_from_slice(v);
        h.len = v.len() as u8;
        h
    }
}

impl Default for HostPort {
    fn default() -> HostPort {
        HostPort {
            len: 0,
            b: [0; HostPort::MAX],
        }
    }
}

impl std::ops::Deref for HostPort {
    type Target = str;
    fn deref(&self) -> &str {
        // Only of() fills it, from host_port's ASCII
        std::str::from_utf8(&self.b[..self.len as usize]).unwrap_or("")
    }
}

impl std::fmt::Debug for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&**self, f)
    }
}

impl PartialEq<&str> for HostPort {
    fn eq(&self, o: &&str) -> bool {
        &**self == *o
    }
}

/// hostPort: an address, with its port for a protocol that has ports, IPv6 in brackets.
fn host_port(ip: Addr, port: u16, proto: u8) -> HostPort {
    // Written in a space the thread keeps, then copied in place
    let mut v = HOST_PORT.with(|b| b.take());
    v.clear();
    let h = host_port_into(ip.unmap(), port, proto, &mut v);
    HOST_PORT.with(|b| b.set(v));
    h
}

thread_local! {
    static HOST_PORT: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

fn host_port_into(ip: Addr, port: u16, proto: u8, v: &mut Vec<u8>) -> HostPort {
    if !has_ports(proto) {
        ip.append_to(v);
    } else {
        let v6 = matches!(ip, Addr::V6(_));
        if v6 {
            v.push(b'[');
        }
        ip.append_to(v);
        if v6 {
            v.push(b']');
        }
        v.push(b':');
        append_u64(v, port as u64);
    }
    HostPort::of(v)
}

/// portOf: net.SplitHostPort's port, or "" when there's none to split.
fn port_of(hp: &str) -> &str {
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some(i) = rest.find("]:") {
            return &rest[i + 2..];
        }
        return "";
    }
    match (hp.find(':'), hp.rfind(':')) {
        (Some(a), Some(b)) if a == b => &hp[a + 1..],
        _ => "",
    }
}

/// What a mangle row changed: its name, " reply" for a SYN-ACK, then each change, or "unchanged".
/// Written into one string, as it's one allocation a connection (RUST-2).
fn diff_packets(name: &str, a: &Packet, b: &Packet) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(name.len() + 40);
    s.push_str(name);
    if b.syn && b.ack {
        s.push_str(" reply");
    }
    let named = s.len();
    if a.mss != b.mss {
        let _ = write!(s, " mss {}>{}", a.mss, b.mss);
    }
    if a.dscp != b.dscp {
        let _ = write!(s, " dscp {}>{}", a.dscp, b.dscp);
    }
    if a.ttl != b.ttl {
        let _ = write!(s, " ttl {}>{}", a.ttl, b.ttl);
    }
    if a.mark != b.mark {
        let _ = write!(s, " mark {:#x}>{:#x}", a.mark, b.mark);
    }
    if a.conn_mark != b.conn_mark {
        let _ = write!(s, " ct-mark {:#x}>{:#x}", a.conn_mark, b.conn_mark);
    }
    if s.len() == named {
        if b.syn && b.mss != 0 {
            let _ = write!(s, " mss {} unchanged", b.mss);
        } else {
            s.push_str(" unchanged");
        }
    }
    s
}

fn name_tuples(p: &Pending) -> (HostPort, HostPort, HostPort, HostPort, &'static str) {
    let proto = p.orig.proto;
    let src = host_port(p.orig.src, p.orig.sp, proto);
    let dst = host_port(p.orig.dst, p.orig.dp, proto);
    let ports = has_ports(proto);
    let s = p.reply.dst.unmap() != p.orig.src.unmap() || ports && p.reply.dp != p.orig.sp;
    let d = p.reply.src.unmap() != p.orig.dst.unmap() || ports && p.reply.sp != p.orig.dp;
    let ns = if s {
        host_port(p.reply.dst, p.reply.dp, proto)
    } else {
        HostPort::default()
    };
    let nd = if d {
        host_port(p.reply.src, p.reply.sp, proto)
    } else {
        HostPort::default()
    };
    let nat = match (s, d) {
        (true, true) => "both",
        (true, false) => "source",
        (false, true) => "destination",
        _ => "none",
    };
    (src, dst, ns, nd, nat)
}

fn count_ports(p: &mut Pending, changed: &mut HashMap<String, u64>) {
    if p.counted || !p.seen {
        return;
    }
    let Some(s) = &p.snat else { return };
    if s.row_id.is_empty() {
        return;
    }
    p.counted = true;
    if has_ports(p.orig.proto) && p.orig.sp != p.reply.dp {
        bump(changed, &s.row_id);
    }
}

/// One more for a row, its name copied only the first time.
fn bump(changed: &mut HashMap<String, u64>, row: &str) {
    match changed.get_mut(row) {
        Some(n) => *n += 1,
        None => {
            changed.insert(row.to_string(), 1);
        }
    }
}

fn trim_suffix<'a>(s: &'a [u8], suf: &[u8]) -> &'a [u8] {
    s.strip_suffix(suf).unwrap_or(s)
}

/// The most a connection's mangle list and marks list hold. A SYN repeated towards a host that
/// does not answer passes a clamp row every time, and the connection is held for its SYN-ACK, so
/// the lists would grow with the sender's rate. Far more than a real connection has.
const MANGLE_LIST_MAX: usize = 16;

/// The pending's record. Its mangle and marks lists are moved into it, not copied: every caller is
/// done with the pending after (RUST-2).
fn to_record(p: &mut Pending, geo: &mut Option<Geo>, commit: i64) -> Record {
    let (src, dst, ns, nd, nat) = name_tuples(p);
    let meta = p.meta.clone().unwrap_or_default();
    // What was past the cap is said where it would have been listed
    if p.mangle_over > 0 {
        p.mangle.push(format!("{} more not listed", p.mangle_over));
    }
    if p.marks_over > 0 {
        p.marks.push(format!("{} more not listed", p.marks_over));
    }
    let (sg, dg) = match geo.as_mut() {
        Some(g) => (g.lookup(p.orig.src), g.lookup(p.orig.dst)),
        None => (None, None),
    };
    Record {
        time: p.first_wall,
        event: "connection-start",
        both: meta.both,
        meta: Some(meta),
        snat: p.snat.clone(),
        dnat: p.dnat.clone(),
        nat,
        mangle: std::mem::take(&mut p.mangle),
        mss: p.mss,
        mss_before: p.mss_was,
        reply_mss: p.repl,
        reply_mss_was: p.repl_was,
        clamped: p.clamped,
        dscp_set: p.dscp,
        ttl_set: p.ttl,
        marks_set: std::mem::take(&mut p.marks),
        protocol: Some(p.orig.proto),
        in_if: p.in_if.clone(),
        out_if: p.out_if.clone(),
        src,
        dst,
        new_src: ns,
        new_dst: nd,
        src_geo: sg,
        dst_geo: dg,
        conn_id: Some(p.id),
        commit,
        ports_counted: p.counted,
        orig: p.orig,
        ..Default::default()
    }
}

/// What's counted, every reason a record might be missing among them.
#[derive(Default, Clone, Debug, PartialEq)]
pub struct Counters {
    pub lost_log: u64,
    pub lost_events: u64,
    pub no_meta: u64,
    pub no_log: u64,
    pub destroys: u64,
    pub lost_joins: u64,
    pub lost_start: u64,
    pub log_overruns: u64,
    pub event_overruns: u64,
    pub races: u64,
    pub late: u64,
    pub reused_ids: u64,
    pub log_buffer: u64,
    pub event_buffer: u64,
    pub listening: bool,
    /// Denied attempts written at once, not held for their count, as DENIED_LIMIT were held (A-814).
    pub denied_not_held: u64,
    /// Denied attempts that made no record: no tuple came within DENIED_HOLD, or the connection's
    /// destroy event came before the tick wrote it (C-2).
    pub denied_dropped: u64,
}

/// logd entries, one after another in data, each ending where ends says: a tick's in one space,
/// with no allocation per record.
#[derive(Default)]
pub struct Entries {
    pub data: Vec<u8>,
    pub ends: Vec<usize>,
}

impl Entries {
    pub fn len(&self) -> usize {
        self.ends.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }
    pub fn clear(&mut self) {
        self.data.clear();
        self.ends.clear();
    }
    /// The i'th entry.
    pub fn get(&self, i: usize) -> &[u8] {
        let s = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.data[s..self.ends[i]]
    }
    pub fn push(&mut self, e: &[u8]) {
        self.data.extend_from_slice(e);
        self.ends.push(self.data.len());
    }
}

pub struct ConnLog {
    meta: FxMap<Vec<u8>, Rc<Meta>>,
    clampy: bool,
    pendings: FxMap<u32, Box<Pending>>,
    // Boxed so a slot moves between the map and the free list as a pointer, not a copy of a large struct.
    #[allow(clippy::vec_box)]
    free: Vec<Box<Pending>>,
    scratch: Box<Pending>,
    pub seq: u64,
    by_conn: FxMap<u32, Record>,
    /// by_conn's records by sequence, oldest first, for evict_joins (RUST-2)
    by_conn_order: VecDeque<(u64, u32)>,
    /// Pendings a message or event changed since the last tick, and the times the others' age next
    /// decides something, earliest first, so a tick looks at what's changed or due and nothing else
    /// (A-814): it used to walk every pending, ten times a second. A `due` entry whose pending has
    /// gone, or has another time since, is passed over.
    touched: Vec<u32>,
    due: BinaryHeap<Reverse<(i64, u32)>>,
    /// The tick's reference, for the tests: every pending looked at, every tick, as it was done before
    #[cfg(test)]
    full_scan: bool,
    /// How many pendings the last tick looked at, for the tests
    #[cfg(test)]
    visited: usize,
    denied: HashMap<DeniedKey, Record>,
    denied_limit: usize,
    /// The wall clock less the clock ages are measured on, as of the last datagram or tick (C-3): a
    /// record's time is the age clock's reading plus this, and a step of the wall clock changes only
    /// this. Zero where the two are one clock, as in the tests and the trace replay.
    off: i64,
    /// Held denied attempts in the order they're due to be written, which is the order they came in,
    /// and those counted again since the last tick (A-814).
    denied_due: VecDeque<(i64, DeniedKey)>,
    denied_changed: Vec<DeniedKey>,
    recent: HashMap<Tuple, i64>,
    recent_pruned: i64,
    loss_to_say: u64,
    pub commit: i64,
    pub geo: Option<Geo>,
    pub c: Counters,
    pub ports_changed: HashMap<String, u64>,
    /// Lines for the disk, as Go writes them, until the core takes them.
    pub disk: Vec<u8>,
    /// Entries for logd's connection topic, each as Go's submit writes it, when ship is on.
    pub ship: bool,
    pub entries: Entries,
    /// The denied attempts held for their count (D-72) that are new or counted again this tick, each
    /// line as it reads now, for the core's history. The disk's line comes when the attempt's time is
    /// up, with the count it ends with; the history has it from the first attempt on, as the Go
    /// engine's did (A-803). Sent as the 'H' frame, then cleared.
    pub held: Vec<u8>,
    ids: Vec<u32>,
}

impl Default for ConnLog {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnLog {
    pub fn new() -> ConnLog {
        ConnLog {
            meta: FxMap::default(),
            clampy: false,
            pendings: FxMap::default(),
            free: Vec::new(),
            scratch: Box::default(),
            seq: 0,
            by_conn: FxMap::default(),
            by_conn_order: VecDeque::new(),
            touched: Vec::new(),
            due: BinaryHeap::new(),
            #[cfg(test)]
            full_scan: false,
            #[cfg(test)]
            visited: 0,
            denied: HashMap::new(),
            denied_limit: DENIED_LIMIT,
            off: 0,
            denied_due: VecDeque::new(),
            denied_changed: Vec::new(),
            recent: HashMap::new(),
            recent_pruned: 0,
            loss_to_say: 0,
            commit: 0,
            geo: None,
            c: Counters::default(),
            ports_changed: HashMap::new(),
            disk: Vec::with_capacity(1 << 16),
            ship: false,
            entries: Entries::default(),
            held: Vec::new(),
            ids: Vec::new(),
        }
    }

    /// The wall clock now, against the clock `now` is read on in the calls that follow: ages and
    /// schedules use `now` alone (it must never step back), and a record's time is `now` plus the
    /// difference (C-3).
    pub fn set_wall(&mut self, wall: i64, now: i64) {
        self.off = wall - now;
    }

    /// SetLog: what the compiled table's log prefixes mean, as of now.
    pub fn set_meta(&mut self, m: HashMap<Vec<u8>, Meta>) {
        self.clampy = m.values().any(|x| x.kind == "mangle");
        self.meta = m.into_iter().map(|(k, v)| (k, Rc::new(v))).collect();
        // Whether a mangle row is there decides whether a connection waits for its SYN-ACK, so every
        // pending is looked at again
        for (&id, p) in self.pendings.iter_mut() {
            if !p.touched {
                p.touched = true;
                self.touched.push(id);
            }
        }
    }

    pub fn held(&self) -> usize {
        self.pendings.len()
    }

    #[allow(clippy::too_many_arguments, clippy::vec_box)]
    fn get<'a>(
        pendings: &'a mut FxMap<u32, Box<Pending>>,
        free: &mut Vec<Box<Pending>>,
        scratch: &'a mut Box<Pending>,
        lost: &mut u64,
        touched: &mut Vec<u32>,
        id: u32,
        now: i64,
        wall: i64,
    ) -> &'a mut Pending {
        if !pendings.contains_key(&id) {
            let mut p = free.pop().unwrap_or_default();
            p.id = id;
            p.first = now;
            p.first_wall = wall;
            if pendings.len() >= PENDING_LIMIT {
                *lost += 1;
                *scratch = p;
                return scratch; // Filled in and forgotten, and counted
            }
            pendings.insert(id, p);
        }
        let p = pendings.get_mut(&id).unwrap();
        // Whatever the caller changes, the next tick looks at it
        if !p.touched {
            p.touched = true;
            touched.push(id);
        }
        p
    }

    fn done(&mut self, id: u32) {
        if let Some(mut p) = self.pendings.remove(&id) {
            if self.free.len() < FREE_LIMIT {
                // Its before slots kept, emptied, for the next connection (RUST-2)
                let mut before = std::mem::take(&mut p.before);
                before.clear();
                *p = Pending::default();
                p.before = before;
                self.free.push(p);
            }
        }
    }

    /// A datagram from the log group: each message in it, its sequence number followed.
    pub fn log_datagram(
        &mut self,
        now: i64,
        b: &[u8],
        seq: &mut SeqGap,
        names: &mut dyn FnMut(u32) -> Rc<str>,
    ) {
        nl::messages(b, |typ, _, payload| {
            let Some(m) = nl::parse_log_message(typ, payload) else {
                return;
            };
            if let Some(s) = m.seq {
                let gap = seq.next(s);
                if gap > 0 {
                    self.lost_messages(gap);
                }
            }
            self.handle_log(now, &m, names);
        });
    }

    /// A datagram of conntrack events.
    pub fn event_datagram(&mut self, now: i64, b: &[u8]) {
        nl::messages(b, |typ, flags, payload| {
            let Some(e) = nl::parse_ct_event(typ, flags, payload) else {
                return;
            };
            if e.destroy {
                self.on_destroy(now, &e);
            } else {
                self.on_new(now, e.id, e.orig, e.reply);
            }
        });
    }

    pub fn lost_messages(&mut self, n: u64) {
        self.c.lost_log += n;
        self.loss_to_say += n;
    }

    /// What a helper that stopped had taken and not yet written, said in the records as lost, as a
    /// gap is (A-765): the connections it held, and the denied attempts it was still counting.
    pub fn say_lost(&mut self, n: u64) {
        self.loss_to_say += n;
    }

    /// Denied attempts held while their retransmits are counted, each written when its time is up.
    pub fn held_denied(&self) -> usize {
        self.denied.len()
    }

    fn handle_log(&mut self, now: i64, m: &nl::LogMessage, names: &mut dyn FnMut(u32) -> Rc<str>) {
        let Some(ct) = m.ct else { return };
        let ct = nl::parse_ct(ct);
        let Some(id) = ct.id else { return };
        let pkt = m.payload.and_then(nl::parse_packet);
        let has_tuple = ct.orig.src.is_valid() && ct.reply.src.is_valid();
        self.on_log(
            now, m.prefix, id, ct.orig, ct.reply, has_tuple, ct.mark, m.mark, pkt, m.ifin, m.ifout,
            names,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_log(
        &mut self,
        now: i64,
        prefix: &[u8],
        id: u32,
        orig: Tuple,
        reply: Tuple,
        has_tuple: bool,
        ct_mark: u32,
        mark: u32,
        pkt: Option<Packet>,
        ifin: u32,
        ifout: u32,
        names: &mut dyn FnMut(u32) -> Rc<str>,
    ) {
        let Some(m) = self.meta.get(prefix).cloned() else {
            self.c.no_meta += 1;
            return;
        };
        let pending = self.pendings.contains_key(&id);
        if let Some(r) = self.by_conn.get_mut(&id) {
            if !pending && has_tuple && r.orig.src.is_valid() && !r.orig.same(&orig) {
                // Another connection's id, given again before that one's destroy event was read (A-764)
                self.c.reused_ids += 1;
            } else if !pending {
                self.c.late += 1;
                if m.kind == "snat" && !r.ports_counted {
                    r.ports_counted = true;
                    if !r.new_src.is_empty() && port_of(&r.src) != port_of(&r.new_src) {
                        bump(&mut self.ports_changed, &m.row_id);
                    }
                }
                return;
            }
        }
        let p = Self::get(
            &mut self.pendings,
            &mut self.free,
            &mut self.scratch,
            &mut self.c.lost_start,
            &mut self.touched,
            id,
            now,
            now + self.off,
        );
        if has_tuple && (!p.seen || !p.have_tuple) {
            p.orig = orig;
            p.reply = reply;
            p.have_tuple = true;
        }
        let mut pkt = pkt;
        if let Some(k) = pkt.as_mut() {
            k.mark = mark;
            k.conn_mark = ct_mark;
            if k.syn && k.ack {
                p.syn_ack = true;
            }
        }
        match m.kind.as_str() {
            "mangle" => {
                let Some(pkt) = pkt else { return };
                let key = trim_suffix(trim_suffix(prefix, b" b"), b" a");
                if prefix.ends_with(b" b") {
                    p.before.put(key, pkt);
                    return;
                }
                let Some(b) = p.before.take(key) else {
                    return;
                };
                if p.mangle.len() < MANGLE_LIST_MAX {
                    p.mangle.push(diff_packets(&m.name, &b, &pkt));
                } else {
                    p.mangle_over = p.mangle_over.saturating_add(1);
                }
                let reply = pkt.syn && pkt.ack;
                if pkt.syn && b.mss != 0 {
                    if reply {
                        p.repl = pkt.mss;
                        p.repl_was = b.mss;
                    } else {
                        p.mss = pkt.mss;
                        p.mss_was = b.mss;
                    }
                    if pkt.mss < b.mss {
                        p.clamped = true;
                    }
                }
                if b.dscp != pkt.dscp {
                    p.dscp = Some(pkt.dscp);
                }
                if b.ttl != pkt.ttl {
                    p.ttl = Some(pkt.ttl);
                }
                if !m.mark.is_empty() && (b.mark != pkt.mark || b.conn_mark != pkt.conn_mark) {
                    if p.marks.len() < MANGLE_LIST_MAX {
                        p.marks.push(format!("{}:{}", m.mark_kind, m.mark));
                    } else {
                        p.marks_over = p.marks_over.saturating_add(1);
                    }
                }
            }
            "snat" => {
                p.snat = Some(m);
                count_ports(p, &mut self.ports_changed);
            }
            "dnat" => p.dnat = Some(m),
            _ => {
                if p.meta.is_none() {
                    p.meta = Some(m);
                    p.in_if = IfName(names(ifin));
                    p.out_if = IfName(names(ifout));
                }
            }
        }
    }

    fn on_new(&mut self, now: i64, id: u32, orig: Tuple, reply: Tuple) {
        // An ended connection still waiting for its message (A-791) whose id the kernel has given to a
        // new one: its message isn't coming now, so it's one with no message, as the tick would say.
        if self
            .pendings
            .get(&id)
            .is_some_and(|p| p.ended.is_some() && p.have_tuple && !p.orig.same(&orig))
        {
            self.c.no_log += 1;
            self.done(id);
        }
        let p = Self::get(
            &mut self.pendings,
            &mut self.free,
            &mut self.scratch,
            &mut self.c.lost_start,
            &mut self.touched,
            id,
            now,
            now + self.off,
        );
        p.seen = true;
        p.orig = orig;
        p.reply = reply;
        p.have_tuple = true;
        count_ports(p, &mut self.ports_changed);
    }

    fn on_destroy(&mut self, now: i64, e: &nl::CtEvent) {
        self.c.destroys += 1;
        let orig = e.orig;
        let same = |t: &Tuple| !orig.src.is_valid() || !t.src.is_valid() || t.same(&orig);
        let r_ok = self.by_conn.get(&e.id).is_some_and(|r| same(&r.orig));
        let p_ok = self
            .pendings
            .get(&e.id)
            .is_some_and(|p| !(p.have_tuple && !same(&p.orig)));
        let mut r = if r_ok {
            self.by_conn.remove(&e.id)
        } else {
            None
        };
        let end = ConnEnd {
            orig_b: e.orig_b,
            orig_p: e.orig_p,
            reply_b: e.reply_b,
            reply_p: e.reply_p,
            start: e.start,
            at: now + self.off,
        };
        // The connection's log message can still be on its way: the group batches, and a connection can
        // begin and end within that. The pending keeps the end, and the tick makes both records once the
        // message says which rule it was, or counts it as one no message came for (A-791).
        if p_ok && r.is_none() {
            let p = self.pendings.get_mut(&e.id).unwrap();
            if p.meta.is_none() {
                p.seen = true;
                p.ended = Some(end);
                if !p.touched {
                    p.touched = true;
                    self.touched.push(e.id);
                }
                return;
            }
        }
        if p_ok && r.is_none() {
            let p = &self.pendings[&e.id];
            if p.have_tuple && p.meta.as_ref().is_some_and(|m| m.verdict == "accepted") {
                // A connection can end before the next tick finishes its record, and it still has one
                let mut rec = self.take_record(e.id);
                self.emit(&mut rec);
                r = Some(rec);
            }
        }
        if p_ok {
            if r.is_none()
                && self.pendings[&e.id]
                    .meta
                    .as_ref()
                    .is_some_and(|m| m.verdict != "accepted")
            {
                // A denied attempt ended inside the tick, before it was counted (C-2)
                self.c.denied_dropped += 1; // ended in the tick
            }
            self.done(e.id);
        }
        if let Some(r) = r {
            self.emit_end(&r, &end);
        }
    }

    /// A connection's end record, when its rule asks for one.
    fn emit_end(&mut self, r: &Record, e: &ConnEnd) {
        if !r.both {
            return;
        }
        let mut end = r.clone();
        end.event = "connection-end";
        end.ended = Some(e.at);
        end.orig_bytes = e.orig_b;
        end.orig_packets = e.orig_p;
        end.reply_bytes = e.reply_b;
        end.reply_packets = e.reply_p;
        if let Some(s) = e.start {
            end.duration = duration_secs(e.at, s);
        }
        self.emit(&mut end);
    }

    /// The pending's record; the caller is done with the pending after, as to_record moves from it.
    fn take_record(&mut self, id: u32) -> Record {
        let p = self.pendings.get_mut(&id).unwrap();
        to_record(p, &mut self.geo, self.commit)
    }

    /// A record's number, its line for the disk, and its entry for logd.
    fn emit(&mut self, r: &mut Record) {
        self.seq += 1;
        r.sequence = self.seq;
        if r.event != "connection-denied" {
            r.append_json(&mut self.disk);
            self.disk.push(b'\n');
        }
        if self.ship {
            r.append_entry(&mut self.entries.data);
            self.entries.ends.push(self.entries.data.len());
        }
    }

    /// Tick finishes what's ready, about ten times a second. It looks at the pendings a message or
    /// event changed since the last tick and those whose age now decides something, not at every
    /// pending (A-814).
    pub fn tick(&mut self, now: i64) {
        let mut ids = std::mem::take(&mut self.ids);
        ids.clear();
        ids.append(&mut self.touched);
        while let Some(&Reverse((at, id))) = self.due.peek() {
            if at > now {
                break;
            }
            self.due.pop();
            if let Some(p) = self.pendings.get_mut(&id) {
                if p.due == at {
                    p.due = 0;
                    ids.push(id);
                }
            }
        }
        #[cfg(test)]
        if self.full_scan {
            ids.clear();
            ids.extend(self.pendings.keys().copied());
        }
        #[cfg(test)]
        {
            self.visited = ids.len();
        }
        for &id in &ids {
            self.visit(now, id);
        }
        self.ids = ids;
        // Entries passed over pile up behind ones not yet due: when they're most of the queue, it's
        // made again from what's held
        if self.due.len() > 2 * self.pendings.len() + 1024 {
            self.due.clear();
            for (&id, p) in &self.pendings {
                if p.due != 0 {
                    self.due.push(Reverse((p.due, id)));
                }
            }
        }
        if now - self.recent_pruned > SEC {
            self.recent_pruned = now;
            self.recent.retain(|_, at| now - *at <= RACE_WINDOW);
        }
        if self.loss_to_say > 0 {
            let mut r = Record {
                time: now + self.off,
                event: "messages-lost",
                count: self.loss_to_say as i64,
                commit: self.commit,
                ..Default::default()
            };
            self.emit(&mut r);
            self.loss_to_say = 0;
        }
        // Denied attempts whose time is up, in the order they came, then those counted again
        while let Some((at, _)) = self.denied_due.front() {
            if now <= *at {
                break;
            }
            let (_, k) = self.denied_due.pop_front().unwrap();
            if let Some(d) = self.denied.remove(&k) {
                d.append_json(&mut self.disk);
                self.disk.push(b'\n');
            }
        }
        for k in self.denied_changed.drain(..) {
            if let Some(d) = self.denied.get_mut(&k) {
                if d.changed {
                    d.changed = false;
                    d.append_json(&mut self.held);
                    self.held.push(b'\n');
                }
            }
        }
    }

    /// One pending, looked at by the tick: finished if it's ready, or else given the time its age
    /// next decides something.
    fn visit(&mut self, now: i64, id: u32) {
        let Some(p) = self.pendings.get_mut(&id) else {
            return;
        };
        p.touched = false;
        let p = &self.pendings[&id];
        let age = now - p.first;
        let have_rule = p.meta.is_some();
        let denied = p.meta.as_ref().is_some_and(|m| m.verdict != "accepted");
        if denied {
            if !p.have_tuple {
                if age > DENIED_HOLD {
                    self.c.denied_dropped += 1; // no tuple came
                    self.done(id);
                    return;
                }
                return self.schedule(now, id, DENIED_HOLD + 1);
            }
            self.add_denied(now, id);
            self.done(id);
        } else if p.seen && have_rule {
            // Held for the SYN-ACK's clamp, or at most 2 seconds; one that has ended has had
            // every message it will
            if p.orig.proto == 6
                && self.clampy
                && !p.syn_ack
                && age < HOLD_FOR_ACK
                && p.ended.is_none()
            {
                return self.schedule(now, id, HOLD_FOR_ACK);
            }
            let (orig, first, ended) = (p.orig, p.first, p.ended);
            let mut r = self.take_record(id);
            self.emit(&mut r);
            if let Some(e) = ended {
                // Its destroy event came before its message (A-791): the end record now, and
                // nothing to join, as it's gone
                self.emit_end(&r, &e);
                self.done(id);
                return;
            }
            if self.by_conn.len() >= BY_CONN_LIMIT {
                self.evict_joins();
            }
            self.hold_join(id, r);
            self.remember(orig, first);
            self.done(id);
        } else if p.seen && !have_rule {
            if age > HOLD_FOR_ACK {
                self.c.no_log += 1;
                self.done(id);
                return;
            }
            self.schedule(now, id, HOLD_FOR_ACK + 1);
        } else if !p.seen {
            if age > LOST_AFTER {
                if have_rule && p.have_tuple {
                    let (orig, first) = (p.orig, p.first);
                    if self
                        .recent
                        .get(&orig)
                        .is_some_and(|&at| first >= at - HOLD_FOR_ACK)
                    {
                        self.c.races += 1;
                    } else {
                        self.c.lost_events += 1;
                        let mut r = self.take_record(id);
                        self.emit(&mut r);
                        self.remember(orig, first);
                    }
                }
                self.done(id);
                return;
            }
            self.schedule(now, id, LOST_AFTER + 1);
        }
    }

    /// The pending is looked at again when it's `after` old, or the next tick if that's past.
    fn schedule(&mut self, now: i64, id: u32, after: i64) {
        let p = self.pendings.get_mut(&id).unwrap();
        let at = (p.first + after).max(now + 1);
        if p.due != at {
            p.due = at;
            self.due.push(Reverse((at, id)));
        }
    }

    /// Shutdown writes what's held.
    pub fn shutdown(&mut self) {
        self.held.clear(); // each is written now
        self.denied_due.clear();
        self.denied_changed.clear();
        for (_, d) in self.denied.drain() {
            d.append_json(&mut self.disk);
            self.disk.push(b'\n');
        }
    }

    fn remember(&mut self, t: Tuple, at: i64) {
        if self.recent.len() < BY_CONN_LIMIT {
            self.recent.insert(t, at);
        }
    }

    /// The oldest tenth of the records held for their end, and one more, let go and counted: those
    /// with a sequence up to the tenth's, as it was done by sorting every one's (RUST-2). Records go
    /// in by_conn in the order they're numbered, so by_conn_order has them oldest first; an entry
    /// whose record has gone, or is another's now, is passed over.
    fn evict_joins(&mut self) {
        let before = self.by_conn.len();
        let mut n = before / 10 + 1;
        while n > 0 {
            let Some((seq, id)) = self.by_conn_order.pop_front() else {
                break;
            };
            if self.by_conn.get(&id).is_some_and(|r| r.sequence == seq) {
                self.by_conn.remove(&id);
                n -= 1;
            }
        }
        self.c.lost_joins += (before - self.by_conn.len()) as u64;
    }

    /// A record held for its end, and its place in the order evict_joins lets them go. Entries passed
    /// over pile up when most records end before they're let go: past twice what's held, the order is
    /// made again from what's held.
    fn hold_join(&mut self, id: u32, r: Record) {
        self.by_conn_order.push_back((r.sequence, id));
        self.by_conn.insert(id, r);
        if self.by_conn_order.len() > 2 * self.by_conn.len() + 1024 {
            let mut o: Vec<(u64, u32)> = self
                .by_conn
                .iter()
                .map(|(&id, r)| (r.sequence, id))
                .collect();
            o.sort_unstable();
            self.by_conn_order.clear();
            self.by_conn_order.extend(o);
        }
    }

    fn add_denied(&mut self, now: i64, id: u32) {
        let k = DeniedKey::of(&self.pendings[&id]);
        if let Some(d) = self.denied.get_mut(&k) {
            d.count += 1;
            if !d.changed {
                d.changed = true;
                self.denied_changed.push(k);
            }
            return;
        }
        let mut r = self.take_record(id);
        r.event = "connection-denied";
        r.count = 1;
        if self.denied.len() >= self.denied_limit {
            // Not held: its line now, with the count it has, and counted (A-814). A retransmit
            // after it is another line, so nothing is lost, only summed less
            self.c.denied_not_held += 1;
            self.emit(&mut r);
            r.append_json(&mut self.disk);
            self.disk.push(b'\n');
            return;
        }
        r.flush_at = now + DENIED_KEEP;
        r.changed = true;
        self.emit(&mut r);
        self.denied_changed.push(k.clone());
        self.denied_due.push_back((r.flush_at, k.clone()));
        self.denied.insert(k, r);
    }

    /// What the log knows of each live connection: rule, NAT rules and interfaces (Joined).
    pub fn joins(&self) -> impl Iterator<Item = (u32, &Record)> {
        self.by_conn.iter().map(|(k, v)| (*k, v))
    }

    /// The 'j' frame's body: the live table, each connection's id and the names the core joins its
    /// own records with. Built whole, on the caller's thread (C-4).
    pub fn joins_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.by_conn.len() * 48);
        let mut n = 0u32;
        out.extend_from_slice(&[0; 4]);
        for (id, r) in self.joins() {
            n += 1;
            put_join_row(&mut out, id, r);
        }
        out[..4].copy_from_slice(&n.to_le_bytes());
        out
    }

    /// Starts the live table's frame in slices: the connections' ids as they are now (C-4).
    pub fn join_dump(&self) -> JoinDump {
        let mut out = Vec::with_capacity(4 + self.by_conn.len() * 48);
        out.extend_from_slice(&[0; 4]);
        JoinDump {
            ids: self.by_conn.keys().copied().collect(),
            pos: 0,
            n: 0,
            out,
        }
    }

    /// Adds up to `rows` more rows to the dump; true when it has them all. A connection that has gone
    /// since the dump began is left out, and one that came since is not in it: the table is as of a
    /// moment either way, and the join is never stopped for more than a slice.
    pub fn join_dump_step(&self, d: &mut JoinDump, rows: usize) -> bool {
        let end = (d.pos + rows).min(d.ids.len());
        for &id in &d.ids[d.pos..end] {
            if let Some(r) = self.by_conn.get(&id) {
                d.n += 1;
                put_join_row(&mut d.out, id, r);
            }
        }
        d.pos = end;
        end == d.ids.len()
    }

    /// The stats, by the names status shows. The core adds its own (write-failures, lost-log-lines).
    pub fn stats(&self) -> Vec<(&'static str, u64)> {
        let c = &self.c;
        vec![
            ("records", self.seq),
            ("held", self.pendings.len() as u64),
            ("lost-log-messages", c.lost_log),
            ("lost-events", c.lost_events),
            ("lost-joins", c.lost_joins),
            ("lost-starts", c.lost_start),
            ("unknown-prefixes", c.no_meta),
            ("events-with-no-message", c.no_log),
            ("destroy-events", c.destroys),
            ("listening", c.listening as u64),
            ("log-overruns", c.log_overruns),
            ("event-overruns", c.event_overruns),
            ("first-packet-races", c.races),
            ("late-messages", c.late),
            ("reused-ids", c.reused_ids),
            ("log-receive-buffer", c.log_buffer),
            ("event-receive-buffer", c.event_buffer),
            ("denied-not-held", c.denied_not_held),
            ("denied-dropped", c.denied_dropped),
        ]
    }
}

/// A live table being built a slice at a time (C-4).
pub struct JoinDump {
    ids: Vec<u32>,
    pos: usize,
    n: u32,
    out: Vec<u8>,
}

impl JoinDump {
    /// The 'j' frame's body, once every slice is in.
    pub fn finish(mut self) -> Vec<u8> {
        self.out[..4].copy_from_slice(&self.n.to_le_bytes());
        self.out
    }
}

/// Rows in a slice of the live table: about a third of a millisecond of the join's time.
pub const JOIN_SLICE: usize = 4096;

fn put_join_row(out: &mut Vec<u8>, id: u32, r: &Record) {
    out.extend_from_slice(&id.to_le_bytes());
    for s in [r.rule(), r.snat_name(), r.dnat_name(), &r.in_if, &r.out_if] {
        crate::wire::put_str(out, s.as_bytes());
    }
}

impl Record {
    pub fn rule(&self) -> &str {
        self.meta.as_ref().map_or("", |m| &m.name)
    }
    pub fn snat_name(&self) -> &str {
        self.snat.as_ref().map_or("", |m| &m.name)
    }
    pub fn dnat_name(&self) -> &str {
        self.dnat.as_ref().map_or("", |m| &m.name)
    }

    /// Record.AppendJSON: json.Marshal of the record, byte for byte.
    pub fn append_json(&self, b: &mut Vec<u8>) {
        let str_ = |b: &mut Vec<u8>, k: &[u8], v: &str| {
            if !v.is_empty() {
                b.extend_from_slice(k);
                append_str(b, v.as_bytes());
            }
        };
        let num = |b: &mut Vec<u8>, k: &[u8], v: u64| {
            if v != 0 {
                b.extend_from_slice(k);
                append_u64(b, v);
            }
        };
        let m = self.meta.as_deref();
        let mf = |f: fn(&Meta) -> &str| m.map_or("", f);
        b.extend_from_slice(b"{\"sequence\":");
        append_u64(b, self.sequence);
        b.extend_from_slice(b",\"time\":\"");
        append_rfc3339nano(b, self.time);
        b.extend_from_slice(b"\",\"event\":");
        append_str(b, self.event.as_bytes());
        str_(b, b",\"from-zone\":", mf(|m| &m.from));
        str_(b, b",\"to-zone\":", mf(|m| &m.to));
        str_(b, b",\"rule\":", mf(|m| &m.name));
        str_(b, b",\"rule-id\":", mf(|m| &m.row_id));
        str_(b, b",\"src-nat-rule\":", self.snat_name());
        str_(b, b",\"dst-nat-rule\":", self.dnat_name());
        b.extend_from_slice(b",\"nat\":");
        append_str(b, self.nat.as_bytes());
        if !self.mangle.is_empty() {
            b.extend_from_slice(b",\"mangle\":");
            append_strings(b, &self.mangle);
        }
        num(b, b",\"mss\":", self.mss as u64);
        num(b, b",\"mss-before\":", self.mss_before as u64);
        num(b, b",\"reply-mss\":", self.reply_mss as u64);
        num(b, b",\"reply-mss-before\":", self.reply_mss_was as u64);
        if self.clamped {
            b.extend_from_slice(b",\"mss-clamped\":true");
        }
        if let Some(d) = self.dscp_set {
            b.extend_from_slice(b",\"dscp-set\":");
            append_u64(b, d as u64);
        }
        if let Some(t) = self.ttl_set {
            b.extend_from_slice(b",\"ttl-set\":");
            append_u64(b, t as u64);
        }
        if !self.marks_set.is_empty() {
            b.extend_from_slice(b",\"marks-set\":");
            append_strings(b, &self.marks_set);
        }
        if self.count != 0 {
            b.extend_from_slice(b",\"count\":");
            append_i64(b, self.count);
        }
        if let Some(p) = self.protocol {
            str_(b, b",\"protocol\":", &proto_word(p));
        }
        str_(b, b",\"in-interface\":", &self.in_if);
        str_(b, b",\"out-interface\":", &self.out_if);
        str_(b, b",\"src\":", &self.src);
        str_(b, b",\"dst\":", &self.dst);
        str_(b, b",\"translated-src\":", &self.new_src);
        str_(b, b",\"translated-dst\":", &self.new_dst);
        fn g(x: &Option<Rc<GeoAns>>, f: fn(&GeoAns) -> &str) -> &str {
            x.as_deref().map_or("", f)
        }
        str_(b, b",\"src-country\":", g(&self.src_geo, |g| &g.country));
        str_(b, b",\"src-as\":", g(&self.src_geo, |g| &g.asn));
        str_(b, b",\"src-org\":", g(&self.src_geo, |g| &g.org));
        str_(b, b",\"dst-country\":", g(&self.dst_geo, |g| &g.country));
        str_(b, b",\"dst-as\":", g(&self.dst_geo, |g| &g.asn));
        str_(b, b",\"dst-org\":", g(&self.dst_geo, |g| &g.org));
        str_(b, b",\"verdict\":", mf(|m| &m.verdict));
        if let Some(id) = self.conn_id {
            b.extend_from_slice(b",\"connection-id\":\"");
            append_u64(b, id as u64);
            b.push(b'"');
        }
        if self.commit != 0 {
            b.extend_from_slice(b",\"commit\":");
            append_i64(b, self.commit);
        }
        if let Some(e) = self.ended {
            b.extend_from_slice(b",\"ended\":\"");
            append_rfc3339nano(b, e);
            b.push(b'"');
        }
        if self.duration != 0 {
            b.extend_from_slice(b",\"duration\":");
            append_i64(b, self.duration);
        }
        num(b, b",\"orig-bytes\":", self.orig_bytes);
        num(b, b",\"orig-packets\":", self.orig_packets);
        num(b, b",\"reply-bytes\":", self.reply_bytes);
        num(b, b",\"reply-packets\":", self.reply_packets);
        b.push(b'}');
    }

    /// Record.EachField: the fields as its JSON has them, with none of JSON's quoting.
    /// Numbers and lists are written in one space the thread keeps, in turn, not a string each
    /// (RUST-2).
    fn each_field(&self, add: &mut dyn FnMut(&str, &str)) {
        let mut tmp = FIELD.with(|b| b.take());
        self.each_field_in(&mut tmp, add);
        FIELD.with(|b| b.set(tmp));
    }

    fn each_field_in(&self, tmp: &mut Vec<u8>, add: &mut dyn FnMut(&str, &str)) {
        fn w(t: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> &str {
            t.clear();
            f(t);
            std::str::from_utf8(t).unwrap()
        }
        let s = |k: &str, v: &str, add: &mut dyn FnMut(&str, &str)| {
            if !v.is_empty() {
                add(k, v)
            }
        };
        let m = self.meta.as_deref();
        let mf = |f: fn(&Meta) -> &str| m.map_or("", f);
        add("sequence", w(tmp, |t| append_u64(t, self.sequence)));
        tmp.clear();
        append_rfc3339nano(tmp, self.time);
        add("time", std::str::from_utf8(tmp).unwrap());
        add("event", self.event);
        s("from-zone", mf(|m| &m.from), add);
        s("to-zone", mf(|m| &m.to), add);
        s("rule", mf(|m| &m.name), add);
        s("rule-id", mf(|m| &m.row_id), add);
        s("src-nat-rule", self.snat_name(), add);
        s("dst-nat-rule", self.dnat_name(), add);
        add("nat", self.nat);
        let list = |k: &str, v: &[String], t: &mut Vec<u8>, add: &mut dyn FnMut(&str, &str)| {
            if !v.is_empty() {
                add(k, w(t, |t| append_strings(t, v)));
            }
        };
        list("mangle", &self.mangle, tmp, add);
        for (k, v) in [
            ("mss", self.mss),
            ("mss-before", self.mss_before),
            ("reply-mss", self.reply_mss),
            ("reply-mss-before", self.reply_mss_was),
        ] {
            if v != 0 {
                add(k, w(tmp, |t| append_u64(t, v as u64)));
            }
        }
        if self.clamped {
            add("mss-clamped", "true");
        }
        if let Some(d) = self.dscp_set {
            add("dscp-set", w(tmp, |t| append_u64(t, d as u64)));
        }
        if let Some(t) = self.ttl_set {
            add("ttl-set", w(tmp, |b| append_u64(b, t as u64)));
        }
        list("marks-set", &self.marks_set, tmp, add);
        if self.count != 0 {
            add("count", w(tmp, |t| append_i64(t, self.count)));
        }
        if let Some(p) = self.protocol {
            s("protocol", &proto_word(p), add);
        }
        s("in-interface", &self.in_if, add);
        s("out-interface", &self.out_if, add);
        s("src", &self.src, add);
        s("dst", &self.dst, add);
        s("translated-src", &self.new_src, add);
        s("translated-dst", &self.new_dst, add);
        fn g(x: &Option<Rc<GeoAns>>, f: fn(&GeoAns) -> &str) -> &str {
            x.as_deref().map_or("", f)
        }
        s("src-country", g(&self.src_geo, |g| &g.country), add);
        s("src-as", g(&self.src_geo, |g| &g.asn), add);
        s("src-org", g(&self.src_geo, |g| &g.org), add);
        s("dst-country", g(&self.dst_geo, |g| &g.country), add);
        s("dst-as", g(&self.dst_geo, |g| &g.asn), add);
        s("dst-org", g(&self.dst_geo, |g| &g.org), add);
        s("verdict", mf(|m| &m.verdict), add);
        if let Some(id) = self.conn_id {
            add("connection-id", w(tmp, |t| append_u64(t, id as u64)));
        }
        if self.commit != 0 {
            add("commit", w(tmp, |t| append_i64(t, self.commit)));
        }
        if let Some(e) = self.ended {
            tmp.clear();
            append_rfc3339nano(tmp, e);
            add("ended", std::str::from_utf8(tmp).unwrap());
        }
        if self.duration != 0 {
            add("duration", w(tmp, |t| append_i64(t, self.duration)));
        }
        for (k, v) in [
            ("orig-bytes", self.orig_bytes),
            ("orig-packets", self.orig_packets),
            ("reply-bytes", self.reply_bytes),
            ("reply-packets", self.reply_packets),
        ] {
            if v != 0 {
                add(k, w(tmp, |t| append_u64(t, v)));
            }
        }
    }

    /// logging.ConnectionEntry, as the submit to logd writes it (json.Marshal of logd.Entry).
    pub fn append_entry(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(b"{\"id\":0,\"time\":\"");
        append_rfc3339nano(b, self.time);
        b.extend_from_slice(b"\",\"source\":\"\",\"topic\":\"connection\",\"severity\":\"info\",\"facility\":3,\"program\":\"flintwalld\"");
        let rule = self.rule();
        if !rule.is_empty() {
            b.extend_from_slice(b",\"object\":");
            append_str(b, rule.as_bytes());
        }
        b.extend_from_slice(b",\"event\":");
        append_str(b, self.event.as_bytes());
        b.extend_from_slice(b",\"message\":\"connection\",\"fields\":{");
        let mut first = true;
        self.each_field(&mut |k, v| {
            let k = match k {
                "time" => return,
                "sequence" => "record",
                k => k,
            };
            if !first {
                b.push(b',');
            }
            first = false;
            append_str(b, k.as_bytes());
            b.push(b':');
            append_str(b, v.as_bytes());
        });
        b.extend_from_slice(b"}}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl::tests::{ct_tuple, nla, nlmsg};

    const T0: i64 = 1_794_398_400_000_000_000;

    fn log() -> ConnLog {
        let mut c = ConnLog::new();
        let mut m = HashMap::new();
        m.insert(
            b"rX".to_vec(),
            Meta {
                kind: "rule".into(),
                name: "r".into(),
                from: "A".into(),
                to: "B".into(),
                verdict: "accepted".into(),
                ..Default::default()
            },
        );
        c.set_meta(m);
        c
    }

    fn tuples(v6: bool, sp: u16) -> (Tuple, Tuple) {
        let (s, d) = if v6 {
            (
                Addr::V6([0x20, 1, 0xd, 0xb8, 0, 0xa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
                Addr::V6([0x20, 1, 0xd, 0xb8, 0, 0xb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            )
        } else {
            (Addr::V4([192, 0, 2, 2]), Addr::V4([198, 51, 100, 2]))
        };
        (
            Tuple {
                src: s,
                dst: d,
                proto: 17,
                sp,
                dp: 9,
            },
            Tuple {
                src: d,
                dst: s,
                proto: 17,
                sp: 9,
                dp: sp,
            },
        )
    }

    fn log_dgram(prefix: &[u8], id: u32, o: &Tuple, r: &Tuple, seq: u32) -> Vec<u8> {
        let mut ct = nla(1 | 0x8000, &ct_tuple(o));
        ct.extend(nla(2 | 0x8000, &ct_tuple(r)));
        ct.extend(nla(12, &id.to_be_bytes()));
        let mut lm = vec![2u8, 0, 0xff, 0xfe];
        lm.extend(nla(10, prefix));
        lm.extend(nla(12, &seq.to_be_bytes()));
        lm.extend(nla(18 | 0x8000, &ct));
        nlmsg(4 << 8, 0, &lm)
    }

    fn ev_dgram(destroy: bool, id: u32, o: &Tuple, r: &Tuple) -> Vec<u8> {
        let mut b = vec![2u8, 0, 0, 0];
        b.extend(nla(1 | 0x8000, &ct_tuple(o)));
        b.extend(nla(2 | 0x8000, &ct_tuple(r)));
        b.extend(nla(12, &id.to_be_bytes()));
        if destroy {
            nlmsg(1 << 8 | 2, 0, &b)
        } else {
            nlmsg(1 << 8, 0x400, &b)
        }
    }

    fn lines(c: &ConnLog) -> Vec<String> {
        String::from_utf8(c.disk.clone())
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    fn names(i: u32) -> Rc<str> {
        if i == 0 {
            "".into()
        } else {
            format!("if{i}").into()
        }
    }

    // TestAFloodWritesEachConnectionOnce's rule, both families: a late message for a connection whose
    // record is made is counted, not started again. The control is a new id, which is recorded.
    #[test]
    fn a_late_message_is_counted_not_written() {
        for v6 in [false, true] {
            let mut c = log();
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            c.log_datagram(T0, &log_dgram(b"rX", 5, &o, &r, 0), &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 5, &o, &r));
            c.tick(T0 + 100_000_000);
            assert_eq!(lines(&c).len(), 1);
            c.log_datagram(
                T0 + SEC,
                &log_dgram(b"rX", 5, &o, &r, 1),
                &mut seq,
                &mut names,
            );
            c.tick(T0 + 10 * SEC);
            assert_eq!(
                lines(&c).len(),
                1,
                "a late message started a connection again"
            );
            assert_eq!(c.c.late, 1);
            let (o2, r2) = tuples(v6, 40001);
            c.log_datagram(
                T0 + 11 * SEC,
                &log_dgram(b"rX", 6, &o2, &r2, 2),
                &mut seq,
                &mut names,
            );
            c.event_datagram(T0 + 11 * SEC, &ev_dgram(false, 6, &o2, &r2));
            c.tick(T0 + 12 * SEC);
            assert_eq!(
                lines(&c).len(),
                2,
                "the control: a new connection is recorded"
            );
        }
    }

    // TestAReusedIDIsANewConnection: an id given again with another tuple is a new connection
    #[test]
    fn a_reused_id_is_a_new_connection() {
        for v6 in [false, true] {
            let mut c = log();
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            c.log_datagram(T0, &log_dgram(b"rX", 5, &o, &r, 0), &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 5, &o, &r));
            c.tick(T0 + 100_000_000);
            let (o2, r2) = tuples(v6, 40002);
            c.log_datagram(
                T0 + SEC,
                &log_dgram(b"rX", 5, &o2, &r2, 1),
                &mut seq,
                &mut names,
            );
            // The old one's destroy, read late, leaves the new one alone
            c.event_datagram(T0 + SEC, &ev_dgram(true, 5, &o, &r));
            c.event_datagram(T0 + SEC, &ev_dgram(false, 5, &o2, &r2));
            c.tick(T0 + SEC + 100_000_000);
            let l = lines(&c);
            assert_eq!(l.len(), 2, "{l:?}");
            assert!(l[1].contains(":40002"), "{}", l[1]);
            assert_eq!((c.c.reused_ids, c.c.late), (1, 0));
        }
    }

    // A-756: a gap is said once, with its count; the control is a tick with no gap
    #[test]
    fn a_lost_message_gap_is_said_once() {
        let mut c = log();
        c.tick(T0);
        assert!(lines(&c).is_empty());
        let mut seq = SeqGap::fresh();
        let (o, r) = tuples(false, 40000);
        for (i, s) in [0u32, 1, 2, 7, 8].iter().enumerate() {
            c.log_datagram(
                T0,
                &log_dgram(b"zz", 100 + i as u32, &o, &r, *s),
                &mut seq,
                &mut names,
            );
        }
        c.tick(T0);
        c.tick(T0 + SEC);
        let l = lines(&c);
        assert_eq!(l.len(), 1);
        assert!(
            l[0].contains("\"event\":\"messages-lost\"") && l[0].contains("\"count\":4"),
            "{}",
            l[0]
        );
        assert_eq!(c.c.lost_log, 4);
        assert_eq!(c.c.no_meta, 5);
    }

    #[test]
    fn ports_and_tuples_are_written_as_go_writes_them() {
        assert_eq!(port_of("192.0.2.1:80"), "80");
        assert_eq!(port_of("[2001:db8::1]:443"), "443");
        assert_eq!(port_of("2001:db8::1"), "");
        assert_eq!(port_of("192.0.2.1"), "");
        assert_eq!(
            host_port(
                Addr::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                443,
                6
            ),
            "[2001:db8::1]:443"
        );
        assert_eq!(host_port(Addr::V4([192, 0, 2, 1]), 0, 1), "192.0.2.1");
        assert_eq!(host_port(Addr::None, 5, 6), "invalid IP:5");
        // RUST-2: held in place, the longest there is: eight groups of four digits in brackets with a
        // five-digit port, 47 bytes (as long as any address's, the documentation range's 46)
        assert_eq!(
            host_port(
                Addr::V6([
                    0x20, 1, 0xd, 0xb8, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55,
                    0x66, 0x66
                ]),
                65535,
                6
            ),
            "[2001:db8:1111:2222:3333:4444:5555:6666]:65535"
        );
        let longest = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
        assert_eq!(longest.len(), HostPort::MAX);
        assert_eq!(HostPort::of(longest.as_bytes()), longest);
    }

    // A-759 in the helper. Networks of the documentation ranges, both families, as Go's geoDB.
    fn geo_dbs(cc: &str, asn: u64, org: &str) -> (Arc<Db>, Arc<Db>) {
        use crate::mmdb::tests::{mmap, mstr, muint, Writer};
        let mut c = Writer::new("GeoLite2-Country");
        let mut a = Writer::new("GeoLite2-ASN");
        for (addr, bits) in [
            (Addr::V4([198, 51, 100, 0]), 24),
            (Addr::V4([203, 0, 113, 0]), 24),
            (
                Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                48,
            ),
        ] {
            c.add(
                addr,
                bits,
                &mmap(&[("country", mmap(&[("iso_code", mstr(cc))]))]),
            );
            a.add(
                addr,
                bits,
                &mmap(&[
                    ("autonomous_system_number", muint(6, asn)),
                    ("autonomous_system_organization", mstr(org)),
                ]),
            );
        }
        (
            Arc::new(Db::open(c.bytes()).unwrap()),
            Arc::new(Db::open(a.bytes()).unwrap()),
        )
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Addr {
        Addr::V4([a, b, c, d])
    }

    const GEO_ADDRS: [Addr; 7] = [
        Addr::V4([198, 51, 100, 7]),
        Addr::V4([203, 0, 113, 9]),
        Addr::V4([192, 0, 2, 5]),
        Addr::V6([0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]),
        Addr::V6([0x20, 1, 0xd, 0xb8, 0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
        Addr::V6([0x20, 1, 0xd, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        Addr::V4([198, 51, 100, 200]),
    ];

    fn words(g: Option<Rc<GeoAns>>) -> (String, String, String) {
        g.map_or_else(Default::default, |g| {
            (g.country.clone(), g.asn.clone(), g.org.clone())
        })
    }

    // The cache's answer is the database's: every address, both families, rounds through a cache too
    // small for them all (so entries go and are asked again), against no cache. The control: the
    // cache answered at all, and held no more than its size.
    #[test]
    fn the_geo_cache_answers_as_the_database() {
        let (c, a) = geo_dbs("GB", 64500, "Example Networks A");
        let mut cached = Geo::sized(Some(c.clone()), Some(a.clone()), String::new(), 3);
        let mut fresh = Geo::sized(Some(c), Some(a), String::new(), 1);
        for round in 0..3 {
            for i in 0..GEO_ADDRS.len() {
                let x = GEO_ADDRS[(i * 5 + round) % GEO_ADDRS.len()];
                for _ in 0..2 {
                    assert_eq!(words(cached.lookup(x)), words(fresh.lookup(x)), "{x:?}");
                }
            }
        }
        assert!(
            cached.hits > 0 && cached.cached() <= 3 && cached.misses >= GEO_ADDRS.len() as u64,
            "{} hits, {} misses, {} held",
            cached.hits,
            cached.misses,
            cached.cached()
        );
        assert_eq!(
            words(fresh.lookup(v4(198, 51, 100, 7))),
            ("GB".into(), "AS64500".into(), "Example Networks A".into())
        );
    }

    // Least recently used goes first: an address asked again stays when a new one needs its room.
    // The control: not asked again, it's the one that goes.
    #[test]
    fn the_geo_cache_keeps_what_was_used_last() {
        for touch in [true, false] {
            let mut l = Lru::new(3);
            let v: Rc<GeoAns> = Rc::default();
            for i in 1..=3 {
                l.put(v4(203, 0, 113, i), v.clone());
            }
            if touch {
                assert!(l.get(&v4(203, 0, 113, 1)).is_some());
            }
            l.put(v4(203, 0, 113, 4), v.clone());
            assert_eq!(l.map.len(), 3);
            assert_eq!(
                l.get(&v4(203, 0, 113, 1)).is_some(),
                touch,
                "touched {touch}"
            );
            assert_eq!(
                l.get(&v4(203, 0, 113, 2)).is_some(),
                !touch,
                "touched {touch}"
            );
            assert!(l.get(&v4(203, 0, 113, 4)).is_some());
        }
    }

    // A new release replaces the Geo, so an address asked before the swap has the new files' answer
    // after it, never the old cache's. The control: the old Geo, asked again, still says the old
    // answer from its cache, so the two releases really differ and the cache really held it.
    #[test]
    fn a_database_swap_empties_the_geo_cache() {
        let (c, a) = geo_dbs("GB", 64500, "Example Networks A");
        let mut cl = ConnLog::new();
        cl.geo = Some(Geo::shared(Some(c), Some(a), String::new()));
        let x = v4(198, 51, 100, 7);
        assert_eq!(words(cl.geo.as_mut().unwrap().lookup(x)).0, "GB");
        assert_eq!(words(cl.geo.as_mut().unwrap().lookup(x)).0, "GB");
        assert_eq!(cl.geo.as_ref().unwrap().hits, 1);
        let (c2, a2) = geo_dbs("FR", 64501, "Example Networks B");
        let old = cl
            .geo
            .replace(Geo::shared(Some(c2), Some(a2), String::new()));
        assert_eq!(
            words(cl.geo.as_mut().unwrap().lookup(x)),
            ("FR".into(), "AS64501".into(), "Example Networks B".into())
        );
        let mut old = old.unwrap();
        assert_eq!(words(old.lookup(x)).0, "GB");
        assert_eq!(old.hits, 2);
    }

    // Private, loopback, link-local and unique-local addresses aren't looked up (A-451), even where
    // the database has them; the control is a public one in the same database.
    #[test]
    fn private_addresses_are_not_looked_up() {
        use crate::mmdb::tests::{mmap, mstr, Writer};
        let mut c = Writer::new("GeoLite2-Country");
        let ll = Addr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let ula = Addr::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for (addr, bits) in [
            (v4(10, 0, 0, 0), 8),
            (v4(192, 168, 0, 0), 16),
            (v4(127, 0, 0, 0), 8),
            (v4(169, 254, 0, 0), 16),
            (v4(203, 0, 113, 0), 24),
            (ll, 10),
            (ula, 8),
        ] {
            c.add(
                addr,
                bits,
                &mmap(&[("country", mmap(&[("iso_code", mstr("GB"))]))]),
            );
        }
        let mut g = Geo::new(Some(Db::open(c.bytes()).unwrap()), None, String::new());
        let ll1 = Addr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let ula1 = Addr::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        for x in [
            v4(10, 1, 2, 3),
            v4(192, 168, 1, 1),
            v4(127, 0, 0, 1),
            v4(169, 254, 1, 1),
            ll1,
            ula1,
        ] {
            assert!(g.lookup(x).is_none(), "{x:?} was looked up");
        }
        assert_eq!(words(g.lookup(v4(203, 0, 113, 1))).0, "GB");
        assert_eq!(g.misses, 1, "a private address reached the database");
    }

    // BenchmarkGeo's Rust side: the same addresses, one thread and many, with the cache and with
    // none (every lookup walks both trees; a network's answer is still made once).
    //   cargo test --release -- --ignored bench_geo --nocapture
    #[test]
    #[ignore]
    fn bench_geo() {
        let (c, a) = geo_dbs("GB", 64500, "Example Networks A");
        let threads = std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .max(2);
        for (name, size) in [("no-cache", 1), ("cache", GEO_CACHE)] {
            let n = 20_000_000u64;
            let mut g = Geo::sized(Some(c.clone()), Some(a.clone()), String::new(), size);
            let t = std::time::Instant::now();
            for i in 0..n {
                std::hint::black_box(g.lookup(GEO_ADDRS[(i % 7) as usize]));
            }
            let serial = t.elapsed().as_nanos() as f64 / n as f64;
            let t = std::time::Instant::now();
            std::thread::scope(|s| {
                for _ in 0..threads {
                    let (c, a) = (c.clone(), a.clone());
                    s.spawn(move || {
                        let mut g = Geo::sized(Some(c), Some(a), String::new(), size);
                        for i in 0..n / threads as u64 {
                            std::hint::black_box(g.lookup(GEO_ADDRS[(i % 7) as usize]));
                        }
                    });
                }
            });
            let par = t.elapsed().as_nanos() as f64 / n as f64;
            eprintln!("geo {name}: serial {serial:.1} ns a lookup; {threads} threads {par:.1} ns a lookup (wall time / lookups)");
        }
    }

    // From the Go engine's tests, kept for the one engine (A-802).

    fn log_with(extra: Vec<(&[u8], Meta)>) -> ConnLog {
        let mut c = ConnLog::new();
        let mut m = HashMap::new();
        m.insert(
            b"rX".to_vec(),
            Meta {
                kind: "rule".into(),
                name: "r".into(),
                from: "A".into(),
                to: "B".into(),
                verdict: "accepted".into(),
                ..Default::default()
            },
        );
        for (k, v) in extra {
            m.insert(k.to_vec(), v);
        }
        c.set_meta(m);
        c
    }

    // D-72: each retransmitted SYN of a denied attempt has its own id, and the attempt is one record
    // with a count, on both families. The control is another source port: another attempt, another record.
    #[test]
    fn a_denied_attempt_is_one_record_with_a_count() {
        for v6 in [false, true] {
            let mut c = log_with(vec![(
                b"Dp",
                Meta {
                    kind: "default".into(),
                    name: "default-drop".into(),
                    from: "A".into(),
                    to: "B".into(),
                    verdict: "dropped".into(),
                    ..Default::default()
                },
            )]);
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            for id in 1..=3u32 {
                c.log_datagram(
                    T0 + id as i64 * SEC,
                    &log_dgram(b"Dp", id, &o, &r, id - 1),
                    &mut seq,
                    &mut names,
                );
                c.tick(T0 + id as i64 * SEC + 100_000_000);
            }
            let (o2, r2) = tuples(v6, 40001);
            c.log_datagram(
                T0 + 4 * SEC,
                &log_dgram(b"Dp", 4, &o2, &r2, 3),
                &mut seq,
                &mut names,
            );
            c.tick(T0 + 4 * SEC + 100_000_000);
            c.tick(T0 + 30 * SEC);
            let l = lines(&c);
            assert_eq!(l.len(), 2, "{l:?}");
            assert!(
                l.iter()
                    .all(|x| x.contains("\"event\":\"connection-denied\"")),
                "{l:?}"
            );
            assert_eq!(
                l.iter()
                    .filter(|x| x.contains(":40000\"") && x.contains("\"count\":3,"))
                    .count(),
                1,
                "three SYNs of one attempt: {l:?}"
            );
            assert_eq!(
                l.iter()
                    .filter(|x| x.contains(":40001\"") && x.contains("\"count\":1,"))
                    .count(),
                1,
                "the control: {l:?}"
            );
        }
    }

    fn denied_log() -> ConnLog {
        log_with(vec![(
            b"Dp",
            Meta {
                kind: "default".into(),
                name: "default-drop".into(),
                from: "A".into(),
                to: "B".into(),
                verdict: "dropped".into(),
                ..Default::default()
            },
        )])
    }

    fn stat(c: &ConnLog, name: &str) -> u64 {
        c.stats().iter().find(|s| s.0 == name).unwrap().1
    }

    // C-2: a denied message whose connection has no tuple, and one whose connection ended before the
    // tick wrote it, are counted in denied-dropped, not dropped silent. The control: the same message
    // with its tuple makes a record and counts nothing. Both families for the control and the ended one.
    #[test]
    fn a_denied_message_that_makes_no_record_is_counted() {
        let mut c = denied_log();
        let mut seq = SeqGap::fresh();
        let mut lm = vec![2u8, 0, 0xff, 0xfe];
        lm.extend(nla(10, b"Dp"));
        lm.extend(nla(12, &0u32.to_be_bytes()));
        lm.extend(nla(18 | 0x8000, &nla(12, &7u32.to_be_bytes())));
        let d = nlmsg(4 << 8, 0, &lm);
        c.log_datagram(T0, &d, &mut seq, &mut names);
        c.tick(T0 + SEC);
        assert_eq!(stat(&c, "denied-dropped"), 0, "not yet: it is still held");
        c.tick(T0 + 4 * SEC);
        assert_eq!(stat(&c, "denied-dropped"), 1);
        assert!(lines(&c).is_empty());
        for v6 in [false, true] {
            let mut c = denied_log();
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            c.log_datagram(T0, &log_dgram(b"Dp", 1, &o, &r, 0), &mut seq, &mut names);
            c.tick(T0 + SEC);
            c.tick(T0 + 4 * SEC);
            assert_eq!(stat(&c, "denied-dropped"), 0, "control, v6={v6}");
            c.tick(T0 + 30 * SEC);
            assert_eq!(lines(&c).len(), 1, "control, v6={v6}");
            let mut c = denied_log();
            let mut seq = SeqGap::fresh();
            c.log_datagram(T0, &log_dgram(b"Dp", 2, &o, &r, 0), &mut seq, &mut names);
            c.event_datagram(T0 + 1, &ev_dgram(true, 2, &o, &r));
            c.tick(T0 + SEC);
            assert_eq!(stat(&c, "denied-dropped"), 1, "ended, v6={v6}");
        }
    }

    // C-3: ages run on a clock that never steps, and a record's time is the wall clock's. The wall clock
    // stepping back an hour between two attempts changes the second record's time and nothing about
    // when the first is flushed (it was held on the age clock: flushed 12 s after its first attempt, not
    // an hour and 12 s). A message with no tuple is still dropped, and counted, 2.5 s after it came.
    // The control: the same sequence with no step.
    #[test]
    fn a_wall_clock_step_back_changes_no_age() {
        for step in [0, -3600 * SEC, 3600 * SEC] {
            for v6 in [false, true] {
                let mut c = denied_log();
                let mut seq = SeqGap::fresh();
                let m = 7 * SEC;
                let ts = |t: i64| {
                    let mut b = Vec::new();
                    append_rfc3339nano(&mut b, t);
                    String::from_utf8(b).unwrap()
                };
                let (o, r) = tuples(v6, 40000);
                c.set_wall(T0, m);
                c.log_datagram(m, &log_dgram(b"Dp", 1, &o, &r, 0), &mut seq, &mut names);
                // a message with no tuple, at the same time
                let mut lm = vec![2u8, 0, 0xff, 0xfe];
                lm.extend(nla(10, b"Dp"));
                lm.extend(nla(12, &1u32.to_be_bytes()));
                lm.extend(nla(18 | 0x8000, &nla(12, &9u32.to_be_bytes())));
                c.log_datagram(m, &nlmsg(4 << 8, 0, &lm), &mut seq, &mut names);
                c.tick(m + SEC / 10);
                // the wall clock steps; the age clock runs on
                c.set_wall(T0 + step + SEC, m + SEC);
                let (o2, r2) = tuples(v6, 40001);
                c.log_datagram(m + SEC, &log_dgram(b"Dp", 2, &o2, &r2, 2), &mut seq, &mut names);
                c.tick(m + 4 * SEC);
                assert_eq!(stat(&c, "denied-dropped"), 1, "step {step}: dropped 2.5 s after it came");
                c.tick(m + 13 * SEC);
                let l = lines(&c);
                assert_eq!(l.len(), 1, "step {step}: the first attempt flushed 12 s after it came: {l:?}");
                assert!(l[0].contains(&format!("\"time\":\"{}\"", ts(T0))), "step {step}: {l:?}");
                c.tick(m + 17 * SEC);
                let l = lines(&c);
                assert_eq!(l.len(), 2, "step {step}: {l:?}");
                assert!(l[1].contains(&format!("\"time\":\"{}\"", ts(T0 + step + SEC))), "step {step}: {l:?}");
            }
        }
    }

    // A duration is never negative. Control: a connection that lasted ten seconds says ten.
    #[test]
    fn a_duration_is_never_negative() {
        assert_eq!(duration_secs(110 * SEC, 100 * SEC), 10, "control");
        assert_eq!(duration_secs(100 * SEC - 3600 * SEC, 100 * SEC), 0, "the clock stepped back an hour");
    }

    // C-3: a connection's end record is stamped with the wall clock whatever the age clock reads: the
    // wall clock an hour ahead of the age clock, the "ended" time is the wall clock's. The control: both
    // clocks the same (offset 0) say the same.
    #[test]
    fn an_end_record_is_stamped_and_timed_on_the_wall_clock() {
        for off in [0, 3600 * SEC] {
            let mut c = log_with(vec![(
                b"rX",
                Meta {
                    kind: "rule".into(),
                    name: "r".into(),
                    from: "A".into(),
                    to: "B".into(),
                    verdict: "accepted".into(),
                    both: true,
                    ..Default::default()
                },
            )]);
            let mut seq = SeqGap::fresh();
            let m = 7 * SEC;
            let (o, r) = tuples(false, 40000);
            c.set_wall(m + off, m);
            c.log_datagram(m, &log_dgram(b"rX", 1, &o, &r, 0), &mut seq, &mut names);
            c.event_datagram(m, &ev_dgram(false, 1, &o, &r));
            c.tick(m + 100_000_000);
            c.set_wall(m + 3 * SEC + off, m + 3 * SEC);
            c.event_datagram(m + 3 * SEC, &ev_dgram(true, 1, &o, &r));
            let l = lines(&c);
            let end = l.iter().find(|x| x.contains("connection-end")).unwrap_or_else(|| panic!("{l:?}"));
            let mut b = Vec::new();
            append_rfc3339nano(&mut b, m + 3 * SEC + off);
            let want = format!("\"ended\":\"{}\"", String::from_utf8(b).unwrap());
            assert!(end.contains(&want), "off {off}: {end} wants {want}");
        }
    }

    // A-803: a denied attempt is in the core's history from its first SYN, by the 'H' lines, though
    // its line for the disk waits for its count; each retransmit sends it again with the new count,
    // under the same number, and a tick with nothing new sends nothing. Both families. The control: no
    // line reaches the disk until the attempt's time is up, so the history had only 'H' to go on.
    #[test]
    fn a_denied_attempt_is_held_for_the_history_at_once() {
        for v6 in [false, true] {
            let mut c = log_with(vec![(
                b"Dp",
                Meta {
                    kind: "default".into(),
                    name: "default-drop".into(),
                    from: "A".into(),
                    to: "B".into(),
                    verdict: "dropped".into(),
                    ..Default::default()
                },
            )]);
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            let held = |c: &mut ConnLog| -> Vec<String> {
                let h = String::from_utf8(std::mem::take(&mut c.held)).unwrap();
                h.lines().map(String::from).collect()
            };
            c.log_datagram(T0, &log_dgram(b"Dp", 1, &o, &r, 0), &mut seq, &mut names);
            c.tick(T0 + 100_000_000);
            let h = held(&mut c);
            assert_eq!(h.len(), 1, "{h:?}");
            assert!(
                h[0].starts_with("{\"sequence\":1,")
                    && h[0].contains("\"event\":\"connection-denied\"")
                    && h[0].contains("\"count\":1,"),
                "{}",
                h[0]
            );
            assert!(
                h[0].contains(if v6 {
                    "\"src\":\"[2001:db8:a::2]:40000\""
                } else {
                    "\"src\":\"192.0.2.2:40000\""
                }),
                "{}",
                h[0]
            );
            assert!(
                lines(&c).is_empty(),
                "the control: the disk's line came at once: {:?}",
                lines(&c)
            );
            c.tick(T0 + 200_000_000);
            assert!(
                held(&mut c).is_empty(),
                "a tick with no new attempt sent it again"
            );
            c.log_datagram(
                T0 + SEC,
                &log_dgram(b"Dp", 2, &o, &r, 1),
                &mut seq,
                &mut names,
            );
            c.tick(T0 + SEC + 100_000_000);
            let h = held(&mut c);
            assert_eq!(h.len(), 1, "{h:?}");
            assert!(
                h[0].starts_with("{\"sequence\":1,") && h[0].contains("\"count\":2,"),
                "the retransmit: {}",
                h[0]
            );
            assert!(lines(&c).is_empty());
            c.tick(T0 + 30 * SEC);
            let l = lines(&c);
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(
                l[0].starts_with("{\"sequence\":1,") && l[0].contains("\"count\":2,"),
                "{}",
                l[0]
            );
            assert!(held(&mut c).is_empty(), "a written attempt is still held");
        }
    }

    // A-110: ports-changed counts what a source NAT rule gave another port, by the event's tuple,
    // whichever of the rule's message and the event comes first, and once each, on both families. The
    // message's own tuple is from before NAT, so it never counts; a connection whose port was kept is
    // the control.
    #[test]
    fn ports_changed_counts_each_clash_once() {
        for v6 in [false, true] {
            let mut c = log_with(vec![(
                b"sN",
                Meta {
                    kind: "snat".into(),
                    row_id: "N".into(),
                    name: "n".into(),
                    ..Default::default()
                },
            )]);
            let mut seq = SeqGap::fresh();
            let mut n = 0u32;
            let mut msg = |c: &mut ConnLog,
                           prefix: &[u8],
                           id: u32,
                           o: &Tuple,
                           r: &Tuple,
                           seq: &mut SeqGap| {
                c.log_datagram(T0, &log_dgram(prefix, id, o, r, n), seq, &mut names);
                n += 1;
            };
            let (o, before) = tuples(v6, 40001);
            let pool = if v6 {
                Addr::V6([0x20, 1, 0xd, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            } else {
                Addr::V4([203, 0, 113, 1])
            };
            let kept = Tuple {
                dst: pool,
                ..before
            };
            let moved = Tuple { dp: 51234, ..kept };
            // The message first, with the tuple from before NAT, then the event
            msg(&mut c, b"rX", 1, &o, &before, &mut seq);
            msg(&mut c, b"sN", 1, &o, &before, &mut seq);
            c.event_datagram(T0, &ev_dgram(false, 1, &o, &kept));
            msg(&mut c, b"rX", 2, &o, &before, &mut seq);
            msg(&mut c, b"sN", 2, &o, &before, &mut seq);
            c.event_datagram(T0, &ev_dgram(false, 2, &o, &moved));
            assert_eq!(
                c.ports_changed.get("N").copied(),
                Some(1),
                "one kept and one moved"
            );
            // The event first, and the record made before the NAT rule's message is read, twice
            msg(&mut c, b"rX", 3, &o, &before, &mut seq);
            c.event_datagram(T0, &ev_dgram(false, 3, &o, &moved));
            c.tick(T0 + 100_000_000);
            msg(&mut c, b"sN", 3, &o, &before, &mut seq);
            msg(&mut c, b"sN", 3, &o, &before, &mut seq);
            c.tick(T0 + 200_000_000);
            assert_eq!(
                c.ports_changed.get("N").copied(),
                Some(2),
                "a message after its record, twice"
            );
        }
    }

    // A full table of live connections loses its oldest tenth, not everything, and counts them, so
    // the rest keep their end records. The controls: the newest is kept, and something was counted.
    #[test]
    fn a_full_join_table_loses_its_oldest() {
        let mut c = log();
        let mut seq = SeqGap::fresh();
        for id in 1..=1000u32 {
            let (o, r) = tuples(id % 2 == 0, 1000 + id as u16);
            c.log_datagram(
                T0,
                &log_dgram(b"rX", id, &o, &r, id - 1),
                &mut seq,
                &mut names,
            );
            c.event_datagram(T0, &ev_dgram(false, id, &o, &r));
        }
        c.tick(T0 + 100_000_000);
        assert_eq!(c.by_conn.len(), 1000);
        let first = c
            .by_conn
            .iter()
            .min_by_key(|(_, r)| r.sequence)
            .map(|(id, _)| *id)
            .unwrap();
        let last = c
            .by_conn
            .iter()
            .max_by_key(|(_, r)| r.sequence)
            .map(|(id, _)| *id)
            .unwrap();
        c.evict_joins();
        let n = c.by_conn.len();
        assert!((800..1000).contains(&n), "{n} left of 1000");
        assert!(
            !c.by_conn.contains_key(&first) && c.by_conn.contains_key(&last),
            "the wrong ones went"
        );
        assert_eq!(c.c.lost_joins, (1000 - n) as u64);
    }

    // RUST-2: letting joins go from a queue lets exactly the ones go that sorting every held record's
    // sequence did: the oldest tenth and one more, on both families, with records that ended (their
    // places passed over), ids given again to a newer connection (the old place passed over, the new
    // record kept), and the queue made again from what's held. The reference is the sort, done here.
    #[test]
    fn evicting_joins_lets_the_same_ones_go_as_sorting() {
        for v6 in [false, true] {
            let mut c = log();
            let mut seq = SeqGap::fresh();
            let mut lseq = 0;
            let mut start = |c: &mut ConnLog, id: u32, sp: u16, now: i64| {
                let (o, r) = tuples(v6, sp);
                c.log_datagram(
                    now,
                    &log_dgram(b"rX", id, &o, &r, lseq),
                    &mut seq,
                    &mut names,
                );
                lseq += 1;
                c.event_datagram(now, &ev_dgram(false, id, &o, &r));
                (o, r)
            };
            let mut live = HashMap::new();
            for id in 1..=3000u32 {
                let t = start(&mut c, id, 1000 + id as u16, T0);
                live.insert(id, t);
            }
            c.tick(T0 + 100_000_000);
            assert_eq!(c.by_conn.len(), 3000);
            // Four in five end: their places in the queue are passed over
            for id in 1..=3000u32 {
                if id % 5 != 0 {
                    let (o, r) = live.remove(&id).unwrap();
                    c.event_datagram(T0 + 200_000_000, &ev_dgram(true, id, &o, &r));
                }
            }
            assert_eq!(c.by_conn.len(), 600);
            // Ids of the oldest held given again to newer connections, and some new ones; the queue,
            // past twice what's held, is made again on the way
            for k in 1..=20u32 {
                start(&mut c, 5 * k, 30_000 + k as u16, T0 + 300_000_000);
            }
            for id in 3001..=3100u32 {
                start(&mut c, id, 1000 + id as u16, T0 + 300_000_000);
            }
            c.tick(T0 + 400_000_000);
            assert_eq!(c.by_conn.len(), 700);
            assert_eq!(c.c.reused_ids, 20, "the ids weren't given again");
            assert!(
                c.by_conn_order.len() <= 2 * c.by_conn.len() + 1024,
                "the queue wasn't made again: {} for {} held",
                c.by_conn_order.len(),
                c.by_conn.len()
            );
            for round in 0..3 {
                let mut seqs: Vec<u64> = c.by_conn.values().map(|r| r.sequence).collect();
                seqs.sort_unstable();
                let cut = seqs[seqs.len() / 10];
                let mut want: Vec<u32> = c
                    .by_conn
                    .iter()
                    .filter(|(_, r)| r.sequence > cut)
                    .map(|(&id, _)| id)
                    .collect();
                want.sort_unstable();
                let lost = c.c.lost_joins;
                c.evict_joins();
                let mut got: Vec<u32> = c.by_conn.keys().copied().collect();
                got.sort_unstable();
                assert_eq!(got, want, "v6 {v6}, round {round}: other records went");
                assert_eq!(c.c.lost_joins - lost, (seqs.len() - want.len()) as u64);
            }
            // The control: the ids given again are held still, as the newest
            for k in 1..=20u32 {
                assert!(
                    c.by_conn.contains_key(&(5 * k)),
                    "id {} given again went",
                    5 * k
                );
            }
        }
    }

    // RUST-2: a mangle row's before packets are kept as a map kept them: a key put again has the new
    // packet, a key taken is gone, other keys stay, and slots emptied are used again.
    #[test]
    fn before_slots_work_as_a_map() {
        let pkt = |mss: u16| Packet {
            mss,
            ..Default::default()
        };
        let mut b = Before::default();
        assert!(b.take(b"a").is_none());
        b.put(b"a", pkt(1));
        b.put(b"bb", pkt(2));
        b.put(b"a", pkt(3));
        assert_eq!(
            b.take(b"a").map(|p| p.mss),
            Some(3),
            "put again kept the old"
        );
        assert!(b.take(b"a").is_none(), "a key taken stayed");
        assert_eq!(b.take(b"bb").map(|p| p.mss), Some(2), "the other key went");
        b.put(b"c", pkt(4));
        b.clear();
        assert!(b.take(b"c").is_none(), "a cleared key stayed");
        b.put(b"ddd", pkt(5));
        assert_eq!(b.slots.len(), 2, "slots weren't used again");
        assert_eq!(b.take(b"ddd").map(|p| p.mss), Some(5));
    }

    // A sender who repeats one SYN towards a destination that doesn't answer grew one
    // pending connection's mangle list without limit while it waited for its SYN-ACK. The list is
    // capped, and the record says how many it left out. The control: a connection with one pass
    // through the row has the one entry and no such line. Both families.
    #[test]
    fn a_repeated_syn_cannot_grow_a_mangle_list_without_limit() {
        for v6 in [false, true] {
            let mut c = log_with(vec![
                (
                    b"Mg b",
                    Meta {
                        kind: "mangle".into(),
                        name: "m".into(),
                        ..Default::default()
                    },
                ),
                (
                    b"Mg a",
                    Meta {
                        kind: "mangle".into(),
                        name: "m".into(),
                        ..Default::default()
                    },
                ),
            ]);
            let mut seq = SeqGap::fresh();
            for (id, port, passes) in [(1u32, 2000u16, 200u32), (2, 2001, 1)] {
                let (o, r) = tcp(v6, port);
                let mut d = log_msg_syn(b"rX", id, &o, &r, id * 10_000, 0, 0);
                for k in 0..passes {
                    d.extend(log_msg_syn(b"Mg b", id, &o, &r, id * 10_000 + 1 + 2 * k, 0, 0));
                    d.extend(log_msg_syn(b"Mg a", id, &o, &r, id * 10_000 + 2 + 2 * k, 10, 0));
                }
                c.log_datagram(T0, &d, &mut seq, &mut names);
                c.event_datagram(T0, &ev_dgram(false, id, &o, &r));
            }
            c.tick(T0 + 7 * SEC);
            let l = lines(&c);
            let of = |id: u32| {
                l.iter()
                    .find(|x| x.contains(&format!("\"connection-id\":\"{id}\"")))
                    .cloned()
                    .unwrap_or_default()
            };
            let many = of(1);
            assert!(!many.is_empty() && !of(2).is_empty(), "v6 {v6}: {l:?}");
            let n = many.matches("dscp 0\\u003e10").count();
            assert!(n <= 16, "v6 {v6}: {n} entries in the mangle list");
            assert!(
                many.contains("184 more not listed"),
                "v6 {v6}: the record doesn't say what it left out: {many}"
            );
            assert!(
                of(2).contains("\"mangle\":[\"m dscp 0\\u003e10\"]") && !of(2).contains("not listed"),
                "v6 {v6}, the control: {}",
                of(2)
            );
        }
    }

    // RUST-2: a pending's before packets go with it, though its slots are kept for the next: a
    // connection whose row's after message never came leaves nothing for the next one to match. Both
    // families. The control: within one connection, before and after do match.
    #[test]
    fn a_pendings_before_packets_go_with_it() {
        for v6 in [false, true] {
            let mut c = log_with(vec![
                (
                    b"Mg b",
                    Meta {
                        kind: "mangle".into(),
                        name: "m".into(),
                        ..Default::default()
                    },
                ),
                (
                    b"Mg a",
                    Meta {
                        kind: "mangle".into(),
                        name: "m".into(),
                        ..Default::default()
                    },
                ),
            ]);
            let mut seq = SeqGap::fresh();
            let (o, r) = tcp(v6, 2000);
            let syn = |p: &[u8], id, s, dscp| log_msg_syn(p, id, &o, &r, s, dscp, 0);
            // The first: the rule, the row's before, no after
            let mut d = syn(b"rX", 1, 0, 0);
            d.extend(syn(b"Mg b", 1, 1, 0));
            c.log_datagram(T0, &d, &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 1, &o, &r));
            c.tick(T0 + 3 * SEC);
            // The next, its pending the first's: the rule and an after, no before
            let (o2, r2) = tcp(v6, 2001);
            let mut d = log_msg_syn(b"rX", 2, &o2, &r2, 2, 0, 0);
            d.extend(log_msg_syn(b"Mg a", 2, &o2, &r2, 3, 10, 0));
            c.log_datagram(T0 + 4 * SEC, &d, &mut seq, &mut names);
            c.event_datagram(T0 + 4 * SEC, &ev_dgram(false, 2, &o2, &r2));
            // The control: the third has both
            let (o3, r3) = tcp(v6, 2002);
            let mut d = log_msg_syn(b"rX", 3, &o3, &r3, 4, 0, 0);
            d.extend(log_msg_syn(b"Mg b", 3, &o3, &r3, 5, 0, 0));
            d.extend(log_msg_syn(b"Mg a", 3, &o3, &r3, 6, 10, 0));
            c.log_datagram(T0 + 4 * SEC, &d, &mut seq, &mut names);
            c.event_datagram(T0 + 4 * SEC, &ev_dgram(false, 3, &o3, &r3));
            c.tick(T0 + 7 * SEC);
            let l = lines(&c);
            let of = |id: u32| {
                l.iter()
                    .find(|x| x.contains(&format!("\"connection-id\":\"{id}\"")))
                    .cloned()
                    .unwrap_or_default()
            };
            assert!(!of(2).is_empty() && !of(3).is_empty(), "{l:?}");
            assert!(
                !of(2).contains("\"mangle\""),
                "v6 {v6}: the first's before matched the next's after: {}",
                of(2)
            );
            assert!(
                of(3).contains("\"mangle\":[\"m dscp 0\\u003e10\"]"),
                "v6 {v6}, the control: {}",
                of(3)
            );
        }
    }

    // RUST-2: the join's allocations a connection in the flood's shape (the rule, a mangle row's
    // before and after, a masquerade, the new event, records to the disk and logd), once it has
    // warmed: the row's diff and its list, 2 (the flood bench counted 21 before). Both families.
    // The control: the count counts.
    #[test]
    fn the_join_allocates_little_a_connection() {
        let ((), n) = crate::alloc_count::during(|| drop(std::hint::black_box(vec![1u8; 100])));
        assert_eq!(n, 1, "the control: one allocation counted as {n}");
        let mangle = |name: &str| Meta {
            kind: "mangle".into(),
            name: name.into(),
            ..Default::default()
        };
        for v6 in [false, true] {
            let mut c = log_with(vec![
                (b"Mg b", mangle("mark")),
                (b"Mg a", mangle("mark")),
                (
                    b"sN",
                    Meta {
                        kind: "snat".into(),
                        row_id: "N".into(),
                        name: "masq".into(),
                        ..Default::default()
                    },
                ),
            ]);
            c.ship = true;
            let mut seq = SeqGap::fresh();
            let ifs: Vec<Rc<str>> = (0..4).map(names).collect();
            let mut names = |i: u32| ifs[i as usize].clone();
            let mut lseq = 0u32;
            let mut steps = Vec::new();
            for i in 0..8000u32 {
                let now = T0 + i as i64 * 1_000_000;
                let (o, r) = tcp(v6, 1024 + i as u16);
                let id = i + 1;
                let mut d = Vec::new();
                for (p, dscp) in [(&b"rX"[..], 0u8), (b"Mg b", 0), (b"Mg a", 10), (b"sN", 10)] {
                    d.extend(log_msg_syn(p, id, &o, &r, lseq, dscp, 0));
                    lseq += 1;
                }
                steps.push((now, d, ev_dgram(false, id, &o, &r)));
            }
            let mut run = |c: &mut ConnLog, steps: &[(i64, Vec<u8>, Vec<u8>)]| {
                for (k, (now, d, e)) in steps.iter().enumerate() {
                    c.log_datagram(*now, d, &mut seq, &mut names);
                    c.event_datagram(*now, e);
                    if k % 100 == 99 {
                        c.tick(*now);
                        c.disk.clear();
                        c.entries.clear();
                    }
                }
            };
            run(&mut c, &steps[..4000]);
            let ((), n) = crate::alloc_count::during(|| run(&mut c, &steps[4000..]));
            let each = n as f64 / 4000.0;
            assert!(c.c.lost_start == 0 && c.seq > 5000, "{} records", c.seq);
            assert!(each <= 3.0, "v6 {v6}: {each:.2} allocations a connection");
        }
    }

    // A port NAT changed is NAT, as a changed address is: a source NAT that kept the address and gave
    // another port is "source", with the translated address and port, on both families. The control
    // is a connection whose port was kept, which is "none" with nothing translated.
    #[test]
    fn a_translated_port_alone_is_nat() {
        for v6 in [false, true] {
            let mut c = log();
            let mut seq = SeqGap::fresh();
            let (o, r) = tuples(v6, 40000);
            let moved = Tuple { dp: 61000, ..r };
            c.log_datagram(T0, &log_dgram(b"rX", 1, &o, &r, 0), &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 1, &o, &moved));
            let (o2, r2) = tuples(v6, 40001);
            c.log_datagram(T0, &log_dgram(b"rX", 2, &o2, &r2, 1), &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 2, &o2, &r2));
            c.tick(T0 + 100_000_000);
            let l = lines(&c);
            assert_eq!(l.len(), 2, "{l:?}");
            let port = l.iter().find(|x| x.contains(":40000\"")).unwrap();
            assert!(
                port.contains("\"nat\":\"source\"") && port.contains(":61000\""),
                "a translated port: {port}"
            );
            assert!(!port.contains("translated-dst"), "{port}");
            let kept = l.iter().find(|x| x.contains(":40001\"")).unwrap();
            assert!(
                kept.contains("\"nat\":\"none\"") && !kept.contains("translated-"),
                "the control: {kept}"
            );
        }
    }

    // A-814: a release's file that won't open keeps the one loaded before, which
    // still answers, both families; it used to leave that lookup off. The controls: a good file
    // replaces it, and no file turns it off.
    #[test]
    fn a_file_that_wont_open_keeps_the_one_before() {
        let (c, _) = geo_dbs("GB", 64500, "Example Networks A");
        let Opened::Kept(Some(kept), why) = open_db(Some(&c), b"not a database") else {
            panic!("a bad file wasn't kept back")
        };
        assert!(why.contains("not a MaxMind database"), "{why}");
        let mut g = Geo::shared(Some(kept), None, String::new());
        assert_eq!(words(g.lookup(v4(198, 51, 100, 7))).0, "GB");
        assert_eq!(
            words(g.lookup(Addr::V6([
                0x20, 1, 0xd, 0xb8, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7
            ])))
            .0,
            "GB"
        );
        assert!(
            matches!(open_db(None, b"not a database"), Opened::Kept(None, _)),
            "nothing before, nothing kept"
        );
        // The control: a good file is the new one
        use crate::mmdb::tests::{mmap, mstr, Writer};
        let mut w = Writer::new("GeoLite2-Country");
        w.add(
            Addr::V4([198, 51, 100, 0]),
            24,
            &mmap(&[("country", mmap(&[("iso_code", mstr("FR"))]))]),
        );
        let Opened::New(d) = open_db(Some(&c), &w.bytes()) else {
            panic!("a good file wasn't opened")
        };
        assert_eq!(d.country(v4(198, 51, 100, 7), ""), "FR");
        assert!(
            matches!(open_db(Some(&c), b""), Opened::Off),
            "no file is off"
        );
    }

    fn drop_meta() -> Meta {
        Meta {
            kind: "default".into(),
            name: "default-drop".into(),
            from: "A".into(),
            to: "B".into(),
            verdict: "dropped".into(),
            ..Default::default()
        }
    }

    // A-814: denied attempts are held to a limit, as pendings and joins are. Past
    // it, an attempt is written at once with its count of one and counted, not held; both families.
    // The controls: those held before the limit are held (no line yet, and a retransmit adds to
    // their count), and every attempt reaches the disk in the end.
    #[test]
    fn denied_attempts_are_held_to_a_limit() {
        for v6 in [false, true] {
            let mut c = log_with(vec![(b"Dp", drop_meta())]);
            c.denied_limit = 100;
            let mut seq = SeqGap::fresh();
            for i in 0..150u32 {
                let (o, r) = tuples(v6, 20000 + i as u16);
                c.log_datagram(
                    T0,
                    &log_dgram(b"Dp", 1 + i, &o, &r, i),
                    &mut seq,
                    &mut names,
                );
            }
            c.tick(T0 + 100_000_000);
            assert_eq!(c.held_denied(), 100, "v6 {v6}");
            assert_eq!(c.c.denied_not_held, 50);
            let l = lines(&c);
            assert_eq!(
                l.len(),
                50,
                "those past the limit are written at once: {}",
                l.len()
            );
            assert!(
                l.iter()
                    .all(|x| x.contains("\"event\":\"connection-denied\"")
                        && x.contains("\"count\":1,")),
                "{l:?}"
            );
            // A retransmit of one held: counted, not written
            let (o, r) = tuples(v6, 20000);
            c.log_datagram(
                T0 + SEC,
                &log_dgram(b"Dp", 500, &o, &r, 150),
                &mut seq,
                &mut names,
            );
            c.tick(T0 + SEC + 100_000_000);
            assert_eq!(
                (c.held_denied(), lines(&c).len(), c.c.denied_not_held),
                (100, 50, 50),
                "the control: a retransmit of one held"
            );
            c.tick(T0 + 30 * SEC);
            let l = lines(&c);
            assert_eq!(l.len(), 150, "every attempt on the disk in the end");
            assert_eq!(
                l.iter()
                    .filter(|x| x.contains(":20000\"") && x.contains("\"count\":2,"))
                    .count(),
                1,
                "{l:?}"
            );
            assert_eq!(c.held_denied(), 0);
            assert!(c.stats().contains(&("denied-not-held", 50)));
        }
    }

    // The same, at the review's size: a million attempts from distinct sources in one second of log
    // time held 1,000,000. Now 200,000, and an idle tick after is quick.
    //   cargo test --release -- --ignored bench_denied --nocapture
    #[test]
    #[ignore]
    fn bench_denied_flood() {
        for v6 in [false, true] {
            let mut c = log_with(vec![(b"Dp", drop_meta())]);
            let mut seq = SeqGap::fresh();
            let t = std::time::Instant::now();
            for i in 0..1_000_000u32 {
                let (mut o, mut r) = tuples(v6, (i % 60000) as u16);
                match &mut o.src {
                    Addr::V4(b) => b[2] = (i / 60000) as u8,
                    Addr::V6(b) => b[13] = (i / 60000) as u8,
                    Addr::None => {}
                }
                r.dst = o.src;
                c.log_datagram(
                    T0 + (i as i64) * 1000,
                    &log_dgram(b"Dp", 1 + i, &o, &r, i),
                    &mut seq,
                    &mut names,
                );
                if i % 10_000 == 9_999 {
                    c.tick(T0 + (i as i64) * 1000);
                    c.disk.clear();
                    c.held.clear();
                }
            }
            let fill = t.elapsed();
            let t = std::time::Instant::now();
            for k in 1..=10 {
                c.tick(T0 + SEC + k * 100_000_000);
            }
            eprintln!(
                "v6 {v6}: held {}, not held {}, filling {fill:?}, an idle tick {:?}",
                c.held_denied(),
                c.c.denied_not_held,
                t.elapsed() / 10
            );
            assert_eq!(c.held_denied(), DENIED_LIMIT);
        }
    }

    // RUST-1: the join's own cost a connection in the lab's `connflood mangle` shape, by family: four
    // log messages a connection (the rule, a mangle row's before and after, the masquerade), each a
    // SYN with its headers, 64 to a datagram as the kernel batches them, its new event, and its
    // destroy 10 s later; records to the disk and to logd. 50,000 a second of log time, the clients
    // as the flood's (256 addresses on IPv4, 65,536 on IPv6), random source ports.
    //   cargo test --release -- --ignored bench_flood_join --nocapture
    // RUST-2: with FLOOD_DIGEST=1 each pass prints a digest of every byte written (the disk's lines,
    // logd's entries and the held lines), so a change to the join's speed can show it writes exactly
    // what it did before; it's left out of the timed passes, as it costs about what the join does.
    // Each pass also says how many allocations the join made a connection.
    // FLOOD_BOTH=1 has the rule write end records too and the mangle row set a mark, so the digest
    // covers end records and marks-set (with FLOOD_END_SECS=3, say, for the ends to find their start).
    #[test]
    #[ignore]
    fn bench_flood_join() {
        let n: u32 = std::env::var("FLOOD_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(250_000);
        let both = std::env::var("FLOOD_BOTH").is_ok_and(|v| v == "1");
        let check = std::env::var("FLOOD_DIGEST").is_ok_and(|v| v == "1");
        // FLOOD_END_SECS: the destroy this long after the start (10, as the flood's), shorter for end
        // records to come while the record is still held (200,000 at most, 4 s at 50,000 a second)
        let end_after = std::env::var("FLOOD_END_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(10)
            * SEC;
        let mangle = |name: &str| Meta {
            kind: "mangle".into(),
            name: name.into(),
            mark: if both { "0x10".into() } else { String::new() },
            mark_kind: if both { "meta".into() } else { String::new() },
            ..Default::default()
        };
        for v6 in [false, true, false, true] {
            let mut c = log_with(vec![
                (b"Mg b", mangle("mark-iperf")),
                (b"Mg a", mangle("mark-iperf")),
                (
                    b"sN",
                    Meta {
                        kind: "snat".into(),
                        row_id: "N".into(),
                        name: "masq".into(),
                        ..Default::default()
                    },
                ),
            ]);
            if both {
                let mut m: HashMap<Vec<u8>, Meta> = HashMap::new();
                for (k, v) in c.meta.iter() {
                    let mut v = (**v).clone();
                    if k == b"rX" {
                        v.both = true;
                    }
                    m.insert(k.clone(), v);
                }
                c.set_meta(m);
            }
            c.ship = true;
            let mut digest = Fnv::default();
            let mut seq = SeqGap::fresh();
            let mut rng = 0x9e37_79b9_7f4a_7c15u64;
            let mut next = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let step = SEC / 50_000;
            let mut dgram: Vec<u8> = Vec::new();
            let mut msgs = 0;
            let mut lseq = 0u32;
            let mut destroys: VecDeque<(i64, u32, Tuple, Tuple)> = VecDeque::new();
            let mut next_tick = T0 + 100_000_000;
            // Made first, then timed: the join alone
            enum Step {
                Log(i64, Vec<u8>),
                Ev(i64, Vec<u8>),
                Tick(i64),
            }
            let mut steps = Vec::new();
            for i in 0..n {
                let now = T0 + i as i64 * step;
                let x = next();
                let sp = (x as u16) | 1024;
                let (o, r) = if v6 {
                    let mut s = [0x20, 1, 0xd, 0xb8, 0, 0xc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    s[14] = (x >> 16) as u8;
                    s[15] = (x >> 24) as u8;
                    let d = [0x20, 1, 0xd, 0xb8, 0, 0xb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
                    let m = [0x20, 1, 0xd, 0xb8, 0, 0xb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                    (
                        Tuple {
                            src: Addr::V6(s),
                            dst: Addr::V6(d),
                            proto: 6,
                            sp,
                            dp: 5201,
                        },
                        Tuple {
                            src: Addr::V6(d),
                            dst: Addr::V6(m),
                            proto: 6,
                            sp: 5201,
                            dp: sp,
                        },
                    )
                } else {
                    let s = [203, 0, 113, (x >> 16) as u8];
                    let d = [198, 51, 100, 2];
                    let m = [198, 51, 100, 1];
                    (
                        Tuple {
                            src: Addr::V4(s),
                            dst: Addr::V4(d),
                            proto: 6,
                            sp,
                            dp: 5201,
                        },
                        Tuple {
                            src: Addr::V4(d),
                            dst: Addr::V4(m),
                            proto: 6,
                            sp: 5201,
                            dp: sp,
                        },
                    )
                };
                let id = (x >> 32) as u32 | 1;
                for (prefix, dscp) in [(&b"rX"[..], 0u8), (b"Mg b", 0), (b"Mg a", 10), (b"sN", 10)]
                {
                    let mark = if both && prefix == b"Mg a" { 0x10 } else { 0 };
                    dgram.extend(log_msg_syn(prefix, id, &o, &r, lseq, dscp, mark));
                    lseq += 1;
                    msgs += 1;
                    if msgs == 64 {
                        steps.push(Step::Log(now, std::mem::take(&mut dgram)));
                        msgs = 0;
                    }
                }
                steps.push(Step::Ev(now, ev_dgram(false, id, &o, &r)));
                destroys.push_back((now + end_after, id, o, r));
                while destroys.front().is_some_and(|d| d.0 <= now) {
                    let (_, id, o, r) = destroys.pop_front().unwrap();
                    steps.push(Step::Ev(now, ev_dgram(true, id, &o, &r)));
                }
                if now >= next_tick {
                    steps.push(Step::Tick(now));
                    next_tick += 100_000_000;
                }
            }
            let (mut bytes, mut lines) = (0usize, 0usize);
            // The helper's names are looked up once an interface, as Names does
            let ifs: Vec<Rc<str>> = (0..4).map(names).collect();
            let mut names = |i: u32| ifs[i as usize].clone();
            perf_ctl(b"enable\n");
            let t = std::time::Instant::now();
            let ((), allocs) = crate::alloc_count::during(|| {
                for s in &steps {
                    match s {
                        Step::Log(now, d) => c.log_datagram(*now, d, &mut seq, &mut names),
                        Step::Ev(now, d) => c.event_datagram(*now, d),
                        Step::Tick(now) => {
                            c.tick(*now);
                            bytes += c.disk.len() + c.entries.len();
                            lines += c.disk.iter().filter(|&&b| b == b'\n').count();
                            if check {
                                digest.write(&c.disk);
                                digest.write(&c.entries.data);
                                for e in &c.entries.ends {
                                    digest.write(&e.to_le_bytes());
                                }
                                digest.write(&c.held);
                            }
                            c.disk.clear();
                            c.entries.clear();
                            c.held.clear();
                        }
                    }
                }
            });
            let took = t.elapsed();
            perf_ctl(b"disable\n");
            eprintln!(
                "v6 {v6}: {n} connections in {took:?}, {:.2} us a connection, {:.2} allocations a connection, {lines} lines, {} bytes a line (disk and logd), held {}, lost starts {}, digest {:016x}",
                took.as_secs_f64() * 1e6 / n as f64,
                allocs as f64 / n as f64,
                bytes / lines.max(1),
                c.held(),
                c.c.lost_start,
                digest.0
            );
        }
    }

    /// FLOOD_PERF_CTL names perf record's control fifo (`perf record --control fifo:<it> -D -1`),
    /// so a profile has the timed passes alone, not the making of their datagrams.
    fn perf_ctl(cmd: &[u8]) {
        if let Ok(p) = std::env::var("FLOOD_PERF_CTL") {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(p)
                .and_then(|mut f| std::io::Write::write_all(&mut f, cmd));
        }
    }

    /// FNV-1a over what the join wrote: a digest that's the same on every machine.
    struct Fnv(u64);
    impl Default for Fnv {
        fn default() -> Fnv {
            Fnv(0xcbf2_9ce4_8422_2325)
        }
    }
    impl Fnv {
        fn write(&mut self, b: &[u8]) {
            for &x in b {
                self.0 = (self.0 ^ x as u64).wrapping_mul(0x100_0000_01b3);
            }
        }
    }

    /// A log message as the kernel sends the lab's flood's: the prefix, the interfaces, a mark, the
    /// SYN's headers (IPv4 20 + TCP 40, or IPv6 40 + TCP 40), its sequence number and the connection.
    fn log_msg_syn(
        prefix: &[u8],
        id: u32,
        o: &Tuple,
        r: &Tuple,
        seq: u32,
        dscp: u8,
        mark: u32,
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        let fam = match (o.src, o.dst) {
            (Addr::V4(s), Addr::V4(d)) => {
                pkt.extend([0x45, dscp << 2, 0, 60, 0, 0, 0x40, 0, 64, 6, 0, 0]);
                pkt.extend(s);
                pkt.extend(d);
                2u8
            }
            (Addr::V6(s), Addr::V6(d)) => {
                pkt.extend([0x60 | (dscp >> 2), (dscp & 3) << 6, 0, 0, 0, 40, 6, 64]);
                pkt.extend(s);
                pkt.extend(d);
                10
            }
            _ => 0,
        };
        pkt.extend(o.sp.to_be_bytes());
        pkt.extend(o.dp.to_be_bytes());
        pkt.extend([0, 0, 0, 1, 0, 0, 0, 0, 0xa0, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        pkt.extend([
            2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ]);
        let mut ct = nla(1 | 0x8000, &ct_tuple(o));
        ct.extend(nla(2 | 0x8000, &ct_tuple(r)));
        ct.extend(nla(3, &0x188u32.to_be_bytes()));
        ct.extend(nla(12, &id.to_be_bytes()));
        ct.extend(nla(7, &120u32.to_be_bytes()));
        let mut lm = vec![fam, 0, 0xff, 0xfe];
        lm.extend(nla(1, &[0x08, 0, 3, 0]));
        lm.extend(nla(2, &mark.to_be_bytes()));
        lm.extend(nla(4, &2u32.to_be_bytes()));
        lm.extend(nla(5, &3u32.to_be_bytes()));
        lm.extend(nla(9, &pkt));
        lm.extend(nla(10, prefix));
        lm.extend(nla(12, &seq.to_be_bytes()));
        lm.extend(nla(18 | 0x8000, &ct));
        lm.extend(nla(19, &1u32.to_be_bytes()));
        nlmsg(4 << 8, 0, &lm)
    }

    fn tcp(v6: bool, sp: u16) -> (Tuple, Tuple) {
        let (o, r) = tuples(v6, sp);
        (Tuple { proto: 6, ..o }, Tuple { proto: 6, ..r })
    }

    fn with_mangle() -> ConnLog {
        log_with(vec![(
            b"Mg",
            Meta {
                kind: "mangle".into(),
                name: "clamp".into(),
                ..Default::default()
            },
        )])
    }

    // A-814: a tick looks at what changed and what's due, not at every pending.
    // TCP connections held for their SYN-ACK (a mangle row in the rule set) are looked at when they
    // come and when their 2 seconds are up, and by no tick between; both families. The control: the
    // full scan, as before, looks at every one every tick, so the count can tell them apart; and the
    // records come when they should, all of them.
    #[test]
    fn a_tick_looks_only_at_what_changed_or_is_due() {
        for full in [false, true] {
            let mut c = with_mangle();
            c.full_scan = full;
            let mut seq = SeqGap::fresh();
            for i in 0..2000u32 {
                let (o, r) = tcp(i % 2 == 0, 10000 + i as u16);
                c.log_datagram(
                    T0,
                    &log_dgram(b"rX", 1 + i, &o, &r, i),
                    &mut seq,
                    &mut names,
                );
                c.event_datagram(T0, &ev_dgram(false, 1 + i, &o, &r));
            }
            c.tick(T0 + 100_000_000);
            assert_eq!((c.visited, c.held()), (2000, 2000), "full {full}");
            let mut between = 0;
            for k in 2..20 {
                c.tick(T0 + k * 100_000_000);
                between += c.visited;
            }
            assert!(lines(&c).is_empty(), "held for the SYN-ACK");
            if full {
                assert_eq!(between, 18 * 2000, "the control: the full scan");
            } else {
                assert_eq!(
                    between, 0,
                    "ticks looked at pendings with nothing changed or due"
                );
            }
            c.tick(T0 + 2 * SEC);
            assert_eq!(
                (lines(&c).len(), c.held()),
                (2000, 0),
                "full {full}: written when the 2 seconds were up"
            );
        }
    }

    // How long a tick takes with 190,000 connections held for their SYN-ACK, the review's case: 4.3
    // ms on the development PC before, the full scan here for comparison.
    //   cargo test --release -- --ignored bench_held --nocapture
    #[test]
    #[ignore]
    fn bench_held_tick() {
        for full in [true, false] {
            let mut c = with_mangle();
            c.full_scan = full;
            let mut seq = SeqGap::fresh();
            for i in 0..190_000u32 {
                let (mut o, mut r) = tcp(i % 2 == 0, (i % 60000) as u16);
                o.dp = (i / 60000) as u16;
                r.sp = o.dp;
                c.log_datagram(
                    T0,
                    &log_dgram(b"rX", 1 + i, &o, &r, i),
                    &mut seq,
                    &mut names,
                );
                c.event_datagram(T0, &ev_dgram(false, 1 + i, &o, &r));
            }
            c.tick(T0 + 100_000_000);
            let t = std::time::Instant::now();
            for k in 2..12 {
                c.tick(T0 + k * 100_000_000);
            }
            eprintln!(
                "full scan {full}: {} held, a tick {:?}",
                c.held(),
                t.elapsed() / 10
            );
        }
    }

    // C-4: how long the join is stopped by a J frame (the live table for the core) with 190,000
    // connections joined. Measured before the frame was built in slices.
    //   cargo test --release -p flintwall-connlog -- --ignored bench_join_frame --nocapture
    #[test]
    #[ignore]
    fn bench_join_frame() {
        let mut c = log_with(vec![]);
        let mut seq = SeqGap::fresh();
        for i in 0..190_000u32 {
            let (mut o, mut r) = tuples(i % 2 == 0, (i % 60000) as u16);
            o.dp = 9 + (i / 60000) as u16;
            r.sp = o.dp;
            c.log_datagram(T0, &log_dgram(b"rX", 1 + i, &o, &r, i), &mut seq, &mut names);
            c.event_datagram(T0, &ev_dgram(false, 1 + i, &o, &r));
        }
        c.tick(T0 + 100_000_000);
        assert_eq!(c.joins().count(), 190_000);
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let f = c.joins_frame();
            eprintln!("whole frame: {} bytes, {:?}", f.len(), t.elapsed());
        }
        for _ in 0..3 {
            let t0 = std::time::Instant::now();
            let mut d = c.join_dump();
            let start = t0.elapsed();
            let (mut worst, mut slices) = (start, 0);
            loop {
                let t = std::time::Instant::now();
                let done = c.join_dump_step(&mut d, JOIN_SLICE);
                worst = worst.max(t.elapsed());
                slices += 1;
                if done {
                    break;
                }
            }
            eprintln!("in slices of {JOIN_SLICE}: starting {start:?}, {slices} slices, the longest turn {worst:?}, {} bytes", d.finish().len());
        }
    }

    // C-4: the live table built in slices is the table built whole, when nothing changes between
    // slices; a connection that goes between slices is left out and one that comes is not in it, and
    // no slice is more rows than asked. The control: the whole frame is the sum of what the slices say.
    #[test]
    fn the_live_table_in_slices_is_the_table() {
        for v6 in [false, true] {
            let mut c = log_with(vec![]);
            let mut seq = SeqGap::fresh();
            let add = |c: &mut ConnLog, seq: &mut SeqGap, id: u32| {
                let (o, r) = tuples(v6, 1000 + id as u16);
                c.log_datagram(T0, &log_dgram(b"rX", id, &o, &r, id - 1), seq, &mut names);
                c.event_datagram(T0, &ev_dgram(false, id, &o, &r));
            };
            for id in 1..=10u32 {
                add(&mut c, &mut seq, id);
            }
            c.tick(T0 + 100_000_000);
            assert_eq!(c.joins().count(), 10);
            let whole = c.joins_frame();
            let mut d = c.join_dump();
            let mut steps = 0;
            while !c.join_dump_step(&mut d, 3) {
                steps += 1;
            }
            assert_eq!(steps, 3, "10 rows by 3 is 4 slices");
            let sliced = d.finish();
            let rows = |f: &[u8]| {
                let mut ids: Vec<u32> = Vec::new();
                let n = u32::from_le_bytes(f[..4].try_into().unwrap());
                let mut at = 4;
                for _ in 0..n {
                    ids.push(u32::from_le_bytes(f[at..at + 4].try_into().unwrap()));
                    at += 4;
                    for _ in 0..5 {
                        let l = u32::from_le_bytes(f[at..at + 4].try_into().unwrap()) as usize;
                        at += 4 + l;
                    }
                }
                assert_eq!(at, f.len());
                ids.sort_unstable();
                ids
            };
            assert_eq!(rows(&whole), rows(&sliced), "v6={v6}");
            assert_eq!(rows(&sliced), (1..=10).collect::<Vec<_>>());
            // one goes, one comes, between slices: the one that goes is one not yet read
            let mut d = c.join_dump();
            assert!(!c.join_dump_step(&mut d, 4));
            let gone = d.ids[9];
            let (o, r) = tuples(v6, 1000 + gone as u16);
            c.event_datagram(T0 + 200_000_000, &ev_dgram(true, gone, &o, &r));
            add(&mut c, &mut seq, 11);
            c.tick(T0 + 300_000_000);
            assert!(c.joins().all(|(id, _)| id != gone));
            while !c.join_dump_step(&mut d, 4) {}
            let got = rows(&d.finish());
            assert!(!got.contains(&11), "{got:?}");
            assert!(!got.contains(&gone), "{got:?}");
            assert_eq!(got.len(), 9, "{got:?}");
        }
    }

    // The tick's queue against the full scan it replaced, on random traffic: messages and events in
    // either order or missing, destroys before messages, denied attempts and their retransmits,
    // unknown prefixes, the rule set changing whether connections wait for a SYN-ACK, ids given
    // again, both families. After every tick, the two have written the same and counted the same.
    // The control is in `a_tick_looks_only_at_what_changed_or_is_due`: the scan and the queue do look
    // at different pendings, so agreeing here means something.
    #[test]
    fn the_queue_finishes_what_the_full_scan_would() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self, n: u64) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0 % n
            }
        }
        let metas = |mangle: bool| {
            let mut m = HashMap::new();
            m.insert(
                b"rX".to_vec(),
                Meta {
                    kind: "rule".into(),
                    name: "r".into(),
                    from: "A".into(),
                    to: "B".into(),
                    verdict: "accepted".into(),
                    both: true,
                    ..Default::default()
                },
            );
            m.insert(b"Dp".to_vec(), drop_meta());
            m.insert(
                b"sN".to_vec(),
                Meta {
                    kind: "snat".into(),
                    row_id: "N".into(),
                    name: "n".into(),
                    ..Default::default()
                },
            );
            if mangle {
                m.insert(
                    b"Mg".to_vec(),
                    Meta {
                        kind: "mangle".into(),
                        name: "clamp".into(),
                        ..Default::default()
                    },
                );
            }
            m
        };
        for seed in 1..=40u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (mut q, mut f) = (ConnLog::new(), ConnLog::new());
            f.full_scan = true;
            let mut mangle = rng.next(2) == 0;
            q.set_meta(metas(mangle));
            f.set_meta(metas(mangle));
            let (mut sq, mut sf) = (SeqGap::fresh(), SeqGap::fresh());
            let mut now = T0;
            let mut n = 0u32;
            let mut sp = 1000u16;
            let mut conns: HashMap<u32, (Tuple, Tuple)> = HashMap::new();
            let mut deny_id = 100_000u32;
            let (mut hq, mut hf) = (Vec::new(), Vec::new());
            for step in 0..4000 {
                let op = rng.next(100);
                let id = 1 + rng.next(150) as u32;
                let fam = rng.next(2) == 0;
                let mut both =
                    |q: &mut ConnLog, f: &mut ConnLog, log: Option<&[u8]>, ev: Option<&[u8]>| {
                        if let Some(b) = log {
                            q.log_datagram(now, b, &mut sq, &mut names);
                            f.log_datagram(now, b, &mut sf, &mut names);
                        }
                        if let Some(b) = ev {
                            q.event_datagram(now, b);
                            f.event_datagram(now, b);
                        }
                    };
                match op {
                    0..=24 => {
                        // A new connection's message, with tuples of its own
                        sp = sp.wrapping_add(1).max(1000);
                        let t = if rng.next(2) == 0 {
                            tcp(fam, sp)
                        } else {
                            tuples(fam, sp)
                        };
                        conns.insert(id, t);
                        let prefix: &[u8] = if rng.next(20) == 0 { b"zz" } else { b"rX" };
                        both(
                            &mut q,
                            &mut f,
                            Some(&log_dgram(prefix, id, &t.0, &t.1, n)),
                            None,
                        );
                        n += 1;
                    }
                    25..=49 => {
                        // Its event, or one for an id no message named
                        let t = match conns.get(&id) {
                            Some(t) => *t,
                            None => {
                                sp = sp.wrapping_add(1).max(1000);
                                let t = tuples(fam, sp);
                                conns.insert(id, t);
                                t
                            }
                        };
                        both(&mut q, &mut f, None, Some(&ev_dgram(false, id, &t.0, &t.1)));
                    }
                    50..=54 => {
                        // A NAT rule's message, which names no rule of its own: before the rule's,
                        // after it, or with none
                        let t = match conns.get(&id) {
                            Some(t) => *t,
                            None => {
                                sp = sp.wrapping_add(1).max(1000);
                                let t = tuples(fam, sp);
                                conns.insert(id, t);
                                t
                            }
                        };
                        both(
                            &mut q,
                            &mut f,
                            Some(&log_dgram(b"sN", id, &t.0, &t.1, n)),
                            None,
                        );
                        n += 1;
                    }
                    55..=59 => {
                        if let Some(t) = conns.remove(&id) {
                            both(&mut q, &mut f, None, Some(&ev_dgram(true, id, &t.0, &t.1)));
                        }
                    }
                    60..=69 => {
                        // A denied attempt, from one of a few sources so retransmits add up, each
                        // read in a tick of its own (two in one tick would be numbered in the order
                        // they're looked at, which the scan and the queue choose differently)
                        let t = tcp(fam, 40000 + rng.next(4) as u16);
                        deny_id += 1;
                        both(
                            &mut q,
                            &mut f,
                            Some(&log_dgram(b"Dp", deny_id, &t.0, &t.1, n)),
                            None,
                        );
                        n += 1;
                        q.tick(now);
                        f.tick(now);
                    }
                    70 => {
                        mangle = !mangle;
                        q.set_meta(metas(mangle));
                        f.set_meta(metas(mangle));
                    }
                    _ => {
                        now += rng.next(700) as i64 * 1_000_000;
                        q.tick(now);
                        f.tick(now);
                    }
                }
                if matches!(op, 60..=69) || op > 70 {
                    assert_eq!(q.stats(), f.stats(), "seed {seed}, step {step}");
                    assert_eq!(
                        (q.held(), q.by_conn.len(), q.held_denied()),
                        (f.held(), f.by_conn.len(), f.held_denied()),
                        "seed {seed}, step {step}"
                    );
                    hq.append(&mut q.held);
                    hf.append(&mut f.held);
                }
            }
            for k in 1..=3 {
                q.tick(now + k * 30 * SEC);
                f.tick(now + k * 30 * SEC);
            }
            assert_eq!(
                (q.held(), q.held_denied()),
                (0, 0),
                "seed {seed}: something was never finished"
            );
            assert_eq!(q.stats(), f.stats(), "seed {seed}");
            if let Some(e) = crate::replay::differ(&q.disk, &f.disk, "sequence") {
                panic!("seed {seed}: the records differ:\n{e}");
            }
            // A held line is sent again with each retransmit, so its number comes more than once:
            // the lines are compared with their numbers set aside, as the numbers of one tick go in
            // the order its pendings are looked at
            let (lq, lf) = (
                crate::replay::normalise(&hq, "sequence").0,
                crate::replay::normalise(&hf, "sequence").0,
            );
            assert!(
                lq == lf && !lq.is_empty(),
                "seed {seed}: the held lines differ"
            );
            let d = String::from_utf8_lossy(&q.disk);
            for k in [
                "connection-start",
                "connection-end",
                "connection-denied",
                "\"count\":2,",
            ] {
                assert!(
                    d.contains(k),
                    "seed {seed}: no {k} in what the random traffic made"
                );
            }
        }
    }
}
