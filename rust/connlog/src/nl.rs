//! What the two netlink sockets carry, parsed with no system calls: the log group's messages with
//! their connections attached, conntrack's new and destroy events, and the logged packets' headers.

use crate::addr::Addr;

pub const NLMSG_HDRLEN: usize = 16;
pub const NFNL_SUBSYS_CT: u16 = 1;
pub const NFNL_SUBSYS_ULOG: u16 = 4;
const IPCTNL_MSG_NEW: u16 = 0;
const IPCTNL_MSG_DELETE: u16 = 2;
const NFULNL_MSG_PACKET: u16 = 0;
const NLM_F_CREATE: u16 = 0x400;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NFGENMSG_LEN: usize = 4;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_TIMESTAMP: u16 = 20;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC: u16 = 2;
const CTA_PROTO_DST: u16 = 3;
const CTA_COUNT_PACKETS: u16 = 1;
const CTA_COUNT_BYTES: u16 = 2;
const CTA_TS_START: u16 = 1;

const NFULA_MARK: u16 = 2;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NFULA_SEQ: u16 = 12;
const NFULA_CT: u16 = 18;

const MAX_PLAUSIBLE_GAP: u32 = 1 << 31;

fn ne16(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}
fn ne32(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}
pub fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
pub fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Netlink attributes, in order, each with its type and value.
pub fn attrs<'a>(mut b: &'a [u8], mut f: impl FnMut(u16, &'a [u8])) {
    while b.len() >= 4 {
        let l = ne16(&b[0..2]) as usize;
        let t = ne16(&b[2..4]) & NLA_TYPE_MASK;
        if l < 4 || l > b.len() {
            return;
        }
        f(t, &b[4..l]);
        let a = (l + 3) & !3;
        if a >= b.len() {
            return;
        }
        b = &b[a..];
    }
}

/// Each message in a datagram: its type, flags and payload.
pub fn messages<'a>(mut b: &'a [u8], mut f: impl FnMut(u16, u16, &'a [u8])) {
    while b.len() >= NLMSG_HDRLEN {
        let l = ne32(&b[0..4]) as usize;
        if l < NLMSG_HDRLEN || l > b.len() {
            return;
        }
        f(ne16(&b[4..6]), ne16(&b[6..8]), &b[NLMSG_HDRLEN..l]);
        let a = (l + 3) & !3;
        if a >= b.len() {
            return;
        }
        b = &b[a..];
    }
}

/// One direction of a connection.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Tuple {
    pub src: Addr,
    pub dst: Addr,
    pub proto: u8,
    pub sp: u16,
    pub dp: u16,
}

impl Tuple {
    pub fn unmapped(self) -> Tuple {
        Tuple {
            src: self.src.unmap(),
            dst: self.dst.unmap(),
            ..self
        }
    }
    /// sameTuple: one connection's, however each spelled its addresses.
    pub fn same(&self, o: &Tuple) -> bool {
        self.src.unmap() == o.src.unmap()
            && self.dst.unmap() == o.dst.unmap()
            && self.proto == o.proto
            && self.sp == o.sp
            && self.dp == o.dp
    }
}

fn parse_tuple(b: &[u8]) -> Tuple {
    let mut t = Tuple::default();
    attrs(b, |k, v| match k {
        CTA_TUPLE_IP => attrs(v, |k, v| {
            if let Some(a) = Addr::from_slice(v) {
                match k {
                    1 | 3 => t.src = a,
                    2 | 4 => t.dst = a,
                    _ => {}
                }
            }
        }),
        CTA_TUPLE_PROTO => attrs(v, |k, v| match k {
            CTA_PROTO_NUM if !v.is_empty() => t.proto = v[0],
            CTA_PROTO_SRC if v.len() >= 2 => t.sp = be16(v),
            CTA_PROTO_DST if v.len() >= 2 => t.dp = be16(v),
            _ => {}
        }),
        _ => {}
    });
    t
}

/// What's attached to a log message: the id (if any), the connection's mark, and its tuples.
pub struct Ct {
    pub id: Option<u32>,
    pub mark: u32,
    pub orig: Tuple,
    pub reply: Tuple,
}

pub fn parse_ct(b: &[u8]) -> Ct {
    let mut c = Ct {
        id: None,
        mark: 0,
        orig: Tuple::default(),
        reply: Tuple::default(),
    };
    attrs(b, |t, v| match t {
        CTA_ID if v.len() >= 4 => c.id = Some(be32(v)),
        CTA_MARK if v.len() >= 4 => c.mark = be32(v),
        CTA_TUPLE_ORIG => c.orig = parse_tuple(v),
        CTA_TUPLE_REPLY => c.reply = parse_tuple(v),
        _ => {}
    });
    c
}

/// One packet in the connection log's group.
#[derive(Default)]
pub struct LogMessage<'a> {
    pub prefix: &'a [u8],
    pub mark: u32,
    pub ifin: u32,
    pub ifout: u32,
    pub payload: Option<&'a [u8]>,
    pub ct: Option<&'a [u8]>,
    pub seq: Option<u32>,
}

pub fn parse_log_message(typ: u16, b: &[u8]) -> Option<LogMessage<'_>> {
    if typ != NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_PACKET || b.len() < NFGENMSG_LEN {
        return None;
    }
    let mut m = LogMessage::default();
    attrs(&b[NFGENMSG_LEN..], |t, v| match t {
        NFULA_PREFIX => {
            // strings.TrimRight(v, "\x00 ")
            let mut n = v.len();
            while n > 0 && (v[n - 1] == 0 || v[n - 1] == b' ') {
                n -= 1;
            }
            m.prefix = &v[..n];
        }
        NFULA_MARK if v.len() >= 4 => m.mark = be32(v),
        NFULA_IFINDEX_INDEV if v.len() >= 4 => m.ifin = be32(v),
        NFULA_IFINDEX_OUTDEV if v.len() >= 4 => m.ifout = be32(v),
        NFULA_PAYLOAD => m.payload = Some(v),
        NFULA_SEQ if v.len() >= 4 => m.seq = Some(be32(v)),
        NFULA_CT => m.ct = Some(v),
        _ => {}
    });
    Some(m)
}

/// A conntrack event: a new connection, or one ending with what it carried.
#[derive(Default, Debug, PartialEq)]
pub struct CtEvent {
    pub destroy: bool,
    pub id: u32,
    pub orig: Tuple,
    pub reply: Tuple,
    pub orig_b: u64,
    pub orig_p: u64,
    pub reply_b: u64,
    pub reply_p: u64,
    pub start: Option<i64>,
}

pub fn parse_ct_event(typ: u16, flags: u16, b: &[u8]) -> Option<CtEvent> {
    let mut e = CtEvent::default();
    if typ == NFNL_SUBSYS_CT << 8 | IPCTNL_MSG_NEW {
        if flags & NLM_F_CREATE == 0 {
            return None;
        }
    } else if typ == NFNL_SUBSYS_CT << 8 | IPCTNL_MSG_DELETE {
        e.destroy = true;
    } else {
        return None;
    }
    if b.len() < NFGENMSG_LEN {
        return None;
    }
    let mut ok = false;
    let counters = |v: &[u8]| {
        let (mut bytes, mut packets) = (0u64, 0u64);
        attrs(v, |t, v| {
            if v.len() < 8 {
                return;
            }
            match t {
                CTA_COUNT_PACKETS => packets = be64(v),
                CTA_COUNT_BYTES => bytes = be64(v),
                _ => {}
            }
        });
        (bytes, packets)
    };
    attrs(&b[NFGENMSG_LEN..], |t, v| match t {
        CTA_ID if v.len() >= 4 => {
            e.id = be32(v);
            ok = true;
        }
        CTA_TUPLE_ORIG => e.orig = parse_tuple(v).unmapped(),
        CTA_TUPLE_REPLY => e.reply = parse_tuple(v).unmapped(),
        CTA_COUNTERS_ORIG => (e.orig_b, e.orig_p) = counters(v),
        CTA_COUNTERS_REPLY => (e.reply_b, e.reply_p) = counters(v),
        CTA_TIMESTAMP => attrs(v, |t, v| {
            if t == CTA_TS_START && v.len() >= 8 {
                e.start = Some(be64(v) as i64);
            }
        }),
        _ => {}
    });
    if ok {
        Some(e)
    } else {
        None
    }
}

/// NFLOG's per-group sequence numbers: what the kernel numbered and never delivered is the gap.
pub struct SeqGap {
    pub last: u32,
    pub have: bool,
}

impl SeqGap {
    /// A fresh socket is a fresh instance, whose first message is numbered 0.
    pub fn fresh() -> SeqGap {
        SeqGap {
            last: u32::MAX,
            have: true,
        }
    }
    pub fn next(&mut self, seq: u32) -> u64 {
        if !self.have {
            self.last = seq;
            self.have = true;
            return 0;
        }
        let gap = seq.wrapping_sub(self.last).wrapping_sub(1);
        self.last = seq;
        if gap >= MAX_PLAUSIBLE_GAP {
            return 0;
        }
        gap as u64
    }
}

/// What a logged packet says, as it stood at that point in the ruleset.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Packet {
    pub proto: u8,
    pub dscp: u8,
    pub ttl: u8,
    pub syn: bool,
    pub ack: bool,
    pub mss: u16,
    pub mark: u32,
    pub conn_mark: u32,
}

/// Where an IPv6 walk over the extension headers ended.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    /// At the transport header (or a protocol with none): l4 is what follows.
    Transport,
    /// A header was cut short, or there were too many to walk: l4 is empty and proto is the number
    /// of the header that could not be read.
    Cut,
    /// A fragment other than the first: l4 is empty and inner is the protocol it carries.
    LaterFragment { inner: u8 },
}

#[derive(Clone, Copy, Debug)]
pub struct Walk<'a> {
    pub proto: u8,
    pub l4: &'a [u8],
    pub end: End,
}

/// The most extension headers walked. A packet copied for a log is at most a few hundred bytes and a
/// header takes at least eight, so more than this is a packet built to run the walk on.
const MAX_EXT: usize = 32;

/// Walks an IPv6 packet's extension headers from the first's number and the bytes after the fixed
/// header: hop-by-hop, routing, destination options, authentication (whose length is in 4-byte
/// units, not 8), and the fragment header. One walker for the helper and for logd, so the same packet
/// gets the same ports and flags from both.
pub fn ip6_walk(first: u8, after: &[u8]) -> Walk<'_> {
    let mut next = first;
    let mut rest = after;
    for _ in 0..MAX_EXT {
        match next {
            51 => {
                if rest.len() < 8 {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::Cut,
                    };
                }
                let n = (rest[1] as usize + 2) * 4;
                if rest.len() < n {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::Cut,
                    };
                }
                next = rest[0];
                rest = &rest[n..];
            }
            0 | 43 | 60 => {
                if rest.len() < 8 {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::Cut,
                    };
                }
                let n = (rest[1] as usize + 1) * 8;
                if rest.len() < n {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::Cut,
                    };
                }
                next = rest[0];
                rest = &rest[n..];
            }
            44 => {
                if rest.len() < 8 {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::Cut,
                    };
                }
                if be16(&rest[2..4]) & 0xfff8 != 0 {
                    return Walk {
                        proto: next,
                        l4: &[],
                        end: End::LaterFragment { inner: rest[0] },
                    };
                }
                next = rest[0];
                rest = &rest[8..];
            }
            _ => {
                return Walk {
                    proto: next,
                    l4: rest,
                    end: End::Transport,
                }
            }
        }
    }
    Walk {
        proto: next,
        l4: &[],
        end: End::Cut,
    }
}

/// parsePacket: IPv4, or IPv6 with its extension headers walked, then TCP's flags and MSS.
pub fn parse_packet(b: &[u8]) -> Option<Packet> {
    if b.is_empty() {
        return None;
    }
    let mut p = Packet::default();
    let l4: &[u8];
    match b[0] >> 4 {
        4 => {
            if b.len() < 20 {
                return None;
            }
            let ihl = (b[0] & 0x0f) as usize * 4;
            p.dscp = b[1] >> 2;
            p.ttl = b[8];
            p.proto = b[9];
            // ihl under 20 is not a header: the transport is not read from inside it (as logd's parse)
            if be16(&b[6..8]) & 0x1fff != 0 || ihl < 20 || b.len() < ihl {
                return Some(p);
            }
            l4 = &b[ihl..];
        }
        6 => {
            if b.len() < 40 {
                return None;
            }
            p.dscp = ((be16(&b[0..2]) >> 6) as u8) & 0x3f;
            p.ttl = b[7];
            let w = ip6_walk(b[6], &b[40..]);
            match w.end {
                End::Transport => {
                    p.proto = w.proto;
                    l4 = w.l4;
                }
                // a header cut short: nothing more is known, and a fragment says it is one
                End::Cut => {
                    if w.proto == 44 {
                        p.proto = 44;
                    }
                    return Some(p);
                }
                End::LaterFragment { .. } => {
                    p.proto = 44;
                    return Some(p);
                }
            }
        }
        _ => return None,
    }
    if p.proto == 6 && l4.len() >= 20 {
        let flags = l4[13];
        p.syn = flags & 0x02 != 0;
        p.ack = flags & 0x10 != 0;
        let off = (l4[12] >> 4) as usize * 4;
        if off >= 20 && l4.len() >= off {
            let mut o = &l4[20..off];
            while !o.is_empty() {
                if o[0] == 0 {
                    break;
                }
                if o[0] == 1 {
                    o = &o[1..];
                    continue;
                }
                if o.len() < 2 || (o[1] as usize) < 2 || o[1] as usize > o.len() {
                    break;
                }
                if o[0] == 2 && o[1] == 4 {
                    p.mss = be16(&o[2..4]);
                }
                o = &o[o[1] as usize..];
            }
        }
    }
    Some(p)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn nla(t: u16, v: &[u8]) -> Vec<u8> {
        let l = 4 + v.len();
        let mut b = vec![0u8; (l + 3) & !3];
        b[0..2].copy_from_slice(&(l as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&t.to_ne_bytes());
        b[4..4 + v.len()].copy_from_slice(v);
        b
    }

    pub fn nlmsg(typ: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        b[0..4].copy_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        b[4..6].copy_from_slice(&typ.to_ne_bytes());
        b[6..8].copy_from_slice(&flags.to_ne_bytes());
        b.extend_from_slice(payload);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
        b
    }

    pub fn ct_tuple(t: &Tuple) -> Vec<u8> {
        let mut ip = Vec::new();
        match (t.src, t.dst) {
            (Addr::V4(s), Addr::V4(d)) => {
                ip.extend(nla(1, &s));
                ip.extend(nla(2, &d));
            }
            (Addr::V6(s), Addr::V6(d)) => {
                ip.extend(nla(3, &s));
                ip.extend(nla(4, &d));
            }
            _ => {}
        }
        let mut proto = nla(1, &[t.proto]);
        proto.extend(nla(2, &t.sp.to_be_bytes()));
        proto.extend(nla(3, &t.dp.to_be_bytes()));
        let mut out = nla(1 | 0x8000, &ip);
        out.extend(nla(2 | 0x8000, &proto));
        out
    }

    fn tuples(v6: bool) -> (Tuple, Tuple) {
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
                sp: 40000,
                dp: 9,
            },
            Tuple {
                src: d,
                dst: s,
                proto: 17,
                sp: 9,
                dp: 40000,
            },
        )
    }

    // TestNetlinkParsers, again: both families, a log message with its connection, and new, update
    // and destroy events packed in one datagram, the update left out.
    #[test]
    fn parsers_read_both_families() {
        for v6 in [false, true] {
            let (o, r) = tuples(v6);
            let mut ct = nla(1 | 0x8000, &ct_tuple(&o));
            ct.extend(nla(2 | 0x8000, &ct_tuple(&r)));
            ct.extend(nla(12, &77u32.to_be_bytes()));
            ct.extend(nla(8, &0x1234u32.to_be_bytes()));
            let payload = [0x45u8, 0, 0, 28];
            let mut lm = vec![2u8, 0, 0xff, 0xfe];
            lm.extend(nla(10, b"rX\x00"));
            lm.extend(nla(2, &9u32.to_be_bytes()));
            lm.extend(nla(4, &3u32.to_be_bytes()));
            lm.extend(nla(9, &payload));
            lm.extend(nla(12, &41u32.to_be_bytes()));
            lm.extend(nla(18 | 0x8000, &ct));
            let dg = nlmsg(4 << 8, 0, &lm);
            let mut n = 0;
            messages(&dg, |typ, _, p| {
                let m = parse_log_message(typ, p).expect("a log message");
                assert_eq!(m.prefix, b"rX");
                assert_eq!(
                    (m.mark, m.ifin, m.seq, m.payload),
                    (9, 3, Some(41), Some(&payload[..]))
                );
                let c = parse_ct(m.ct.unwrap());
                assert_eq!((c.id, c.mark, c.orig, c.reply), (Some(77), 0x1234, o, r));
                n += 1;
            });
            assert_eq!(n, 1);

            let ev = |typ: u16, flags: u16, extra: &[u8]| {
                let mut b = vec![2u8, 0, 0, 0];
                b.extend(nla(1 | 0x8000, &ct_tuple(&o)));
                b.extend(nla(2 | 0x8000, &ct_tuple(&r)));
                b.extend(nla(12, &77u32.to_be_bytes()));
                b.extend_from_slice(extra);
                nlmsg(typ, flags, &b)
            };
            let counters = |a: u16, by: u64, p: u64| {
                let mut v = nla(1, &p.to_be_bytes());
                v.extend(nla(2, &by.to_be_bytes()));
                nla(a | 0x8000, &v)
            };
            let mut extra = counters(9, 1000, 10);
            extra.extend(counters(10, 2000, 20));
            extra.extend(nla(
                20 | 0x8000,
                &nla(1, &1_794_398_400_000_000_000u64.to_be_bytes()),
            ));
            let mut dg = ev(1 << 8, 0x400, &[]);
            dg.extend(ev(1 << 8, 0, &[]));
            dg.extend(ev(1 << 8 | 2, 0, &extra));
            let mut evs = Vec::new();
            messages(&dg, |typ, flags, p| {
                if let Some(e) = parse_ct_event(typ, flags, p) {
                    evs.push(e);
                }
            });
            assert_eq!(evs.len(), 2, "the update is left out");
            assert_eq!(
                evs[0],
                CtEvent {
                    id: 77,
                    orig: o,
                    reply: r,
                    ..Default::default()
                }
            );
            assert_eq!(
                evs[1],
                CtEvent {
                    destroy: true,
                    id: 77,
                    orig: o,
                    reply: r,
                    orig_b: 1000,
                    orig_p: 10,
                    reply_b: 2000,
                    reply_p: 20,
                    start: Some(1_794_398_400_000_000_000)
                }
            );
        }
    }

    #[test]
    fn seq_gaps() {
        let mut s = SeqGap::fresh();
        let gaps: Vec<u64> = [0u32, 1, 2, 7, 8].iter().map(|&q| s.next(q)).collect();
        assert_eq!(gaps, vec![0, 0, 0, 4, 0]);
        // Backwards is a new instance, not a loss; across the wrap is counted
        assert_eq!(s.next(3), 0);
        let mut w = SeqGap {
            last: u32::MAX - 1,
            have: true,
        };
        assert_eq!(w.next(1), 2);
    }

    #[test]
    fn packets_read_mss_behind_ipv6_extension_headers() {
        // IPv6, a hop-by-hop header of 8 bytes, then TCP SYN with MSS 1220 after a NOP
        let mut b = vec![0x60u8, 0, 0, 0, 0, 0, 0, 64];
        b.extend([0u8; 32]);
        b[6] = 0; // next: hop-by-hop
        b.extend([6u8, 0, 0, 0, 0, 0, 0, 0]);
        let mut tcp = vec![0u8; 20];
        tcp[12] = 7 << 4;
        tcp[13] = 0x02;
        tcp.extend([1u8, 2, 4, 0x04, 0xc4, 0, 0, 0]);
        b.extend(tcp);
        let p = parse_packet(&b).unwrap();
        assert_eq!(
            (p.proto, p.syn, p.ack, p.mss, p.ttl),
            (6, true, false, 1220, 64)
        );
        // The control: cut before the option, and the MSS is gone
        let p = parse_packet(&b[..b.len() - 8]).unwrap();
        assert_eq!(p.mss, 0);
        // IPv4, a later fragment: no transport header
        let mut v4 = vec![0x45u8, 0x28, 0, 40, 0, 0, 0, 10, 63, 6];
        v4.extend([0u8; 30]);
        let p = parse_packet(&v4).unwrap();
        assert_eq!((p.proto, p.dscp, p.ttl, p.syn), (6, 10, 63, false));
    }

    // An IPv4 header length under 5 words is not a header; the TCP flags were read from
    // inside the IP header. Control: the same packet with IHL 5 reads its flags.
    #[test]
    fn a_short_ipv4_header_length_gives_no_transport() {
        let mk = |ihl: u8| {
            let mut v = vec![0x40 | ihl, 0, 0, 60, 0, 0, 0, 0, 64, 6];
            v.extend([0u8; 10]); // checksum, addresses: the header is 20 bytes
                                 // 20 bytes of TCP at offset 20, flags SYN|ACK
            let mut tcp = vec![0u8; 20];
            tcp[12] = 5 << 4;
            tcp[13] = 0x12;
            v.extend(tcp);
            // bytes where an IHL of 0 would put the "TCP header" (offset 0): flags-looking 0x12
            v[13] = 0x12;
            v
        };
        let good = parse_packet(&mk(5)).unwrap();
        assert!(good.syn && good.ack, "control: syn {} ack {}", good.syn, good.ack);
        for ihl in [0u8, 1, 4] {
            let p = parse_packet(&mk(ihl)).unwrap();
            assert!(!p.syn && !p.ack, "ihl {ihl}: syn {} ack {}", p.syn, p.ack);
        }
    }
}
