//! Reading what comes in: syslog datagrams, the kernel's records, and the firewall's packets.

use crate::config::Config;
use crate::entry::{valid_utf8, Entry, NOTICE};
use crate::time::Time;
use flintwall_connlog::addr::Addr;

/// Which topic a daemon's syslog lines go under. The core adds to it.
const PROGRAM_TOPICS: &[(&str, &str)] = &[
    ("sshd", "auth"),
    ("sshd-session", "auth"),
    ("login", "auth"),
    ("flint-auth", "auth"),
    ("su", "auth"),
    ("pppd", "ppp"),
    ("xl2tpd", "l2tp"),
    ("bird", "bgp"),
    ("dhcpcd", "dhcp-client"),
    ("kea-dhcp4", "dhcp"),
    ("kea-dhcp6", "dhcp"),
    ("dnsmasq", "dhcp"),
    ("radvd", "dhcp"),
    ("unbound", "dns"),
    ("chronyd", "ntp"),
    ("snmpd", "snmp"),
    ("keepalived", "ha"),
    ("conntrackd", "ha"),
    ("smartd", "disk"),
    ("zed", "disk"),
    ("flintwalld", "system"),
    ("flintwall-web", "system"),
    ("flintwall-logd", "logging"),
];

/// A syslog line's topic: auth facilities are auth whatever sent them.
pub fn topic_for(c: &Config, program: &str, facility: i64) -> String {
    if facility == 4 || facility == 10 {
        return "auth".into();
    }
    if let Some(t) = c.programs.get(program) {
        return t.clone();
    }
    if program.starts_with("container/") {
        return "container".into();
    }
    PROGRAM_TOPICS
        .iter()
        .find(|(p, _)| *p == program)
        .map(|(_, t)| t.to_string())
        .unwrap_or_else(|| "system".into())
}

/// <PRI> from the front. A line without one is user.notice, as RFC 3164 says.
fn parse_pri(b: &[u8]) -> (i64, u8, &[u8]) {
    if b.len() > 2 && b[0] == b'<' {
        if let Some(end) = b[..b.len().min(5)].iter().position(|&c| c == b'>') {
            if end > 1 {
                if let Some(n) = atoi(&b[1..end]) {
                    if (0..192).contains(&n) {
                        return (n / 8, (n % 8) as u8, &b[end + 1..]);
                    }
                }
            }
        }
    }
    (1, NOTICE, b)
}

/// strconv.Atoi: an optional sign and digits.
fn atoi(b: &[u8]) -> Option<i64> {
    std::str::from_utf8(b).ok()?.parse::<i64>().ok()
}

fn trim_prefix<'a>(b: &'a [u8], p: &[u8]) -> &'a [u8] {
    b.strip_prefix(p).unwrap_or(b)
}

/// One datagram from /dev/log: what syslog(3) writes, "<PRI>Mmm dd hh:mm:ss TAG[PID]: MSG", or RFC
/// 5424. The time is when it arrived. pid and uid are the sender's own, from the socket, -1 when
/// unknown; the socket's pid wins over the tag's.
pub fn parse_syslog(b: &[u8], now: Time, pid: i64, uid: i64) -> Entry {
    let (fac, sev, mut rest) = parse_pri(b);
    let mut e = Entry {
        time: now,
        source: "syslog".into(),
        facility: fac,
        severity: sev,
        ..Entry::new()
    };
    if uid >= 0 {
        e.uid = Some(uid);
    }
    // A line that starts "1 " but has fewer than five header fields is the older form (L-15)
    let v1 = if rest.len() > 2 && rest[0] == b'1' && rest[1] == b' ' {
        let f: Vec<&[u8]> = rest[2..].splitn(6, |&c| c == b' ').collect();
        (f.len() >= 5).then_some(f)
    } else {
        None
    };
    if let Some(f) = v1 {
        {
            if f[2] != b"-" {
                e.program = valid_utf8(f[2]);
            }
            if let Some(p) = atoi(f[3]) {
                e.pid = p;
            }
            if f[4] != b"-" {
                e.event = valid_utf8(f[4]);
            }
            if f.len() == 6 {
                let msg = skip_sd(f[5]);
                e.message = valid_utf8(trim_prefix(msg, b"\xef\xbb\xbf"));
            }
        }
    } else {
        if rest.len() >= 16
            && rest[3] == b' '
            && rest[6] == b' '
            && rest[9] == b':'
            && rest[12] == b':'
            && rest[15] == b' '
        {
            rest = &rest[16..];
        }
        if let Some(tag_end) = rest
            .iter()
            .position(|&c| c == b':' || c == b'[' || c == b' ')
        {
            if tag_end > 0 && tag_end <= 64 {
                let tag = &rest[..tag_end];
                let mut r = &rest[tag_end..];
                if r[0] == b'[' {
                    if let Some(close) = r.iter().position(|&c| c == b']') {
                        if close > 0 {
                            if let Some(p) = atoi(&r[1..close]) {
                                e.pid = p;
                            }
                            r = &r[close + 1..];
                        }
                    }
                }
                if !r.is_empty() && r[0] == b':' {
                    e.program = valid_utf8(tag);
                    rest = trim_prefix(&r[1..], b" ");
                }
            }
        }
        e.message = valid_utf8(rest);
    }
    if pid > 0 {
        e.pid = pid;
    }
    e
}

/// Steps over RFC 5424's structured data.
fn skip_sd(b: &[u8]) -> &[u8] {
    if !b.is_empty() && b[0] == b'-' {
        return trim_prefix(&b[1..], b" ");
    }
    let mut i = 0;
    while i < b.len() && b[i] == b'[' {
        let mut quoted = false;
        i += 1;
        while i < b.len() {
            let c = b[i];
            if quoted {
                if c == b'\\' {
                    i += 1;
                } else if c == b'"' {
                    quoted = false;
                }
                i += 1;
                continue;
            }
            if c == b'"' {
                quoted = true;
            } else if c == b']' {
                i += 1;
                break;
            }
            i += 1;
        }
    }
    trim_prefix(&b[i.min(b.len())..], b" ")
}

#[derive(Debug, Default, PartialEq)]
pub struct Kmsg {
    pub seq: u64,
    pub facility: i64,
    pub severity: u8,
    pub message: String,
    pub fields: crate::entry::Fields,
}

/// What /dev/kmsg's reader has taken but the pipeline hasn't yet written: the kernel's record
/// number beside how many entries the intake had taken when it was offered. The number to save as
/// where reading got to is the last whose entries are all written, so a restart after a crash reads
/// again from the ring what was only in memory.
#[derive(Default)]
pub struct KmsgPending(std::collections::VecDeque<(u64, u64)>);

impl KmsgPending {
    pub fn push(&mut self, taken: u64, seq: u64) {
        self.0.push_back((taken, seq));
    }

    /// The highest record number whose entry is among the first `written` taken, if one is.
    pub fn settled(&mut self, written: u64) -> Option<u64> {
        let mut at = None;
        while let Some(&(t, seq)) = self.0.front() {
            if t > written {
                break;
            }
            at = Some(seq);
            self.0.pop_front();
        }
        at
    }
}

/// "pri,seq,usec,flags[,...];message\n KEY=value\n...".
pub fn parse_kmsg(b: &[u8]) -> Option<Kmsg> {
    let semi = b.iter().position(|&c| c == b';')?;
    let head: Vec<&[u8]> = b[..semi].split(|&c| c == b',').collect();
    if head.len() < 3 {
        return None;
    }
    let pri = atoi(head[0])?;
    let seq: u64 = std::str::from_utf8(head[1]).ok()?.parse().ok()?;
    let mut body = &b[semi + 1..];
    let mut dict: &[u8] = &[];
    if let Some(nl) = body.iter().position(|&c| c == b'\n') {
        dict = &body[nl + 1..];
        body = &body[..nl];
    }
    let mut r = Kmsg {
        seq,
        facility: pri >> 3,
        severity: (pri & 7) as u8,
        message: valid_utf8(&unescape_kmsg(body)),
        fields: Default::default(),
    };
    for l in dict.split(|&c| c == b'\n') {
        let l = trim_prefix(l, b" ");
        if let Some(eq) = l.iter().position(|&c| c == b'=') {
            r.fields.push(
                &String::from_utf8_lossy(&l[..eq]).to_lowercase(),
                &valid_utf8(&l[eq + 1..]),
            );
        }
    }
    Some(r)
}

/// Undoes the kernel's \xNN for unprintable bytes.
fn unescape_kmsg(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1] == b'x' {
            if let Ok(n) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("zz"), 16)
            {
                out.push(n);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// A kernel record as an entry. A line the firewall logged with log-target=kernel starts with its
/// prefix, and goes under firewall in the same format as NFLOG's.
pub fn kernel_entry(c: &Config, r: Kmsg, now: Time) -> Entry {
    if r.message.starts_with("fw:") {
        let (prefix, rest) = r.message.split_once(' ').unwrap_or((&r.message, ""));
        let mut fe = firewall_entry(
            c,
            &format!("{prefix} "),
            kernel_packet(rest),
            now,
            r.severity,
        );
        fe.source = "kernel".into();
        return fe;
    }
    Entry {
        time: now,
        source: "kernel".into(),
        topic: "system".into(),
        facility: r.facility,
        severity: r.severity,
        program: "kernel".into(),
        message: r.message,
        fields: r.fields,
        ..Entry::new()
    }
}

/// What a firewall line says about its packet.
#[derive(Debug, Default, PartialEq)]
pub struct FwPacket {
    pub in_: String,
    pub out: String,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub spt: String,
    pub dpt: String,
    pub length: String,
    pub ttl: String,
    pub hlim: String,
    pub flags: String,
    pub ct: String,
    pub family: String,
    pub icmp_type: String,
    pub icmp_code: String,
}

/// The kernel log's "IN=eth0 OUT= SRC=... DST=... LEN=60 ... PROTO=TCP SPT=1 DPT=2 SYN".
pub fn kernel_packet(s: &str) -> FwPacket {
    let mut p = FwPacket::default();
    let mut flags = Vec::new();
    for w in s.split_ascii_whitespace() {
        // An ICMP error carries the packet it answers in brackets: its addresses and ports are not this
        // packet's, and a sender chooses them (L-15)
        if w.starts_with('[') {
            break;
        }
        let Some((k, v)) = w.split_once('=') else {
            if matches!(
                w,
                "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG" | "ECE" | "CWR"
            ) {
                flags.push(w);
            }
            continue;
        };
        let v = v.to_string();
        match k {
            "IN" => p.in_ = v,
            "OUT" => p.out = v,
            "SRC" => p.src = v,
            "DST" => p.dst = v,
            "LEN" if p.length.is_empty() => p.length = v,
            "TTL" => p.ttl = v,
            "HOPLIMIT" => p.hlim = v,
            "PROTO" => p.proto = v.to_lowercase(),
            "SPT" => p.spt = v,
            "DPT" => p.dpt = v,
            "TYPE" => p.icmp_type = v,
            "CODE" => p.icmp_code = v,
            _ => {}
        }
    }
    p.flags = flags.join(",");
    p
}

/// What a built-in row does, by its name.
fn builtin_action(rule: &str) -> String {
    if let Some(a) = rule.strip_prefix("default-") {
        return a.to_string();
    }
    match rule {
        "invalid-drop" | "untracked-drop" | "stateless-miss" | "deny" => "drop".into(),
        _ => String::new(),
    }
}

/// The firewall's line: "fw action=drop rule=deny-iot-to-lan zone-pair=iot->lan in=vlan20 out=vlan10
/// proto=tcp src=192.0.2.10 spt=51515 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new", in
/// that order. A prefix that isn't the structured one is kept as prefix=, with no rule or zone pair.
pub fn firewall_entry(c: &Config, prefix: &str, p: FwPacket, now: Time, sev: u8) -> Entry {
    let mut e = Entry {
        time: now,
        source: "nflog".into(),
        topic: "firewall".into(),
        facility: 0,
        severity: sev,
        program: "kernel".into(),
        message: "fw".into(),
        ..Entry::new()
    };
    let prefix = prefix.trim_end_matches(['\0', ' ']);
    let mut f = crate::entry::Fields::default();
    let mut add = |k: &str, v: &str| {
        if !v.is_empty() {
            f.push(k, v);
        }
    };
    let (mut rule, mut pair) = (String::new(), String::new());
    if let Some(body) = prefix.strip_prefix("fw:") {
        if let Some((before, after)) = body.split_once(':') {
            if !after.is_empty() && !after.contains(':') {
                match before.split_once('>') {
                    Some((from, to)) if !from.is_empty() && !to.is_empty() => {
                        pair = format!("{from}->{to}");
                        rule = after.to_string();
                    }
                    _ if !before.contains('>') && !before.is_empty() => {
                        pair = before.to_string();
                        rule = after.to_string();
                    }
                    _ => {}
                }
            }
        }
    }
    if !rule.is_empty() {
        let action = c
            .rule_actions
            .get(&rule)
            .cloned()
            .unwrap_or_else(|| builtin_action(&rule));
        add("action", &action);
        add("rule", &rule);
        add("zone-pair", &pair);
        e.object = rule.clone();
    } else {
        add("prefix", prefix);
    }
    add("in", &p.in_);
    add("out", &p.out);
    add("proto", &p.proto);
    add("src", &p.src);
    add("spt", &p.spt);
    add("dst", &p.dst);
    add("dpt", &p.dpt);
    add("type", &p.icmp_type);
    add("code", &p.icmp_code);
    add("len", &p.length);
    if !p.hlim.is_empty() {
        add("hlim", &p.hlim);
    } else {
        add("ttl", &p.ttl);
    }
    add("flags", &p.flags);
    add("ct", &p.ct);
    e.fields = f;
    e
}

fn proto_name(n: u8) -> String {
    match n {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "icmpv6".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        132 => "sctp".into(),
        n => n.to_string(),
    }
}

fn addr_string(b: &[u8]) -> String {
    let mut v = Vec::new();
    if let Some(a) = Addr::from_slice(b) {
        a.append_to(&mut v);
    }
    String::from_utf8(v).unwrap_or_default()
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// An IPv4 or IPv6 packet as NFLOG gives it. IPv6's extension headers are walked, so a TCP header
/// after a hop-by-hop or fragment header is still found; a later fragment has no ports.
pub fn packet_fields(b: &[u8]) -> FwPacket {
    let mut p = FwPacket::default();
    if b.is_empty() {
        return p;
    }
    let proto: u8;
    let mut l4: &[u8] = &[];
    match b[0] >> 4 {
        4 => {
            if b.len() < 20 {
                return p;
            }
            p.family = "ipv4".into();
            let ihl = (b[0] & 0x0f) as usize * 4;
            p.src = addr_string(&b[12..16]);
            p.dst = addr_string(&b[16..20]);
            p.length = be16(&b[2..4]).to_string();
            p.ttl = b[8].to_string();
            proto = b[9];
            let frag = be16(&b[6..8]) & 0x1fff;
            if ihl >= 20 && b.len() >= ihl && frag == 0 {
                l4 = &b[ihl..];
            }
        }
        6 => {
            if b.len() < 40 {
                return p;
            }
            p.family = "ipv6".into();
            p.src = addr_string(&b[8..24]);
            p.dst = addr_string(&b[24..40]);
            p.length = (be16(&b[4..6]) as u32 + 40).to_string();
            p.hlim = b[7].to_string();
            let w = flintwall_connlog::nl::ip6_walk(b[6], &b[40..]);
            match w.end {
                flintwall_connlog::nl::End::LaterFragment { inner } => proto = inner,
                _ => {
                    proto = w.proto;
                    l4 = w.l4;
                }
            }
        }
        _ => return p,
    }
    p.proto = proto_name(proto);
    match proto {
        6 if l4.len() >= 14 => {
            p.spt = be16(&l4[0..2]).to_string();
            p.dpt = be16(&l4[2..4]).to_string();
            let names = [
                (0x02, "SYN"),
                (0x10, "ACK"),
                (0x01, "FIN"),
                (0x04, "RST"),
                (0x08, "PSH"),
                (0x20, "URG"),
                (0x40, "ECE"),
                (0x80, "CWR"),
            ];
            p.flags = names
                .iter()
                .filter(|(bit, _)| l4[13] & bit != 0)
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
                .join(",");
        }
        17 | 132 if l4.len() >= 4 => {
            p.spt = be16(&l4[0..2]).to_string();
            p.dpt = be16(&l4[2..4]).to_string();
        }
        1 | 58 if l4.len() >= 2 => {
            p.icmp_type = l4[0].to_string();
            p.icmp_code = l4[1].to_string();
        }
        _ => {}
    }
    p
}

/// conntrack's ctinfo, as NFLOG gives it.
pub fn ct_state(info: u32) -> String {
    match info {
        0 | 3 => "established",
        1 | 4 => "related",
        2 => "new",
        _ => "",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::defaults;
    use crate::entry::{ERR, INFO, WARNING};

    fn t0() -> Time {
        Time::parse_rfc3339("2026-11-11T12:00:00Z").unwrap()
    }

    /// The program and the event a sender chose are escaped as the message is. Controls: an
    /// ordinary tag and event are as they were sent, for both forms.
    #[test]
    fn a_senders_program_and_event_are_escaped() {
        let e = parse_syslog(b"<14>Nov 11 12:00:00 evil\x1bcprog[7]: hello", t0(), 1, 0);
        assert_eq!(e.program, "evil\\x1bcprog");
        let e = parse_syslog(b"<14>1 2026-11-11T12:00:00Z h ev\x1bil 7 ev\x07ent - hi", t0(), 1, 0);
        assert_eq!((e.program.as_str(), e.event.as_str()), ("ev\\x1bil", "ev\\x07ent"));
        let e = parse_syslog(b"<14>Nov 11 12:00:00 sshd[7]: hello", t0(), 1, 0);
        assert_eq!(e.program, "sshd");
        let e = parse_syslog(b"<14>1 2026-11-11T12:00:00Z h prog 7 login - hi", t0(), 1, 0);
        assert_eq!((e.program.as_str(), e.event.as_str()), ("prog", "login"));
    }

    #[test]
    fn syslog_bsd_and_5424() {
        let e = parse_syslog(
            b"<38>Nov 11 12:00:00 sshd[123]: Accepted publickey for root",
            t0(),
            -1,
            0,
        );
        assert_eq!(
            (e.facility, e.severity, e.program.as_str(), e.pid, e.uid),
            (4, INFO, "sshd", 123, Some(0))
        );
        assert_eq!(e.message, "Accepted publickey for root");
        let e = parse_syslog(b"<38>Nov 11 12:00:00 sshd[123]: x", t0(), 999, -1);
        assert_eq!((e.pid, e.uid), (999, None), "the socket's pid wins");
        let e = parse_syslog(
            br#"<165>1 2026-11-11T12:00:00Z host app 77 ID47 [ex@32473 a="x]y"][b c="d"] BOMhello"#,
            t0(),
            -1,
            -1,
        );
        assert_eq!(
            (
                e.facility,
                e.severity,
                e.program.as_str(),
                e.pid,
                e.event.as_str()
            ),
            (20, 5, "app", 77, "ID47")
        );
        assert_eq!(e.message, "BOMhello");
        let e = parse_syslog(b"no pri at all\n", t0(), -1, -1);
        assert_eq!(
            (
                e.facility,
                e.severity,
                e.message.as_str(),
                e.program.as_str()
            ),
            (1, NOTICE, "no pri at all", "")
        );
        let e = parse_syslog(b"<11>tag: line\nforged", t0(), -1, -1);
        assert_eq!((e.severity, e.message.as_str()), (ERR, "line\\nforged"));
    }

    // L-15: "<13>1 file copied" is not a version 1 header (too few fields), so its text is kept; the
    // control is a full header, which still reads its fields.
    #[test]
    fn a_short_5424_header_keeps_its_text() {
        let e = parse_syslog(b"<13>1 file copied", t0(), -1, -1);
        assert_eq!(e.message, "1 file copied");
        let e = parse_syslog(b"<13>1 2026-11-11T12:00:00Z host app 77 ID47 - hello", t0(), -1, -1);
        assert_eq!((e.program.as_str(), e.message.as_str()), ("app", "hello"));
    }

    // L-15: an ICMP error's inner packet does not overwrite the outer one's addresses, protocol and ports.
    // The control: a plain UDP line still has its ports.
    #[test]
    fn an_icmp_errors_inner_packet_is_not_the_packets() {
        let p = kernel_packet("IN=eth0 OUT= SRC=192.0.2.1 DST=198.51.100.1 LEN=56 TTL=64 PROTO=ICMP TYPE=3 CODE=1 [SRC=198.51.100.1 DST=203.0.113.9 LEN=28 PROTO=UDP SPT=53 DPT=40000 ]");
        assert_eq!((p.src.as_str(), p.dst.as_str(), p.proto.as_str()), ("192.0.2.1", "198.51.100.1", "icmp"));
        assert_eq!((p.spt.as_str(), p.dpt.as_str(), p.icmp_type.as_str()), ("", "", "3"));
        let p = kernel_packet("IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 LEN=56 HOPLIMIT=64 PROTO=ICMPv6 TYPE=1 CODE=4 [SRC=2001:db8::2 DST=2001:db8::9 PROTO=UDP SPT=53 DPT=40000 ]");
        assert_eq!((p.src.as_str(), p.dst.as_str(), p.spt.as_str()), ("2001:db8::1", "2001:db8::2", ""));
        let p = kernel_packet("IN=eth0 OUT= SRC=192.0.2.1 DST=198.51.100.1 PROTO=UDP SPT=53 DPT=40000");
        assert_eq!((p.spt.as_str(), p.dpt.as_str()), ("53", "40000"));
    }

    #[test]
    fn kmsg_records() {
        let r = parse_kmsg(b"4,1234,5678,-;fw:lan>wan:deny IN=eth0 OUT=eth1 SRC=192.0.2.1\\x0a\n SUBSYSTEM=net\n DEVICE=n2\n").unwrap();
        assert_eq!((r.seq, r.facility, r.severity), (1234, 0, WARNING));
        assert_eq!(r.message, "fw:lan>wan:deny IN=eth0 OUT=eth1 SRC=192.0.2.1");
        assert_eq!(
            r.fields,
            crate::entry::Fields::of(&[("subsystem", "net"), ("device", "n2")])
        );
        assert!(parse_kmsg(b"garbage").is_none());
        let e = kernel_entry(&defaults(), r, t0());
        assert_eq!(
            (
                e.topic.as_str(),
                e.source.as_str(),
                e.field("rule"),
                e.field("zone-pair"),
                e.field("action")
            ),
            ("firewall", "kernel", "deny", "lan->wan", "drop")
        );
    }

    #[test]
    fn firewall_line_is_system_mds_format() {
        let mut c = defaults();
        c.rule_actions
            .insert("deny-iot-to-lan".into(), "drop".into());
        let p = FwPacket {
            in_: "vlan20".into(),
            out: "vlan10".into(),
            proto: "tcp".into(),
            src: "192.0.2.10".into(),
            spt: "51515".into(),
            dst: "198.51.100.20".into(),
            dpt: "443".into(),
            length: "60".into(),
            ttl: "63".into(),
            flags: "SYN".into(),
            ct: "new".into(),
            ..Default::default()
        };
        let e = firewall_entry(&c, "fw:iot>lan:deny-iot-to-lan ", p, t0(), WARNING);
        assert_eq!(e.text(), "fw action=drop rule=deny-iot-to-lan zone-pair=iot->lan in=vlan20 out=vlan10 proto=tcp src=192.0.2.10 spt=51515 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new");
        let e = firewall_entry(&c, "my own prefix", FwPacket::default(), t0(), WARNING);
        assert_eq!(e.text(), "fw prefix=\"my own prefix\"");
        let e = firewall_entry(&c, "fw:unzoned:deny ", FwPacket::default(), t0(), WARNING);
        assert_eq!(e.field("zone-pair"), "unzoned");
    }

    #[test]
    fn packets_both_families() {
        let mut v4 = vec![
            0x45, 0, 0, 60, 0, 0, 0x40, 0, 63, 6, 0, 0, 192, 0, 2, 10, 198, 51, 100, 20,
        ];
        v4.extend_from_slice(&[
            0xc9, 0x3b, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ]);
        let p = packet_fields(&v4);
        assert_eq!(
            (
                p.src.as_str(),
                p.dst.as_str(),
                p.spt.as_str(),
                p.dpt.as_str(),
                p.flags.as_str(),
                p.ttl.as_str(),
                p.length.as_str()
            ),
            (
                "192.0.2.10",
                "198.51.100.20",
                "51515",
                "443",
                "SYN",
                "63",
                "60"
            )
        );
        // IPv6, a hop-by-hop header, then UDP
        let mut v6 = vec![0x60, 0, 0, 0, 0, 16, 0, 64];
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
        v6.extend_from_slice(&[0x13, 0x88, 0x00, 0x35, 0, 8, 0, 0]);
        let p = packet_fields(&v6);
        assert_eq!(
            (
                p.src.as_str(),
                p.dst.as_str(),
                p.proto.as_str(),
                p.spt.as_str(),
                p.dpt.as_str(),
                p.hlim.as_str(),
                p.length.as_str()
            ),
            (
                "2001:db8::1",
                "2001:db8::2",
                "udp",
                "5000",
                "53",
                "64",
                "56"
            )
        );
        // A later fragment: no ports rather than wrong ones
        let mut frag = v6[..40].to_vec();
        frag[6] = 44;
        frag.extend_from_slice(&[17, 0, 0x00, 0x10, 0, 0, 0, 1]);
        frag.extend_from_slice(&[0x13, 0x88, 0x00, 0x35]);
        let p = packet_fields(&frag);
        assert_eq!((p.proto.as_str(), p.spt.as_str()), ("udp", ""));
        // ICMPv6
        let mut ic = v6[..40].to_vec();
        ic[6] = 58;
        ic.extend_from_slice(&[128, 0, 0, 0]);
        let p = packet_fields(&ic);
        assert_eq!(
            (p.proto.as_str(), p.icmp_type.as_str(), p.icmp_code.as_str()),
            ("icmpv6", "128", "0")
        );
        assert_eq!(packet_fields(&[0x45, 0]), FwPacket::default());
    }

    /// The connection-log helper and logd read the same IPv6 packet the same way, whatever
    /// chain of extension headers it carries, authentication header included. The packets are built
    /// here from the RFCs' layouts (AH's length is in 4-byte units less 2, the others' in 8-byte units
    /// less 1); the expected ports and flags are what was put in them. The control is a plain TCP
    /// packet, and a packet whose chain is cut short, which neither may invent ports for.
    #[test]
    fn both_parsers_read_ipv6_with_an_authentication_header_alike() {
        use flintwall_connlog::nl::parse_packet;
        let head = |next: u8, payload: usize| {
            let mut h = vec![0x60, 0, 0, 0, (payload >> 8) as u8, payload as u8, next, 64];
            h.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            h.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            h
        };
        // hop-by-hop, routing and destination options: 8 bytes each (length field 0)
        let eight = |next: u8| vec![next, 0, 0, 0, 0, 0, 0, 0];
        // AH with a 12-byte ICV: 12 + 12 = 24 bytes, length field 4
        let ah = |next: u8| {
            let mut a = vec![next, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
            a.extend_from_slice(&[0xaa; 12]);
            a
        };
        let tcp_syn = vec![
            0xc9, 0x3b, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ];
        let mk = |chain: Vec<(u8, Vec<u8>)>, l4: &[u8]| {
            // chain: the header number of each extension header with its bytes, in order
            let mut body = Vec::new();
            for (_, b) in &chain {
                body.extend_from_slice(b);
            }
            body.extend_from_slice(l4);
            let first = chain.first().map(|c| c.0).unwrap_or(6);
            let mut p = head(first, body.len());
            p.extend_from_slice(&body);
            p
        };
        let cases: Vec<(&str, Vec<u8>, &str, &str)> = vec![
            ("plain tcp", mk(vec![], &tcp_syn), "tcp", "51515"),
            (
                "hop-by-hop, tcp",
                mk(vec![(0, eight(6))], &tcp_syn),
                "tcp",
                "51515",
            ),
            ("ah, tcp", mk(vec![(51, ah(6))], &tcp_syn), "tcp", "51515"),
            (
                "hop-by-hop, ah, destination options, tcp",
                mk(vec![(0, eight(51)), (51, ah(60)), (60, eight(6))], &tcp_syn),
                "tcp",
                "51515",
            ),
            (
                "nine headers, tcp",
                mk(
                    (0..9)
                        .map(|i| {
                            (
                                if i == 0 { 0 } else { 60 },
                                eight(if i == 8 { 6 } else { 60 }),
                            )
                        })
                        .collect(),
                    &tcp_syn,
                ),
                "tcp",
                "51515",
            ),
            // an AH cut off before its ICV: no ports, and the same protocol from both
            (
                "ah cut short",
                mk(vec![(51, ah(6)[..16].to_vec())], &[]),
                "51",
                "",
            ),
        ];
        for (name, pkt, proto, spt) in cases {
            let f = packet_fields(&pkt);
            assert_eq!(
                (f.proto.as_str(), f.spt.as_str()),
                (proto, spt),
                "logd: {name}"
            );
            let c = parse_packet(&pkt).unwrap();
            let syn = spt == "51515";
            assert_eq!(c.syn, syn, "helper's SYN: {name}");
            assert_eq!(f.flags == "SYN", syn, "logd's flags: {name}: {}", f.flags);
            if syn {
                assert_eq!(c.proto, 6, "helper's protocol: {name}");
            }
        }
    }

    #[test]
    fn topics_by_program_and_facility() {
        let mut c = defaults();
        assert_eq!(topic_for(&c, "anything", 10), "auth");
        assert_eq!(topic_for(&c, "unbound", 3), "dns");
        assert_eq!(topic_for(&c, "container/web", 3), "container");
        assert_eq!(topic_for(&c, "mystery", 3), "system");
        c.programs.insert("mystery".into(), "tool".into());
        assert_eq!(topic_for(&c, "mystery", 3), "tool");
    }

    /// Only a record whose entry the pipeline has written is where reading may be said to have
    /// got to.
    #[test]
    fn kmsg_position_is_the_last_record_written() {
        let mut p = KmsgPending::default();
        // record 10 was the 1st entry taken, 11 the 2nd, 12 and 13 the 5th and 6th (others between)
        p.push(1, 10);
        p.push(2, 11);
        p.push(5, 12);
        p.push(6, 13);
        assert_eq!(p.settled(0), None, "nothing written: nothing is safe");
        assert_eq!(p.settled(1), Some(10));
        assert_eq!(p.settled(1), None, "already given");
        assert_eq!(p.settled(4), Some(11), "12 waits for the 5th entry");
        assert_eq!(p.settled(6), Some(13), "the newest settled wins");
    }
}
