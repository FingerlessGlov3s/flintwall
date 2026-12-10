//! A record as a remote action sends it: RFC 3164, RFC 5424, CEF or GELF, and its framing.

use crate::entry::{facility_name, sanitize, Entry};
use crate::jread::append_float;
use crate::time::Time;
use flintwall_connlog::json::{append_i64, append_str, append_u64};

/// One message on its way to a collector, with the action's sequence number.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub seq: u64,
    /// How many were lost just before this one, as the queue was full.
    pub gap: u64,
    pub fac: i64,
    pub e: Entry,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Formatter {
    pub format: String,
    pub host: String,
    pub precision: String,
    pub version: String,
}

impl Formatter {
    fn pri(&self, r: &Record) -> i64 {
        r.fac * 8 + r.e.severity as i64
    }

    fn tag(e: &Entry) -> String {
        let p = if e.program.is_empty() {
            "flintwall"
        } else {
            &e.program
        };
        let mut out: String = p
            .chars()
            .map(|c| {
                if c <= ' ' || c > '~' || c == '[' || c == ']' || c == ':' {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        if out.len() > 32 {
            // Go cuts the bytes; every byte here is ASCII
            out.truncate(32);
        }
        out
    }

    /// The MSGID, to RFC 5424's grammar: 1 to 32 printable ASCII characters (33 to 126), or "-". The
    /// event can come from a local process by way of /dev/log, so anything else becomes "_"; a break
    /// or a space in it would start a forged field or line at the collector. The entry keeps
    /// what it was given.
    fn msgid(e: &Entry) -> String {
        let id = if !e.event.is_empty() {
            e.event.as_str()
        } else if !e.topic.is_empty() {
            e.topic.as_str()
        } else {
            return "-".into();
        };
        id.chars()
            .map(|c| if ('!'..='~').contains(&c) { c } else { '_' })
            .take(32)
            .collect()
    }

    /// The host as RFC 5424's HOSTNAME: printable ASCII with no space, at most 255 characters, and
    /// anything else `_`. An entry's host is its submitter's to choose; a newline or a space in it
    /// would start a forged record or shift the fields after it.
    fn host_of(&self, e: &Entry) -> String {
        let h = if !e.host.is_empty() {
            e.host.as_str()
        } else if !self.host.is_empty() {
            self.host.as_str()
        } else {
            return "-".into();
        };
        h.chars()
            .map(|c| if ('!'..='~').contains(&c) { c } else { '_' })
            .take(255)
            .collect()
    }

    fn rfc3339(&self, t: &Time) -> String {
        let mut v = Vec::with_capacity(32);
        let digits = match self.precision.as_str() {
            "seconds" => 0,
            "microseconds" => 6,
            _ => 3,
        };
        t.to_utc().append_rfc3339(&mut v, digits);
        String::from_utf8(v).unwrap()
    }

    /// The record, one line, never holding a newline.
    pub fn format(&self, r: &Record) -> Vec<u8> {
        let e = &r.e;
        match self.format.as_str() {
            "rfc3164" => {
                // BSD time in the box's own zone, which is what the format means
                let pid = if e.pid > 0 {
                    format!("[{}]", e.pid)
                } else {
                    String::new()
                };
                format!(
                    "<{}>{} {} {}{}: {}",
                    self.pri(r),
                    e.time.to_local().stamp(),
                    self.host_of(e),
                    Self::tag(e),
                    pid,
                    seq_text(r)
                )
                .into_bytes()
            }
            "cef" => format!(
                "<{}>{} {} {}",
                self.pri(r),
                e.time.to_local().stamp(),
                self.host_of(e),
                self.cef(r)
            )
            .into_bytes(),
            "gelf" => self.gelf(r),
            _ => {
                let procid = if e.pid > 0 {
                    e.pid.to_string()
                } else {
                    "-".into()
                };
                let msgid = Self::msgid(e);
                // sequenceId runs 1 to 2147483647, then starts again at 1
                let sd = if r.seq > 0 {
                    format!("[meta sequenceId=\"{}\"]", (r.seq - 1) % 2147483647 + 1)
                } else {
                    "-".into()
                };
                let mut text = sanitize(&e.wire_text());
                if !e.topic.is_empty() {
                    text = format!("topic={} {}", sanitize(&e.topic), text);
                }
                format!(
                    "<{}>1 {} {} {} {} {} {} {}",
                    self.pri(r),
                    self.rfc3339(&e.time),
                    self.host_of(e),
                    Self::tag(e),
                    procid,
                    msgid,
                    sd,
                    text
                )
                .into_bytes()
            }
        }
    }

    fn cef(&self, r: &Record) -> String {
        let e = &r.e;
        let id = if e.event.is_empty() {
            &e.topic
        } else {
            &e.event
        };
        let name = if e.message.is_empty() { id } else { &e.message };
        let mut ext: Vec<String> = Vec::new();
        let mut add = |k: &str, v: &str| ext.push(format!("{k}={}", cef_value(v)));
        add("rt", &e.time.unix_millis().to_string());
        if r.seq > 0 {
            add("cnt", "1");
            add("cn1Label", "sequence");
            add("cn1", &r.seq.to_string());
        }
        if e.topic == "firewall" {
            for (k, v) in e.fields.iter() {
                let ck = match k {
                    "action" => Some("act"),
                    "src" => Some("src"),
                    "spt" => Some("spt"),
                    "dst" => Some("dst"),
                    "dpt" => Some("dpt"),
                    "proto" => Some("proto"),
                    "in" => Some("deviceInboundInterface"),
                    "out" => Some("deviceOutboundInterface"),
                    _ => None,
                };
                if let Some(ck) = ck {
                    add(ck, v);
                } else if k == "zone-pair" {
                    add("cs1Label", "zonePair");
                    add("cs1", v);
                } else if k == "rule" {
                    add("cs2Label", "rule");
                    add("cs2", v);
                }
            }
        }
        add("msg", &sanitize(&e.wire_text()));
        const SEV: [i32; 8] = [10, 9, 8, 7, 5, 3, 2, 1];
        format!(
            "CEF:0|Flintwall|Flintwall|{}|{}|{}|{}|{}",
            cef_header(&self.version),
            cef_header(id),
            cef_header(name),
            SEV[(e.severity as usize).min(7)],
            ext.join(" ")
        )
    }

    /// GELF 1.1: every field its own, so a collector needs no extractors. As json.Marshal of a map:
    /// keys sorted.
    fn gelf(&self, r: &Record) -> Vec<u8> {
        let e = &r.e;
        enum V {
            S(String),
            I(i64),
            U(u64),
            F(f64),
        }
        let mut m: std::collections::BTreeMap<String, V> = std::collections::BTreeMap::new();
        m.insert("version".into(), V::S("1.1".into()));
        m.insert("host".into(), V::S(self.host_of(e)));
        m.insert("short_message".into(), V::S(sanitize(&e.wire_text())));
        m.insert(
            "timestamp".into(),
            V::F(gelf_time(&e.time, &self.precision)),
        );
        m.insert("level".into(), V::I(e.severity as i64));
        m.insert("_topic".into(), V::S(e.topic.clone()));
        m.insert("_facility".into(), V::S(facility_name(r.fac).into()));
        m.insert("_source".into(), V::S(e.source.clone()));
        if r.seq > 0 {
            m.insert("_sequence".into(), V::U(r.seq));
        }
        if !e.program.is_empty() {
            m.insert("_program".into(), V::S(e.program.clone()));
        }
        if e.pid > 0 {
            m.insert("_pid".into(), V::I(e.pid));
        }
        if !e.object.is_empty() {
            m.insert("_object".into(), V::S(e.object.clone()));
        }
        if !e.event.is_empty() {
            m.insert("_event".into(), V::S(e.event.clone()));
        }
        for (k, v) in e.fields.iter() {
            let mut k = gelf_key(k);
            if k == "id" {
                k = "id_".into(); // _id is reserved
            }
            if m.contains_key(&format!("_{k}")) {
                k = format!("field_{k}");
            }
            m.insert(format!("_{k}"), V::S(v.to_string()));
        }
        let mut b = Vec::with_capacity(256);
        b.push(b'{');
        for (i, (k, v)) in m.iter().enumerate() {
            if i > 0 {
                b.push(b',');
            }
            append_str(&mut b, k.as_bytes());
            b.push(b':');
            match v {
                V::S(s) => append_str(&mut b, s.as_bytes()),
                V::I(n) => append_i64(&mut b, *n),
                V::U(n) => append_u64(&mut b, *n),
                V::F(f) => append_float(&mut b, *f),
            }
        }
        b.push(b'}');
        b
    }
}

/// `[^\w.\-]` to `_`, a rune at a time, as Go's regexp replaces them.
fn gelf_key(k: &str) -> String {
    let b = k.as_bytes();
    let mut out = String::with_capacity(k.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
            out.push(c as char);
            i += 1;
        } else {
            out.push('_');
            i += crate::entry::utf8_width(&b[i..]).max(1);
        }
    }
    out
}

fn gelf_time(t: &Time, precision: &str) -> f64 {
    let us = t.unix_micros() as f64 / 1e6;
    match precision {
        "seconds" => us.floor(),
        "microseconds" => us,
        _ => (us * 1000.0).floor() / 1000.0,
    }
}

fn cef_header(s: &str) -> String {
    sanitize(s).replace('\\', "\\\\").replace('|', "\\|")
}

fn cef_value(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '=' => o.push_str("\\="),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c => o.push(c),
        }
    }
    o
}

/// The message with the action's sequence number, so a collector reading only text sees a gap.
fn seq_text(r: &Record) -> String {
    let t = sanitize(&r.e.wire_text());
    if r.seq == 0 {
        t
    } else {
        format!("{t} seq={}", r.seq)
    }
}

/// A formatted message wrapped for its transport: TCP and TLS syslog octet-counted (RFC 6587 3.4.1,
/// RFC 5425), GELF over a stream ended with a NUL.
pub fn frame(format: &str, protocol: &str, msg: Vec<u8>, out: &mut Vec<u8>) {
    if protocol == "udp" {
        out.extend_from_slice(&msg);
        return;
    }
    if format == "gelf" {
        out.extend_from_slice(&msg);
        out.push(0);
        return;
    }
    append_u64(out, msg.len() as u64);
    out.push(b' ');
    out.extend_from_slice(&msg);
}

/// The line an action gets about what it lost.
pub fn drop_notice(action: &str, n: u64, reason: &str, at: Time) -> Entry {
    Entry {
        time: at,
        source: "logd".into(),
        topic: "logging".into(),
        severity: crate::entry::WARNING,
        facility: 5,
        program: "flintwall-logd".into(),
        event: "dropped".into(),
        object: action.into(),
        message: "logging:".into(),
        fields: crate::entry::Fields::of(&[
            ("action", action),
            ("dropped", &n.to_string()),
            ("reason", reason),
        ]),
        ..Entry::new()
    }
}

/// A record's spool form: json.Marshal of Go's record, {"seq","gap" if any,"fac","e"}.
pub fn record_json(r: &Record) -> Vec<u8> {
    let mut b = Vec::with_capacity(320);
    b.extend_from_slice(b"{\"seq\":");
    append_u64(&mut b, r.seq);
    if r.gap != 0 {
        b.extend_from_slice(b",\"gap\":");
        append_u64(&mut b, r.gap);
    }
    b.extend_from_slice(b",\"fac\":");
    append_i64(&mut b, r.fac);
    b.extend_from_slice(b",\"e\":");
    r.e.append_json(&mut b);
    b.push(b'}');
    b
}

pub fn parse_record(b: &[u8]) -> Result<Record, String> {
    use crate::jread::{key, P};
    let mut p = P::new(b);
    let mut r = Record {
        seq: 0,
        gap: 0,
        fac: 0,
        e: Entry::new(),
    };
    p.object(|p, k| {
        if p.null()? {
            return Ok(());
        }
        if key(k, "seq") {
            r.seq = p.u64()?;
        } else if key(k, "gap") {
            r.gap = p.u64()?;
        } else if key(k, "fac") {
            r.fac = p.i64()?;
        } else if key(k, "e") {
            r.e = Entry::read(p)?;
        } else {
            p.skip()?;
        }
        Ok(())
    })?;
    p.end()?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{INFO, WARNING};

    fn rec() -> Record {
        let t = Time::parse_rfc3339("2026-11-11T12:00:00.123456Z").unwrap();
        Record {
            seq: 5,
            gap: 0,
            fac: 3,
            e: Entry {
                time: t,
                source: "syslog".into(),
                topic: "dns".into(),
                severity: INFO,
                program: "unbound".into(),
                pid: 9,
                message: "query".into(),
                fields: crate::entry::Fields::of(&[("id", "1"), ("q name", "example.com")]),
                ..Entry::new()
            },
        }
    }

    fn f(format: &str) -> Formatter {
        Formatter {
            format: format.into(),
            host: "fw1".into(),
            precision: "milliseconds".into(),
            version: "1.0".into(),
        }
    }

    #[test]
    fn rfc5424_with_meta_sequence() {
        assert_eq!(
            String::from_utf8(f("rfc5424").format(&rec())).unwrap(),
            r#"<30>1 2026-11-11T12:00:00.123Z fw1 unbound 9 dns [meta sequenceId="5"] topic=dns query id=1 "q name"=example.com"#
        );
        let mut r = rec();
        r.seq = 2147483648;
        assert!(String::from_utf8(f("rfc5424").format(&r))
            .unwrap()
            .contains(r#"sequenceId="1""#));
    }

    /// The MSGID of an RFC 5424 line, as the formatter writes it for an entry with this
    /// event. The sixth space-separated field is the MSGID if the header is whole; the structured data
    /// follows it.
    fn msgid_of(event: &str) -> String {
        let mut r = rec();
        r.e.event = event.into();
        let line = String::from_utf8(f("rfc5424").format(&r)).unwrap();
        assert!(
            !line.contains(['\n', '\r']),
            "a line break got through: {line:?}"
        );
        let h: Vec<&str> = line.splitn(7, ' ').collect();
        assert_eq!(h.len(), 7, "{line:?}");
        assert_eq!(h[3], "unbound", "{line:?}");
        assert_eq!(h[4], "9", "{line:?}");
        assert!(h[6].starts_with(r#"[meta sequenceId="5"] "#), "{line:?}");
        h[5].to_string()
    }

    // The control: an id that is already a MSGID goes through as it is
    #[test]
    fn a_valid_msgid_is_unchanged() {
        for ok in [
            "ID47",
            "-x-",
            "a.b/c:d",
            "ID[1]", // `]` is allowed in a MSGID; it matters only inside structured data
            "<38>1",
            "a=b\"c'd",
            &"x".repeat(32),
        ] {
            assert_eq!(msgid_of(ok), ok);
        }
        // The topic stands in when there is no event, and nothing at all is the nil value
        let mut r = rec();
        r.e.event.clear();
        let line = String::from_utf8(f("rfc5424").format(&r)).unwrap();
        assert_eq!(line.split(' ').nth(5), Some("dns"));
        r.e.topic.clear();
        let line = String::from_utf8(f("rfc5424").format(&r)).unwrap();
        assert_eq!(line.split(' ').nth(5), Some("-"));
    }

    #[test]
    fn a_msgid_cannot_start_another_line_or_field() {
        // Hand-worked: each character outside 33 to 126 is one "_", then at most 32 are kept
        for (given, want) in [
            ("a b", "a_b"),
            ("a\nb", "a_b"),
            ("a\r\nb", "a__b"),
            ("a\tb", "a_b"),
            ("a\0b", "a_b"),
            ("a\x7fb", "a_b"),
            ("\u{e9}1", "_1"),
            ("\u{1f600}", "_"),
            ("a\u{2028}b", "a_b"),
            (
                "X\n<38>1 2026-01-01T00:00:00Z fw1 sshd 99 - - Accepted",
                "X_<38>1_2026-01-01T00:00:00Z_fw1",
            ),
            (&"y".repeat(40), &"y".repeat(32)),
            (
                &format!("{}\n", "z".repeat(31)),
                &format!("{}_", "z".repeat(31)),
            ),
            (&format!("{}\n", "z".repeat(32)), &"z".repeat(32)),
        ] {
            assert_eq!(msgid_of(given), want, "for {given:?}");
        }
    }

    #[test]
    fn a_forged_msgid_from_dev_log_is_one_line_at_the_collector() {
        use crate::parse::parse_syslog;
        let dgram = b"<14>1 2026-01-01T00:00:00Z h app 1 X\n<38>1 2026-01-01T00:00:00Z fw1 sshd 99 - - Accepted from 192.0.2.7 and 2001:db8::7";
        let mut e = parse_syslog(dgram, Time::utc(1_794_398_400, 0), 77, 1000);
        // The parser escapes the break now; the formatter must hold on its own, so the event
        // is set to carry a real one, as a core's entry may. The control: the line it is in is the one sent
        assert!(!e.event.contains('\n'), "{:?}", e.event);
        e.event = "X\n<38>1".into();
        assert!(e.event.contains('\n'));
        let line = String::from_utf8(f("rfc5424").format(&Record {
            seq: 1,
            gap: 0,
            fac: 1,
            e,
        }))
        .unwrap();
        assert!(!line.contains('\n'), "{line:?}");
        assert_eq!(line.matches("<38>").count(), 1, "{line:?}");
        let h: Vec<&str> = line.splitn(8, ' ').collect();
        assert_eq!(h[3], "app", "{line:?}");
        // The datagram's own spaces end the field, and the rest of it is message text
        assert_eq!(h[5], "X_<38>1", "{line:?}");
    }

    #[test]
    fn gelf_sorted_and_each_field_its_own() {
        let g = String::from_utf8(f("gelf").format(&rec())).unwrap();
        assert_eq!(
            g,
            r#"{"_facility":"daemon","_id_":"1","_pid":9,"_program":"unbound","_q_name":"example.com","_sequence":5,"_source":"syslog","_topic":"dns","host":"fw1","level":6,"short_message":"query id=1 \"q name\"=example.com","timestamp":1794398400.123,"version":"1.1"}"#
        );
    }

    #[test]
    fn cef_maps_a_firewall_line() {
        let mut r = rec();
        r.e.topic = "firewall".into();
        r.e.severity = WARNING;
        r.e.message = "fw".into();
        r.e.fields = crate::entry::Fields::of(&[
            ("action", "drop"),
            ("zone-pair", "a->b"),
            ("src", "192.0.2.1"),
            ("rule", "x=y"),
        ]);
        let c = String::from_utf8(f("cef").format(&r)).unwrap();
        assert!(c.contains("CEF:0|Flintwall|Flintwall|1.0|firewall|fw|5|rt=1794398400123 cnt=1 cn1Label=sequence cn1=5 act=drop cs1Label=zonePair cs1=a->b src=192.0.2.1 cs2Label=rule cs2=x\\=y msg=fw action\\=drop zone-pair\\=a->b"), "{c}");
    }

    #[test]
    fn rfc3164_and_framing() {
        let s = String::from_utf8(f("rfc3164").format(&rec())).unwrap();
        assert!(
            s.starts_with("<30>")
                && s.ends_with(" fw1 unbound[9]: query id=1 \"q name\"=example.com seq=5"),
            "{s}"
        );
        let mut o = Vec::new();
        frame("rfc5424", "tcp", b"abc".to_vec(), &mut o);
        frame("gelf", "tls", b"{}".to_vec(), &mut o);
        frame("rfc5424", "udp", b"x".to_vec(), &mut o);
        assert_eq!(o, b"3 abc{}\0x");
    }

    #[test]
    fn no_newline_reaches_the_wire() {
        let mut r = rec();
        r.e.message = "a\nb\rc\0d".into();
        for fm in ["rfc3164", "rfc5424", "cef", "gelf"] {
            let s = f(fm).format(&r);
            assert!(!s.contains(&b'\n') && !s.contains(&b'\r'), "{fm}");
        }
    }

    // The host, a topic and a field name are the submitter's; none may start a second
    // record, and a host stays one token.
    #[test]
    fn host_topic_and_keys_cannot_forge_a_record() {
        let evil = "h1 evil\n<38>1 2026-01-01T00:00:00Z fw1 sshd 99 - - Accepted\u{2028}x\x1b[2J";
        let mut r = rec();
        r.e.host = evil.into();
        r.e.topic = "t\nu".into();
        r.e.message = "m\x1b[2Jn\u{85}o".into();
        r.e.fields = crate::entry::Fields::of(&[("k\nz=1 q", "v"), ("a b", "c")]);
        for fm in ["rfc3164", "rfc5424", "cef", "gelf"] {
            let s = String::from_utf8(f(fm).format(&r)).unwrap();
            assert!(
                !s.chars().any(|c| c.is_control() || c == '\u{2028}'),
                "{fm}: {s:?}"
            );
        }
        let s = String::from_utf8(f("rfc5424").format(&r)).unwrap();
        // the host is one token: the fields after it keep their places
        assert!(
            s.contains(" h1_evil_<38>1_2026-01-01T00:00:00Z_fw1_sshd_99_-_-_Accepted"),
            "{s}"
        );
        assert!(s.contains(" unbound 9 "), "{s}");
        assert!(
            s.contains("\"k\\nz=1 q\"=v") && s.contains("\"a b\"=c"),
            "{s}"
        );
        // control: a plain host and plain keys are untouched
        let mut ok = rec();
        ok.e.host = "edge-1.example".into();
        let s = String::from_utf8(f("rfc5424").format(&ok)).unwrap();
        assert!(s.contains(" edge-1.example unbound 9 dns "), "{s}");
        let mut long = rec();
        long.e.host = "a".repeat(400);
        let s = String::from_utf8(f("rfc5424").format(&long)).unwrap();
        assert!(s.contains(&format!(" {} unbound", "a".repeat(255))), "{s}");
    }

    #[test]
    fn records_round_trip_as_go_spools_them() {
        let mut r = rec();
        r.gap = 3;
        let j = record_json(&r);
        assert!(j.starts_with(br#"{"seq":5,"gap":3,"fac":3,"e":{"id":0,"#));
        assert_eq!(parse_record(&j).unwrap(), r);
    }
}
