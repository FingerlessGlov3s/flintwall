//! A message as every action sees it, and its JSON: the layout the core's Go client writes and
//! reads (internal/logd/entry.go), byte for byte as encoding/json writes it.

use crate::jread::{key, remarshal, Res, P};
use crate::time::Time;
use flintwall_connlog::json::{append_i64, append_str, append_u64};

pub const SEVERITY_NAMES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];
pub const EMERG: u8 = 0;
pub const ERR: u8 = 3;
pub const WARNING: u8 = 4;
pub const NOTICE: u8 = 5;
pub const INFO: u8 = 6;
pub const DEBUG: u8 = 7;

pub fn severity_name(s: u8) -> &'static str {
    SEVERITY_NAMES.get(s as usize).copied().unwrap_or("info")
}

/// A level's name. "warn", "error" and "panic" are what other programs write.
pub fn parse_severity(s: &str) -> Option<u8> {
    let l = s.to_ascii_lowercase();
    match l.as_str() {
        "warn" => return Some(WARNING),
        "error" => return Some(ERR),
        "panic" => return Some(EMERG),
        _ => {}
    }
    SEVERITY_NAMES.iter().position(|n| *n == l).map(|i| i as u8)
}

/// A severity in JSON: its name, or 0 to 7.
pub fn read_severity(p: &mut P) -> Res<u8> {
    if p.peek() == Some(b'"') {
        let s = p.string()?;
        return parse_severity(&s).ok_or_else(|| format!("unknown severity {s:?}"));
    }
    let n = p
        .i64()
        .map_err(|_| "a severity is a name or 0 to 7".to_string())?;
    if !(0..=7).contains(&n) {
        return Err("a severity is a name or 0 to 7".into());
    }
    Ok(n as u8)
}

pub const FACILITY_NAMES: [&str; 24] = [
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "security",
    "console",
    "solaris-cron",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
];

pub fn facility_name(n: i64) -> &'static str {
    if n < 0 || n as usize >= FACILITY_NAMES.len() {
        return "user";
    }
    FACILITY_NAMES[n as usize]
}

pub const TOPICS: [&str; 29] = [
    "firewall",
    "system",
    "auth",
    "config",
    "commit",
    "addon",
    "connection",
    "ppp",
    "dhcp-client",
    "l2tp",
    "interface",
    "wireguard",
    "bgp",
    "ospf",
    "routing",
    "trigger",
    "ha",
    "update",
    "dhcp",
    "dns",
    "ntp",
    "snmp",
    "disk",
    "certificate",
    "backup",
    "tool",
    "container",
    "logging",
    "alarm",
];

pub fn known_topic(t: &str) -> bool {
    TOPICS.contains(&t)
}

pub const SOURCES: [&str; 4] = ["syslog", "kernel", "nflog", "core"];

pub fn source_index(s: &str) -> Option<usize> {
    SOURCES.iter().position(|x| *x == s)
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Entry {
    pub id: u64,
    pub time: Time,
    pub source: String,
    pub topic: String,
    pub severity: u8,
    pub facility: i64,
    pub host: String,
    pub program: String,
    pub pid: i64,
    pub uid: Option<i64>,
    pub object: String,
    pub event: String,
    pub message: String,
    pub fields: Fields,
}

impl Entry {
    pub fn new() -> Entry {
        Entry {
            time: Time::ZERO,
            severity: 0,
            ..Default::default()
        }
    }

    /// What the entry holds in memory, near enough: its text and its fields, and a fixed share for the
    /// rest. What a queue, a ring and the intake bound by bytes count with.
    pub fn weight(&self) -> usize {
        let fields: usize = self.fields.iter().map(|(k, v)| k.len() + v.len() + 48).sum();
        self.message.len() + self.program.len() + self.object.len() + self.event.len() + self.host.len() + fields + 256
    }

    pub fn field(&self, k: &str) -> &str {
        self.fields.get(k)
    }

    /// The message as one line: its message, then its fields as key=value.
    pub fn text(&self) -> String {
        self.text_keys(false)
    }

    /// The message for a collector: as `text`, but a field name that holds a space, `=`, a quote or a
    /// control character is quoted, so a name can't pose as a second key=value pair.
    pub fn wire_text(&self) -> String {
        self.text_keys(true)
    }

    fn text_keys(&self, quote_keys: bool) -> String {
        if self.fields.is_empty() {
            return self.message.clone();
        }
        let mut b = String::with_capacity(self.message.len() + 16 * self.fields.len());
        b.push_str(&self.message);
        for (k, v) in self.fields.iter() {
            if !b.is_empty() {
                b.push(' ');
            }
            let odd = |c: char| c <= ' ' || c == '=' || c == '"' || c == '\\' || c.is_control();
            if quote_keys && (k.is_empty() || k.chars().any(odd)) {
                go_quote(&mut b, k.as_bytes());
            } else {
                b.push_str(k);
            }
            b.push('=');
            quote_value(&mut b, v);
        }
        b
    }

    /// json.Marshal of an entry, appended. A time outside years 0 to 9999, which JSON can't hold, is
    /// written clamped.
    pub fn append_json(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(b"{\"id\":");
        append_u64(b, self.id);
        b.extend_from_slice(b",\"time\":\"");
        self.time.append_rfc3339nano(b);
        b.extend_from_slice(b"\",\"source\":");
        append_str(b, self.source.as_bytes());
        b.extend_from_slice(b",\"topic\":");
        append_str(b, self.topic.as_bytes());
        b.extend_from_slice(b",\"severity\":\"");
        b.extend_from_slice(severity_name(self.severity).as_bytes());
        b.extend_from_slice(b"\",\"facility\":");
        append_i64(b, self.facility);
        let s = |b: &mut Vec<u8>, k: &[u8], v: &str| {
            if !v.is_empty() {
                b.extend_from_slice(k);
                append_str(b, v.as_bytes());
            }
        };
        s(b, b",\"host\":", &self.host);
        s(b, b",\"program\":", &self.program);
        if self.pid != 0 {
            b.extend_from_slice(b",\"pid\":");
            append_i64(b, self.pid);
        }
        if let Some(u) = self.uid {
            b.extend_from_slice(b",\"uid\":");
            append_i64(b, u);
        }
        s(b, b",\"object\":", &self.object);
        s(b, b",\"event\":", &self.event);
        b.extend_from_slice(b",\"message\":");
        append_str(b, self.message.as_bytes());
        if !self.fields.is_empty() {
            b.extend_from_slice(b",\"fields\":");
            append_fields(b, &self.fields);
        }
        b.push(b'}');
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(256);
        self.append_json(&mut b);
        b
    }

    /// An entry as encoding/json reads one into Go's Entry.
    pub fn read(p: &mut P) -> Res<Entry> {
        let mut e = Entry::new();
        e.read_into(p)?;
        Ok(e)
    }

    /// read, into this entry, whose strings' space is used again: a connection that submits keeps
    /// its entries, so reading a submit allocates next to nothing once it's going.
    pub fn read_into(&mut self, p: &mut P) -> Res<()> {
        let e = self;
        e.id = 0;
        e.time = Time::ZERO;
        e.severity = 0;
        e.facility = 0;
        e.pid = 0;
        e.uid = None;
        for s in [
            &mut e.source,
            &mut e.topic,
            &mut e.host,
            &mut e.program,
            &mut e.object,
            &mut e.event,
            &mut e.message,
        ] {
            s.clear();
        }
        e.fields.clear();
        if p.null()? {
            return Ok(());
        }
        p.object(|p, k| {
            if p.null()? {
                if key(k, "uid") {
                    e.uid = None;
                }
                return Ok(());
            }
            let lower;
            let name = match k {
                "id" | "time" | "source" | "topic" | "severity" | "facility" | "host"
                | "program" | "pid" | "uid" | "object" | "event" | "message" | "fields" => k,
                _ => {
                    lower = k.to_ascii_lowercase();
                    &lower
                }
            };
            let into = |p: &mut P, s: &mut String| {
                s.clear();
                p.string_into(s)
            };
            match name {
                "id" => e.id = p.u64()?,
                "time" => {
                    let t = p.with_str(Time::parse_rfc3339)?;
                    e.time = t.ok_or_else(|| "parsing time as RFC 3339".to_string())?;
                }
                "source" => into(p, &mut e.source)?,
                "topic" => into(p, &mut e.topic)?,
                "severity" => e.severity = read_severity(p)?,
                "facility" => e.facility = p.i64()?,
                "host" => into(p, &mut e.host)?,
                "program" => into(p, &mut e.program)?,
                "pid" => e.pid = p.i64()?,
                "uid" => e.uid = Some(p.i64()?),
                "object" => into(p, &mut e.object)?,
                "event" => into(p, &mut e.event)?,
                "message" => into(p, &mut e.message)?,
                "fields" => read_fields_into(p, &mut e.fields)?,
                _ => {
                    p.skip()?;
                }
            }
            Ok(())
        })
    }

    pub fn parse(b: &[u8]) -> Res<Entry> {
        let mut p = P::new(b);
        let e = Entry::read(&mut p)?;
        p.end()?;
        Ok(e)
    }
}

/// Fields as an object, in order.
pub fn append_fields(b: &mut Vec<u8>, f: &Fields) {
    b.push(b'{');
    for (i, (k, v)) in f.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        append_str(b, k.as_bytes());
        b.push(b':');
        append_str(b, v.as_bytes());
    }
    b.push(b'}');
}

/// Fields from an object, in order: a value that isn't a string is kept as its JSON, null as "".
pub fn read_fields(p: &mut P) -> Res<Fields> {
    let mut out = Fields::default();
    read_fields_into(p, &mut out)?;
    Ok(out)
}

/// read_fields, into fields whose space is used again.
pub fn read_fields_into(p: &mut P, out: &mut Fields) -> Res<()> {
    out.clear();
    if p.null()? {
        return Ok(());
    }
    if p.peek() != Some(b'{') {
        return Err("fields must be an object".into());
    }
    // Room for a connection record's, so the buffer isn't moved as it grows
    out.buf.reserve(512);
    out.ix.reserve(16);
    p.object(|p, k| {
        let ks = out.buf.len();
        out.buf.push_str(k);
        let vs = out.buf.len();
        match p.peek() {
            Some(b'"') => p.string_into(&mut out.buf)?,
            Some(b'n') => {
                p.null()?;
            }
            _ => {
                let v = remarshal(p.skip()?)?;
                out.buf.push_str(&v);
            }
        }
        out.ix.push([ks as u32, vs as u32, out.buf.len() as u32]);
        Ok(())
    })
}

/// An entry's fields, keys and values in order, in one buffer: a connection record has a dozen, and
/// a string each was most of what reading a submit cost.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Fields {
    buf: String,
    ix: Vec<[u32; 3]>, // key's start, value's start, value's end
}

impl Fields {
    pub fn of(pairs: &[(&str, &str)]) -> Fields {
        let mut f = Fields::default();
        for (k, v) in pairs {
            f.push(k, v);
        }
        f
    }

    pub fn push(&mut self, k: &str, v: &str) {
        let ks = self.buf.len();
        self.buf.push_str(k);
        let vs = self.buf.len();
        self.buf.push_str(v);
        self.ix.push([ks as u32, vs as u32, self.buf.len() as u32]);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.ix.iter().map(|[k, v, e]| {
            (
                &self.buf[*k as usize..*v as usize],
                &self.buf[*v as usize..*e as usize],
            )
        })
    }

    pub fn get(&self, k: &str) -> &str {
        self.iter()
            .find(|(x, _)| *x == k)
            .map(|(_, v)| v)
            .unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.ix.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ix.is_empty()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.ix.clear();
    }

    /// Lets go of the room left over: reading reserves enough for a connection record's fields,
    /// several times a firewall line's, which an entry kept for long needn't hold (A-837).
    pub fn shrink_to_fit(&mut self) {
        self.buf.shrink_to_fit();
        self.ix.shrink_to_fit();
    }
}

/// Leaves a plain value as it is, and quotes one with spaces, quotes or an equals sign, as Go's
/// strconv.Quote does.
pub fn quote_value(b: &mut String, v: &str) {
    if !v.is_empty() && !v.contains([' ', '"', '=', '\t', '\n', '\\']) {
        b.push_str(v);
        return;
    }
    go_quote(b, v.as_bytes());
}

/// strconv.Quote: \a \b \f \n \r \t \v \\ \" short, other control characters and C1 controls as \x
/// or \u, a byte of bad UTF-8 as \x, and everything else as it is.
pub fn go_quote(b: &mut String, s: &[u8]) {
    b.push('"');
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c < 0x80 {
            match c {
                7 => b.push_str("\\a"),
                8 => b.push_str("\\b"),
                12 => b.push_str("\\f"),
                b'\n' => b.push_str("\\n"),
                b'\r' => b.push_str("\\r"),
                b'\t' => b.push_str("\\t"),
                11 => b.push_str("\\v"),
                b'\\' => b.push_str("\\\\"),
                b'"' => b.push_str("\\\""),
                c if c < 0x20 || c == 0x7f => b.push_str(&format!("\\x{c:02x}")),
                c => b.push(c as char),
            }
            i += 1;
            continue;
        }
        let w = utf8_width(&s[i..]);
        match w {
            0 => {
                b.push_str(&format!("\\x{c:02x}"));
                i += 1;
            }
            n => {
                let ch = std::str::from_utf8(&s[i..i + n])
                    .ok()
                    .and_then(|x| x.chars().next())
                    .unwrap_or('\u{fffd}');
                let u = ch as u32;
                if (0x80..0xa0).contains(&u)
                    || u == 0xad
                    || u == 0x2028
                    || u == 0x2029
                    || u == 0xfeff
                {
                    b.push_str(&format!("\\u{u:04x}"));
                } else {
                    b.push(ch);
                }
                i += n;
            }
        }
    }
    b.push('"');
}

/// The width of a valid UTF-8 sequence at the start of b, or 0.
pub fn utf8_width(b: &[u8]) -> usize {
    let c0 = b[0];
    let (n, lo, hi) = match c0 {
        0x00..=0x7f => return 1,
        0xc2..=0xdf => (2, 0x80, 0xbf),
        0xe0 => (3, 0xa0, 0xbf),
        0xe1..=0xec | 0xee..=0xef => (3, 0x80, 0xbf),
        0xed => (3, 0x80, 0x9f),
        0xf0 => (4, 0x90, 0xbf),
        0xf1..=0xf3 => (4, 0x80, 0xbf),
        0xf4 => (4, 0x80, 0x8f),
        _ => return 0,
    };
    if b.len() < n || b[1] < lo || b[1] > hi || !b[2..n].iter().all(|c| (0x80..=0xbf).contains(c)) {
        return 0;
    }
    n
}

/// Keeps a line on one line: every format here is line-based or length-counted, and a newline in a
/// message would start a forged one.
///
/// Every other control character (C0, DEL, C1, and the Unicode line and paragraph separators, which
/// some collectors split on) is written as a \x or \u escape, so a collector or a terminal can't be
/// driven by a field. A tab stays.
pub fn sanitize(s: &str) -> String {
    let bad = |c: char| (c.is_control() && c != '\t') || c == '\u{2028}' || c == '\u{2029}';
    if !s.contains(bad) {
        return s.to_owned();
    }
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\0' => {}
            c if bad(c) => {
                let n = c as u32;
                if n < 0x100 {
                    o.push_str(&format!("\\x{n:02x}"));
                } else {
                    o.push_str(&format!("\\u{n:04x}"));
                }
            }
            c => o.push(c),
        }
    }
    o
}

/// Bytes as a string: trailing NULs, newlines and spaces cut, bad UTF-8 as "?", then sanitized.
pub fn valid_utf8(b: &[u8]) -> String {
    let mut end = b.len();
    while end > 0 && matches!(b[end - 1], 0 | b'\n' | b'\r' | b' ') {
        end -= 1;
    }
    let b = &b[..end];
    let s = match std::str::from_utf8(b) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            // strings.ToValidUTF8: each run of bad bytes is one "?"
            let mut out = String::with_capacity(b.len());
            let mut i = 0;
            let mut bad = false;
            while i < b.len() {
                let w = utf8_width(&b[i..]);
                if w == 0 {
                    if !bad {
                        out.push('?');
                    }
                    bad = true;
                    i += 1;
                } else {
                    out.push_str(std::str::from_utf8(&b[i..i + w]).unwrap());
                    bad = false;
                    i += w;
                }
            }
            out
        }
    };
    sanitize(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Entry {
        Entry {
            id: 7,
            time: Time::parse_rfc3339("2026-11-11T12:00:00.5Z").unwrap(),
            source: "core".into(),
            topic: "commit".into(),
            severity: NOTICE,
            facility: 3,
            program: "flintwalld".into(),
            pid: 42,
            uid: Some(0),
            object: "c1".into(),
            message: "committed <ok> & \"done\"".into(),
            fields: Fields::of(&[("revision", "12"), ("by", "a b")]),
            ..Entry::new()
        }
    }

    #[test]
    fn json_is_the_go_layout() {
        let j = String::from_utf8(sample().to_json()).unwrap();
        assert_eq!(
            j,
            r#"{"id":7,"time":"2026-11-11T12:00:00.5Z","source":"core","topic":"commit","severity":"notice","facility":3,"program":"flintwalld","pid":42,"uid":0,"object":"c1","message":"committed \u003cok\u003e \u0026 \"done\"","fields":{"revision":"12","by":"a b"}}"#
        );
        assert_eq!(Entry::parse(j.as_bytes()).unwrap(), sample());
    }

    #[test]
    fn reads_what_go_would() {
        let e = Entry::parse(br#"{"ID":1,"severity":3,"fields":{"n":1.50,"o":{"b":1,"a":2},"z":null},"extra":[1,2],"uid":null}"#).unwrap();
        assert_eq!(e.id, 1);
        assert_eq!(e.severity, ERR);
        assert_eq!(
            e.fields,
            Fields::of(&[("n", "1.5"), ("o", r#"{"a":2,"b":1}"#), ("z", "")])
        );
        assert!(Entry::parse(br#"{"severity":"loud"}"#).is_err());
        assert!(Entry::parse(br#"{"severity":9}"#).is_err());
        assert!(Entry::parse(br#"{"id":1.5}"#).is_err());
    }

    #[test]
    fn text_quotes_what_needs_it() {
        let e = Entry {
            message: "fw".into(),
            fields: Fields::of(&[("a", "x"), ("b", ""), ("c", "say \"hi\"\n")]),
            ..Entry::new()
        };
        assert_eq!(e.text(), r#"fw a=x b="" c="say \"hi\"\n""#);
        let none = Entry {
            fields: Fields::of(&[("a", "x")]),
            ..Entry::new()
        };
        assert_eq!(none.text(), "a=x");
    }

    #[test]
    fn bad_utf8_is_one_question_mark_a_run() {
        assert_eq!(valid_utf8(b"a\xff\xfeb\n\0"), "a?b");
        assert_eq!(valid_utf8(b"line\none"), "line\\none");
    }
}
