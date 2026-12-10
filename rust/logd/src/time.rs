//! Times as Go's time.Time has them in JSON: an instant and the offset it was written with. The
//! box's own zone is read once, at start, from TZ or /etc/localtime, as Go's time.Local is.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// An instant, as seconds and nanoseconds since 1970, and the offset east of UTC it's shown in.
/// Year 1, Go's zero time, is `Time::ZERO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Time {
    pub secs: i64,
    pub nanos: u32,
    pub offset: i32,
}

/// Seconds from year 1 to 1970.
const ZERO_SECS: i64 = -62_135_596_800;

impl Time {
    pub const ZERO: Time = Time {
        secs: ZERO_SECS,
        nanos: 0,
        offset: 0,
    };

    pub fn is_zero(&self) -> bool {
        self.secs == ZERO_SECS && self.nanos == 0
    }

    /// Now, in the box's zone.
    pub fn now() -> Time {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Time::local(d.as_secs() as i64, d.subsec_nanos())
    }

    pub fn local(secs: i64, nanos: u32) -> Time {
        Time {
            secs,
            nanos,
            offset: zone().offset_at(secs),
        }
    }

    pub fn utc(secs: i64, nanos: u32) -> Time {
        Time {
            secs,
            nanos,
            offset: 0,
        }
    }

    pub fn from_unix_nanos(n: i64) -> Time {
        Time::utc(
            n.div_euclid(1_000_000_000),
            n.rem_euclid(1_000_000_000) as u32,
        )
    }

    pub fn unix_nanos(&self) -> i128 {
        self.secs as i128 * 1_000_000_000 + self.nanos as i128
    }

    pub fn unix_micros(&self) -> i64 {
        self.secs * 1_000_000 + (self.nanos / 1000) as i64
    }

    pub fn unix_millis(&self) -> i64 {
        self.secs * 1000 + (self.nanos / 1_000_000) as i64
    }

    pub fn before(&self, o: &Time) -> bool {
        (self.secs, self.nanos) < (o.secs, o.nanos)
    }

    pub fn same_instant(&self, o: &Time) -> bool {
        self.secs == o.secs && self.nanos == o.nanos
    }

    /// Seconds from o to self, as a float.
    pub fn since(&self, o: &Time) -> f64 {
        (self.secs - o.secs) as f64 + (self.nanos as f64 - o.nanos as f64) / 1e9
    }

    pub fn add_nanos(&self, n: i64) -> Time {
        let t = self.unix_nanos() + n as i128;
        Time {
            secs: t.div_euclid(1_000_000_000) as i64,
            nanos: t.rem_euclid(1_000_000_000) as u32,
            offset: self.offset,
        }
    }

    pub fn to_local(&self) -> Time {
        Time::local(self.secs, self.nanos)
    }

    pub fn to_utc(&self) -> Time {
        Time { offset: 0, ..*self }
    }

    /// The civil date and time where it's shown: (year, month, day, hour, minute, second).
    pub fn civil(&self) -> (i64, u32, u32, u32, u32, u32) {
        let s = self.secs + self.offset as i64;
        let days = s.div_euclid(86400);
        let sod = s.rem_euclid(86400) as u32;
        let (y, m, d) = civil_from_days(days);
        (y, m, d, sod / 3600, sod / 60 % 60, sod % 60)
    }

    pub fn year(&self) -> i64 {
        self.civil().0
    }

    /// time.RFC3339Nano, with the offset it's shown in: Z for none.
    pub fn append_rfc3339nano(&self, out: &mut Vec<u8>) {
        self.append_rfc3339(out, 10);
    }

    /// RFC 3339 with `frac` fraction digits always (0, 3 or 6), or 10 for RFC3339Nano's trimmed ones.
    pub fn append_rfc3339(&self, out: &mut Vec<u8>, frac: usize) {
        let (y, mo, d, h, mi, s) = self.civil();
        let y = y.clamp(0, 9999) as u32;
        push4(out, y);
        out.push(b'-');
        push2(out, mo);
        out.push(b'-');
        push2(out, d);
        out.push(b'T');
        push2(out, h);
        out.push(b':');
        push2(out, mi);
        out.push(b':');
        push2(out, s);
        let mut digits = [0u8; 9];
        let mut f = self.nanos;
        for i in (0..9).rev() {
            digits[i] = b'0' + (f % 10) as u8;
            f /= 10;
        }
        if frac == 10 {
            let mut n = 9;
            while n > 0 && digits[n - 1] == b'0' {
                n -= 1;
            }
            if n > 0 {
                out.push(b'.');
                out.extend_from_slice(&digits[..n]);
            }
        } else if frac > 0 {
            out.push(b'.');
            out.extend_from_slice(&digits[..frac]);
        }
        if self.offset == 0 {
            out.push(b'Z');
        } else {
            let o = self.offset.abs() / 60;
            out.push(if self.offset < 0 { b'-' } else { b'+' });
            push2(out, (o / 60) as u32);
            out.push(b':');
            push2(out, (o % 60) as u32);
        }
    }

    pub fn rfc3339nano(&self) -> String {
        let mut v = Vec::with_capacity(36);
        self.append_rfc3339nano(&mut v);
        String::from_utf8(v).unwrap()
    }

    /// time.Stamp, "Jan _2 15:04:05", in the zone it's shown in.
    pub fn stamp(&self) -> String {
        const M: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let (_, mo, d, h, mi, s) = self.civil();
        format!(
            "{} {:>2} {:02}:{:02}:{:02}",
            M[(mo - 1) as usize],
            d,
            h,
            mi,
            s
        )
    }

    /// time.Time's UnmarshalJSON: RFC 3339, with any fraction and a Z or numeric offset.
    pub fn parse_rfc3339(s: &str) -> Option<Time> {
        let b = s.as_bytes();
        if b.len() < 20
            || b[4] != b'-'
            || b[7] != b'-'
            || b[10] != b'T'
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let num = |r: std::ops::Range<usize>| -> Option<u32> {
            let mut v = 0u32;
            for &c in &b[r] {
                if !c.is_ascii_digit() {
                    return None;
                }
                v = v * 10 + (c - b'0') as u32;
            }
            Some(v)
        };
        let (y, mo, d, h, mi, sec) = (
            num(0..4)?,
            num(5..7)?,
            num(8..10)?,
            num(11..13)?,
            num(14..16)?,
            num(17..19)?,
        );
        if !(1..=12).contains(&mo)
            || d < 1
            || d > days_in(y as i64, mo)
            || h > 23
            || mi > 59
            || sec > 59
        {
            return None;
        }
        let mut i = 19;
        let mut nanos = 0u32;
        if b[i] == b'.' {
            i += 1;
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                if i - st < 9 {
                    nanos = nanos * 10 + (b[i] - b'0') as u32;
                }
                i += 1;
            }
            if i == st {
                return None;
            }
            for _ in (i - st)..9 {
                nanos *= 10;
            }
        }
        let rest = &b[i..];
        let offset = match rest {
            [b'Z'] => 0,
            [sg @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
                let digs = [*h1, *h2, *m1, *m2];
                if !digs.iter().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                let oh = ((h1 - b'0') * 10 + (h2 - b'0')) as i32;
                let om = ((m1 - b'0') * 10 + (m2 - b'0')) as i32;
                if oh > 23 || om > 59 {
                    return None;
                }
                let o = oh * 3600 + om * 60;
                if *sg == b'-' {
                    -o
                } else {
                    o
                }
            }
            _ => return None,
        };
        let days = days_from_civil(y as i64, mo, d);
        let secs = days * 86400 + (h * 3600 + mi * 60 + sec) as i64 - offset as i64;
        Some(Time {
            secs,
            nanos,
            offset,
        })
    }
}

fn push2(out: &mut Vec<u8>, v: u32) {
    out.push(b'0' + (v / 10 % 10) as u8);
    out.push(b'0' + (v % 10) as u8);
}

fn push4(out: &mut Vec<u8>, v: u32) {
    push2(out, v / 100);
    push2(out, v % 100);
}

fn leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in(y: i64, m: u32) -> u32 {
    match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Howard Hinnant's days_from_civil.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---- the box's zone ----

/// A zone: transitions, and the rule for after the last one, from a TZif file (RFC 8536).
#[derive(Default, Debug)]
pub struct Zone {
    trans: Vec<(i64, i32)>, // when, and the offset from then on
    first: i32,             // before the first transition
    rule: Option<Rule>,
}

#[derive(Debug, Clone)]
struct Rule {
    std: i32,
    dst: Option<(i32, Change, Change)>, // DST's offset, when it starts and ends (in local standard/DST time)
}

#[derive(Debug, Clone, Copy)]
enum Change {
    // Mm.w.d/time
    M(u32, u32, u32, i32),
    // Jn: day 1-365, February 29th never counted
    J(u32, i32),
    // n: day 0-365
    N(u32, i32),
}

/// How often the zone file is looked at again, to see that the operator has not changed the zone: the
/// core changes it by relinking /etc/localtime and tells logd nothing.
const ZONE_CHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// What identifies the file the zone was read from: its length, modification time and inode, after
/// following links, so a link moved to another zone file changes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FileId(u64, u64, u64);

struct ZoneCache {
    checked: std::time::Instant,
    id: Option<FileId>,
    z: &'static Zone,
}

static ZONE: Mutex<Option<ZoneCache>> = Mutex::new(None);

/// The zone path: TZ, or /etc/localtime. None is UTC.
pub(crate) fn zone_path() -> Option<String> {
    match std::env::var("TZ") {
        Err(_) => Some("/etc/localtime".to_string()),
        Ok(t) if t.is_empty() || t == "UTC" => None,
        Ok(t) => {
            let t = t.trim_start_matches(':').to_string();
            Some(if t.starts_with('/') {
                t
            } else {
                format!("/usr/share/zoneinfo/{t}")
            })
        }
    }
}

#[cfg(not(unix))]
fn file_id(_path: &str) -> Option<FileId> {
    // no inode off Unix: the zone is read once (the host build, tests and clippy only)
    None
}

#[cfg(unix)]
fn file_id(path: &str) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(FileId(
        m.len(),
        m.mtime() as u64 ^ ((m.mtime_nsec() as u64) << 40),
        m.ino(),
    ))
}

fn load_zone(path: Option<&str>) -> Zone {
    path.and_then(|p| std::fs::read(p).ok())
        .and_then(|b| Zone::parse(&b))
        .unwrap_or_default()
}

/// The zone, read again when the file it came from is not the file there now (looked at once a
/// minute). An old zone is leaked, a few hundred bytes for each change of zone.
pub fn zone() -> &'static Zone {
    let path = zone_path();
    let mut g = ZONE.lock().unwrap();
    refresh(
        &mut g,
        std::time::Instant::now(),
        || path.as_deref().and_then(file_id),
        || load_zone(path.as_deref()),
    )
}

fn refresh(
    c: &mut Option<ZoneCache>,
    now: std::time::Instant,
    id: impl Fn() -> Option<FileId>,
    load: impl Fn() -> Zone,
) -> &'static Zone {
    match c {
        Some(zc) if now.saturating_duration_since(zc.checked) < ZONE_CHECK => zc.z,
        Some(zc) => {
            zc.checked = now;
            let now_id = id(); // before the read, so a change in between is seen at the next look
            if now_id != zc.id {
                zc.id = now_id;
                zc.z = Box::leak(Box::new(load()));
            }
            zc.z
        }
        None => {
            let id = id();
            let z: &'static Zone = Box::leak(Box::new(load()));
            *c = Some(ZoneCache {
                checked: now,
                id,
                z,
            });
            z
        }
    }
}

impl Zone {
    pub fn parse(b: &[u8]) -> Option<Zone> {
        let hdr = |b: &[u8]| -> Option<[usize; 6]> {
            if b.len() < 44 || &b[0..4] != b"TZif" {
                return None;
            }
            let c = |i: usize| {
                u32::from_be_bytes([b[20 + 4 * i], b[21 + 4 * i], b[22 + 4 * i], b[23 + 4 * i]])
                    as usize
            };
            // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
            Some([c(0), c(1), c(2), c(3), c(4), c(5)])
        };
        let h = hdr(b)?;
        let version = b[4];
        let v1len = 44 + h[3] * 5 + h[4] * 6 + h[5] + h[2] * 8 + h[1] + h[0];
        let (data, h, tsize) = if version >= b'2' && b.len() > v1len {
            let b2 = &b[v1len..];
            (b2, hdr(b2)?, 8)
        } else {
            (b, h, 4)
        };
        let [isut, isstd, leapcnt, timecnt, typecnt, charcnt] = h;
        let mut p = 44;
        let need = timecnt * tsize
            + timecnt
            + typecnt * 6
            + charcnt
            + leapcnt * (tsize + 4)
            + isstd
            + isut;
        if data.len() < p + need {
            return None;
        }
        let mut times = Vec::with_capacity(timecnt);
        for i in 0..timecnt {
            let at = p + i * tsize;
            times.push(if tsize == 8 {
                i64::from_be_bytes(data[at..at + 8].try_into().ok()?)
            } else {
                i32::from_be_bytes(data[at..at + 4].try_into().ok()?) as i64
            });
        }
        p += timecnt * tsize;
        let idx: Vec<usize> = data[p..p + timecnt].iter().map(|&x| x as usize).collect();
        p += timecnt;
        let mut types = Vec::with_capacity(typecnt);
        for i in 0..typecnt {
            let at = p + i * 6;
            types.push(i32::from_be_bytes(data[at..at + 4].try_into().ok()?));
        }
        p += typecnt * 6 + charcnt + leapcnt * (tsize + 4) + isstd + isut;
        let mut z = Zone {
            first: *types.first()?,
            ..Default::default()
        };
        for (t, i) in times.iter().zip(idx) {
            z.trans.push((*t, *types.get(i)?));
        }
        if tsize == 8 && data.len() > p + 1 && data[p] == b'\n' {
            if let Some(end) = data[p + 1..].iter().position(|&c| c == b'\n') {
                z.rule = std::str::from_utf8(&data[p + 1..p + 1 + end])
                    .ok()
                    .and_then(parse_rule);
            }
        }
        Some(z)
    }

    pub fn offset_at(&self, secs: i64) -> i32 {
        match self.trans.last() {
            None => self
                .rule
                .as_ref()
                .map(|r| r.offset_at(secs))
                .unwrap_or(self.first),
            Some(&(last, off)) if secs >= last => {
                self.rule.as_ref().map(|r| r.offset_at(secs)).unwrap_or(off)
            }
            _ => {
                let i = self.trans.partition_point(|&(t, _)| t <= secs);
                if i == 0 {
                    self.first
                } else {
                    self.trans[i - 1].1
                }
            }
        }
    }
}

/// A POSIX TZ string, as TZif's footer has it, such as "GMT0BST,M3.5.0/1,M10.5.0".
fn parse_rule(s: &str) -> Option<Rule> {
    let b = s.as_bytes();
    let mut i = 0;
    let name = |i: &mut usize| -> Option<()> {
        if b.get(*i) == Some(&b'<') {
            *i += b[*i..].iter().position(|&c| c == b'>')? + 1;
        } else {
            let st = *i;
            while *i < b.len() && b[*i].is_ascii_alphabetic() {
                *i += 1;
            }
            if *i - st < 3 {
                return None;
            }
        }
        Some(())
    };
    // [+-]hh[:mm[:ss]], in seconds
    let hms = |i: &mut usize| -> Option<i32> {
        let mut sign = 1;
        if let Some(&c) = b.get(*i) {
            if c == b'+' || c == b'-' {
                sign = if c == b'-' { -1 } else { 1 };
                *i += 1;
            }
        }
        let mut parts = [0i32; 3];
        for (k, part) in parts.iter_mut().enumerate() {
            if k > 0 {
                if b.get(*i) != Some(&b':') {
                    break;
                }
                *i += 1;
            }
            let st = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *part = *part * 10 + (b[*i] - b'0') as i32;
                *i += 1;
            }
            if *i == st {
                return None;
            }
        }
        Some(sign * (parts[0] * 3600 + parts[1] * 60 + parts[2]))
    };
    name(&mut i)?;
    let std = -hms(&mut i)?; // POSIX offsets are west of UTC
    if i == b.len() {
        return Some(Rule { std, dst: None });
    }
    name(&mut i)?;
    let mut dst = std + 3600;
    if i < b.len() && b[i] != b',' {
        dst = -hms(&mut i)?;
    }
    let change = |i: &mut usize| -> Option<Change> {
        if b.get(*i) != Some(&b',') {
            return None;
        }
        *i += 1;
        let num = |i: &mut usize| -> Option<u32> {
            let st = *i;
            let mut v = 0;
            while *i < b.len() && b[*i].is_ascii_digit() {
                v = v * 10 + (b[*i] - b'0') as u32;
                *i += 1;
            }
            if *i == st {
                None
            } else {
                Some(v)
            }
        };
        let c = match b.get(*i) {
            Some(b'M') => {
                *i += 1;
                let m = num(i)?;
                (b.get(*i) == Some(&b'.')).then_some(())?;
                *i += 1;
                let w = num(i)?;
                (b.get(*i) == Some(&b'.')).then_some(())?;
                *i += 1;
                let d = num(i)?;
                Change::M(m, w, d, 7200)
            }
            Some(b'J') => {
                *i += 1;
                Change::J(num(i)?, 7200)
            }
            _ => Change::N(num(i)?, 7200),
        };
        let t = if b.get(*i) == Some(&b'/') {
            *i += 1;
            hms(i)?
        } else {
            7200
        };
        Some(match c {
            Change::M(m, w, d, _) => Change::M(m, w, d, t),
            Change::J(n, _) => Change::J(n, t),
            Change::N(n, _) => Change::N(n, t),
        })
    };
    let (start, end) = if i == b.len() {
        (Change::M(3, 2, 0, 7200), Change::M(11, 1, 0, 7200))
    } else {
        (change(&mut i)?, change(&mut i)?)
    };
    Some(Rule {
        std,
        dst: Some((dst, start, end)),
    })
}

impl Change {
    /// The change's moment in a year, as seconds since 1970, local time of the offset in force before it.
    fn at(&self, year: i64) -> i64 {
        let jan1 = days_from_civil(year, 1, 1);
        let (day, t) = match *self {
            Change::J(n, t) => {
                let mut d = n as i64 - 1;
                if leap(year) && n >= 60 {
                    d += 1;
                }
                (jan1 + d, t)
            }
            Change::N(n, t) => (jan1 + n as i64, t),
            Change::M(m, w, d, t) => {
                let first = days_from_civil(year, m, 1);
                let wd = (first + 4).rem_euclid(7); // 1970-01-01 was a Thursday
                let mut day = first + (d as i64 - wd).rem_euclid(7) + 7 * (w as i64 - 1);
                let dim = days_in(year, m) as i64;
                while day >= first + dim {
                    day -= 7;
                }
                (day, t)
            }
        };
        day * 86400 + t as i64
    }
}

impl Rule {
    fn offset_at(&self, secs: i64) -> i32 {
        let Some((dst, start, end)) = self.dst else {
            return self.std;
        };
        let year = civil_from_days((secs + self.std as i64).div_euclid(86400)).0;
        let s = start.at(year) - self.std as i64;
        let e = end.at(year) - dst as i64;
        let in_dst = if s < e {
            secs >= s && secs < e
        } else {
            !(secs >= e && secs < s)
        };
        if in_dst {
            dst
        } else {
            self.std
        }
    }
}

// ---- Go's time.Duration in JSON ----

/// time.Duration.String: "720h0m0s", "1.5s", "300ms", "0s".
pub fn duration_string(d: i64) -> String {
    if d == 0 {
        return "0s".into();
    }
    let neg = d < 0;
    let u = d.unsigned_abs();
    let mut s = String::new();
    if u < 1_000_000_000 {
        let (unit, div) = if u < 1000 {
            ("ns", 1)
        } else if u < 1_000_000 {
            ("µs", 1000)
        } else {
            ("ms", 1_000_000)
        };
        s.push_str(&frac(u, div));
        s.push_str(unit);
    } else {
        let secs = u / 1_000_000_000;
        let ns = u % 1_000_000_000;
        let h = secs / 3600;
        let m = secs / 60 % 60;
        let sec_part = frac((secs % 60) * 1_000_000_000 + ns, 1_000_000_000);
        if h > 0 {
            s.push_str(&format!("{h}h{m}m{sec_part}s"));
        } else if m > 0 {
            s.push_str(&format!("{m}m{sec_part}s"));
        } else {
            s.push_str(&format!("{sec_part}s"));
        }
    }
    if neg {
        format!("-{s}")
    } else {
        s
    }
}

fn frac(v: u64, div: u64) -> String {
    let whole = v / div;
    let mut f = v % div;
    if f == 0 {
        return whole.to_string();
    }
    let mut digits = String::new();
    let mut d = div / 10;
    while f > 0 && d > 0 {
        digits.push((b'0' + (f / d) as u8) as char);
        f %= d;
        d /= 10;
    }
    format!("{whole}.{digits}")
}

/// time.ParseDuration.
pub fn parse_duration(s: &str) -> Option<i64> {
    let (neg, mut s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if s == "0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    let mut total: f64 = 0.0;
    let mut whole_ns: i128 = 0;
    while !s.is_empty() {
        let n = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let num = &s[..n];
        if num.is_empty() || num == "." {
            return None;
        }
        s = &s[n..];
        let u = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit: i128 = match &s[..u] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        s = &s[u..];
        let (w, f) = num.split_once('.').unwrap_or((num, ""));
        let w: i128 = if w.is_empty() { 0 } else { w.parse().ok()? };
        whole_ns = whole_ns.checked_add(w.checked_mul(unit)?)?;
        if !f.is_empty() {
            total += format!("0.{f}").parse::<f64>().ok()? * unit as f64;
        }
    }
    let v = whole_ns + total as i128;
    if v > i64::MAX as i128 {
        return None;
    }
    Some(if neg { -(v as i64) } else { v as i64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trips_with_its_offset() {
        for s in [
            "2026-11-11T12:00:00Z",
            "2026-11-11T12:00:00.12+01:00",
            "2026-11-11T12:00:00.000000001-05:30",
            "0001-01-01T00:00:00Z",
        ] {
            assert_eq!(Time::parse_rfc3339(s).unwrap().rfc3339nano(), s);
        }
        assert!(Time::parse_rfc3339("0001-01-01T00:00:00Z")
            .unwrap()
            .is_zero());
        let t = Time::parse_rfc3339("2026-11-11T13:00:00+01:00").unwrap();
        assert!(t.same_instant(&Time::parse_rfc3339("2026-11-11T12:00:00Z").unwrap()));
        for bad in [
            "2026-11-11 12:00:00Z",
            "2026-13-11T12:00:00Z",
            "2026-02-30T12:00:00Z",
            "2026-11-11T12:00:00",
            "2026-11-11T12:00:00.Z",
        ] {
            assert!(Time::parse_rfc3339(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn stamp_pads_the_day_with_a_space() {
        let t = Time::parse_rfc3339("2026-11-02T03:04:05Z").unwrap();
        assert_eq!(t.stamp(), "Nov  2 03:04:05");
    }

    #[test]
    fn durations_as_go_writes_and_reads_them() {
        assert_eq!(duration_string(720 * 3600 * 1_000_000_000), "720h0m0s");
        assert_eq!(duration_string(1_500_000_000), "1.5s");
        assert_eq!(duration_string(300_000_000), "300ms");
        assert_eq!(duration_string(0), "0s");
        assert_eq!(duration_string(61 * 1_000_000_000), "1m1s");
        assert_eq!(parse_duration("720h0m0s"), Some(720 * 3600 * 1_000_000_000));
        assert_eq!(parse_duration("1.5h"), Some(5400 * 1_000_000_000));
        assert_eq!(parse_duration("1x"), None);
        assert_eq!(parse_duration(""), None);
    }

    #[test]
    fn a_footer_rule_gives_summer_and_winter() {
        let r = parse_rule("GMT0BST,M3.5.0/1,M10.5.0").unwrap();
        let at = |s: &str| r.offset_at(Time::parse_rfc3339(s).unwrap().secs);
        assert_eq!(at("2026-07-01T12:00:00Z"), 3600);
        assert_eq!(at("2026-01-01T12:00:00Z"), 0);
        assert_eq!(at("2026-03-29T00:59:59Z"), 0);
        assert_eq!(at("2026-03-29T01:00:00Z"), 3600);
        assert_eq!(at("2026-10-25T00:59:59Z"), 3600);
        assert_eq!(at("2026-10-25T01:00:00Z"), 0);
        // Southern hemisphere: DST across the new year
        let r = parse_rule("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(
            r.offset_at(Time::parse_rfc3339("2026-01-15T00:00:00Z").unwrap().secs),
            11 * 3600
        );
        assert_eq!(
            r.offset_at(Time::parse_rfc3339("2026-07-15T00:00:00Z").unwrap().secs),
            10 * 3600
        );
        assert_eq!(parse_rule("UTC0").unwrap().offset_at(0), 0);
        assert_eq!(parse_rule("<+0530>-5:30").unwrap().offset_at(0), 19800);
    }

    /// The zone is read again when its file is not the file there was, looked at once a
    /// minute; inside the minute, or with the same file, it is not read again. The control is the first
    /// look, which reads.
    #[test]
    fn a_changed_zone_file_is_read_again() {
        use std::cell::Cell;
        let t0 = std::time::Instant::now();
        let loads = Cell::new(0);
        let id = Cell::new(Some(FileId(1, 1, 1)));
        let mut c = None;
        let mut get = |s: u64| {
            refresh(
                &mut c,
                t0 + std::time::Duration::from_secs(s),
                || id.get(),
                || {
                    loads.set(loads.get() + 1);
                    Zone::default()
                },
            ) as *const Zone
        };
        let first = get(0);
        assert_eq!(loads.get(), 1, "the first look reads");
        id.set(Some(FileId(2, 2, 2)));
        assert_eq!(get(10), first, "inside the minute: not looked at");
        assert_eq!(loads.get(), 1);
        let second = get(61);
        assert_ne!(second, first, "a changed file is read again");
        assert_eq!(loads.get(), 2);
        assert_eq!(get(130), second, "the same file: not read again");
        assert_eq!(loads.get(), 2);
        id.set(None);
        assert_ne!(get(200), second, "a zone file that is gone is seen");
        assert_eq!(loads.get(), 3);
    }
}
