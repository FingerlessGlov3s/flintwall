//! A trace replayed: the datagrams both sockets gave, with the time each came and the ticks between,
//! through the same join as a live run. The trace is written by TestConnLogTraceGolden in
//! internal/recon/fw, with the core's own frames; the records, logd entries and counters it must give
//! are committed beside it in testdata. Since the Go engine went (A-802) they're written by this
//! replay (FLINTWALL_UPDATE_TRACE=1), reviewed by hand, and the Go test checks them against what the
//! scenario means, independently.

use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use crate::connlog::{ConnLog, Geo};
use crate::mmdb::Db;
use crate::nl::SeqGap;
use crate::wire::{self, Body};

pub struct Output {
    pub disk: Vec<u8>,
    pub entries: Vec<u8>,
    pub stats: String,
}

/// Replays a trace. Geo files named in it are found beside it, in dir.
pub fn replay(trace: &[u8], dir: &Path) -> Result<Output, String> {
    replay_with(trace, dir, true)
}

/// replay, with logd's entries made or not.
pub fn replay_with(trace: &[u8], dir: &Path, ship: bool) -> Result<Output, String> {
    let mut c = ConnLog::new();
    c.ship = ship;
    let mut now = 0i64;
    let mut seq = SeqGap::fresh();
    let mut names: HashMap<u32, Rc<str>> = HashMap::new();
    let mut entries = Vec::new();
    let mut err = None;
    let used = wire::frames(trace, |typ, body| {
        if err.is_some() {
            return;
        }
        let mut b = Body::new(body);
        let mut name = |i: u32| -> Rc<str> {
            if i == 0 {
                return "".into();
            }
            names
                .get(&i)
                .cloned()
                .unwrap_or_else(|| format!("if{i}").into())
        };
        match typ {
            b'T' => match b.i64() {
                Some(t) => now = t,
                None => err = Some("a time frame cut short".to_string()),
            },
            b'M' => match wire::read_meta(body) {
                Some(m) => c.set_meta(m),
                None => err = Some("a meta frame cut short".to_string()),
            },
            b'C' => match (b.i64(), b.u64()) {
                (Some(commit), Some(q)) => {
                    c.commit = commit;
                    c.seq = c.seq.max(q);
                }
                _ => err = Some("a commit frame cut short".to_string()),
            },
            b'G' => match (b.string(), b.string(), b.string()) {
                (Some(cp), Some(ap), Some(mo)) => {
                    // a trace names files beside itself, nothing else
                    let open = |p: &str| -> Result<Option<Db>, String> {
                        if p.is_empty() {
                            return Ok(None);
                        }
                        let plain = Path::new(p)
                            .components()
                            .all(|c| matches!(c, std::path::Component::Normal(_)));
                        if !plain {
                            return Err(format!(
                                "a trace names {p:?}, which is not a file beside it"
                            ));
                        }
                        Ok(std::fs::read(dir.join(p))
                            .ok()
                            .and_then(|v| Db::open(v).ok()))
                    };
                    match (open(&cp), open(&ap)) {
                        (Ok(c1), Ok(a1)) => c.geo = Some(Geo::new(c1, a1, mo)),
                        (Err(e), _) | (_, Err(e)) => err = Some(e),
                    }
                }
                _ => err = Some("a geo frame cut short".to_string()),
            },
            b'I' => match (b.u32(), b.string()) {
                (Some(i), Some(n)) => {
                    names.insert(i, n.into());
                }
                _ => err = Some("an interface frame cut short".to_string()),
            },
            b'L' => c.log_datagram(now, body, &mut seq, &mut name),
            b'E' => c.event_datagram(now, body),
            b'K' => c.tick(now),
            b'S' => c.shutdown(),
            _ => err = Some(format!("a frame of type {typ} in a trace")),
        }
        for i in 0..c.entries.len() {
            entries.extend_from_slice(c.entries.get(i));
            entries.push(b'\n');
        }
        c.entries.clear();
        c.held.clear(); // the history's, never the disk's or logd's
    });
    if let Some(e) = err {
        return Err(e);
    }
    if used != trace.len() {
        return Err("the trace ends part way through a frame".into());
    }
    let mut stats: Vec<String> = c
        .stats()
        .iter()
        .filter(|(k, _)| {
            !matches!(
                *k,
                "listening" | "log-receive-buffer" | "event-receive-buffer"
            )
        })
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let mut pc: Vec<_> = c.ports_changed.iter().collect();
    pc.sort();
    for (k, v) in pc {
        stats.push(format!("ports-changed:{k}={v}"));
    }
    stats.sort();
    Ok(Output {
        disk: std::mem::take(&mut c.disk),
        entries,
        stats: stats.join("\n") + "\n",
    })
}

/// Lines compared as the join can promise them: the records of one tick are numbered in a map's
/// order, so each line is compared with its number set aside, as a sorted list, and the numbers are
/// compared as a set. key names the number's field: "sequence" on disk, "record" in
/// logd's entries.
pub fn normalise(text: &[u8], key: &str) -> (Vec<String>, Vec<u64>) {
    let mut lines = Vec::new();
    let mut seqs = Vec::new();
    for l in String::from_utf8_lossy(text).lines() {
        let mut l = l.to_string();
        for pat in [format!("\"{key}\":\""), format!("{{\"{key}\":")] {
            if let Some(i) = l.find(&pat) {
                let s = i + pat.len();
                let e = s + l[s..]
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(l.len() - s);
                seqs.push(l[s..e].parse().unwrap_or(0));
                l.replace_range(s..e, "N");
                break;
            }
        }
        lines.push(l);
    }
    lines.sort();
    seqs.sort();
    (lines, seqs)
}

/// Where two outputs differ, or None when they're the same as normalise sees them.
pub fn differ(got: &[u8], want: &[u8], key: &str) -> Option<String> {
    let (gl, gs) = normalise(got, key);
    let (wl, ws) = normalise(want, key);
    if gs != ws {
        return Some(format!("sequence numbers differ: got {gs:?}, want {ws:?}"));
    }
    if gl.len() != wl.len() {
        return Some(format!("{} lines, want {}", gl.len(), wl.len()));
    }
    for (g, w) in gl.iter().zip(&wl) {
        if g != w {
            return Some(format!("got  {g}\nwant {w}"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // A trace names files beside itself only, and a short frame is an error. Controls: a
    // plain name and a whole frame are taken.
    #[test]
    fn a_trace_cannot_name_other_paths_or_be_cut_short() {
        let frame = |typ: u8, body: &[u8]| -> Vec<u8> {
            let mut v = ((body.len() + 1) as u32).to_le_bytes().to_vec();
            v.push(typ);
            v.extend(body);
            v
        };
        let str4 = |s: &str| -> Vec<u8> {
            let mut v = (s.len() as u32).to_le_bytes().to_vec();
            v.extend(s.as_bytes());
            v
        };
        let g = |p: &str| {
            let mut b = str4(p);
            b.extend(str4(""));
            b.extend(str4(""));
            frame(b'G', &b)
        };
        let d = testdata();
        assert!(
            replay(&g("missing.mmdb"), &d).is_ok(),
            "control: a plain name"
        );
        for p in ["../trace.bin", "/etc/passwd", "a/../../b", "C:/x"] {
            let e = replay(&g(p), &d);
            if p == "C:/x" && cfg!(not(windows)) {
                continue; // a plain relative name on Unix
            }
            assert!(e.is_err(), "{p}");
        }
        assert!(
            replay(&frame(b'T', &1i64.to_le_bytes()), &d).is_ok(),
            "control: whole T"
        );
        for typ in *b"TCIG" {
            assert!(
                replay(&frame(typ, &[1, 2]), &d).is_err(),
                "short {}",
                typ as char
            );
        }
    }

    fn testdata() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata")
    }

    // The trace, replayed here, must give the records, logd entries and counters committed for it,
    // both families, every kind of record. With FLINTWALL_UPDATE_TRACE=1 it writes them instead, for
    // review by hand and TestConnLogTraceGolden's checks.
    #[test]
    fn the_trace_gives_what_was_committed() {
        let d = testdata();
        let trace = std::fs::read(d.join("trace.bin"))
            .expect("testdata/trace.bin, written by TestConnLogTraceGolden");
        let out = replay(&trace, &d).unwrap();
        if std::env::var("FLINTWALL_UPDATE_TRACE").as_deref() == Ok("1") {
            std::fs::write(d.join("disk.jsonl"), &out.disk).unwrap();
            std::fs::write(d.join("logd.jsonl"), &out.entries).unwrap();
            std::fs::write(d.join("stats.txt"), &out.stats).unwrap();
            eprintln!("testdata's outputs written: review the diff, then go test -run TestConnLogTraceGolden ./internal/recon/fw");
            return;
        }
        let want = std::fs::read(d.join("disk.jsonl")).unwrap();
        if let Some(e) = differ(&out.disk, &want, "sequence") {
            panic!("records differ from what was committed:\n{e}");
        }
        let want = std::fs::read(d.join("logd.jsonl")).unwrap();
        if let Some(e) = differ(&out.entries, &want, "record") {
            panic!("logd entries differ from what was committed:\n{e}");
        }
        let want = std::fs::read_to_string(d.join("stats.txt")).unwrap();
        assert_eq!(out.stats, want, "counters differ from what was committed");
        // The trace has something in it of each kind, so an empty replay can't pass
        let disk = String::from_utf8_lossy(&out.disk);
        for k in [
            "connection-start",
            "connection-end",
            "connection-denied",
            "messages-lost",
            "translated-src",
            "translated-dst",
            "src-country",
            "src-as",
            "mangle",
            "marks-set",
            "dscp-set",
            "mss-clamped",
            "\"[2001:db8:",
            "ipv6-icmp",
        ] {
            assert!(disk.contains(k), "no {k} in the replay's records");
        }
    }

    // A flood's datagrams (FLINTWALL_UPDATE_TRACE=1 go test -run TestWriteFloodTrace writes flood.bin),
    // no logd entries, the IP database loaded.
    //   cargo test --release -- --ignored bench --nocapture
    #[test]
    #[ignore]
    fn bench_flood_trace() {
        let d = testdata();
        let trace = std::fs::read(d.join("flood.bin")).expect("flood.bin");
        let mut best = u128::MAX;
        for _ in 0..20 {
            let t = std::time::Instant::now();
            let out = replay_with(&trace, &d, false).unwrap();
            best = best.min(t.elapsed().as_nanos());
            assert!(out.disk.len() > 1000);
        }
        let n = String::from_utf8_lossy(&replay_with(&trace, &d, false).unwrap().disk)
            .lines()
            .count();
        eprintln!(
            "flood trace: {n} records, best of 20 {:.2} ms, {:.0} ns a record",
            best as f64 / 1e6,
            best as f64 / n as f64
        );
    }

    // The control: the comparison sees a changed field, a missing line and a moved sequence number.
    #[test]
    fn the_comparison_can_fail() {
        let d = testdata();
        let want = std::fs::read(d.join("disk.jsonl")).unwrap();
        assert!(differ(&want, &want, "sequence").is_none());
        let changed =
            String::from_utf8_lossy(&want).replacen("\"src-country\":\"", "\"src-country\":\"X", 1);
        assert!(
            differ(changed.as_bytes(), &want, "sequence").is_some(),
            "a changed country went unseen"
        );
        let mut short: Vec<&str> = std::str::from_utf8(&want).unwrap().lines().collect();
        short.pop();
        assert!(
            differ((short.join("\n") + "\n").as_bytes(), &want, "sequence").is_some(),
            "a missing line went unseen"
        );
        let moved =
            String::from_utf8_lossy(&want).replacen("{\"sequence\":1,", "{\"sequence\":999,", 1);
        assert!(
            differ(moved.as_bytes(), &want, "sequence").is_some(),
            "a moved number went unseen"
        );
    }
}
