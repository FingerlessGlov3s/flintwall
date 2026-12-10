//! flintwall-logd: the process that owns /dev/log, /dev/kmsg and the firewall's NFLOG group, routes
//! every message by topic and severity to memory, disk and remote actions, and keeps doing so with
//! the core stopped (A-302). The core gives it its config over a local socket, and reads from it;
//! internal/logd is the core's side. Rust since A-801: the Go logd it replaces is in git history.

pub mod budget;
pub mod cmsg;
pub mod config;
pub mod entry;
pub mod filter;
pub mod format;
pub mod jread;
pub mod logd;
pub mod parse;
pub mod protocol;
pub mod queue;
pub mod search;
pub mod seq;
pub mod sinks;
pub mod spool;
pub mod status;
pub mod time;
pub mod tls;

#[cfg(target_os = "linux")]
pub mod confine;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod remote;
#[cfg(unix)]
pub mod server;
#[cfg(target_os = "linux")]
pub mod sources;
#[cfg(target_os = "linux")]
pub mod sys;

#[cfg(test)]
pub mod testutil;

#[cfg(test)]
#[global_allocator]
static COUNTING: testutil::Counting = testutil::Counting;

/// logd's own trouble, to its stderr, as Go's slog text handler wrote it.
pub fn say(level: &str, msg: &str, kv: &[(&str, &str)]) {
    let mut t = Vec::new();
    time::Time::now().append_rfc3339(&mut t, 3);
    let mut line = format!("time={} level={} msg=", String::from_utf8_lossy(&t), level);
    let q = |v: &str| -> String {
        if !v.is_empty() && !v.contains([' ', '"', '=']) && !v.chars().any(|c| c.is_control()) {
            v.to_string()
        } else {
            let mut s = String::new();
            entry::go_quote(&mut s, v.as_bytes());
            s
        }
    };
    line.push_str(&q(msg));
    line.push_str(" program=flintwall-logd");
    for (k, v) in kv {
        line.push(' ');
        line.push_str(k);
        line.push('=');
        line.push_str(&q(v));
    }
    // Not eprintln!, which panics when stderr is a pipe nobody reads any more, and a panic is an abort
    // here: logd is the process that must not die for want of somewhere to say what's wrong.
    use std::io::Write;
    line.push('\n');
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// What say_slowly has said, by message: when, the error it carried, and how many it has held back
/// since.
type SaidAt = (std::time::Instant, String, u64);
static SAID: std::sync::Mutex<Option<std::collections::HashMap<String, SaidAt>>> =
    std::sync::Mutex::new(None);

/// How long a fault that keeps repeating is left unsaid between times.
pub const SAY_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether a repeating fault is said now, given what was last said for it: the first time,
/// when its error changes, and then once SAY_EVERY has passed, with how many were held back. None
/// holds this one back.
fn repeat_due(
    last: &mut Option<SaidAt>,
    now: std::time::Instant,
    err: &str,
) -> Option<u64> {
    match last {
        Some((at, was, held)) if was == err && now.duration_since(*at) < SAY_EVERY => {
            *held += 1;
            None
        }
        Some((at, was, held)) => {
            let n = *held;
            *at = now;
            *was = err.to_string();
            *held = 0;
            Some(n)
        }
        None => {
            *last = Some((now, err.to_string(), 0));
            Some(0)
        }
    }
}

/// say, for a fault that repeats every second or every few: logd's own log file is outside every
/// disk action and nothing rotates it, so a fault that is said each time fills the log dataset, and
/// fills it fastest when there is least room. Said the first time, when its error
/// changes, and once a minute after with `repeated` the number held back.
pub fn say_slowly(level: &str, msg: &str, kv: &[(&str, &str)]) {
    let err = kv
        .iter()
        .find(|(k, _)| *k == "error")
        .map(|(_, v)| *v)
        .unwrap_or("");
    let due = {
        let mut g = SAID.lock().unwrap();
        let m = g.get_or_insert_with(Default::default);
        if m.len() > 64 && !m.contains_key(msg) {
            m.clear();
        }
        let mut last = m.remove(msg);
        let r = repeat_due(&mut last, std::time::Instant::now(), err);
        if let Some(l) = last {
            m.insert(msg.to_string(), l);
        }
        r
    };
    match due {
        None => {}
        Some(0) => say(level, msg, kv),
        Some(n) => {
            let held = n.to_string();
            let mut kv2: Vec<(&str, &str)> = kv.to_vec();
            kv2.push(("repeated", &held));
            say(level, msg, &kv2)
        }
    }
}

#[cfg(test)]
mod say_slowly_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A fault that repeats every second is said once, again when its error changes, and
    /// then once a minute with a count. The control: the same fault a minute on is said.
    #[test]
    fn a_repeating_fault_is_said_slowly() {
        let t0 = Instant::now();
        let mut last = None;
        let mut said = Vec::new();
        for s in 0..130u64 {
            let err = if s == 70 { "other" } else { "full" };
            if let Some(n) = repeat_due(&mut last, t0 + Duration::from_secs(s), err) {
                said.push((s, n));
            }
        }
        // First; a minute on, with the 59 held back; "other" at 70 (9 held back since 60); "full"
        // again at 71 (it changed back); then a minute after that is past the range
        assert_eq!(said, vec![(0, 0), (60, 59), (70, 9), (71, 0)], "{said:?}");
        let mut last = None;
        assert_eq!(repeat_due(&mut last, t0, "full"), Some(0));
        assert_eq!(repeat_due(&mut last, t0 + Duration::from_secs(30), "full"), None);
        assert_eq!(
            repeat_due(&mut last, t0 + Duration::from_secs(61), "full"),
            Some(1),
            "control: a minute on it is said, with the one held back"
        );
    }
}

#[cfg(all(test, unix))]
mod say_tests {
    use std::io::{BufRead, Write};
    use std::process::{Command, Stdio};

    /// The child of the test below: waits to be told its stderr is gone, then says something.
    #[test]
    #[ignore]
    fn child_says_to_a_broken_stderr() {
        let mut go = String::new();
        std::io::stdin().lock().read_line(&mut go).unwrap();
        crate::say("WARN", "into the void", &[("k", "v")]);
        crate::say("WARN", "and again", &[]);
    }

    /// A say() to a stderr whose reader has gone doesn't panic. The control is a say() that
    /// reaches a reader, which must arrive whole, so the child is known to have written.
    #[test]
    fn saying_to_a_broken_stderr_does_not_end_the_process() {
        let exe = std::env::current_exe().unwrap();
        let run = |read: bool| {
            let mut c = Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "say_tests::child_says_to_a_broken_stderr",
                ])
                .args(["--test-threads=1"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut err = c.stderr.take().unwrap();
            let mut stdin = c.stdin.take().unwrap();
            let mut seen = Vec::new();
            if read {
                stdin
                    .write_all(
                        b"go
",
                    )
                    .unwrap();
                drop(stdin);
                std::io::Read::read_to_end(&mut err, &mut seen).unwrap();
            } else {
                drop(err);
                stdin
                    .write_all(
                        b"go
",
                    )
                    .unwrap();
                drop(stdin);
            }
            let st = c.wait().unwrap();
            (st.success(), String::from_utf8_lossy(&seen).into_owned())
        };
        let (ok, seen) = run(true);
        assert!(ok, "the control child failed");
        assert!(seen.contains("level=WARN msg=\"into the void\""), "{seen}");
        assert!(seen.contains("msg=\"and again\""), "{seen}");
        let (ok, _) = run(false);
        assert!(ok, "a say() with nobody reading stderr ended the process");
    }
}
