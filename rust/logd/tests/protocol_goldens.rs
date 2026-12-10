//! The protocol's golden files, written by the core's Go side (internal/logd's TestProtocolGoldens):
//! logd reads each as Go meant it and writes entries and configs back byte for byte, with the same
//! config hash, so the core and logd can't drift apart unseen.

use flintwall_logd::config::Config;
use flintwall_logd::entry::Entry;
use flintwall_logd::jread::{key, P};

fn file(name: &str) -> String {
    // From the crate, or, for a test binary built on another machine, from where it's run
    let mut p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/protocol")
        .join(name);
    if !p.exists() {
        p = std::path::Path::new("testdata/protocol").join(name);
    }
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        .replace("\r\n", "\n")
}

#[test]
fn entries_are_written_back_as_go_wrote_them() {
    let f = file("entries.jsonl");
    let mut n = 0;
    for line in f.lines() {
        let e = Entry::parse(line.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(e.to_json()).unwrap(), line);
        n += 1;
    }
    assert_eq!(n, 5);
    // The control: an entry changed is written differently, so the comparison can fail
    let mut e = Entry::parse(f.lines().next().unwrap().as_bytes()).unwrap();
    e.pid = 1;
    assert_ne!(
        String::from_utf8(e.to_json()).unwrap(),
        f.lines().next().unwrap()
    );
}

#[test]
fn configs_hash_as_the_core_hashes_them() {
    let mut n = 0;
    for line in file("configs.jsonl").lines() {
        let (mut hash, mut json) = (String::new(), String::new());
        P::new(line.as_bytes())
            .object(|p, k| {
                if key(k, "hash") {
                    hash = p.string()?;
                } else {
                    json = p.string()?;
                }
                Ok(())
            })
            .unwrap();
        let c = Config::parse(json.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(c.to_json()).unwrap(), json);
        assert_eq!(c.hash(), hash, "{json}");
        n += 1;
    }
    assert_eq!(n, 4);
}

#[test]
fn requests_read_as_go_meant() {
    use flintwall_logd::protocol::Request;
    let f = file("requests.jsonl");
    let r: Vec<Request> = f
        .lines()
        .map(|l| Request::parse(l.as_bytes()).unwrap())
        .collect();
    assert_eq!(r.len(), 5);
    assert_eq!((r[0].id, r[0].op.as_str()), (1, "hello"));
    assert_eq!(
        (r[1].op.as_str(), r[1].entries.len(), r[1].durable),
        ("submit", 5, true)
    );
    assert_eq!(r[1].entries[1].uid, Some(992));
    assert_eq!(r[1].entries[1].time.offset, 3600);
    assert!(r[1].entries[3].message.contains("\u{2028}"));
    assert_eq!(r[1].entries[4].id, u64::MAX);
    assert_eq!((r[2].action.as_str(), r[2].verb.as_str()), ("disk", "test"));
    let f4 = r[3].filter.as_ref().unwrap();
    assert_eq!((f4.after, f4.limit, f4.text.as_str()), (9, 50, "Failed"));
    assert!(f4.since.is_some() && f4.until.is_none());
    let c = r[4].config.as_ref().unwrap();
    assert_eq!((c.revision, c.retention), (12, 720 * 3600 * 1_000_000_000));
    assert_eq!(c.actions()[3].name, "graylog");
    assert!(
        c.validate().is_err(),
        "its CA is not a certificate, so logd refuses it as Go's did"
    );
}
