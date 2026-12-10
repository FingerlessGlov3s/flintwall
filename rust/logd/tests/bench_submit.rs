//! How long a 500-entry submit, as the connection log's helper sends one, takes to read: the
//! measure taken for the Go logd (0.54 ms with its hand decoder, 2.64 ms with encoding/json).
//!   cargo test --release -p flintwall-logd --test bench_submit -- --ignored --nocapture

use flintwall_logd::protocol::Request;

#[test]
#[ignore]
fn bench_decode_submit() {
    let mut line = String::from(r#"{"id":1,"op":"submit","entries":["#);
    for i in 0..500 {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&format!(
            r#"{{"id":0,"time":"2026-11-12T12:00:00.{i:06}Z","source":"","topic":"connection","severity":"info","facility":16,"program":"flintwall-connlog","object":"lan-web","event":"connection-start","message":"connection-start","fields":{{"seq":"{i}","rule":"lan-web","zone-pair":"LAN->WAN","proto":"tcp","src":"192.0.2.10:{p}","dst":"[2001:db8::{i:x}]:443","in":"eth1","out":"eth2","country-dst":"ZZ","as-dst":"AS64500","org-dst":"Example Org"}}}}"#,
            p = 40000 + i
        ));
    }
    line.push_str("]}");
    let n = 2000;
    let t = std::time::Instant::now();
    for _ in 0..n {
        let r = Request::parse(line.as_bytes()).unwrap();
        assert_eq!(r.entries.len(), 500);
    }
    let per = t.elapsed() / n;
    println!(
        "a 500-entry submit, {} bytes: {:?} to read",
        line.len(),
        per
    );
    // As a connection reads them: into the last request's entries, whose space is used again
    let mut r = Request::default();
    let t = std::time::Instant::now();
    for _ in 0..n {
        r.parse_into(line.as_bytes()).unwrap();
        assert_eq!(r.entries.len(), 500);
    }
    println!("into the last one's space: {:?} to read", t.elapsed() / n);
}
