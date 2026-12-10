//! flintwall-connlog run       the helper, as the core starts it, its socket pair as fd 3
//! flintwall-connlog replay <trace> <out dir>
//!                             a trace's records, logd entries and counters, as files in <out dir>

use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("replay") if args.len() == 4 => {
            let trace =
                std::fs::read(&args[2]).unwrap_or_else(|e| fail(&format!("{}: {e}", args[2])));
            let dir = Path::new(&args[2]).parent().unwrap_or(Path::new("."));
            let out = flintwall_connlog::replay::replay(&trace, dir).unwrap_or_else(|e| fail(&e));
            let o = Path::new(&args[3]);
            for (name, b) in [
                ("disk.jsonl", &out.disk),
                ("logd.jsonl", &out.entries),
                ("stats.txt", &out.stats.as_bytes().to_vec()),
            ] {
                std::fs::write(o.join(name), b).unwrap_or_else(|e| fail(&format!("{name}: {e}")));
            }
        }
        #[cfg(target_os = "linux")]
        Some("run") | None => flintwall_connlog::sys::run(),
        _ => fail("usage: flintwall-connlog run | replay <trace> <out dir>"),
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("flintwall-connlog: {msg}");
    std::process::exit(2)
}
