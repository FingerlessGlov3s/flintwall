//! flintwall-logd: the box's logging (A-302, A-801). Flags are Go's flag package's forms: -name value,
//! -name=value, and the same with two dashes; a bool takes only =value.

#[cfg(target_os = "linux")]
fn main() {
    use flintwall_logd::sys::{run, Opts};
    let mut o = Opts {
        state_dir: "/var/lib/flintwall/logd".into(),
        log_dir: "/var/log/flintwall".into(),
        socket: "/run/flintwall/logd.sock".into(),
        dev_log: "/dev/log".into(),
        kmsg: "/dev/kmsg".into(),
        user: "flintlog".into(),
        core_uid: 0,
        reader_gid: -1,
        rcvbuf: 8 << 20,
        connlog_socket: "/run/flintwall/logd-connlog.sock".into(),
        connlog_id: String::new(),
        worker: false,
        worker_memory: 0,
        worker_restarts: 0,
        worker_last_exit: String::new(),
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if a == "--" || !a.starts_with('-') {
            break;
        }
        let a = a.trim_start_matches('-');
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (a, None),
        };
        if name == "worker" {
            o.worker = matches!(
                inline.as_deref(),
                None | Some("true") | Some("1") | Some("t") | Some("T") | Some("TRUE") | Some("True")
            );
            continue;
        }
        if name == "h" || name == "help" {
            usage(0);
        }
        const KNOWN: [&str; 14] = [
            "state-dir",
            "log-dir",
            "socket",
            "dev-log",
            "kmsg",
            "user",
            "core-uid",
            "reader-gid",
            "rcvbuf",
            "connlog-socket",
            "connlog-id",
            "worker-memory",
            "worker-restarts",
            "worker-last-exit",
        ];
        if !KNOWN.contains(&name) {
            eprintln!("flag provided but not defined: -{name}");
            usage(2);
        }
        let v = match inline {
            Some(v) => v,
            None => {
                if i >= args.len() {
                    eprintln!("flag needs an argument: -{name}");
                    usage(2);
                }
                i += 1;
                args[i - 1].clone()
            }
        };
        let int = |v: &str| -> i64 {
            v.parse().unwrap_or_else(|_| {
                eprintln!("invalid value {v:?} for flag -{name}: parse error");
                usage(2)
            })
        };
        match name {
            "state-dir" => o.state_dir = v,
            "log-dir" => o.log_dir = v,
            "socket" => o.socket = v,
            "dev-log" => o.dev_log = v,
            "kmsg" => o.kmsg = v,
            "user" => o.user = v,
            "core-uid" => o.core_uid = int(&v),
            "reader-gid" => o.reader_gid = int(&v),
            "rcvbuf" => o.rcvbuf = int(&v),
            "connlog-socket" => o.connlog_socket = v,
            "connlog-id" => o.connlog_id = v,
            "worker-memory" => o.worker_memory = int(&v),
            "worker-restarts" => o.worker_restarts = int(&v),
            "worker-last-exit" => o.worker_last_exit = v,
            _ => {
                eprintln!("flag provided but not defined: -{name}");
                usage(2);
            }
        }
    }
    if let Err(e) = run(o) {
        flintwall_logd::say("ERROR", "stopping", &[("error", &e)]);
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn usage(code: i32) -> ! {
    eprintln!(
        "Usage of flintwall-logd:
  -state-dir string      the kept config and sequence numbers, on the state dataset (default /var/lib/flintwall/logd)
  -log-dir string        disk actions' files and remote actions' spools, on the log dataset (default /var/log/flintwall)
  -socket string         the control socket the core talks to (default /run/flintwall/logd.sock)
  -dev-log string        the syslog socket to own (default /dev/log)
  -kmsg string           the kernel's log; empty reads none (default /dev/kmsg)
  -user string           the user to run as, by name or as uid:gid; empty stays as started, in one process, with no split (default flintlog)
  -core-uid int          the uid that may configure logd and submit to it: the core's (default 0)
  -reader-gid int        a group whose members may read logs and status; -1 is none (default -1)
  -rcvbuf int            the syslog socket's receive buffer, in bytes (default 8388608)
  -connlog-socket string the socket the connection log helper submits to, with -connlog-id (default /run/flintwall/logd-connlog.sock)
  -connlog-id string     the connection log helper's uid:gid (A-765): it may submit connection records on -connlog-socket and do nothing else; empty makes no such socket
  -worker-memory int     the most address space the worker may map, in bytes; 0 is half the box's memory, at least 1 GiB (default 0)"
    );
    std::process::exit(code)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("flintwall-logd runs on Linux");
    std::process::exit(2)
}
