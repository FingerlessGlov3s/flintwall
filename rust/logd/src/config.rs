//! Everything logd does, as the core last gave it (internal/logd/config.go is the core's side). It's
//! kept on the state dataset, so logd starts with it and keeps it with the core stopped. Its JSON is
//! encoding/json's, byte for byte, so its hash is the one the core works out for the same config.

use std::collections::BTreeMap;
use std::path::Path;

use crate::entry::{known_topic, read_severity, severity_name, DEBUG, FACILITY_NAMES, INFO};
use crate::jread::{key, Res, P};
use crate::time::{duration_string, parse_duration};
use flintwall_connlog::json::{append_i64, append_str};

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Config {
    pub revision: i64,
    pub hostname: String,
    pub precision: String,
    pub kernel: bool,
    pub src_address: String,
    /// Nanoseconds, as Go's Duration.
    pub retention: i64,
    pub nflog_group: i64,
    pub version: String,
    pub programs: BTreeMap<String, String>,
    pub rule_actions: BTreeMap<String, String>,
    /// None is Go's nil slice, written null; Some of none is [].
    pub actions: Option<Vec<Action>>,
    pub rules: Option<Vec<Rule>>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Action {
    pub name: String,
    pub target: String,
    pub memory_lines: i64,
    pub disk_file_name: String,
    pub disk_max_size: i64,
    pub disk_file_count: i64,
    pub remote: String,
    pub remote_port: i64,
    pub protocol: String,
    pub format: String,
    pub src_address: String,
    pub check_certificate: bool,
    pub ca_pem: String,
    pub tls_server_name: String,
    pub facility: i64,
    pub udp_max_size: i64,
    pub queue_size: i64,
    pub queue_to_disk: bool,
    pub queue_disk_max: i64,
    pub rate_limit: i64,
    pub rate_limit_burst: i64,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Rule {
    pub id: String,
    pub topics: Vec<String>,
    pub severity: u8,
    pub action: String,
    pub facility: i64,
    pub disabled: bool,
}

impl Rule {
    /// Whether the rule's topics take a topic, whatever its severity: any listed matches, or none is
    /// listed, and none excluded may.
    pub fn takes(&self, topic: &str) -> bool {
        let mut positive = false;
        let mut hit = false;
        for t in &self.topics {
            if let Some(neg) = t.strip_prefix('!') {
                if neg == topic {
                    return false;
                }
                continue;
            }
            positive = true;
            if t == topic {
                hit = true;
            }
        }
        !positive || hit
    }

    pub fn matches(&self, severity: u8, topic: &str) -> bool {
        !self.disabled && severity <= self.severity && self.takes(topic)
    }
}

pub fn default_actions() -> Vec<Action> {
    vec![
        Action {
            name: "memory".into(),
            target: "memory".into(),
            memory_lines: 1000,
            ..Default::default()
        },
        Action {
            name: "firewall".into(),
            target: "memory".into(),
            memory_lines: 1000,
            ..Default::default()
        },
        Action {
            name: "disk".into(),
            target: "disk".into(),
            disk_file_name: "log".into(),
            disk_max_size: 10 << 20,
            disk_file_count: 5,
            ..Default::default()
        },
    ]
}

pub fn default_rules() -> Vec<Rule> {
    let r = |id: &str, topics: &[&str], sev, action: &str| Rule {
        id: id.into(),
        topics: topics.iter().map(|s| s.to_string()).collect(),
        severity: sev,
        action: action.into(),
        facility: -1,
        disabled: false,
    };
    vec![
        r(
            "default-memory",
            &["!firewall", "!connection"],
            INFO,
            "memory",
        ),
        r("default-firewall", &["firewall"], DEBUG, "firewall"),
        r("default-disk", &["!firewall", "!connection"], INFO, "disk"),
    ]
}

/// logd's own, before the core has ever given it a config.
pub fn defaults() -> Config {
    Config {
        kernel: true,
        nflog_group: 0,
        precision: "milliseconds".into(),
        actions: Some(default_actions()),
        rules: Some(default_rules()),
        ..Default::default()
    }
}

fn valid_name(s: &str, dot: bool) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || (dot && c == b'.'))
}

impl Config {
    pub fn actions(&self) -> &[Action] {
        self.actions.as_deref().unwrap_or(&[])
    }

    pub fn rules(&self) -> &[Rule] {
        self.rules.as_deref().unwrap_or(&[])
    }

    /// Fills in what an action leaves out, as the schema's defaults would.
    pub fn normalize(&mut self) {
        if self.precision.is_empty() {
            self.precision = "milliseconds".into();
        }
        for a in self.actions.iter_mut().flatten() {
            match a.target.as_str() {
                "memory" if a.memory_lines == 0 => a.memory_lines = 1000,
                "disk" => {
                    if a.disk_file_name.is_empty() {
                        a.disk_file_name = "log".into();
                    }
                    if a.disk_max_size == 0 {
                        a.disk_max_size = 10 << 20;
                    }
                    if a.disk_file_count == 0 {
                        a.disk_file_count = 5;
                    }
                }
                "remote" => {
                    if a.protocol.is_empty() {
                        a.protocol = "udp".into();
                    }
                    if a.format.is_empty() {
                        a.format = "rfc5424".into();
                    }
                    if a.remote_port == 0 {
                        a.remote_port = if a.protocol == "tls" { 6514 } else { 514 };
                    }
                    if a.udp_max_size == 0 {
                        a.udp_max_size = 2048;
                    }
                    if a.queue_size == 0 {
                        a.queue_size = 10000;
                    }
                    if a.queue_disk_max == 0 {
                        a.queue_disk_max = 256 << 20;
                    }
                }
                _ => {}
            }
            if a.rate_limit > 0 && a.rate_limit_burst == 0 {
                a.rate_limit_burst = a.rate_limit.saturating_mul(10);
            }
        }
    }

    /// Refuses a config logd can't carry out, whole. The core's schema checks the same things first.
    pub fn validate(&self) -> Result<(), String> {
        let mut errs: Vec<String> = Vec::new();
        match self.precision.as_str() {
            "seconds" | "milliseconds" | "microseconds" => {}
            p => errs.push(format!("timestamp-precision {p:?}")),
        }
        if self.nflog_group < -1 || self.nflog_group > 65535 {
            errs.push(format!("nflog-group {}", self.nflog_group));
        }
        let mut names: Vec<&str> = Vec::new();
        let mut files: BTreeMap<&str, &str> = BTreeMap::new();
        for a in self.actions() {
            if !valid_name(&a.name, false) {
                errs.push(format!("action name {:?}", a.name));
            }
            if names.contains(&a.name.as_str()) {
                errs.push(format!("two actions are called {}", a.name));
            }
            names.push(&a.name);
            let n = &a.name;
            match a.target.as_str() {
                "memory" => {
                    if !(1..=65535).contains(&a.memory_lines) {
                        errs.push(format!("action {n}: memory-lines {}", a.memory_lines));
                    }
                }
                "disk" => {
                    if !valid_name(&a.disk_file_name, true) {
                        errs.push(format!("action {n}: disk-file-name {:?}", a.disk_file_name));
                    }
                    if let Some(other) = files.get(a.disk_file_name.as_str()) {
                        errs.push(format!("actions {other} and {n} write the same file"));
                    }
                    files.insert(&a.disk_file_name, &a.name);
                    if a.disk_max_size < 64 << 10
                        || a.disk_file_count < 1
                        || a.disk_file_count > 65535
                    {
                        errs.push(format!(
                            "action {n}: disk-max-size or disk-file-count out of range"
                        ));
                    }
                }
                "remote" => {
                    if a.remote.is_empty() {
                        errs.push(format!("action {n}: remote is required"));
                    }
                    if !(1..=65535).contains(&a.remote_port) {
                        errs.push(format!("action {n}: remote-port {}", a.remote_port));
                    }
                    if !matches!(a.protocol.as_str(), "udp" | "tcp" | "tls") {
                        errs.push(format!("action {n}: remote-protocol {:?}", a.protocol));
                    }
                    if !matches!(a.format.as_str(), "rfc3164" | "rfc5424" | "cef" | "gelf") {
                        errs.push(format!("action {n}: remote-log-format {:?}", a.format));
                    }
                    if !(480..=65000).contains(&a.udp_max_size) {
                        errs.push(format!("action {n}: udp-max-size {}", a.udp_max_size));
                    }
                    // The schema's range, held here too: a config kept on disk or sent by another client
                    // is not only what the schema allowed (L-13)
                    if !(1..=1_000_000).contains(&a.queue_size) {
                        errs.push(format!("action {n}: queue-size {}", a.queue_size));
                    }
                    if a.queue_to_disk && !((1 << 20)..=(1i64 << 40)).contains(&a.queue_disk_max) {
                        errs.push(format!("action {n}: queue-disk-max {}", a.queue_disk_max));
                    }
                    if a.queue_to_disk && a.protocol == "udp" {
                        errs.push(format!("action {n}: queue-to-disk needs tcp or tls"));
                    }
                    if !a.ca_pem.is_empty() && crate::tls::certs_from_pem(&a.ca_pem).is_empty() {
                        errs.push(format!("action {n}: ca-pem holds no certificate"));
                    }
                }
                t => errs.push(format!("action {n}: target {t:?}")),
            }
            if a.facility < 0 || a.facility as usize >= FACILITY_NAMES.len() {
                errs.push(format!("action {n}: syslog-facility {}", a.facility));
            }
            // The core's schema bounds the rate at a million a second: a number past it is a damaged file
            if a.rate_limit < 0 || a.rate_limit > 1_000_000 || a.rate_limit_burst < 0 || a.rate_limit_burst > 1_000_000_000 {
                errs.push(format!("action {n}: rate-limit"));
            }
        }
        for r in self.rules() {
            if !names.contains(&r.action.as_str()) {
                errs.push(format!("rule {}: no action {:?}", r.id, r.action));
            }
            for t in &r.topics {
                if !known_topic(t.strip_prefix('!').unwrap_or(t)) {
                    errs.push(format!("rule {}: unknown topic {t:?}", r.id));
                }
            }
            if r.facility < -1 || r.facility >= FACILITY_NAMES.len() as i64 {
                errs.push(format!("rule {}: syslog-facility {}", r.id, r.facility));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    pub fn action(&self, n: &str) -> Option<&Action> {
        self.actions().iter().find(|a| a.name == n)
    }

    /// Names a config: the first 12 bytes of SHA-256 of its JSON, as hex, as the core's Hash.
    pub fn hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(self.to_json());
        h[..12].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// json.Marshal of the Go Config.
    pub fn to_json(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1024);
        self.append_json(&mut b);
        b
    }

    pub fn append_json(&self, b: &mut Vec<u8>) {
        let s = |b: &mut Vec<u8>, k: &str, v: &str, omit: bool| {
            if omit && v.is_empty() {
                return;
            }
            b.extend_from_slice(k.as_bytes());
            append_str(b, v.as_bytes());
        };
        let i = |b: &mut Vec<u8>, k: &str, v: i64, omit: bool| {
            if omit && v == 0 {
                return;
            }
            b.extend_from_slice(k.as_bytes());
            append_i64(b, v);
        };
        let t = |b: &mut Vec<u8>, k: &str, v: bool| {
            b.extend_from_slice(k.as_bytes());
            b.extend_from_slice(if v { b"true" } else { b"false" });
        };
        let m = |b: &mut Vec<u8>, k: &str, v: &BTreeMap<String, String>| {
            if v.is_empty() {
                return;
            }
            b.extend_from_slice(k.as_bytes());
            b.push(b'{');
            for (n, (x, y)) in v.iter().enumerate() {
                if n > 0 {
                    b.push(b',');
                }
                append_str(b, x.as_bytes());
                b.push(b':');
                append_str(b, y.as_bytes());
            }
            b.push(b'}');
        };
        b.extend_from_slice(b"{\"revision\":");
        append_i64(b, self.revision);
        s(b, ",\"hostname\":", &self.hostname, true);
        s(b, ",\"timestamp-precision\":", &self.precision, true);
        t(b, ",\"kernel-messages\":", self.kernel);
        s(b, ",\"src-address\":", &self.src_address, true);
        if self.retention != 0 {
            s(
                b,
                ",\"retention\":",
                &duration_string(self.retention),
                false,
            );
        }
        i(b, ",\"nflog-group\":", self.nflog_group, false);
        s(b, ",\"version\":", &self.version, true);
        m(b, ",\"programs\":", &self.programs);
        m(b, ",\"rule-actions\":", &self.rule_actions);
        b.extend_from_slice(b",\"actions\":");
        match &self.actions {
            None => b.extend_from_slice(b"null"),
            Some(v) => {
                b.push(b'[');
                for (n, a) in v.iter().enumerate() {
                    if n > 0 {
                        b.push(b',');
                    }
                    b.extend_from_slice(b"{\"name\":");
                    append_str(b, a.name.as_bytes());
                    s(b, ",\"target\":", &a.target, false);
                    i(b, ",\"memory-lines\":", a.memory_lines, true);
                    s(b, ",\"disk-file-name\":", &a.disk_file_name, true);
                    i(b, ",\"disk-max-size\":", a.disk_max_size, true);
                    i(b, ",\"disk-file-count\":", a.disk_file_count, true);
                    s(b, ",\"remote\":", &a.remote, true);
                    i(b, ",\"remote-port\":", a.remote_port, true);
                    s(b, ",\"remote-protocol\":", &a.protocol, true);
                    s(b, ",\"remote-log-format\":", &a.format, true);
                    s(b, ",\"src-address\":", &a.src_address, true);
                    t(b, ",\"check-certificate\":", a.check_certificate);
                    s(b, ",\"ca-pem\":", &a.ca_pem, true);
                    s(b, ",\"tls-server-name\":", &a.tls_server_name, true);
                    i(b, ",\"syslog-facility\":", a.facility, false);
                    i(b, ",\"udp-max-size\":", a.udp_max_size, true);
                    i(b, ",\"queue-size\":", a.queue_size, true);
                    t(b, ",\"queue-to-disk\":", a.queue_to_disk);
                    i(b, ",\"queue-disk-max\":", a.queue_disk_max, true);
                    i(b, ",\"rate-limit\":", a.rate_limit, true);
                    i(b, ",\"rate-limit-burst\":", a.rate_limit_burst, true);
                    t(b, ",\"disabled\":", a.disabled);
                    b.push(b'}');
                }
                b.push(b']');
            }
        }
        b.extend_from_slice(b",\"rules\":");
        match &self.rules {
            None => b.extend_from_slice(b"null"),
            Some(v) => {
                b.push(b'[');
                for (n, r) in v.iter().enumerate() {
                    if n > 0 {
                        b.push(b',');
                    }
                    b.extend_from_slice(b"{\"id\":");
                    append_str(b, r.id.as_bytes());
                    if !r.topics.is_empty() {
                        b.extend_from_slice(b",\"topics\":");
                        flintwall_connlog::json::append_strings(b, &r.topics);
                    }
                    b.extend_from_slice(b",\"severity\":\"");
                    b.extend_from_slice(severity_name(r.severity).as_bytes());
                    b.push(b'"');
                    s(b, ",\"action\":", &r.action, false);
                    i(b, ",\"syslog-facility\":", r.facility, false);
                    t(b, ",\"disabled\":", r.disabled);
                    b.push(b'}');
                }
                b.push(b']');
            }
        }
        b.push(b'}');
    }

    pub fn read(p: &mut P) -> Res<Config> {
        let mut c = Config::default();
        if p.null()? {
            return Ok(c);
        }
        p.object(|p, k| {
            if p.peek() == Some(b'n') && !key(k, "actions") && !key(k, "rules") {
                p.null()?;
                return Ok(());
            }
            if key(k, "revision") {
                c.revision = p.i64()?;
            } else if key(k, "hostname") {
                c.hostname = p.string()?;
            } else if key(k, "timestamp-precision") {
                c.precision = p.string()?;
            } else if key(k, "kernel-messages") {
                c.kernel = p.bool()?;
            } else if key(k, "src-address") {
                c.src_address = p.string()?;
            } else if key(k, "retention") {
                c.retention = if p.peek() == Some(b'"') {
                    let s = p.string()?;
                    parse_duration(&s).ok_or_else(|| format!("time: invalid duration {s:?}"))?
                } else {
                    p.i64()?.saturating_mul(1_000_000_000)
                };
            } else if key(k, "nflog-group") {
                c.nflog_group = p.i64()?;
            } else if key(k, "version") {
                c.version = p.string()?;
            } else if key(k, "programs") {
                read_map(p, &mut c.programs)?;
            } else if key(k, "rule-actions") {
                read_map(p, &mut c.rule_actions)?;
            } else if key(k, "actions") {
                if p.null()? {
                    c.actions = None;
                } else {
                    let mut v = Vec::new();
                    p.array(|p| {
                        v.push(read_action(p)?);
                        Ok(())
                    })?;
                    c.actions = Some(v);
                }
            } else if key(k, "rules") {
                if p.null()? {
                    c.rules = None;
                } else {
                    let mut v = Vec::new();
                    p.array(|p| {
                        v.push(read_rule(p)?);
                        Ok(())
                    })?;
                    c.rules = Some(v);
                }
            } else {
                p.skip()?;
            }
            Ok(())
        })?;
        Ok(c)
    }

    pub fn parse(b: &[u8]) -> Res<Config> {
        let mut p = P::new(b);
        let c = Config::read(&mut p)?;
        p.end()?;
        Ok(c)
    }
}

fn read_map(p: &mut P, m: &mut BTreeMap<String, String>) -> Res<()> {
    p.object(|p, k| {
        let v = p.ostring()?.unwrap_or_default();
        m.insert(k.to_owned(), v);
        Ok(())
    })
}

fn read_action(p: &mut P) -> Res<Action> {
    let mut a = Action::default();
    if p.null()? {
        return Ok(a);
    }
    p.object(|p, k| {
        if p.null()? {
            return Ok(());
        }
        let ki = |n: &str| key(k, n);
        if ki("name") {
            a.name = p.string()?;
        } else if ki("target") {
            a.target = p.string()?;
        } else if ki("memory-lines") {
            a.memory_lines = p.i64()?;
        } else if ki("disk-file-name") {
            a.disk_file_name = p.string()?;
        } else if ki("disk-max-size") {
            a.disk_max_size = p.i64()?;
        } else if ki("disk-file-count") {
            a.disk_file_count = p.i64()?;
        } else if ki("remote") {
            a.remote = p.string()?;
        } else if ki("remote-port") {
            a.remote_port = p.i64()?;
        } else if ki("remote-protocol") {
            a.protocol = p.string()?;
        } else if ki("remote-log-format") {
            a.format = p.string()?;
        } else if ki("src-address") {
            a.src_address = p.string()?;
        } else if ki("check-certificate") {
            a.check_certificate = p.bool()?;
        } else if ki("ca-pem") {
            a.ca_pem = p.string()?;
        } else if ki("tls-server-name") {
            a.tls_server_name = p.string()?;
        } else if ki("syslog-facility") {
            a.facility = p.i64()?;
        } else if ki("udp-max-size") {
            a.udp_max_size = p.i64()?;
        } else if ki("queue-size") {
            a.queue_size = p.i64()?;
        } else if ki("queue-to-disk") {
            a.queue_to_disk = p.bool()?;
        } else if ki("queue-disk-max") {
            a.queue_disk_max = p.i64()?;
        } else if ki("rate-limit") {
            a.rate_limit = p.i64()?;
        } else if ki("rate-limit-burst") {
            a.rate_limit_burst = p.i64()?;
        } else if ki("disabled") {
            a.disabled = p.bool()?;
        } else {
            p.skip()?;
        }
        Ok(())
    })?;
    Ok(a)
}

fn read_rule(p: &mut P) -> Res<Rule> {
    let mut r = Rule::default();
    if p.null()? {
        return Ok(r);
    }
    p.object(|p, k| {
        if p.null()? {
            return Ok(());
        }
        if key(k, "id") {
            r.id = p.string()?;
        } else if key(k, "topics") {
            r.topics = p.strings()?;
        } else if key(k, "severity") {
            r.severity = read_severity(p)?;
        } else if key(k, "action") {
            r.action = p.string()?;
        } else if key(k, "syslog-facility") {
            r.facility = p.i64()?;
        } else if key(k, "disabled") {
            r.disabled = p.bool()?;
        } else {
            p.skip()?;
        }
        Ok(())
    })?;
    Ok(r)
}

pub const CONFIG_FILE: &str = "config.json";

/// The kept config. A missing one is logd's defaults, with false. One that can't be used is the
/// defaults and the reason.
pub fn load(state_dir: &Path) -> (Config, bool, Option<String>) {
    let b = match std::fs::read(state_dir.join(CONFIG_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (defaults(), false, None),
        Err(e) => return (defaults(), false, Some(e.to_string())),
    };
    let mut c = match Config::parse(&b) {
        Ok(c) => c,
        Err(e) => return (defaults(), false, Some(format!("{CONFIG_FILE}: {e}"))),
    };
    c.normalize();
    if let Err(e) = c.validate() {
        return (defaults(), false, Some(format!("{CONFIG_FILE}: {e}")));
    }
    (c, true, None)
}

/// Keeps a config, atomically and durably, before it's used.
pub fn save(state_dir: &Path, c: &Config) -> std::io::Result<()> {
    let mut b = c.to_json();
    b.push(b'\n');
    write_atomic(&state_dir.join(CONFIG_FILE), &b)
}

/// write_atomic without the syncs: the file is whole or the old one, but a power cut may leave
/// either. For a file that is written again, and checked, before anything relies on it.
pub fn write_atomic_unsynced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(&tmp)?, data)?;
    std::fs::rename(&tmp, path)
}

/// Writes a file by a temporary one, synced, then renamed, then the directory synced.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_hash_stably() {
        let c = defaults();
        c.validate().unwrap();
        assert_eq!(c.hash().len(), 24);
        let mut d = c.clone();
        d.revision = 1;
        assert_ne!(c.hash(), d.hash());
    }

    #[test]
    fn json_round_trips_and_keeps_null_apart_from_empty() {
        let mut c = defaults();
        c.retention = 720 * 3600 * 1_000_000_000;
        c.programs.insert("b".into(), "dns".into());
        c.programs.insert("a".into(), "dhcp".into());
        let j = String::from_utf8(c.to_json()).unwrap();
        assert!(j.contains(r#""retention":"720h0m0s""#), "{j}");
        assert!(j.contains(r#""programs":{"a":"dhcp","b":"dns"}"#), "{j}");
        assert_eq!(Config::parse(j.as_bytes()).unwrap(), c);
        let n = Config::parse(br#"{"revision":2,"retention":3600}"#).unwrap();
        assert_eq!(n.retention, 3600 * 1_000_000_000);
        assert!(String::from_utf8(n.to_json())
            .unwrap()
            .ends_with(r#""actions":null,"rules":null}"#));
        let e = Config::parse(br#"{"actions":[],"rules":[]}"#).unwrap();
        assert!(String::from_utf8(e.to_json())
            .unwrap()
            .ends_with(r#""actions":[],"rules":[]}"#));
    }

    /// L-13: queue-size and queue-disk-max are held to the schema's ranges. The control: the edges
    /// are taken.
    #[test]
    fn queue_limits_are_bounded() {
        let with = |size: i64, disk: i64, to_disk: bool| {
            let mut c = defaults();
            let mut acts = default_actions();
            acts.push(Action {
                name: "r".into(),
                target: "remote".into(),
                remote: "192.0.2.5".into(),
                protocol: "tcp".into(),
                queue_size: size,
                queue_disk_max: disk,
                queue_to_disk: to_disk,
                ..Default::default()
            });
            c.actions = Some(acts);
            c.normalize();
            c.validate()
        };
        with(1_000_000, 1 << 40, true).expect("control: the upper edges");
        with(1, 1 << 20, true).expect("control: the lower edges");
        assert!(with(1_000_001, 1 << 30, false).is_err(), "queue-size past its range");
        assert!(with(100, 1 << 41, true).is_err(), "queue-disk-max past its range");
        assert!(with(100, -5, true).is_err(), "a negative queue-disk-max");
        with(100, -5, false).expect("control: it does not matter when the queue is not on disk");
    }

    /// A kept config whose numbers would overflow the arithmetic (the burst is ten times the
    /// rate; a duration's digits times its unit) is the defaults with a reason, not an abort. Controls:
    /// the rate's upper edge with no burst gives its burst, and a duration written as logd writes it parses.
    #[test]
    fn a_kept_config_with_huge_numbers_is_refused_not_a_panic() {
        let d = crate::testutil::tempdir("cfg-huge");
        let act = |extra: &str| {
            format!(
                r#"{{"revision":3,"actions":[{{"name":"m","target":"memory"{extra}}}],"rules":[]}}"#
            )
        };
        let put = |j: String| {
            std::fs::write(d.join(CONFIG_FILE), j).unwrap();
            load(&d)
        };
        let (c, kept, why) = put(act(r#","rate-limit":4611686018427387904"#));
        assert!(!kept && why.is_some() && c.revision == 0, "{why:?}");
        let (_, kept, why) = put(act(r#","rate-limit":2000000,"rate-limit-burst":10"#));
        assert!(!kept && why.is_some(), "a rate past the schema's bound, with a small burst: {why:?}");
        let (c, kept, why) = put(act(r#","rate-limit":1000000"#));
        assert!(kept && why.is_none(), "control: the upper edge: {why:?}");
        assert_eq!(c.actions.unwrap()[0].rate_limit_burst, 10_000_000);
        let (_, kept, why) = put(r#"{"revision":3,"retention":"99999999999999999999999999999999h"}"#.into());
        assert!(!kept && why.is_some(), "a duration that overflows");
        let (c, kept, _) = put(r#"{"revision":3,"retention":"720h0m0s"}"#.into());
        assert!(kept && c.retention == 720 * 3600 * 1_000_000_000, "control: a duration as logd writes it");
    }

    #[test]
    fn validation_refuses_whole() {
        let mut c = defaults();
        c.validate().unwrap();
        let mut acts = default_actions();
        acts.push(Action {
            name: "r".into(),
            target: "remote".into(),
            protocol: "udp".into(),
            queue_to_disk: true,
            ..Default::default()
        });
        acts.push(Action {
            name: "d2".into(),
            target: "disk".into(),
            disk_file_name: "log".into(),
            ..Default::default()
        });
        c.actions = Some(acts);
        c.rules.as_mut().unwrap().push(Rule {
            id: "x".into(),
            topics: vec!["nope".into()],
            action: "missing".into(),
            ..Default::default()
        });
        c.normalize();
        let e = c.validate().unwrap_err();
        for want in [
            "remote is required",
            "queue-to-disk needs tcp or tls",
            "write the same file",
            "no action \"missing\"",
            "unknown topic \"nope\"",
        ] {
            assert!(e.contains(want), "{want} not in {e}");
        }
    }

    #[test]
    fn rules_take_topics() {
        let r = Rule {
            topics: vec!["!firewall".into(), "!connection".into()],
            severity: INFO,
            ..Default::default()
        };
        assert!(r.matches(INFO, "system"));
        assert!(!r.matches(DEBUG, "system"));
        assert!(!r.matches(INFO, "firewall"));
        let only = Rule {
            topics: vec!["auth".into()],
            severity: DEBUG,
            ..Default::default()
        };
        assert!(only.takes("auth") && !only.takes("system"));
        assert!(Rule::default().takes("anything"));
    }
}
