//! What a read asks for. Every part that's set has to match.

use crate::entry::{read_severity, Entry};
use crate::jread::{key, Res, P};
use crate::time::Time;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub actions: Vec<String>,
    pub after: u64,
    pub since: Option<Time>,
    pub until: Option<Time>,
    pub topics: Vec<String>,
    pub severity: Option<u8>,
    pub object: String,
    pub event: String,
    pub program: String,
    pub text: String,
    pub limit: i64,
}

impl Filter {
    pub fn limit(&self) -> usize {
        if self.limit <= 0 {
            1000
        } else {
            self.limit.min(100_000) as usize
        }
    }

    pub fn matches(&self, e: &Entry) -> bool {
        if self.after != 0 && e.id <= self.after {
            return false;
        }
        if let Some(s) = &self.since {
            if e.time.before(s) {
                return false;
            }
        }
        if let Some(u) = &self.until {
            if u.before(&e.time) {
                return false;
            }
        }
        if !self.topics.is_empty() && !self.topics.contains(&e.topic) {
            return false;
        }
        if let Some(s) = self.severity {
            if e.severity > s {
                return false;
            }
        }
        if (!self.object.is_empty() && e.object != self.object)
            || (!self.event.is_empty() && e.event != self.event)
            || (!self.program.is_empty() && e.program != self.program)
        {
            return false;
        }
        if !self.text.is_empty() && !e.text().to_lowercase().contains(&self.text.to_lowercase()) {
            return false;
        }
        true
    }

    pub fn read(p: &mut P) -> Res<Filter> {
        let mut f = Filter::default();
        if p.null()? {
            return Ok(f);
        }
        p.object(|p, k| {
            if p.null()? {
                return Ok(());
            }
            let time = |p: &mut P| -> Res<Option<Time>> {
                let s = p.string()?;
                let t = Time::parse_rfc3339(&s)
                    .ok_or_else(|| format!("parsing time {s:?} as RFC 3339"))?;
                Ok(if t.is_zero() { None } else { Some(t) })
            };
            if key(k, "actions") {
                f.actions = p.strings()?;
            } else if key(k, "after") {
                f.after = p.u64()?;
            } else if key(k, "since") {
                f.since = time(p)?;
            } else if key(k, "until") {
                f.until = time(p)?;
            } else if key(k, "topics") {
                f.topics = p.strings()?;
            } else if key(k, "severity") {
                f.severity = Some(read_severity(p)?);
            } else if key(k, "object") {
                f.object = p.string()?;
            } else if key(k, "event") {
                f.event = p.string()?;
            } else if key(k, "program") {
                f.program = p.string()?;
            } else if key(k, "text") {
                f.text = p.string()?;
            } else if key(k, "limit") {
                f.limit = p.i64()?;
            } else {
                p.skip()?;
            }
            Ok(())
        })?;
        Ok(f)
    }
}

/// Trims to the limit, keeping the end.
pub fn keep_newest<T>(mut v: Vec<T>, n: usize) -> Vec<T> {
    if v.len() > n {
        v.drain(..v.len() - n);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{INFO, WARNING};

    #[test]
    fn every_part_set_has_to_match() {
        let e = Entry {
            id: 5,
            topic: "auth".into(),
            severity: WARNING,
            program: "sshd".into(),
            message: "Failed password".into(),
            time: Time::parse_rfc3339("2026-11-11T12:00:00Z").unwrap(),
            ..Entry::new()
        };
        let f = Filter::read(&mut P::new(br#"{"topics":["auth"],"severity":"info","text":"failed","since":"2026-11-11T11:00:00Z"}"#)).unwrap();
        assert!(f.matches(&e));
        assert!(!Filter {
            after: 5,
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            severity: Some(crate::entry::ERR),
            ..Default::default()
        }
        .matches(&e));
        assert!(Filter {
            severity: Some(INFO),
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            program: "su".into(),
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            until: Time::parse_rfc3339("2026-11-11T11:00:00Z"),
            ..Default::default()
        }
        .matches(&e));
        assert_eq!(Filter::default().limit(), 1000);
        assert_eq!(keep_newest(vec![1, 2, 3], 2), vec![2, 3]);
    }
}
